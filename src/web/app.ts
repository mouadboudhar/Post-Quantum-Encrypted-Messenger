import { Account, createAccount } from '../client/account.ts';
import { Messenger, type ConnectionStatus } from '../client/messenger.ts';
import { Vault, type VaultContent } from '../client/vault.ts';
import { USERNAME_PATTERN } from '../shared/wire.ts';
import { ChatView } from './chat-view.ts';
import { el, errorText } from './dom.ts';

const app = document.querySelector<HTMLDivElement>('#app')!;
const serverUrl = `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws`;
const MIN_PASSWORD_LENGTH = 8;

const STATUS_TEXT: Record<ConnectionStatus, string> = {
  online: 'Connected',
  connecting: 'Connecting…',
  offline: 'Offline, reconnecting…',
  refused: 'Disconnected',
};

showLogin();

function showLogin(message = ''): void {
  const username = el('input', {
    id: 'username',
    required: true,
    autocomplete: 'username',
    autocapitalize: 'none',
    spellcheck: false,
    maxLength: 20,
  });
  const password = el('input', {
    id: 'password',
    type: 'password',
    required: true,
    minLength: MIN_PASSWORD_LENGTH,
    autocomplete: 'current-password',
  });
  const hint = el('p', { className: 'hint' });
  const error = el('p', { className: 'error', role: 'alert', hidden: !message }, message);
  const submit = el('button', { type: 'submit', className: 'primary' });

  const name = () => username.value.trim().toLowerCase();
  const update = () => {
    const exists = Vault.exists(localStorage, name());
    submit.textContent = exists ? 'Unlock' : 'Create account';
    hint.textContent = exists
      ? 'Your keys are on this device. Enter your password to unlock them.'
      : 'Your keys will be created on this device and protected by your password. A lost password can’t be recovered.';
  };
  username.addEventListener('input', update);
  update();

  const form = el(
    'form',
    { className: 'login card' },
    el('h1', {}, 'Post-Quantum Encrypted Messenger'),
    el('label', { htmlFor: 'username' }, 'Username'),
    username,
    el('label', { htmlFor: 'password' }, 'Password'),
    password,
    hint,
    error,
    submit,
  );
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    error.hidden = true;
    submit.disabled = true;
    submit.textContent = 'Please wait…';
    // Let the button update before the slow password step blocks the page.
    await new Promise((done) => setTimeout(done, 30));
    try {
      if (!USERNAME_PATTERN.test(name())) {
        throw new Error('Use 2 to 20 letters, digits, hyphens or underscores');
      }
      openAccount(name(), password.value);
    } catch (reason) {
      error.textContent = errorText(reason);
      error.hidden = false;
      submit.disabled = false;
      update();
    }
  });
  app.replaceChildren(el('main', { className: 'centered' }, form));
  username.focus();
}

function openAccount(username: string, password: string): void {
  const isNew = !Vault.exists(localStorage, username);
  let vault: Vault;
  let content: VaultContent;
  if (isNew) {
    vault = Vault.create(localStorage, username, password);
    content = { account: createAccount(username), outbox: [] };
  } else {
    ({ vault, content } = Vault.open(localStorage, username, password));
  }
  // A fresh sealed copy also tells offline windows to stop using this account.
  vault.save(content);

  function checkVault(): void {
    if (!vault.isCurrent()) messenger.refuse('This account changed in another window');
  }

  let wasOnline = false;
  const view = new MainView();
  const messenger = new Messenger({
    account: new Account(content.account),
    outbox: content.outbox,
    url: serverUrl,
    save: () => vault.save(content),
    onChange() {
      wasOnline ||= messenger.status === 'online';
      if (messenger.status === 'refused') {
        window.removeEventListener('storage', checkVault);
        // Only discard a newly created account that the server never accepted.
        if (isNew && !wasOnline && vault.isCurrent()) Vault.remove(localStorage, username);
        showLogin(messenger.refusal);
        return;
      }
      view.render();
    },
  });
  window.addEventListener('storage', checkVault);
  view.start(messenger);
  messenger.connect();
}

class MainView {
  private messenger!: Messenger;
  private selected: string | null = null;
  private readonly chats = new Map<string, ChatView>();
  private readonly status = el('p', { className: 'status', role: 'status' });
  private readonly contactList = el('nav', { className: 'contacts', ariaLabel: 'Conversations' });
  private readonly chatPane = el('section', { className: 'chat' });
  private readonly dialog = el('dialog', { className: 'card' });

  start(messenger: Messenger): void {
    this.messenger = messenger;
    this.selected = [...messenger.account.state.contacts.keys()][0] ?? null;

    const newContact = el('input', {
      placeholder: 'Username',
      ariaLabel: 'Username to contact',
      autocapitalize: 'none',
      spellcheck: false,
      autocomplete: 'off',
      maxLength: 20,
    });
    const error = el('p', { className: 'error', role: 'alert', hidden: true });
    const form = el('form', { className: 'new-contact' }, newContact, el('button', {}, 'New chat'), error);
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      const name = newContact.value.trim().toLowerCase();
      error.hidden = true;
      try {
        await messenger.openConversation(name);
        newContact.value = '';
        this.select(name);
      } catch (reason) {
        error.textContent = errorText(reason);
        error.hidden = false;
      }
    });

    const lock = el('button', { type: 'button', onclick: () => location.reload() }, 'Lock');
    app.replaceChildren(
      el(
        'main',
        { className: 'layout' },
        el(
          'aside',
          {},
          el('header', {}, el('strong', {}, messenger.account.state.username), lock),
          this.status,
          form,
          this.contactList,
        ),
        this.chatPane,
      ),
      this.dialog,
    );
    this.render();
  }

  render(): void {
    const { account, status } = this.messenger;
    this.status.textContent = STATUS_TEXT[status];
    this.status.dataset.status = status;

    const { contacts } = account.state;
    this.selected ??= [...contacts.keys()][0] ?? null;
    this.contactList.replaceChildren(
      ...[...contacts].map(([name, contact]) => {
        const last = contact.messages.at(-1);
        const button = el(
          'button',
          { type: 'button', onclick: () => this.select(name) },
          el('strong', {}, contact.verified ? `${name} ✓` : name),
          el('span', {}, last?.text ?? 'No messages yet'),
        );
        if (name === this.selected) button.setAttribute('aria-current', 'true');
        return button;
      }),
    );
    this.renderChat();
  }

  private select(name: string): void {
    this.selected = name;
    this.render();
    this.chats.get(name)?.focus();
  }

  private renderChat(): void {
    const name = this.selected;
    const contact = name && this.messenger.account.state.contacts.get(name);
    if (!name || !contact) {
      this.chatPane.replaceChildren(
        el('p', { className: 'empty' }, 'Enter someone’s username to start a chat.'),
      );
      return;
    }

    let chat = this.chats.get(name);
    if (!chat) {
      chat = new ChatView('Write a message', (text) => this.messenger.send(name, text));
      this.chats.set(name, chat);
    }
    chat.render(contact.messages, 'Messages are end-to-end encrypted. Say hello!');

    const header = el(
      'header',
      {},
      el('h2', {}, name),
      el(
        'button',
        { type: 'button', onclick: () => this.showSafetyNumber(name) },
        contact.verified ? 'Verified ✓' : 'Verify',
      ),
    );
    const warning =
      contact.newIdentity &&
      el(
        'div',
        { className: 'warning', role: 'alert' },
        el(
          'p',
          {},
          `The security keys of ${name} have changed. They may have a new device, or someone may be impersonating them. Ask them another way before you accept.`,
        ),
        el(
          'button',
          { type: 'button', onclick: () => this.messenger.acceptNewIdentity(name) },
          'Accept new keys',
        ),
      );
    // Keep the input box in place, so that typing isn't interrupted.
    if (chat.composer.parentElement === this.chatPane) {
      while (this.chatPane.firstChild !== chat.list) this.chatPane.firstChild!.remove();
      this.chatPane.prepend(header, ...(warning ? [warning] : []));
    } else {
      this.chatPane.replaceChildren(
        header,
        ...(warning ? [warning] : []),
        chat.list,
        chat.composer,
      );
      chat.list.scrollTop = chat.list.scrollHeight;
    }
  }

  private showSafetyNumber(name: string): void {
    const { verified } = this.messenger.account.state.contacts.get(name)!;
    const finish = (value: boolean) => {
      this.messenger.setVerified(name, value);
      this.dialog.close();
    };
    this.dialog.replaceChildren(
      el('h2', {}, `Safety number with ${name}`),
      el('p', { className: 'safety-number' }, this.messenger.account.safetyNumber(name)),
      el(
        'p',
        {},
        `Compare it with the number on ${name}’s screen, in person or on a call. If they differ, someone is intercepting your messages.`,
      ),
      el(
        'div',
        { className: 'actions' },
        el('button', { type: 'button', onclick: () => this.dialog.close() }, 'Close'),
        verified
          ? el('button', { type: 'button', onclick: () => finish(false) }, 'Remove verification')
          : el(
              'button',
              { type: 'button', className: 'primary', onclick: () => finish(true) },
              'The numbers match',
            ),
      ),
    );
    this.dialog.showModal();
  }
}
