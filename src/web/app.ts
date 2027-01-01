import { Account, createAccount } from '../client/account.ts';
import { Messenger, type ConnectionStatus } from '../client/messenger.ts';
import { Vault, type VaultContent } from '../client/vault.ts';
import { USERNAME_PATTERN } from '../shared/wire.ts';
import { ChatView } from './chat-view.ts';
import { avatar, el, errorText, field, icon, iconButton, themeButton, unreadBadge } from './dom.ts';

const app = document.querySelector<HTMLDivElement>('#app')!;
const serverUrl = `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws`;
const MIN_PASSWORD_LENGTH = 8;
const pageTitle = document.title;
const favicon = document.querySelector<HTMLLinkElement>('link[rel="icon"]')!;

function showTabUnread(count: number): void {
  const title = count ? `(${count}) ${pageTitle}` : pageTitle;
  if (document.title === title) return;
  document.title = title;
  favicon.href = count ? '/unread.svg' : '/icon.svg';
}

const STATUS_TEXT: Record<ConnectionStatus, string> = {
  online: 'Connected',
  connecting: 'Connecting…',
  offline: 'Offline, reconnecting…',
  refused: 'Disconnected',
};

const theme = themeButton();

function brand(): HTMLElement {
  return el('div', { className: 'brand' }, el('img', { src: '/icon.svg', alt: '' }), 'PQ Messenger');
}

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
  const visibility = iconButton('visibility', 'Show password', () => {
    const reveal = password.type === 'password';
    password.type = reveal ? 'text' : 'password';
    visibility.title = reveal ? 'Hide password' : 'Show password';
    visibility.ariaLabel = visibility.title;
    visibility.replaceChildren(icon(reveal ? 'visibility_off' : 'visibility'));
  });
  const headline = el('h1');
  const description = el('p', { className: 'description' });
  const hint = el('p', { className: 'hint', id: 'password-hint' });
  password.setAttribute('aria-describedby', hint.id);
  const error = el('p', { className: 'error', role: 'alert', hidden: !message }, message);
  const submit = el('button', { type: 'submit', className: 'primary' });

  const name = () => username.value.trim().toLowerCase();
  const update = () => {
    const exists = Vault.exists(localStorage, name());
    headline.textContent = exists ? 'Welcome back' : 'Get started';
    description.textContent = exists
      ? 'Enter your password to unlock your messages.'
      : 'Choose a new username or enter yours to unlock your account.';
    password.autocomplete = exists ? 'current-password' : 'new-password';
    hint.textContent = exists ? '' : 'Use at least 8 characters';
    submit.replaceChildren(exists ? 'Unlock' : 'Create account', icon('arrow_forward'));
  };
  username.addEventListener('input', update);
  update();

  const form = el(
    'form',
    { className: 'login' },
    el('div', {}, headline, description),
    field(username, 'Username', 'person'),
    el('div', {}, field(password, 'Password', 'lock', visibility), hint),
    error,
    submit,
    el('p', { className: 'privacy' }, icon('shield_lock'),
      'Your keys stay on this device. Lost passwords can’t be recovered.'),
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
  app.replaceChildren(
    el('header', { className: 'app-bar' }, brand(), theme),
    el('main', { className: 'welcome' },
      el('div', { className: 'welcome-panel' }, el('div', { className: 'illustration' }), form)),
    el('footer', {}, icon('encrypted'), 'End-to-end encrypted with post-quantum key exchange'),
  );
  if (matchMedia('(pointer: fine)').matches) username.focus();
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
    trackUnread: true,
    url: serverUrl,
    save: () => vault.save(content),
    onChange() {
      wasOnline ||= messenger.status === 'online';
      if (messenger.status === 'refused') {
        view.dispose();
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
  private readonly events = new AbortController();
  private readTimer?: number;
  private selected: string | null = null;
  private readonly layout = el('main', { className: 'layout' });
  private readonly newChat = el('dialog', { className: 'card', ariaLabel: 'New chat' });
  private readonly chats = new Map<string, ChatView>();
  private readonly status = el('p', { className: 'status', role: 'status' });
  private readonly contactList = el('nav', { className: 'contacts', ariaLabel: 'Conversations' });
  private readonly chatPane = el('section', { className: 'chat' });
  private readonly dialog = el('dialog', { className: 'card', ariaLabel: 'Verify contact' });

  start(messenger: Messenger): void {
    this.messenger = messenger;
    this.selected = [...messenger.account.state.contacts.keys()][0] ?? null;
    const { signal } = this.events;
    window.addEventListener('focus', this.scheduleRead, { signal });
    window.addEventListener('blur', this.scheduleRead, { signal });
    document.addEventListener('visibilitychange', this.scheduleRead, { signal });
    matchMedia('(max-width: 839px)').addEventListener('change', this.scheduleRead, { signal });
    this.newChat.addEventListener('close', this.scheduleRead, { signal });
    this.dialog.addEventListener('close', this.scheduleRead, { signal });

    const newContact = el('input', {
      id: 'contact-name',
      required: true,
      autofocus: true,
      autocapitalize: 'none',
      spellcheck: false,
      autocomplete: 'off',
      maxLength: 20,
    });
    const error = el('p', { className: 'error', role: 'alert', hidden: true });
    const start = el('button', { type: 'submit', className: 'primary' }, 'Start chat');
    const form = el(
      'form', { className: 'new-contact' },
      el('h2', {}, 'New chat'),
      field(newContact, 'Username', 'person'),
      error,
      el('div', { className: 'actions' },
        el('button', { type: 'button', onclick: () => this.newChat.close() }, 'Cancel'), start),
    );
    this.newChat.append(form);
    this.newChat.addEventListener('close', () => {
      error.hidden = true;
      newContact.value = '';
    });
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      const name = newContact.value.trim().toLowerCase();
      error.hidden = true;
      start.disabled = true;
      try {
        await messenger.openConversation(name);
        if (!this.newChat.open) return;
        this.newChat.close();
        this.select(name);
      } catch (reason) {
        error.textContent = errorText(reason);
        error.hidden = !this.newChat.open;
      } finally {
        start.disabled = false;
      }
    });

    const lock = iconButton('lock', 'Lock account', () => location.reload());
    const username = messenger.account.state.username;
    this.layout.append(
      el('aside', {},
        el('header', {}, el('h1', {}, 'Chats'),
          el('button', { className: 'primary', onclick: () => this.newChat.showModal() },
            icon('add'), 'New chat')),
        this.contactList,
      ),
      this.chatPane,
    );
    app.replaceChildren(
      el('header', { className: 'app-bar' }, brand(),
        el('div', { className: 'account' }, el('strong', {}, username), this.status),
        theme, lock),
      this.layout, this.dialog, this.newChat,
    );
    this.render();
  }

  dispose(): void {
    this.events.abort();
    window.clearTimeout(this.readTimer);
    showTabUnread(0);
  }

  private isChatVisible(): boolean {
    return !document.hidden && document.hasFocus() && this.chatPane.clientWidth > 0 &&
      !this.newChat.open && !this.dialog.open;
  }

  // Leave the tick visible briefly, and only clear it while the reader is here.
  private readonly scheduleRead = () => {
    window.clearTimeout(this.readTimer);
    const name = this.selected;
    if (!name || !this.isChatVisible()) return;
    const contact = this.messenger.account.state.contacts.get(name);
    if (!contact?.messages.some((message) => message.unread)) return;
    this.readTimer = window.setTimeout(() => {
      if (name === this.selected && this.isChatVisible()) this.messenger.markRead(name);
    }, 1500);
  };

  render(): void {
    const { account, status } = this.messenger;
    this.status.textContent = STATUS_TEXT[status];
    this.status.dataset.status = status;

    const { contacts } = account.state;
    this.selected ??= [...contacts.keys()][0] ?? null;
    let totalUnread = 0;
    this.contactList.replaceChildren(
      ...[...contacts].map(([name, contact]) => {
        const last = contact.messages.at(-1);
        const unread = contact.messages.filter((message) => message.unread).length;
        totalUnread += unread;
        const button = el(
          'button',
          { type: 'button', onclick: () => this.select(name) },
          avatar(name),
          el('span', { className: 'preview' },
            el('strong', {}, name, contact.verified && icon('verified')),
            el('span', {}, last?.text ?? 'No messages yet')),
          unread > 0 && unreadBadge(unread),
        );
        if (name === this.selected) button.setAttribute('aria-current', 'true');
        return button;
      }),
    );
    showTabUnread(totalUnread);
    if (!contacts.size) {
      this.contactList.append(el('p', { className: 'empty' }, icon('chat'), 'No chats yet'));
    }
    this.renderChat();
    this.scheduleRead();
  }

  private select(name: string): void {
    this.selected = name;
    this.layout.classList.add('show-chat');
    this.render();
    this.chats.get(name)?.focus();
  }

  private renderChat(): void {
    const name = this.selected;
    const contact = name && this.messenger.account.state.contacts.get(name);
    if (!name || !contact) {
      this.chatPane.replaceChildren(
        el('div', { className: 'empty' }, el('div', { className: 'illustration' }),
          el('h2', {}, 'Start a conversation'),
          el('p', {}, 'Select New chat and enter a username to send an encrypted message.')),
      );
      return;
    }

    let chat = this.chats.get(name);
    if (!chat) {
      chat = new ChatView('Write a message', (text) => this.messenger.send(name, text));
      this.chats.set(name, chat);
    }
    chat.render(contact.messages, 'Messages are end-to-end encrypted.');

    const back = iconButton('arrow_back', 'Back to chats', () => {
      this.layout.classList.remove('show-chat');
      this.contactList.querySelector<HTMLButtonElement>('[aria-current]')?.focus();
    });
    back.classList.add('back');
    const header = el(
      'header',
      {},
      back,
      avatar(name),
      el('h2', {}, name),
      el(
        'button',
        { type: 'button', className: 'tonal', onclick: () => this.showSafetyNumber(name) },
        icon(contact.verified ? 'verified' : 'verified_user'),
        contact.verified ? 'Verified' : 'Verify',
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
      icon('verified_user'),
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
