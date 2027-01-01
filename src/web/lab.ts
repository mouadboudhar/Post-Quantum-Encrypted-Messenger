/**
 * The attack lab: two real clients, and between them the view of an attacker
 * who controls the server.
 */
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { Account, createAccount, doubleRatchet } from '../client/account.ts';
import { Messenger } from '../client/messenger.ts';
import type { AttackerSnapshot, ObservedMessage } from '../lab/attacker.ts';
import type { LabCommand, LabMessage } from '../lab/lab-server.ts';
import { staticCipher } from '../lab/static-cipher.ts';
import { decodeJson, encodeJson } from '../shared/json.ts';
import { ChatView } from './chat-view.ts';
import { avatar, el, icon, themeButton } from './dom.ts';

const root = document.querySelector<HTMLDivElement>('#lab')!;
const DISPLAY_NAME: Record<string, string> = { alice: 'Alice', bob: 'Bob' };

let ratchet = true;
let impersonate = false;
let snapshot: AttackerSnapshot | null = null;
let clients: { alice: Client; bob: Client } | null = null;
/** Result of the last modified or replayed message. */
let rejection = '';

const socket = new WebSocket(`ws://${location.host}/lab`);
const command = (message: LabCommand) => socket.send(encodeJson(message));
socket.addEventListener('open', reset);
socket.addEventListener('close', () => showProblem('The lab server stopped. Restart it, then reload this page.'));
socket.addEventListener('message', ({ data }) => {
  const message = decodeJson(String(data)) as LabMessage;
  if (message.type === 'ready') startClients();
  else if (message.type === 'closed') showProblem('The lab was opened in another window.');
  else {
    snapshot = message.snapshot;
    render();
  }
});

/** One person's side of the conversation. */
class Client {
  readonly messenger: Messenger;
  readonly element: HTMLElement;
  private readonly other: string;
  private readonly chat: ChatView;
  private readonly keyInfo = el('p', { className: 'key-info' });
  private readonly safety = el('div', { className: 'safety' });

  constructor(name: string, other: string) {
    this.other = other;
    this.messenger = new Messenger({
      account: new Account(createAccount(name), ratchet ? doubleRatchet : staticCipher),
      url: `ws://${location.host}/ws`,
      onChange: () => render(),
      onRejected: (_from, reason) => {
        rejection = `${DISPLAY_NAME[name]}’s app rejected it: ${reason === 'Message was already received' ? 'this message was already received' : 'the message is not authentic'}.`;
        render();
      },
    });
    this.chat = new ChatView(`Message ${DISPLAY_NAME[other]}`, (text) => {
      rejection = '';
      return this.messenger.send(other, text);
    });
    this.element = el(
      'section',
      { className: 'chat panel', ariaLabel: DISPLAY_NAME[name]! },
      el('header', {}, avatar(name), el('div', {}, el('h2', {}, DISPLAY_NAME[name]!), this.keyInfo)),
      this.chat.list,
      this.chat.composer,
      this.safety,
    );
  }

  get session() {
    return this.messenger.account.state.contacts.get(this.other)?.sessions[0];
  }

  safetyNumber(): string | null {
    const { contacts } = this.messenger.account.state;
    return contacts.has(this.other) ? this.messenger.account.safetyNumber(this.other) : null;
  }

  render(match: boolean | null): void {
    const contact = this.messenger.account.state.contacts.get(this.other);
    this.chat.render(contact?.messages ?? [], 'No messages yet');

    const key = ratchet ? this.session?.ratchet.sendChain : this.session?.ratchet.rootKey;
    // Show a hash of the key, so that a screenshot doesn't reveal it.
    this.keyInfo.textContent = key
      ? `Sending key: ${bytesToHex(sha256(key)).slice(0, 8)}`
      : 'Sending key: none yet';

    const number = this.safetyNumber();
    this.safety.dataset.match = String(match);
    this.safety.replaceChildren(
      el(
        'strong',
        {},
        icon(match === false ? 'info' : 'verified_user'),
        match === null ? 'Safety number' : match ? 'Safety numbers match' : 'Safety numbers differ',
      ),
      el('p', { className: 'safety-number' }, number ?? 'Available after the first message'),
    );
  }
}

const stealButton = el('button', { type: 'button', onclick: steal }, icon('key'), 'Steal Alice’s keys');
const modifyButton = el(
  'button',
  {
    type: 'button',
    onclick: () => {
      rejection = '';
      command({ type: 'modifyNext' });
    },
  },
  icon('edit'), 'Modify next message',
);
const replayButton = el(
  'button',
  {
    type: 'button',
    onclick: () => {
      rejection = '';
      command({ type: 'replay' });
    },
  },
  icon('replay'), 'Replay last message',
);
const explanation = el('div', { className: 'explanation', role: 'status' });
const traffic = el('div', { className: 'traffic' });
const columns = el('div', { className: 'columns' });
const attackerPanel = el(
  'section',
  { className: 'attacker panel', ariaLabel: 'Attacker' },
  el('header', {}, icon('visibility'),
    el('div', {}, el('h2', {}, 'Attacker'), el('p', { className: 'key-info' }, 'Controls the server'))),
  el('div', { className: 'attacks' }, stealButton, modifyButton, replayButton),
  explanation,
  traffic,
);

const ratchetToggle = el('input', { type: 'checkbox', role: 'switch', checked: true });
const impersonateToggle = el('input', { type: 'checkbox', role: 'switch' });
for (const toggle of [ratchetToggle, impersonateToggle]) {
  toggle.addEventListener('change', () => {
    ratchet = ratchetToggle.checked;
    impersonate = impersonateToggle.checked;
    reset();
  });
}

const panelPicker = el('nav', { className: 'panel-picker', ariaLabel: 'Lab views' });
columns.dataset.panel = 'Alice';
for (const panel of ['Alice', 'Attacker', 'Bob']) {
  const button = el('button', { type: 'button', ariaPressed: String(panel === columns.dataset.panel) }, panel);
  button.onclick = () => {
    columns.dataset.panel = panel;
    for (const item of panelPicker.children) item.ariaPressed = String(item === button);
    const list = columns.querySelector<HTMLElement>(`[aria-label="${panel}"] :is(.messages, .traffic)`);
    if (list) list.scrollTop = list.scrollHeight;
  };
  panelPicker.append(button);
}

root.replaceChildren(
  el(
    'header',
    { className: 'lab-header' },
    el('h1', {}, icon('experiment'), 'Attack lab'),
    el('div', { className: 'lab-options' },
      el('label', {}, ratchetToggle, 'Double Ratchet'),
      el('label', {}, impersonateToggle, 'Server replaces the keys')),
    el('button', { type: 'button', className: 'tonal', onclick: reset }, icon('refresh'), 'New conversation'),
    themeButton(),
  ),
  panelPicker,
  columns,
);

function reset(): void {
  clients?.alice.messenger.close();
  clients?.bob.messenger.close();
  clients = null;
  rejection = '';
  if (socket.readyState === WebSocket.OPEN) command({ type: 'reset', ratchet, impersonate });
}

function startClients(): void {
  clients = { alice: new Client('alice', 'bob'), bob: new Client('bob', 'alice') };
  columns.replaceChildren(clients.alice.element, attackerPanel, clients.bob.element);
  clients.alice.messenger.connect();
  clients.bob.messenger.connect();
  render();
}

function steal(): void {
  const contact = clients?.alice.messenger.account.state.contacts.get('bob');
  if (!contact) return;
  rejection = '';
  command({ type: 'steal', owner: 'alice', contact: 'bob', sessions: contact.sessions });
}

function render(): void {
  if (!clients || !snapshot) return;
  const { alice, bob } = clients;
  const [first, second] = [alice.safetyNumber(), bob.safetyNumber()];
  const match = first && second ? first === second : null;
  alice.render(match);
  bob.render(match);

  const { messages, modifyNext } = snapshot;
  stealButton.disabled = !alice.session || impersonate;
  modifyButton.disabled = modifyNext || impersonate;
  replayButton.disabled = !messages.length || impersonate;
  explanation.replaceChildren(...explain(snapshot, match).map((text) => el('p', {}, text)));

  const atBottom = traffic.scrollTop + traffic.clientHeight >= traffic.scrollHeight - 40;
  traffic.replaceChildren(
    ...(messages.length
      ? messages.map(renderObserved)
      : [el('p', { className: 'empty' }, icon('visibility'), 'Intercepted traffic will appear here')]),
  );
  if (atBottom) traffic.scrollTop = traffic.scrollHeight;
}

function explain({ messages, theft, modifyNext }: AttackerSnapshot, match: boolean | null): string[] {
  if (impersonate) {
    if (!messages.length) {
      return ['The server will give Alice and Bob its own keys instead of each other’s.'];
    }
    return [
      'The server sits in the middle and reads everything.',
      match === false
        ? 'The safety numbers are different, so Alice and Bob can detect the attack by comparing them.'
        : '',
    ].filter(Boolean);
  }
  if (rejection) return [rejection];
  if (modifyNext) return ['The next message will be modified on its way.'];
  if (messages.at(-1)?.action === 'replayed') {
    return ratchet
      ? ['The last message was delivered a second time.']
      : ['The replayed message was accepted: this design can’t tell that it is a copy.'];
  }
  if (theft) {
    const past = `Past messages opened: ${theft.pastRead} of ${theft.pastTotal}.`;
    if (!theft.newRead && !theft.newUnreadable) {
      return ['Alice’s current keys were copied.', past, 'Continue the conversation to see what the attacker can read.'];
    }
    const recovered = theft.newUnreadable > 0;
    return [
      past,
      `New messages opened: ${theft.newRead}.`,
      recovered
        ? 'The conversation has recovered: the stolen keys no longer work.'
        : 'The attacker can still read new messages.',
    ];
  }
  if (!messages.length) return ['Send a message to see what the server receives.'];
  return ['The server sees who is talking, when, and roughly how much, but not the text.'];
}

function renderObserved({ from, to, size, preview, text, action }: ObservedMessage): HTMLElement {
  const row = el(
    'div',
    { className: 'observed' },
    el(
      'p',
      { className: 'route' },
      `${DISPLAY_NAME[from] ?? from} → ${DISPLAY_NAME[to] ?? to}`,
      el('small', {}, [`${size} bytes`, action].filter(Boolean).join(' · ')),
    ),
    el('code', {}, `${preview.replace(/(.{4})/g, '$1 ')}…`),
    el('p', { className: 'result' }, text === null ? 'Can’t read it' : `Reads: “${text}”`),
  );
  row.dataset.readable = String(text !== null);
  return row;
}

function showProblem(text: string): void {
  clients?.alice.messenger.close();
  clients?.bob.messenger.close();
  root.replaceChildren(el('main', { className: 'centered' }, el('p', { className: 'card' }, text)));
}
