/** The conversation and its input box, shared by the app and the attack lab. */
import type { ChatMessage } from '../client/account.ts';
import { MAX_TEXT_LENGTH } from '../shared/wire.ts';
import { el, errorText, icon, unreadBadge } from './dom.ts';

const STATUS_TEXT = { sending: 'Sending…', sent: 'Sent', failed: 'Not delivered' };

export class ChatView {
  readonly list = el('div', { className: 'messages', role: 'log' });
  readonly composer: HTMLFormElement;
  private readonly input: HTMLInputElement;
  private readonly error = el('p', { className: 'error', role: 'alert', hidden: true });
  private shown = '';

  constructor(placeholder: string, onSend: (text: string) => Promise<void>) {
    this.input = el('input', {
      type: 'text',
      placeholder,
      maxLength: MAX_TEXT_LENGTH,
      autocomplete: 'off',
      ariaLabel: placeholder,
    });
    this.composer = el(
      'form',
      { className: 'composer' },
      this.error,
      this.input,
      el('button', { type: 'submit', className: 'primary icon-button', ariaLabel: 'Send', title: 'Send' }, icon('send')),
    );
    this.composer.addEventListener('submit', async (event) => {
      event.preventDefault();
      const text = this.input.value;
      if (!text.trim()) return;
      this.input.value = '';
      this.error.hidden = true;
      try {
        await onSend(text);
      } catch (error) {
        // Give the text back unless the user is already writing something else.
        this.input.value ||= text;
        this.error.textContent = errorText(error);
        this.error.hidden = false;
      }
    });
  }

  focus(): void {
    // On phones the list may have been rendered while the chat was hidden.
    this.list.scrollTop = this.list.scrollHeight;
    this.input.focus();
  }

  render(messages: ChatMessage[], emptyText: string): void {
    // Skip redundant updates, which would clear the user's text selection.
    const state = messages.map(({ id, status }) => `${id}:${status}`).join();
    if (state === this.shown && this.list.hasChildNodes()) {
      // Clear unread dots without moving the scroll position.
      if (!messages.some((message) => message.unread)) {
        this.list.querySelectorAll('.unread-badge').forEach((badge) => badge.remove());
      }
      return;
    }
    this.shown = state;

    this.list.replaceChildren(
      ...(messages.length
        ? messages.map(renderMessage)
        : [el('p', { className: 'empty' }, icon('chat'), emptyText)]),
    );
    this.list.scrollTop = this.list.scrollHeight;
  }
}

function renderMessage({ from, text, time, status, unread }: ChatMessage): HTMLElement {
  if (from === 'notice') return el('p', { className: 'notice' }, text);
  const clock = new Date(time).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  return el(
    'div',
    { className: `message ${from}` },
    el('p', { dir: 'auto' }, text),
    el('small', {}, status ? `${clock} · ${STATUS_TEXT[status]}` : clock, unread && unreadBadge()),
  );
}
