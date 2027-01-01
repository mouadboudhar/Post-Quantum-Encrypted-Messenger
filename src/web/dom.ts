type Child = Node | string | null | undefined | false;

/**
 * Create an element. Text is always inserted as text and never as HTML, so a
 * message can't inject code into the page.
 */
export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props: Partial<HTMLElementTagNameMap[K]> = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const element = Object.assign(document.createElement(tag), props);
  element.append(...children.filter((child): child is Node | string => Boolean(child)));
  return element;
}

export const errorText = (error: unknown) =>
  error instanceof Error ? error.message : 'Something went wrong';

export function icon(name: string): HTMLElement {
  return el('span', { className: 'symbol', ariaHidden: 'true' }, name);
}

export function iconButton(name: string, label: string, onclick: () => void): HTMLButtonElement {
  return el('button', {
    type: 'button', className: 'icon-button', title: label, ariaLabel: label, onclick,
  }, icon(name));
}

export function themeButton(): HTMLButtonElement {
  const root = document.documentElement;
  const system = matchMedia('(prefers-color-scheme: dark)');
  const saved = sessionStorage.getItem('theme');
  if (saved) root.dataset.theme = saved;
  const button = iconButton('dark_mode', 'Use dark theme', () => {
    root.dataset.theme = isDark() ? 'light' : 'dark';
    sessionStorage.setItem('theme', root.dataset.theme);
    update();
  });

  function isDark(): boolean {
    return root.dataset.theme ? root.dataset.theme === 'dark' : system.matches;
  }

  function update(): void {
    button.title = isDark() ? 'Use light theme' : 'Use dark theme';
    button.ariaLabel = button.title;
    button.replaceChildren(icon(isDark() ? 'light_mode' : 'dark_mode'));
  }

  system.addEventListener('change', update);
  update();
  return button;
}

export function avatar(name: string): HTMLElement {
  return el('span', { className: 'avatar', ariaHidden: 'true' }, name.charAt(0).toUpperCase());
}

export function unreadBadge(count = 1): HTMLElement {
  const label = count === 1 ? '1 unread message' : `${count} unread messages`;
  return el(
    'span',
    { className: 'unread-badge', role: 'img', ariaLabel: label, title: label },
    count > 1 && String(count),
  );
}

export function field(input: HTMLInputElement, label: string, symbol: string, action?: HTMLElement) {
  input.placeholder = ' ';
  return el(
    'div',
    { className: 'field' },
    icon(symbol),
    input,
    el('label', { htmlFor: input.id }, label),
    action,
  );
}
