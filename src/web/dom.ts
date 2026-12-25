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
