/**
 * Inline styles for one element, set through the CSSOM once it mounts. The app's policy allows no inline style
 * (src/proxy.ts: style-src without 'unsafe-inline'): a style attribute in server-rendered markup is blocked, a CSSOM
 * write is not. Use it in place of a `style` prop (scripts/check-design-system.mjs). Keys are CSS property names.
 */
export function styleRef(styles: Record<string, string>): (element: HTMLElement | null) => void {
  return (element) => {
    if (!element) return;
    for (const [name, value] of Object.entries(styles)) element.style.setProperty(name, value);
  };
}
