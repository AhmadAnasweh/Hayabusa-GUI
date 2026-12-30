// Keyboard shortcuts on any keyboard layout. With an Arabic, Hebrew, Cyrillic or Greek layout active, Ctrl+Z arrives
// as Ctrl+ئ and the page keys as other letters: the key's place on the keyboard (e.code) then says which one it is.

/** The key as a Latin character ("z", "/", "?") or its name ("Delete"), whatever keyboard layout is active. */
export function keyOf(e: KeyboardEvent): string {
  const k = e.key;
  if (k.length !== 1 || (k >= ' ' && k <= '~')) return k;
  const m = /^(?:Key([A-Z])|(?:Digit|Numpad)(\d))$/.exec(e.code);
  if (m) return m[1] ? (e.shiftKey ? m[1] : m[1].toLowerCase()) : m[2];
  if (e.code === 'Slash') return e.shiftKey ? '?' : '/';
  return k;
}

// What stands beside a page or over it, and takes the keys itself: the details, the help, menus, dialogs.
const ASIDE = '.drawer, .gd, .modal, .ctx, [role="dialog"]';
/** the one of them in which the mouse was pressed last, if it was */
let aside: Element | null = null;
if (typeof window !== 'undefined') window.addEventListener('pointerdown', (e) => { aside = (e.target as Element | null)?.closest?.(ASIDE) ?? null; }, true);
/**
 * Whether a key is meant for the list or chart of the page, wherever on it the last click was: not for a text field, a choice list, a
 * menu or a dialog, and not for the details or the help once the analyst pressed in there (the arrows scroll them then). When nothing
 * has the focus, the place of the last click counts, as it does for the browser's own scrolling.
 */
export function forPage(e: KeyboardEvent): boolean {
  if (e.defaultPrevented || isTyping(e) || document.querySelector('.modal, .ctx')) return false;
  const t = e.target as Element | null;
  if (!t?.closest || t === document.body || t === document.documentElement) return !aside?.isConnected || !!aside.closest('[inert]'); // closed since, or of another page
  return !t.closest(`${ASIDE}, select`);
}

/** Whether keystrokes belong to a text field (its own undo, delete, select all). Lists, check boxes and buttons do not. */
export function isTyping(e: KeyboardEvent): boolean {
  const t = e.target as HTMLElement | null;
  if (!t || !t.tagName) return false;
  if (t.tagName === 'INPUT') return !['checkbox', 'radio', 'button', 'submit', 'range', 'color'].includes((t as HTMLInputElement).type);
  return t.tagName === 'TEXTAREA' || t.isContentEditable;
}
