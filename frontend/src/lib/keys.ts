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

/** Whether keystrokes belong to a text field (its own undo, delete, select all). Lists, check boxes and buttons do not. */
export function isTyping(e: KeyboardEvent): boolean {
  const t = e.target as HTMLElement | null;
  if (!t || !t.tagName) return false;
  if (t.tagName === 'INPUT') return !['checkbox', 'radio', 'button', 'submit', 'range', 'color'].includes((t as HTMLInputElement).type);
  return t.tagName === 'TEXTAREA' || t.isContentEditable;
}
