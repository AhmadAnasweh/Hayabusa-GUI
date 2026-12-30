// Whether the theme on screen is a dark or a light one, as reactive state: everything that takes its colours from a palette
// (severity badges, legends) follows a theme change on pages that are already open.
let base = $state<'dark' | 'light'>('dark');
export const baseNow = () => base;
export function setBase(b: 'dark' | 'light') {
  if (base !== b) base = b;
}
