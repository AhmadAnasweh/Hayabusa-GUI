// The themes of the app. A theme is a base ("dark" or "light": which severity, phase and protocol palettes apply) and a
// set of CSS variables; components only ever use the variables, so a theme needs no code of its own. The Windows 11
// themes follow the Fluent design values (layer, card, control and stroke colours, accent, 4 / 8 px corners). Every
// text / background pair is checked by tests/unit/themes.test.mjs (WCAG AA, AAA for the contrast themes).

export type Base = 'dark' | 'light';
export interface Theme {
  id: string;
  name: string;
  base: Base;
  group: 'Windows 11' | 'Hayabusa' | 'High contrast';
  about: string;
  /** the theme the T key switches to (dark <-> light) */
  pair: string;
  vars: Record<string, string>;
}

/** Colours of messages and verdicts, per base; a theme may replace some. */
const DARK_STATUS = {
  '--warn-bg': '#43351a', '--warn-fg': '#ffdf9b', '--err-bg': '#442726', '--err-fg': '#ffb9bf', '--ok-bg': '#1f3a26', '--ok-fg': '#a6e8b8',
  '--bad': '#ff99a4', '--bad-line': '#c8485c', '--good': '#8fe0b0', '--good-line': '#2f8a57', '--amber': '#ffd58a', '--amber-line': '#b98a1c', '--amber-bg': '#c98500',
  '--scrim': 'rgba(0, 0, 0, .55)', '--shadow': '0 8px 24px rgba(0, 0, 0, .42)', '--shadow-s': '0 2px 8px rgba(0, 0, 0, .26)',
};
const LIGHT_STATUS = {
  '--warn-bg': '#fff4ce', '--warn-fg': '#6b4300', '--err-bg': '#fde7e9', '--err-fg': '#8a1a11', '--ok-bg': '#dff6dd', '--ok-fg': '#0b5a0b',
  '--bad': '#b3202c', '--bad-line': '#c4485a', '--good': '#17703f', '--good-line': '#2f8a57', '--amber': '#7a4b00', '--amber-line': '#b98a1c', '--amber-bg': '#e0a21a',
  '--scrim': 'rgba(0, 0, 0, .38)', '--shadow': '0 8px 24px rgba(0, 0, 0, .18)', '--shadow-s': '0 2px 6px rgba(0, 0, 0, .10)',
};
const FLUENT = { '--radius': '4px', '--radius-card': '8px', '--font': '"Segoe UI Variable Text", "Segoe UI Variable", "Segoe UI", system-ui, sans-serif' };
const CLASSIC = { '--radius': '6px', '--radius-card': '6px', '--font': '"Segoe UI", system-ui, -apple-system, sans-serif' };

/** bg: page, bg2: header / navigation / side panel, panel: cards and tables, panel2: controls and table heads. */
interface Colours { bg: string; bg2: string; panel: string; panel2: string; input: string; line: string; line2: string; fg: string; fg2: string; mut: string; accent: string; accentFg: string; hover: string; sel: string; link: string; wall?: string }
const vars = (c: Colours): Record<string, string> => ({
  '--bg': c.bg, '--bg2': c.bg2, '--panel': c.panel, '--panel2': c.panel2, '--input': c.input, '--line': c.line, '--line2': c.line2, '--fg': c.fg, '--fg2': c.fg2, '--mut': c.mut,
  '--accent': c.accent, '--accent-fg': c.accentFg, '--focus': c.accent, '--hover': c.hover, '--sel': c.sel, '--link': c.link, '--wall': c.wall ?? 'none',
});

export const THEMES: Theme[] = [
  {
    id: 'win11-dark', name: 'Windows 11 dark', base: 'dark', group: 'Windows 11', pair: 'win11-light', about: 'Neutral greys and the Windows blue, like the Settings app',
    vars: { ...DARK_STATUS, ...FLUENT, ...vars({ bg: '#272727', bg2: '#202020', panel: '#2d2d2d', panel2: '#373737', input: '#252525', line: '#3d3d3d', line2: '#4f4f4f', fg: '#fafafa', fg2: '#d2d2d2', mut: '#adadad', accent: '#60cdff', accentFg: '#00131c', hover: '#3a3a3a', sel: '#26404d', link: '#b8a1ff' }) },
  },
  {
    id: 'win11-light', name: 'Windows 11 light', base: 'light', group: 'Windows 11', pair: 'win11-dark', about: 'White cards on light grey, best in a bright room',
    vars: { ...LIGHT_STATUS, ...FLUENT, ...vars({ bg: '#f9f9f9', bg2: '#f3f3f3', panel: '#ffffff', panel2: '#f4f4f4', input: '#ffffff', line: '#e4e4e4', line2: '#cdcdcd', fg: '#1b1b1b', fg2: '#434343', mut: '#5f5f5f', accent: '#005fb8', accentFg: '#ffffff', hover: '#ececec', sel: '#d4e6f7', link: '#6236c9' }) },
  },
  {
    id: 'glow', name: 'Glow', base: 'dark', group: 'Windows 11', pair: 'sunrise', about: 'Deep violet with a soft light behind the page',
    vars: { ...DARK_STATUS, ...FLUENT, ...vars({ bg: '#1d1826', bg2: '#171320', panel: '#262031', panel2: '#30293d', input: '#1b1624', line: '#393049', line2: '#514566', fg: '#f7f3fc', fg2: '#d3c9e2', mut: '#b0a4c3', accent: '#d59cff', accentFg: '#1c0b2b', hover: '#352c45', sel: '#432f5e', link: '#8fc0ff', wall: 'radial-gradient(1100px 620px at 100% 0%, rgba(200, 80, 255, .17), transparent 62%), radial-gradient(900px 560px at 0% 100%, rgba(80, 110, 255, .15), transparent 60%)' }) },
  },
  {
    id: 'motion', name: 'Captured motion', base: 'dark', group: 'Windows 11', pair: 'sunrise', about: 'Warm dark red and coral',
    vars: { ...DARK_STATUS, ...FLUENT, ...vars({ bg: '#211717', bg2: '#1a1212', panel: '#2b1f1e', panel2: '#372826', input: '#1e1514', line: '#43312e', line2: '#5f4640', fg: '#fcf5f2', fg2: '#e2d0c9', mut: '#bfa79f', accent: '#ff9b7a', accentFg: '#2b0d04', hover: '#3c2c29', sel: '#542f25', link: '#c9b0ff', wall: 'radial-gradient(1200px 640px at 100% 100%, rgba(255, 90, 50, .15), transparent 62%), radial-gradient(800px 460px at 0% 0%, rgba(190, 40, 90, .12), transparent 60%)' }) },
  },
  {
    id: 'flow', name: 'Flow', base: 'light', group: 'Windows 11', pair: 'win11-dark', about: 'Calm sage green',
    vars: { ...LIGHT_STATUS, ...FLUENT, ...vars({ bg: '#f1f5f2', bg2: '#e6ece8', panel: '#fbfdfc', panel2: '#edf2ee', input: '#ffffff', line: '#d6dfd9', line2: '#b9c7be', fg: '#16201a', fg2: '#38463d', mut: '#515f56', accent: '#2a6a4c', accentFg: '#ffffff', hover: '#e3ebe6', sel: '#cbe3d6', link: '#5b3fc0', wall: 'radial-gradient(1200px 640px at 100% 0%, rgba(70, 150, 120, .16), transparent 62%)' }) },
  },
  {
    id: 'sunrise', name: 'Sunrise', base: 'light', group: 'Windows 11', pair: 'glow', about: 'Soft peach and rose',
    vars: { ...LIGHT_STATUS, ...FLUENT, ...vars({ bg: '#fbf4f1', bg2: '#f6eae6', panel: '#fffcfb', panel2: '#f9efeb', input: '#ffffff', line: '#ecdcd6', line2: '#d6bdb4', fg: '#2a1a17', fg2: '#55403a', mut: '#6f5650', accent: '#ad3f3b', accentFg: '#ffffff', hover: '#f5e6e1', sel: '#f7d6cc', link: '#6a3fb5', wall: 'radial-gradient(1200px 640px at 100% 0%, rgba(255, 150, 110, .20), transparent 62%), radial-gradient(900px 520px at 0% 100%, rgba(230, 110, 150, .12), transparent 60%)' }) },
  },
  {
    id: 'classic-dark', name: 'Hayabusa dark', base: 'dark', group: 'Hayabusa', pair: 'classic-light', about: 'The blue-grey look of the earlier versions',
    vars: { ...DARK_STATUS, ...CLASSIC, ...vars({ bg: '#0f141b', bg2: '#151c25', panel: '#1a2230', panel2: '#202a3a', input: '#151c25', line: '#2b3646', line2: '#3a4759', fg: '#e4e9f0', fg2: '#aeb8c6', mut: '#9ba6b6', accent: '#4aa3ff', accentFg: '#06121f', hover: '#243045', sel: '#1d3a5f', link: '#ab91ff' }), '--warn-bg': '#3a2c10', '--err-bg': '#3b1620', '--ok-bg': '#12301f' },
  },
  {
    id: 'classic-light', name: 'Hayabusa light', base: 'light', group: 'Hayabusa', pair: 'classic-dark', about: 'White and blue, like the earlier versions',
    vars: { ...LIGHT_STATUS, ...CLASSIC, ...vars({ bg: '#f4f6f9', bg2: '#ffffff', panel: '#ffffff', panel2: '#f0f3f7', input: '#ffffff', line: '#dce2ea', line2: '#c7d0dc', fg: '#18202b', fg2: '#3d4a5c', mut: '#5c6878', accent: '#1565c0', accentFg: '#ffffff', hover: '#eaf0f8', sel: '#d8e7fb', link: '#6236c9' }) },
  },
  {
    id: 'carbon', name: 'Carbon', base: 'dark', group: 'Hayabusa', pair: 'win11-light', about: 'Black with amber, easy on the eyes at night',
    vars: { ...DARK_STATUS, ...FLUENT, ...vars({ bg: '#0e0e0e', bg2: '#070707', panel: '#151515', panel2: '#1f1f1f', input: '#0b0b0b', line: '#2b2b2b', line2: '#424242', fg: '#f2f2f2', fg2: '#c8c8c8', mut: '#9e9e9e', accent: '#ffb454', accentFg: '#1d1200', hover: '#262626', sel: '#3d2d12', link: '#b8a1ff' }) },
  },
  {
    id: 'contrast-night', name: 'Night sky', base: 'dark', group: 'High contrast', pair: 'contrast-desert', about: 'White on black with strong lines',
    vars: { ...DARK_STATUS, ...FLUENT, ...vars({ bg: '#000000', bg2: '#000000', panel: '#000000', panel2: '#141414', input: '#000000', line: '#7a7a7a', line2: '#b8b8b8', fg: '#ffffff', fg2: '#ffffff', mut: '#dcdcdc', accent: '#ffee32', accentFg: '#000000', hover: '#2b2b2b', sel: '#3a2a55', link: '#d6b4fd' }), '--warn-bg': '#2b2200', '--err-bg': '#3a0d12', '--ok-bg': '#062b12', '--bad': '#ffb3bc', '--good': '#a9f5c6' },
  },
  {
    id: 'contrast-desert', name: 'Desert', base: 'light', group: 'High contrast', pair: 'contrast-night', about: 'Dark ink on warm paper with strong lines',
    vars: { ...LIGHT_STATUS, ...FLUENT, ...vars({ bg: '#fffaef', bg2: '#fffaef', panel: '#fffdf8', panel2: '#fbf1dd', input: '#ffffff', line: '#8f836d', line2: '#5c5344', fg: '#1c1a17', fg2: '#2f2b25', mut: '#474239', accent: '#7f3006', accentFg: '#fff8ea', hover: '#f6e8cc', sel: '#ffdcb0', link: '#3f2a8f' }), '--warn-bg': '#ffeeb8', '--warn-fg': '#4d3000', '--err-bg': '#ffe1e0', '--err-fg': '#6d0f0a', '--ok-bg': '#dcf3d6', '--ok-fg': '#0a4209', '--bad': '#8c1620', '--good': '#0f5130', '--amber': '#5a3700' },
  },
];
export const DEFAULT_THEME = 'win11-dark';
export const themeById = (id: string | null | undefined): Theme | undefined => THEMES.find((t) => t.id === id);

/** The theme to show: "auto" follows the light / dark setting of Windows. */
export function resolveTheme(id: string | null | undefined, windowsDark: boolean): Theme {
  if (id === 'auto') return themeById(windowsDark ? 'win11-dark' : 'win11-light')!;
  return themeById(id) ?? themeById(DEFAULT_THEME)!;
}
