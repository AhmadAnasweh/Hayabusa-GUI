// Small inline SVG icons (data URIs) for graph nodes and the device map. Colours are passed in so the
// icons follow the theme and the severity of the device.

const enc = (svg: string) => 'data:image/svg+xml;utf8,' + encodeURIComponent(svg);

/** A desktop computer: monitor with a glowing screen, neck and stand. `screen` carries severity. */
export function pcSvg(frame: string, screen: string, glow: string, stand: string): string {
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 56">
  <defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${screen}" stop-opacity=".95"/><stop offset="1" stop-color="${screen}" stop-opacity=".55"/></linearGradient></defs>
  <rect x="3" y="3" width="58" height="38" rx="5" fill="${frame}" stroke="${glow}" stroke-width="2.5"/>
  <rect x="8" y="8" width="48" height="28" rx="2.5" fill="url(#g)"/>
  <path d="M12 14h18M12 19h28M12 24h22" stroke="#ffffff" stroke-opacity=".55" stroke-width="2" stroke-linecap="round"/>
  <path d="M27 41h10l2 7H25z" fill="${stand}"/>
  <rect x="17" y="48" width="30" height="4" rx="2" fill="${stand}"/>
</svg>`;
}
export const pcIcon = (frame: string, screen: string, glow: string, stand: string) => enc(pcSvg(frame, screen, glow, stand));

/** A server/tower for "other named hosts" (seen in events, no logs of their own in the case). */
export function towerIcon(frame: string, accent: string): string {
  return enc(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 56">
  <rect x="5" y="2" width="30" height="52" rx="4" fill="${frame}" stroke="${accent}" stroke-width="2"/>
  <path d="M11 12h18M11 19h18M11 26h18" stroke="${accent}" stroke-width="2.5" stroke-linecap="round"/>
  <circle cx="20" cy="44" r="3.5" fill="${accent}"/></svg>`);
}

/** The internet: a cloud. */
export function cloudSvg(fill: string, stroke: string): string {
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 64">
  <path d="M26 56h46a18 18 0 0 0 2-35.9A24 24 0 0 0 28.6 14 16 16 0 0 0 26 56z" fill="${fill}" stroke="${stroke}" stroke-width="3" stroke-linejoin="round"/>
  <path d="M30 40h36M36 32h24" stroke="${stroke}" stroke-opacity=".6" stroke-width="3" stroke-linecap="round"/></svg>`;
}
export const cloudIcon = (fill: string, stroke: string) => enc(cloudSvg(fill, stroke));

/** A single internet address: globe. */
export function globeIcon(fill: string, stroke: string): string {
  return enc(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 40">
  <circle cx="20" cy="20" r="17" fill="${fill}" stroke="${stroke}" stroke-width="2.5"/>
  <ellipse cx="20" cy="20" rx="7" ry="17" fill="none" stroke="${stroke}" stroke-width="2"/>
  <path d="M3.5 20h33M6 11h28M6 29h28" stroke="${stroke}" stroke-width="2" fill="none"/></svg>`);
}

/** A person (user account). */
export function userIcon(fill: string, stroke: string): string {
  return enc(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 40">
  <circle cx="20" cy="20" r="18" fill="${fill}" stroke="${stroke}" stroke-width="2.5"/>
  <circle cx="20" cy="15" r="6.5" fill="${stroke}"/>
  <path d="M8.5 32c1.8-6.5 6.4-9.5 11.5-9.5s9.7 3 11.5 9.5" fill="${stroke}"/></svg>`);
}

/** A file (document with a folded corner). */
export function fileIcon(fill: string, stroke: string): string {
  return enc(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 34 40">
  <path d="M4 2h18l9 9v27H4z" fill="${fill}" stroke="${stroke}" stroke-width="2.5" stroke-linejoin="round"/>
  <path d="M22 2v9h9" fill="none" stroke="${stroke}" stroke-width="2.5" stroke-linejoin="round"/>
  <path d="M9 20h16M9 26h16M9 32h10" stroke="${stroke}" stroke-width="2.2" stroke-linecap="round"/></svg>`);
}

/** A tag (hash or free text). */
export function tagIcon(fill: string, stroke: string): string {
  return enc(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 40">
  <path d="M3 5v13l19 19 15-15L18 3H5z" fill="${fill}" stroke="${stroke}" stroke-width="2.5" stroke-linejoin="round"/>
  <circle cx="11" cy="11" r="3" fill="${stroke}"/></svg>`);
}

/** Outline icons of the pages in the sidebar (16 x 16, drawn with the text colour). */
export const NAV_ICON: Record<string, string> = {
  case: 'M1.5 4h4.2l1.5 1.6h7.3v7.9h-13z',
  alerts: 'M8 1.8a4 4 0 0 0-4 4v3L2.6 11.4h10.8L12 8.8v-3a4 4 0 0 0-4-4zM6.4 13.4a1.7 1.7 0 0 0 3.2 0',
  summary: 'M3 1.5h7l3 3v10H3zM10 1.5v3h3M5.5 7.5h5M5.5 9.8h5M5.5 12.1h3',
  search: 'M7 2.2a4.6 4.6 0 1 0 0 9.2 4.6 4.6 0 0 0 0-9.2zM10.4 10.4l3.8 3.8',
  investigation: 'M3.5 1.5v13M7 4h7.2M7 8h5.2M7 12h7.2M2.1 4a1.4 1.4 0 1 0 2.8 0 1.4 1.4 0 1 0-2.8 0M2.1 8a1.4 1.4 0 1 0 2.8 0 1.4 1.4 0 1 0-2.8 0M2.1 12a1.4 1.4 0 1 0 2.8 0 1.4 1.4 0 1 0-2.8 0',
  timeline: 'M1.5 14h13M3.5 11.2V8.4M6.7 11.2V4M9.9 11.2V6.6M13 11.2V2.4',
  custom: 'M12.2 4.4V2.5H3.8L8.6 8l-4.8 5.5h8.4v-1.9',
  devices: 'M1.5 2.5h13v8.3h-13zM5.4 13.8h5.2M8 10.8v3',
  graph: 'M6.3 3a1.7 1.7 0 1 0 3.4 0 1.7 1.7 0 1 0-3.4 0M1.3 13a1.7 1.7 0 1 0 3.4 0 1.7 1.7 0 1 0-3.4 0M11.3 13a1.7 1.7 0 1 0 3.4 0 1.7 1.7 0 1 0-3.4 0M7.2 4.6l-3.5 6.8M8.8 4.6l3.5 6.8M4.7 13h6.6',
  process: 'M1.8 1.8h5v3.2h-5zM9.2 6.4h5v3.2h-5zM9.2 11.2h5v3h-5zM4.2 5v7.7h5M4.2 8h5',
  pivot: 'M8 3a5 5 0 1 0 0 10A5 5 0 0 0 8 3zM8 6.2a1.8 1.8 0 1 0 0 3.6 1.8 1.8 0 0 0 0-3.6zM8 .9v2.1M8 13v2.1M.9 8H3M13 8h2.1',
  anomaly: 'M.9 8.6h3.2l1.9-5.4 3.1 9.6 2-6.3 1.1 2.1h2.9',
  intel: 'M8 1.4l5.5 2v4.2c0 3.4-2.3 5.8-5.5 7-3.2-1.2-5.5-3.6-5.5-7V3.4z',
  annotations: 'M2 14l.8-3.3 8.3-8.3 2.5 2.5-8.3 8.3zM9.4 4.1l2.5 2.5',
  export: 'M8 10.2V2M5 4.8l3-3 3 3M2.5 9.6v4.6h11V9.6',
};
