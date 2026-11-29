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
