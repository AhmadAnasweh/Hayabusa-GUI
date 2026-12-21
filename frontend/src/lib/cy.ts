// The graph library (Cytoscape + the fcose layout, ~450 KB) is loaded the first time a graph is drawn (Network
// topology, Indicator search, Entity graph), not with the application: the first page appears sooner.
import type cytoscape from 'cytoscape';

let loading: Promise<typeof cytoscape> | null = null;

export function loadCytoscape(): Promise<typeof cytoscape> {
  loading ??= Promise.all([import('cytoscape'), import('cytoscape-fcose')]).then(([c, f]) => {
    const cy = (c as any).default ?? c;
    try {
      cy.use((f as any).default ?? f);
    } catch {
      /* already registered */
    }
    return cy as typeof cytoscape;
  });
  return loading;
}
