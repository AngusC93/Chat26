// Inline SVG icons: icon fonts don't reach into shadow DOM.
import { html, svg } from 'lit';

export const icon = (d: string) =>
  html`<svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true">
    ${svg`<path d=${d} />`}
  </svg>`;
export const LOCK =
  'M6 22q-.8 0-1.4-.6T4 20V10q0-.8.6-1.4T6 8h1V6q0-2.1 1.5-3.5T12 1t3.5 1.5T17 6v2h1q.8 0 1.4.6T20 10v10q0 .8-.6 1.4T18 22zm6-5q.8 0 1.4-.6T14 15t-.6-1.4T12 13t-1.4.6T10 15t.6 1.4T12 17M9 8h6V6q0-1.3-.9-2.1T12 3t-2.1.9T9 6z';
export const LOCK_OPEN =
  'M6 8h9V6q0-1.3-.9-2.1T12 3t-2.1.9T9 6H7q0-2.1 1.5-3.5T12 1t3.5 1.5T17 6v2h1q.8 0 1.4.6T20 10v10q0 .8-.6 1.4T18 22H6q-.8 0-1.4-.6T4 20V10q0-.8.6-1.4T6 8m6 9q.8 0 1.4-.6T14 15t-.6-1.4T12 13t-1.4.6T10 15t.6 1.4T12 17';
export const SEND = 'M3 20V4l19 8zm2-3 11.9-5L5 7v3.5l6 1.5-6 1.5z';
