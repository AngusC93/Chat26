/** Go's time.Duration text ("1h30m0s", "5m0s", "45s") in words: "1 h 30 min", "5 min", "45 s". */
export function humanDuration(go: string): string {
  const m = /^(?:(\d+)h)?(?:(\d+)m(?!s))?(?:([\d.]+)s)?$/.exec(go);
  if (!m || go === '') return go;
  const parts: string[] = [];
  if (m[1] && m[1] !== '0') parts.push(`${m[1]} h`);
  if (m[2] && m[2] !== '0') parts.push(`${m[2]} min`);
  if (m[3] && Number(m[3]) !== 0) parts.push(`${Number(m[3])} s`);
  return parts.join(' ') || '0 s';
}
