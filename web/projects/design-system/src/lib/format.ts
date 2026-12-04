/** Formatting helpers shared by the apps. */

const int = new Intl.NumberFormat();
const one = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });

/** A latency in microseconds, e.g. "24 µs", "1.3 ms". */
export function formatMicros(us: number): string {
  if (!isFinite(us)) return '–';
  if (us < 1000) return `${Math.round(us)} µs`;
  if (us < 1e6) return `${one.format(us / 1000)} ms`;
  return `${one.format(us / 1e6)} s`;
}

/** A rate or count, compact above 10,000. */
export function formatCount(n: number): string {
  if (!isFinite(n)) return '–';
  if (Math.abs(n) >= 10000)
    return new Intl.NumberFormat(undefined, {
      notation: 'compact',
      maximumFractionDigits: 1,
    }).format(n);
  return n < 10 && n % 1 !== 0 ? one.format(n) : int.format(Math.round(n));
}

/** Bytes as KiB / MiB / GiB. */
export function formatBytes(b: number): string {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let i = 0;
  while (Math.abs(b) >= 1024 && i < units.length - 1) {
    b /= 1024;
    i++;
  }
  return `${i ? one.format(b) : b} ${units[i]}`;
}

/** A relative time such as "3 minutes ago". */
export function formatAgo(iso: string | number, now = Date.now()): string {
  const s = Math.round((now - new Date(iso).getTime()) / 1000);
  const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });
  if (Math.abs(s) < 60) return rtf.format(-s, 'second');
  if (Math.abs(s) < 3600) return rtf.format(-Math.round(s / 60), 'minute');
  if (Math.abs(s) < 86400) return rtf.format(-Math.round(s / 3600), 'hour');
  return rtf.format(-Math.round(s / 86400), 'day');
}
