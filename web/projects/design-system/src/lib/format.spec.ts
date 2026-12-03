import { describe, expect, it } from 'vitest';
import { formatBytes, formatCount, formatMicros } from './format';

describe('formatters', () => {
  it('formats latency', () => {
    expect(formatMicros(24.4)).toBe('24 µs');
    expect(formatMicros(1300)).toBe('1.3 ms');
    expect(formatMicros(2_500_000)).toBe('2.5 s');
    expect(formatMicros(NaN)).toBe('–');
  });

  it('formats counts', () => {
    expect(formatCount(1600)).toMatch(/^1.?600$/);
    expect(formatCount(2.5)).toBe('2.5');
    expect(formatCount(25000)).toMatch(/25K/);
  });

  it('formats bytes', () => {
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(100 * 1024 * 1024)).toBe('100 MiB');
  });
});
