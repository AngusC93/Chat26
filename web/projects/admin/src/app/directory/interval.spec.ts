import { describe, expect, it } from 'vitest';
import { humanDuration } from './interval';

describe('humanDuration', () => {
  it('drops zero units', () => {
    expect(humanDuration('5m0s')).toBe('5 min');
    expect(humanDuration('1h30m0s')).toBe('1 h 30 min');
    expect(humanDuration('24h0m0s')).toBe('24 h');
    expect(humanDuration('45s')).toBe('45 s');
    expect(humanDuration('0s')).toBe('0 s');
  });
  it('passes through what it does not understand', () => {
    expect(humanDuration('1.5ms')).toBe('1.5ms');
  });
});
