import { describe, expect, it } from 'vitest';
import { userActive } from './api';

describe('userActive', () => {
  it('counts opening the page and recent input as activity, not a quiet screen', () => {
    const start = Date.now();
    expect(userActive(start)).toBe(true);
    expect(userActive(start + 60_000)).toBe(false);
    window.dispatchEvent(new KeyboardEvent('keydown'));
    expect(userActive(Date.now() + 5_000)).toBe(true);
    expect(userActive(Date.now() + 15_000)).toBe(false);
  });
});
