/**
 * The idle lock (ISM-0428): calls onIdle once after ms without keyboard,
 * pointer, wheel or touch input on target. Timers are checked against the
 * clock, so a sleeping laptop or a throttled background tab still locks on
 * time. Returns a function that stops watching.
 */
export function watchIdle(
  ms: number,
  onIdle: () => void,
  target: EventTarget = document,
  now: () => number = Date.now,
): () => void {
  let last = now();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const events = ['keydown', 'pointerdown', 'wheel', 'touchstart'];
  const active = (): void => {
    last = now();
  };
  const check = (): void => {
    const left = last + ms - now();
    if (left <= 0) {
      stop();
      onIdle();
    } else timer = setTimeout(check, Math.min(left, 30_000));
  };
  const stop = (): void => {
    clearTimeout(timer);
    for (const e of events) target.removeEventListener(e, active, true);
    if (typeof document !== 'undefined') document.removeEventListener('visibilitychange', wake);
  };
  // Coming back to the tab checks at once, not at the next (throttled) timer.
  const wake = (): void => {
    if (typeof document !== 'undefined' && document.visibilityState === 'visible') {
      clearTimeout(timer);
      check();
    }
  };
  for (const e of events) target.addEventListener(e, active, { capture: true, passive: true });
  if (typeof document !== 'undefined') document.addEventListener('visibilitychange', wake);
  timer = setTimeout(check, Math.min(ms, 30_000));
  return stop;
}
