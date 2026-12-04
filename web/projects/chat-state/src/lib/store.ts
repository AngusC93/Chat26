/**
 * A minimal observable value, so the stores work in any framework. The
 * Angular client adapts it to signals; the widget to Lit's reactive updates.
 */
export class State<T> {
  private subs = new Set<(v: T) => void>();

  constructor(private v: T) {}

  get value(): T {
    return this.v;
  }

  set(v: T): void {
    if (Object.is(v, this.v)) return;
    this.v = v;
    for (const s of [...this.subs]) s(v);
  }

  update(f: (v: T) => T): void {
    this.set(f(this.v));
  }

  /** Calls f with every new value (not the current one); returns an unsubscribe. */
  subscribe(f: (v: T) => void): () => void {
    this.subs.add(f);
    return () => this.subs.delete(f);
  }
}
