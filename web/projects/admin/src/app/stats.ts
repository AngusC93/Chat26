import { Injectable, computed, signal } from '@angular/core';
import { Health, Sample } from './api';

const KEEP = 300;

/**
 * Live statistics from the server-sent event stream. One stream is shared by
 * every view; it reconnects on its own (EventSource retry) if the server goes away.
 */
@Injectable({ providedIn: 'root' })
export class Stats {
  readonly samples = signal<Sample[]>([]);
  readonly health = signal<Health | null>(null);
  readonly connected = signal(false);
  readonly latest = computed(() => this.samples().at(-1) ?? null);

  private es: EventSource | null = null;
  private users = 0;

  /** Starts the stream; call release() when the view goes away. */
  acquire(): void {
    if (this.users++ > 0) return;
    const es = new EventSource('/api/v1/stats/stream');
    this.es = es;
    es.onopen = () => this.connected.set(true);
    es.onerror = () => this.connected.set(false);
    es.addEventListener('history', (e) =>
      this.samples.set(JSON.parse((e as MessageEvent).data) ?? []),
    );
    es.addEventListener('sample', (e) => {
      const s = JSON.parse((e as MessageEvent).data) as Sample;
      this.samples.update((cur) =>
        cur.length >= KEEP ? [...cur.slice(cur.length - KEEP + 1), s] : [...cur, s],
      );
    });
    es.addEventListener('health', (e) => this.health.set(JSON.parse((e as MessageEvent).data)));
    es.addEventListener('expired', () => {
      es.close();
      location.reload(); // back through sign-in
    });
  }

  release(): void {
    if (--this.users > 0) return;
    this.es?.close();
    this.es = null;
    this.connected.set(false);
  }
}
