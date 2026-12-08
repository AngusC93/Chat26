import {
  ChangeDetectionStrategy,
  Component,
  OnDestroy,
  computed,
  inject,
  signal,
} from '@angular/core';
import { DatePipe } from '@angular/common';
import { RouterLink } from '@angular/router';
import { MatButtonModule } from '@angular/material/button';
import { MatSnackBar } from '@angular/material/snack-bar';
import {
  ChartSeries,
  LineChart,
  StatTile,
  StatusBadge,
  formatBytes,
  formatCount,
  formatMicros,
} from '@xmppd/design-system';
import { Api, Certificate, Sample, problemOf } from '../api';
import { Session } from '../session';
import { Stats } from '../stats';
import { Licence } from '../licence';

/** The live view: throughput, routing latency, health and certificates. */
@Component({
  selector: 'adm-dashboard',
  imports: [StatTile, LineChart, StatusBadge, RouterLink, DatePipe, MatButtonModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="head">
      <h1>Dashboard</h1>
      <span class="live" [class.off]="!stats.connected()">
        <span class="dot" aria-hidden="true"></span
        >{{ stats.connected() ? 'Live' : 'Reconnecting…' }}
      </span>
    </div>

    <section class="tiles" aria-label="Now">
      <ds-stat-tile
        label="Online sessions"
        [value]="count(latest()?.sessions)"
        [detail]="loginsDetail()"
      />
      <ds-stat-tile
        label="Stanzas routed"
        [value]="count(latest()?.stanzas_per_sec)"
        unit="/s"
        [detail]="'peak ' + count(peak()) + '/s in 5 min'"
      />
      <ds-stat-tile
        label="Routing latency p99"
        [value]="micros(window().p99)"
        [detail]="'p50 ' + micros(window().p50) + ' · last 60 s'"
      />
      <ds-stat-tile
        label="Dropped"
        [value]="count(window().dropped)"
        [detail]="
          window().dropped ? 'slow clients disconnected, last 60 s' : 'none in the last 60 s'
        "
      />
      @if (licence.status(); as l) {
        <ds-stat-tile
          label="Licensed users"
          [value]="l.seats + ' / ' + l.max_users"
          [detail]="licenceDetail()"
        />
      }
    </section>

    <section class="charts">
      <div class="ds-card">
        <h2>Routing latency</h2>
        <p class="ds-card-subtitle">
          Inside the server, per second: from reading a stanza to queuing it (ingress), and from the
          queue to the socket (egress).
        </p>
        <ds-line-chart
          label="Routing latency per second"
          [times]="times()"
          [series]="latency()"
          [format]="micros"
          [minMax]="50"
        />
      </div>
      <div class="ds-card">
        <h2>Throughput</h2>
        <p class="ds-card-subtitle">Stanzas routed per second.</p>
        <ds-line-chart
          label="Stanzas routed per second"
          [times]="times()"
          [series]="throughput()"
          [format]="count"
          [area]="true"
          [minMax]="10"
        />
      </div>
    </section>

    <section class="cards">
      <div class="ds-card">
        <h2>Health</h2>
        @if (stats.health(); as h) {
          <p class="ds-card-subtitle">Checked {{ h.checked_at | date: 'mediumTime' }}</p>
          <ul class="checks">
            @for (c of h.checks; track c.name) {
              <li>
                <ds-status [status]="c.status" [label]="c.name" /><span class="detail">{{
                  c.detail
                }}</span>
              </li>
            }
          </ul>
        } @else {
          <p class="ds-muted">Waiting for the first check…</p>
        }
      </div>

      <div class="ds-card">
        <div class="card-head">
          <h2>Certificates</h2>
          @if (session.isAdmin()) {
            <button mat-button (click)="reloadCerts()" [disabled]="reloading()">
              <span class="material-symbols-outlined">refresh</span> Reload from disk
            </button>
          }
        </div>
        <table class="ds-table">
          <thead>
            <tr>
              <th>Names</th>
              <th>Expires</th>
              <th>Issuer</th>
            </tr>
          </thead>
          <tbody>
            @for (c of certs(); track c.file) {
              <tr>
                <td>{{ c.names.join(', ') }}</td>
                <td>
                  <ds-status
                    [status]="c.days_left < 0 ? 'fail' : c.days_left < 14 ? 'warn' : 'ok'"
                    [label]="c.days_left < 0 ? 'expired' : c.days_left + ' days'"
                  />
                </td>
                <td class="ds-muted">{{ c.issuer }}</td>
              </tr>
            } @empty {
              <tr>
                <td colspan="3" class="ds-muted">No certificates loaded.</td>
              </tr>
            }
          </tbody>
        </table>
      </div>

      <div class="ds-card">
        <h2>Process</h2>
        <dl class="facts">
          <dt>Configuration</dt>
          <dd>
            <a routerLink="/config/versions">version {{ latest()?.config_version ?? '–' }}</a>
          </dd>
          <dt>Memory (heap)</dt>
          <dd>{{ bytes(latest()?.heap_bytes) }}</dd>
          <dt>Goroutines</dt>
          <dd>{{ count(latest()?.goroutines) }}</dd>
          <dt>Garbage collection</dt>
          <dd>{{ gcText() }}</dd>
          <dt>Server connections</dt>
          <dd>
            <a routerLink="/federation">{{ latest()?.s2s_links ?? '–' }}</a>
          </dd>
          <dt>Database connections</dt>
          <dd>{{ latest()?.db_conns_in_use ?? '–' }} busy of {{ latest()?.db_conns ?? '–' }}</dd>
        </dl>
      </div>
    </section>
  `,
  styles: `
    .head {
      display: flex;
      align-items: center;
      gap: var(--ds-space-5);
      margin: var(--ds-space-3) 0 var(--ds-space-5);
    }
    h1 {
      font: var(--ds-h1);
      margin: 0;
    }
    .live {
      display: inline-flex;
      align-items: center;
      gap: var(--ds-space-2);
      font: var(--mat-sys-label-medium);
      color: var(--ds-text-2);
    }
    .live .dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: var(--ds-good);
      box-shadow: 0 0 0 3px color-mix(in srgb, var(--ds-good) 25%, transparent);
    }
    .live.off .dot {
      background: var(--ds-warning);
      box-shadow: none;
    }
    .tiles {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: var(--ds-space-5);
      margin-bottom: var(--ds-space-5);
    }
    .charts {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(420px, 1fr));
      gap: var(--ds-space-5);
      margin-bottom: var(--ds-space-5);
    }
    .cards {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
      gap: var(--ds-space-5);
    }
    .card-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: var(--ds-space-3);
    }
    .card-head h2 {
      margin: 0;
      font: var(--ds-h3);
    }
    .checks {
      list-style: none;
      margin: 0;
      padding: 0;
      display: grid;
      gap: var(--ds-space-4);
    }
    .checks li {
      display: grid;
      gap: 2px;
    }
    .checks ds-status {
      text-transform: capitalize;
    }
    .checks .detail {
      color: var(--ds-text-2);
      font: var(--mat-sys-body-small);
      padding-left: var(--ds-space-5);
      overflow-wrap: anywhere;
    }
    .facts {
      display: grid;
      grid-template-columns: auto 1fr;
      gap: var(--ds-space-3) var(--ds-space-5);
      margin: var(--ds-space-3) 0 0;
    }
    .facts dt {
      color: var(--ds-text-2);
    }
    .facts dd {
      margin: 0;
      font-variant-numeric: tabular-nums;
      text-align: right;
    }
    .facts a {
      color: var(--mat-sys-primary);
    }
    @media (max-width: 560px) {
      .charts {
        grid-template-columns: 1fr;
      }
    }
  `,
})
export class Dashboard implements OnDestroy {
  protected readonly stats = inject(Stats);
  protected readonly session = inject(Session);
  private readonly api = inject(Api);
  protected readonly licence = inject(Licence);
  protected readonly licenceDetail = computed(() => {
    const l = this.licence.status();
    if (!l) return '';
    if (l.state === 'evaluation') return 'evaluation, no licence installed';
    if (l.state !== 'valid') return 'licence ' + l.state;
    return l.customer + (l.days_left !== undefined ? ` · ${l.days_left} days left` : '');
  });
  private readonly snack = inject(MatSnackBar);

  protected readonly certs = signal<Certificate[]>([]);
  protected readonly reloading = signal(false);
  protected readonly latest = this.stats.latest;

  protected readonly micros = formatMicros;
  protected readonly count = (n: number | undefined | null) => (n == null ? '–' : formatCount(n));
  protected readonly bytes = (n: number | undefined) => (n == null ? '–' : formatBytes(n));

  protected readonly times = computed(() => this.stats.samples().map((s) => s.t));
  protected readonly latency = computed<ChartSeries[]>(() => {
    const s = this.stats.samples();
    // A second with no traffic has no latency: leave a gap (NaN), not a false zero.
    const v = (l: { count: number }, x: number) => (l.count ? x : NaN);
    return [
      { name: 'Ingress p50', slot: 1, values: s.map((x) => v(x.ingress, x.ingress.p50_us)) },
      { name: 'Ingress p99', slot: 2, values: s.map((x) => v(x.ingress, x.ingress.p99_us)) },
      { name: 'Egress p99', slot: 3, values: s.map((x) => v(x.egress, x.egress.p99_us)) },
    ];
  });
  protected readonly throughput = computed<ChartSeries[]>(() => [
    {
      name: 'Stanzas per second',
      slot: 1,
      values: this.stats.samples().map((s) => s.stanzas_per_sec),
    },
  ]);
  protected readonly peak = computed(() =>
    Math.max(0, ...this.stats.samples().map((s) => s.stanzas_per_sec)),
  );

  /** The last 60 seconds: count-weighted p50, worst p99, total dropped. */
  protected readonly window = computed(() => {
    const last: Sample[] = this.stats.samples().slice(-60);
    let n = 0,
      p50 = 0,
      p99 = 0,
      dropped = 0;
    for (const s of last) {
      n += s.ingress.count;
      p50 += s.ingress.p50_us * s.ingress.count;
      p99 = Math.max(p99, s.ingress.p99_us);
      dropped += s.dropped_per_sec;
    }
    return { p50: n ? p50 / n : NaN, p99: n ? p99 : NaN, dropped: Math.round(dropped) };
  });

  protected readonly loginsDetail = computed(() => {
    const last = this.stats.samples().slice(-60);
    const logins = Math.round(last.reduce((a, s) => a + s.logins_per_sec, 0));
    const failed = Math.round(last.reduce((a, s) => a + s.auth_failures_per_sec, 0));
    return `${logins} sign-ins, ${failed} failed · last 60 s`;
  });

  protected readonly gcText = computed(() => {
    const last = this.stats.samples().slice(-60);
    if (!last.length) return '–';
    const cycles = Math.round(last.reduce((a, s) => a + s.gc_per_sec, 0));
    const pause = Math.max(...last.map((s) => s.gc_pause_max_us));
    return `${cycles} cycles, longest pause ${formatMicros(pause)} · 60 s`;
  });

  constructor() {
    this.stats.acquire();
    this.api.certificates().subscribe({ next: (c) => this.certs.set(c) });
  }

  ngOnDestroy(): void {
    this.stats.release();
  }

  protected reloadCerts(): void {
    this.reloading.set(true);
    this.api.reloadCertificates().subscribe({
      next: (c) => {
        this.certs.set(c);
        this.reloading.set(false);
        this.snack.open('Certificates reloaded', undefined, { duration: 3000 });
      },
      error: (e) => {
        this.reloading.set(false);
        const p = problemOf(e);
        this.snack.open(`${p.title}${p.detail ? ': ' + p.detail : ''}`, 'Dismiss');
      },
    });
  }
}
