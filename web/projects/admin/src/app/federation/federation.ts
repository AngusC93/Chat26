import {
  ChangeDetectionStrategy,
  Component,
  DestroyRef,
  computed,
  inject,
  signal,
} from '@angular/core';
import { RouterLink } from '@angular/router';
import { MatButtonModule } from '@angular/material/button';
import { MAT_DIALOG_DATA, MatDialog, MatDialogModule } from '@angular/material/dialog';
import { MatProgressBarModule } from '@angular/material/progress-bar';
import { MatSnackBar } from '@angular/material/snack-bar';
import { MatTooltipModule } from '@angular/material/tooltip';
import { StatTile, StatusBadge, formatAgo, formatCount } from '@xmppd/design-system';
import { Api, Federation as FederationStatus, Link, Problem, problemOf } from '../api';
import { Session } from '../session';
import { policySummary, remoteDomains, transportOf, trustOf } from './links';

const REFRESH_MS = 5000;

/** Connections to other XMPP servers, and the policy that governs them. */
@Component({
  selector: 'adm-federation',
  imports: [
    StatTile,
    StatusBadge,
    RouterLink,
    MatButtonModule,
    MatProgressBarModule,
    MatTooltipModule,
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="head">
      <h1>Federation</h1>
      @if (data(); as d) {
        <ds-status
          [status]="d.policy.enabled ? 'ok' : 'warn'"
          [label]="d.policy.enabled ? 'On' : 'Off'"
        />
      }
      <span class="spacer"></span>
      @if (session.isAdmin()) {
        <a mat-button routerLink="/config"
          ><span class="material-symbols-outlined">tune</span> Change policy</a
        >
      }
    </div>
    @if (problem(); as p) {
      <div class="ds-card" role="alert">
        <strong>{{ p.title }}</strong> {{ p.detail }}
      </div>
    }

    @if (data(); as d) {
      <section class="tiles" aria-label="Now">
        <ds-stat-tile
          label="Server connections"
          [value]="count(d.summary.links_in + d.summary.links_out)"
          [detail]="d.summary.links_out + ' outgoing, ' + d.summary.links_in + ' incoming'"
        />
        <ds-stat-tile
          label="Refused: no TLS 1.3"
          [value]="count(d.summary.tls_failures['version'] ?? 0)"
          detail="servers that only offer older TLS, since start"
        />
        <ds-stat-tile
          label="Refused: certificate"
          [value]="count(d.summary.tls_failures['certificate'] ?? 0)"
          [detail]="plural(d.summary.dialback_failures, 'dialback check') + ' failed, since start'"
        />
        <ds-stat-tile
          label="Unreachable"
          [value]="count(d.summary.connect_failures)"
          detail="connection attempts that failed, since start"
        />
      </section>

      <div class="ds-card policy">
        <h2>Policy</h2>
        <p>{{ policy() }}</p>
        <dl class="facts">
          <dt>Certificates</dt>
          <dd>{{ certPolicy() }}</dd>
          @if (routes().length) {
            <dt>Static routes</dt>
            <dd>
              @for (r of routes(); track r[0]) {
                <div>
                  <span class="ds-mono">{{ r[0] }}</span> → <span class="ds-mono">{{ r[1] }}</span>
                </div>
              }
            </dd>
          }
          <dt>Listening</dt>
          <dd>
            @if (d.listeners.s2s || d.listeners.s2s_direct_tls) {
              @if (d.listeners.s2s) {
                <span class="ds-mono">{{ d.listeners.s2s }}</span> (STARTTLS)
              }
              @if (d.listeners.s2s && d.listeners.s2s_direct_tls) {
                ,
              }
              @if (d.listeners.s2s_direct_tls) {
                <span class="ds-mono">{{ d.listeners.s2s_direct_tls }}</span> (Direct TLS)
              }
            } @else {
              Not listening: other servers cannot connect, and those that rely on dialback cannot
              verify this server.
            }
          </dd>
        </dl>
      </div>

      <div class="ds-card links">
        @if (loading()) {
          <mat-progress-bar mode="indeterminate" class="bar" />
        }
        <h2>Connections</h2>
        <p class="ds-card-subtitle">
          Refreshed every {{ refreshSeconds }} seconds. Idle connections close after the configured
          idle timeout.
        </p>
        <div class="scroll">
          <table class="ds-table">
            <thead>
              <tr>
                <th>Server</th>
                <th>Direction</th>
                <th>Trust</th>
                <th>Transport</th>
                <th class="num">Messages in / out</th>
                <th>Connected</th>
                @if (canDisconnect()) {
                  <th><span class="cdk-visually-hidden">Actions</span></th>
                }
              </tr>
            </thead>
            <tbody>
              @for (l of d.links; track l.id) {
                <tr>
                  <td>
                    @for (n of domains(l); track n) {
                      <div class="domain">{{ n }}</div>
                    } @empty {
                      <span class="ds-muted">unknown</span>
                    }
                    <div class="ds-muted ds-mono small">{{ l.addr }}</div>
                  </td>
                  <td>
                    <span
                      class="dir"
                      [matTooltip]="
                        l.bidi ? 'Messages flow both ways on this connection (XEP-0288)' : ''
                      "
                    >
                      <span class="material-symbols-outlined" aria-hidden="true">{{
                        l.direction === 'out' ? 'north_east' : 'south_west'
                      }}</span>
                      {{ l.direction === 'out' ? 'Outgoing' : 'Incoming' }}
                      @if (l.bidi) {
                        , both ways
                      }
                    </span>
                  </td>
                  <td>
                    <ds-status
                      [status]="trust(l).status"
                      [label]="trust(l).label"
                      [matTooltip]="trust(l).detail"
                    />
                  </td>
                  <td class="small">{{ transport(l) }}</td>
                  <td class="num">{{ count(l.stanzas_in) }} / {{ count(l.stanzas_out) }}</td>
                  <td class="when">
                    <div [title]="l.since">{{ ago(l.since) }}</div>
                    <div class="ds-muted small" [title]="l.last_active">
                      active {{ ago(l.last_active) }}
                    </div>
                  </td>
                  @if (canDisconnect()) {
                    <td>
                      <button mat-button (click)="disconnect(l)" [disabled]="busy() === l.id">
                        Disconnect
                      </button>
                    </td>
                  }
                </tr>
              } @empty {
                <tr>
                  <td [attr.colspan]="canDisconnect() ? 7 : 6" class="ds-muted">
                    No connections. One opens when a user here talks to someone on another server,
                    or another server connects.
                  </td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      </div>
    } @else if (!problem()) {
      <mat-progress-bar mode="indeterminate" aria-label="Loading" />
    }
  `,
  styles: `
    .head {
      display: flex;
      align-items: center;
      gap: var(--ds-space-5);
      margin: var(--ds-space-3) 0 var(--ds-space-5);
    }
    .spacer {
      flex: 1;
    }
    h1 {
      font: var(--ds-h1);
      margin: 0;
    }
    h2 {
      font: var(--ds-h3);
      margin: 0 0 var(--ds-space-3);
    }
    .tiles {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: var(--ds-space-5);
      margin-bottom: var(--ds-space-5);
    }
    .policy {
      margin-bottom: var(--ds-space-5);
    }
    .policy p {
      margin: 0 0 var(--ds-space-4);
    }
    .facts {
      display: grid;
      grid-template-columns: max-content 1fr;
      gap: var(--ds-space-3) var(--ds-space-6);
      margin: 0;
    }
    .facts dt {
      color: var(--ds-text-2);
    }
    .facts dd {
      margin: 0;
    }
    .links {
      position: relative;
    }
    .bar {
      position: absolute;
      top: 0;
      left: 16px;
      right: 16px;
    }
    .scroll {
      overflow-x: auto;
    }
    .domain {
      font-weight: 500;
    }
    .small {
      font: var(--mat-sys-body-small);
    }
    .dir {
      display: inline-flex;
      align-items: center;
      gap: var(--ds-space-2);
      white-space: nowrap;
    }
    .dir .material-symbols-outlined {
      font-size: 18px;
      color: var(--ds-text-2);
    }
    .when {
      white-space: nowrap;
    }
    .num {
      text-align: right;
      font-variant-numeric: tabular-nums;
      white-space: nowrap;
    }
    td {
      vertical-align: top;
    }
    @media (max-width: 720px) {
      .facts {
        grid-template-columns: 1fr;
      }
      .facts dd {
        margin-bottom: var(--ds-space-3);
      }
    }
  `,
})
export class Federation {
  protected readonly session = inject(Session);
  private readonly api = inject(Api);
  private readonly dialog = inject(MatDialog);
  private readonly snack = inject(MatSnackBar);

  protected readonly data = signal<FederationStatus | null>(null);
  protected readonly problem = signal<Problem | null>(null);
  protected readonly loading = signal(false);
  protected readonly busy = signal('');
  protected readonly refreshSeconds = REFRESH_MS / 1000;

  protected readonly canDisconnect = computed(() => this.session.can('operator'));
  protected readonly policy = computed(() => {
    const d = this.data();
    return d ? policySummary(d.policy) : '';
  });
  protected readonly certPolicy = computed(() => {
    const p = this.data()?.policy;
    if (!p) return '';
    if (!p.dialback_fallback) return 'Every server must present a valid certificate.';
    const except = p.require_valid_certs.length
      ? `, except ${p.require_valid_certs.join(', ')}, which must present one`
      : '';
    return `Servers with an invalid certificate are verified by dialback${except}.`;
  });
  protected readonly routes = computed(() =>
    Object.entries(this.data()?.policy.static_routes ?? {}).sort(),
  );

  protected readonly count = (n: number) => formatCount(n);
  protected readonly plural = (n: number, noun: string) =>
    `${formatCount(n)} ${noun}${n === 1 ? '' : 's'}`;
  protected readonly ago = (iso: string) => formatAgo(iso);
  protected readonly domains = remoteDomains;
  protected readonly trust = trustOf;
  protected readonly transport = transportOf;

  constructor() {
    this.load();
    const timer = setInterval(() => {
      if (document.visibilityState === 'visible') this.load();
    }, REFRESH_MS);
    inject(DestroyRef).onDestroy(() => clearInterval(timer));
  }

  protected load(): void {
    if (this.loading()) return;
    this.loading.set(true);
    this.api.federation().subscribe({
      next: (d) => {
        this.data.set(d);
        this.problem.set(null);
        this.loading.set(false);
      },
      error: (e) => {
        this.problem.set(problemOf(e));
        this.loading.set(false);
      },
    });
  }

  protected disconnect(l: Link): void {
    const name = remoteDomains(l).join(', ') || l.addr;
    this.dialog
      .open(ConfirmDisconnect, { data: { name }, autoFocus: 'dialog' })
      .afterClosed()
      .subscribe((ok) => {
        if (!ok) return;
        this.busy.set(l.id);
        this.api.disconnectLink(l.id).subscribe({
          next: () => {
            this.busy.set('');
            this.snack.open(`Disconnected ${name}`, undefined, { duration: 3000 });
            this.load();
          },
          error: (e) => {
            this.busy.set('');
            const p = problemOf(e);
            this.snack.open(`${p.title}${p.detail ? ': ' + p.detail : ''}`, 'Dismiss');
            this.load();
          },
        });
      });
  }
}

@Component({
  selector: 'adm-confirm-disconnect',
  imports: [MatDialogModule, MatButtonModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2 mat-dialog-title>Disconnect {{ data.name }}?</h2>
    <mat-dialog-content>
      <p>
        Messages already queued for this server are returned to their senders as undeliverable. The
        server can connect again; to keep it out, add it to <strong>Blocked domains</strong> in
        Settings.
      </p>
    </mat-dialog-content>
    <mat-dialog-actions align="end">
      <button mat-button mat-dialog-close>Cancel</button>
      <button mat-flat-button [mat-dialog-close]="true">Disconnect</button>
    </mat-dialog-actions>
  `,
})
class ConfirmDisconnect {
  protected readonly data = inject<{ name: string }>(MAT_DIALOG_DATA);
}
