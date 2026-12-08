import {
  ChangeDetectionStrategy,
  Component,
  DestroyRef,
  computed,
  inject,
  signal,
} from '@angular/core';
import { FormsModule } from '@angular/forms';
import { MatButtonModule } from '@angular/material/button';
import { MatDialog } from '@angular/material/dialog';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';
import { MatMenuModule } from '@angular/material/menu';
import { MatProgressBarModule } from '@angular/material/progress-bar';
import { MatSnackBar } from '@angular/material/snack-bar';
import { MatTooltipModule } from '@angular/material/tooltip';
import { StatTile, formatCount } from '@xmppd/design-system';
import { Api, Problem, XmppSession, problemOf } from '../api';
import { ReasonData, ReasonDialog } from '../rooms/room-detail';
import { Session } from '../session';

const REFRESH_MS = 10000;

const stateLabel: Record<XmppSession['state'], string> = {
  active: 'Active',
  inactive: 'In background',
  waiting: 'Waiting to resume',
};

/** Users online now, one row per session, with sign-out controls. */
@Component({
  selector: 'adm-sessions',
  imports: [
    StatTile,
    FormsModule,
    MatButtonModule,
    MatFormFieldModule,
    MatInputModule,
    MatMenuModule,
    MatProgressBarModule,
    MatTooltipModule,
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="head"><h1>Sessions</h1></div>
    @if (problem(); as p) {
      <div class="ds-card" role="alert">
        <strong>{{ p.title }}</strong> {{ p.detail }}
      </div>
    }

    @if (data(); as d) {
      <section class="tiles" aria-label="Summary">
        <ds-stat-tile label="Users online" [value]="count(users())" />
        <ds-stat-tile
          label="Sessions"
          [value]="count(d.length - relayed())"
          [detail]="count(websocket()) + ' over WebSocket'"
        />
        @if (relayed()) {
          <ds-stat-tile
            label="Relayed"
            [value]="count(relayed())"
            detail="web client sessions to other servers"
          />
        }
        <ds-stat-tile
          label="In background"
          [value]="count(byState('inactive'))"
          detail="clients that said they are not in use"
        />
        <ds-stat-tile
          label="Waiting to resume"
          [value]="count(byState('waiting'))"
          detail="dropped, can reconnect where they left off"
        />
      </section>

      <div class="ds-card list">
        @if (loading()) {
          <mat-progress-bar mode="indeterminate" class="bar" />
        }
        <div class="list-head">
          <div>
            <h2>Connected clients</h2>
            <p class="ds-card-subtitle">Refreshes every {{ refreshSeconds }} seconds.</p>
          </div>
          <mat-form-field appearance="outline" subscriptSizing="dynamic" class="filter">
            <mat-label>Filter</mat-label>
            <input
              matInput
              [ngModel]="filter()"
              (ngModelChange)="filter.set($event)"
              placeholder="Address or IP"
            />
          </mat-form-field>
        </div>
        <div class="scroll">
          <table class="ds-table">
            <thead>
              <tr>
                <th>Session</th>
                <th>IP address</th>
                <th>State</th>
                <th>Features</th>
                <th class="num">Unacknowledged</th>
                <th>Connected</th>
                @if (canAct()) {
                  <th><span class="cdk-visually-hidden">Actions</span></th>
                }
              </tr>
            </thead>
            <tbody>
              @for (s of shown(); track s.jid) {
                <tr>
                  <td>
                    <span class="ds-mono">{{ bare(s.jid) }}</span>
                    @if (s.transport === 'relay') {
                      <div class="small">
                        Relayed to <span class="ds-mono">{{ s.relay }}</span>
                      </div>
                    } @else {
                      <span class="ds-muted ds-mono">/{{ resource(s.jid) }}</span>
                      @if (!s.available) {
                        <div class="ds-muted small">no presence sent</div>
                      }
                    }
                  </td>
                  <td class="ds-mono small">{{ s.ip }}</td>
                  <td [class.warn]="s.state === 'waiting'">{{ stateLabel[s.state] }}</td>
                  <td class="small">{{ features(s) }}</td>
                  <td class="num">{{ s.stream_management ? count(s.unacked) : '–' }}</td>
                  <td class="when">{{ s.connected_for }}</td>
                  @if (canAct()) {
                    <td class="actions">
                      <button
                        mat-icon-button
                        [matMenuTriggerFor]="menu"
                        [disabled]="busy() === s.jid"
                        [attr.aria-label]="'Actions for ' + s.jid"
                      >
                        <span class="material-symbols-outlined">more_vert</span>
                      </button>
                      <mat-menu #menu="matMenu">
                        <button mat-menu-item (click)="kick(s)">End this session</button>
                        <button mat-menu-item (click)="signOut(s)">
                          Sign {{ bare(s.jid) }} out everywhere
                        </button>
                      </mat-menu>
                    </td>
                  }
                </tr>
              } @empty {
                <tr>
                  <td [attr.colspan]="canAct() ? 7 : 6" class="ds-muted">
                    @if (filter()) {
                      No sessions match “{{ filter() }}”.
                    } @else {
                      No one is connected.
                    }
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
    h1 {
      font: var(--ds-h1);
      margin: 0;
    }
    h2 {
      font: var(--ds-h3);
      margin: 0 0 var(--ds-space-1);
    }
    .tiles {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: var(--ds-space-5);
      margin-bottom: var(--ds-space-5);
    }
    .list {
      position: relative;
    }
    .bar {
      position: absolute;
      top: 0;
      left: 16px;
      right: 16px;
    }
    .list-head {
      display: flex;
      align-items: flex-start;
      gap: var(--ds-space-5);
      flex-wrap: wrap;
      margin-bottom: var(--ds-space-4);
    }
    .list-head > div {
      flex: 1;
      min-width: 240px;
    }
    .filter {
      width: 280px;
      max-width: 100%;
    }
    .scroll {
      overflow-x: auto;
    }
    .small {
      font: var(--mat-sys-body-small);
    }
    .when {
      white-space: nowrap;
    }
    .num {
      text-align: right;
      font-variant-numeric: tabular-nums;
    }
    .warn {
      color: var(--mat-sys-tertiary);
    }
    .actions {
      text-align: right;
      width: 48px;
    }
    td {
      vertical-align: top;
    }
  `,
})
export class SessionsPage {
  protected readonly session = inject(Session);
  private readonly api = inject(Api);
  private readonly dialog = inject(MatDialog);
  private readonly snack = inject(MatSnackBar);

  protected readonly data = signal<XmppSession[] | null>(null);
  protected readonly problem = signal<Problem | null>(null);
  protected readonly loading = signal(false);
  protected readonly busy = signal('');
  protected readonly filter = signal('');
  protected readonly refreshSeconds = REFRESH_MS / 1000;
  protected readonly stateLabel = stateLabel;

  protected readonly canAct = computed(() => this.session.can('operator'));
  protected readonly shown = computed(() => {
    const q = this.filter().trim().toLowerCase();
    const all = this.data() ?? [];
    return q ? all.filter((s) => s.jid.toLowerCase().includes(q) || s.ip.includes(q)) : all;
  });
  protected readonly users = computed(
    () => new Set((this.data() ?? []).map((s) => this.bare(s.jid))).size,
  );
  protected readonly websocket = computed(
    () => (this.data() ?? []).filter((s) => s.transport === 'websocket').length,
  );
  protected readonly relayed = computed(
    () => (this.data() ?? []).filter((s) => s.transport === 'relay').length,
  );

  protected readonly count = (n: number) => formatCount(n);
  protected readonly bare = (jid: string) => jid.split('/')[0];
  protected readonly resource = (jid: string) => jid.slice(jid.indexOf('/') + 1);
  protected byState(st: XmppSession['state']): number {
    return (this.data() ?? []).filter((s) => s.state === st).length;
  }
  protected features(s: XmppSession): string {
    if (s.transport === 'relay') return 'Relay';
    const f: string[] = [s.transport === 'websocket' ? 'WebSocket' : 'TCP'];
    if (s.resumable) f.push('resumable');
    else if (s.stream_management) f.push('acks');
    if (s.carbons) f.push('carbons');
    return f.join(' · ');
  }

  constructor() {
    this.load();
    const timer = setInterval(() => {
      if (document.visibilityState === 'visible') this.load();
    }, REFRESH_MS);
    inject(DestroyRef).onDestroy(() => clearInterval(timer));
  }

  private load(): void {
    if (this.loading()) return;
    this.loading.set(true);
    this.api.sessions().subscribe({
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

  protected kick(s: XmppSession): void {
    const data: ReasonData = {
      title: `End ${s.jid}?`,
      text: 'The connection closes and the session cannot be resumed. The client can sign in again.',
      action: 'End session',
      label: 'Reason (optional, shown to the user)',
    };
    this.dialog
      .open(ReasonDialog, { data, autoFocus: 'first-tabbable' })
      .afterClosed()
      .subscribe((reason?: string) => {
        if (reason === undefined) return;
        this.busy.set(s.jid);
        this.api
          .kickSession(s.jid, reason)
          .subscribe({ next: () => this.done('Session ended'), error: (e) => this.failed(e) });
      });
  }

  protected signOut(s: XmppSession): void {
    const bare = this.bare(s.jid);
    const data: ReasonData = {
      title: `Sign ${bare} out everywhere?`,
      text: 'Every session ends and saved sign-in tokens are revoked, so each of their devices must sign in with the password again.',
      action: 'Sign out',
      label: 'Note for the audit log (optional)',
    };
    this.dialog
      .open(ReasonDialog, { data, autoFocus: 'first-tabbable' })
      .afterClosed()
      .subscribe((reason?: string) => {
        if (reason === undefined) return;
        this.busy.set(s.jid);
        this.api.signOutUser(bare, reason).subscribe({
          next: (r) => this.done(`Signed ${bare} out (${r.sessions_ended} sessions)`),
          error: (e) => this.failed(e),
        });
      });
  }

  private done(msg: string): void {
    this.busy.set('');
    this.snack.open(msg, undefined, { duration: 3000 });
    this.loading.set(false);
    this.load();
  }

  private failed(e: unknown): void {
    this.busy.set('');
    const p = problemOf(e);
    this.snack.open(`${p.title}${p.detail ? ': ' + p.detail : ''}`, 'Dismiss');
    this.load();
  }
}
