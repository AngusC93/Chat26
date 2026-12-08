import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { MatButtonModule } from '@angular/material/button';
import { MatButtonToggleModule } from '@angular/material/button-toggle';
import { MatDialog } from '@angular/material/dialog';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';
import { MatProgressBarModule } from '@angular/material/progress-bar';
import { MatSelectModule } from '@angular/material/select';
import { MatSlideToggleModule } from '@angular/material/slide-toggle';
import { MatSnackBar } from '@angular/material/snack-bar';
import { formatAgo } from '@xmppd/design-system';
import { Api, Ban, NewBan, Problem, Report, problemOf } from '../api';
import { ReasonData, ReasonDialog } from '../rooms/room-detail';

const durations = [
  { value: '1h', label: '1 hour' },
  { value: '24h', label: '1 day' },
  { value: '168h', label: '1 week' },
  { value: '720h', label: '30 days' },
  { value: '', label: 'Permanent' },
];

/** Bans, abuse reports and announcements. Operators only. */
@Component({
  selector: 'adm-moderation',
  imports: [
    FormsModule,
    MatButtonModule,
    MatButtonToggleModule,
    MatFormFieldModule,
    MatInputModule,
    MatProgressBarModule,
    MatSelectModule,
    MatSlideToggleModule,
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="head"><h1>Moderation</h1></div>
    @if (problem(); as p) {
      <div class="ds-card" role="alert">
        <strong>{{ p.title }}</strong> {{ p.detail }}
      </div>
    }

    <section class="ds-card block" aria-labelledby="reports-h">
      @if (loadingReports()) {
        <mat-progress-bar mode="indeterminate" class="bar" />
      }
      <div class="list-head">
        <div>
          <h2 id="reports-h">Reports</h2>
          <p class="ds-card-subtitle">
            Filed by users when they block someone, with the messages they pointed to.
          </p>
        </div>
        <mat-slide-toggle
          [ngModel]="showResolved()"
          (ngModelChange)="showResolved.set($event); loadReports()"
          >Show resolved</mat-slide-toggle
        >
      </div>
      @for (r of reports(); track r.id) {
        <article class="report" [class.resolved]="r.resolved">
          <div class="report-head">
            <span class="tag" [class.abuse]="r.reason === 'abuse'">{{
              reasonLabel(r.reason)
            }}</span>
            <span
              ><span class="ds-mono">{{ r.reported }}</span
              >, reported by <span class="ds-mono">{{ r.reporter }}</span></span
            >
            <span class="ds-muted small" [title]="r.created">{{ ago(r.created) }}</span>
            <span class="spacer"></span>
            @if (r.resolved) {
              <span class="ds-muted small"
                >Resolved by {{ r.resolved_by }} {{ ago(r.resolved) }}</span
              >
            } @else {
              <button mat-button (click)="banFrom(r)" [disabled]="busy()">Ban…</button>
              <button mat-flat-button (click)="resolve(r)" [disabled]="busy()">Resolve</button>
            }
          </div>
          @if (r.text) {
            <p class="text">“{{ r.text }}”</p>
          }
          @if (r.messages.length) {
            <details>
              <summary>
                {{ r.messages.length }} reported message{{ r.messages.length === 1 ? '' : 's' }}
              </summary>
              @for (m of r.messages; track $index) {
                <pre class="ds-mono stanza">{{ bodyOf(m) }}</pre>
              }
            </details>
          }
        </article>
      } @empty {
        <p class="ds-muted">{{ showResolved() ? 'No reports yet.' : 'No open reports.' }}</p>
      }
    </section>

    <section class="ds-card block" aria-labelledby="bans-h">
      @if (loadingBans()) {
        <mat-progress-bar mode="indeterminate" class="bar" />
      }
      <h2 id="bans-h">Bans</h2>
      <p class="ds-card-subtitle">
        An address ban refuses client and server connections from it; an account ban refuses
        sign-in. Sessions covered end at once.
      </p>
      <form class="ban-form" (ngSubmit)="addBan()">
        <mat-button-toggle-group
          name="kind"
          [(ngModel)]="draft.kind"
          aria-label="Ban kind"
          hideSingleSelectionIndicator
        >
          <mat-button-toggle value="account">Account</mat-button-toggle>
          <mat-button-toggle value="ip">IP address</mat-button-toggle>
        </mat-button-toggle-group>
        <mat-form-field appearance="outline" subscriptSizing="dynamic" class="target">
          <mat-label>{{ draft.kind === 'ip' ? 'Address or range' : 'Account' }}</mat-label>
          <input
            matInput
            name="target"
            [(ngModel)]="draft.target"
            required
            [placeholder]="draft.kind === 'ip' ? '203.0.113.0/24' : 'user@example.com'"
          />
        </mat-form-field>
        <mat-form-field appearance="outline" subscriptSizing="dynamic" class="reason-field">
          <mat-label>Reason</mat-label>
          <input matInput name="reason" [(ngModel)]="draft.reason" maxlength="500" />
        </mat-form-field>
        <mat-form-field appearance="outline" subscriptSizing="dynamic" class="duration">
          <mat-label>For</mat-label>
          <mat-select name="duration" [(ngModel)]="draft.duration">
            @for (d of durations; track d.value) {
              <mat-option [value]="d.value">{{ d.label }}</mat-option>
            }
          </mat-select>
        </mat-form-field>
        <button mat-flat-button type="submit" [disabled]="busy() || !draft.target.trim()">
          Ban
        </button>
      </form>
      <div class="scroll">
        <table class="ds-table">
          <thead>
            <tr>
              <th>Target</th>
              <th>Reason</th>
              <th>By</th>
              <th>Added</th>
              <th>Expires</th>
              <th><span class="cdk-visually-hidden">Actions</span></th>
            </tr>
          </thead>
          <tbody>
            @for (b of bans(); track b.id) {
              <tr>
                <td>
                  <div class="ds-mono">{{ b.target }}</div>
                  <div class="ds-muted small">{{ b.kind === 'ip' ? 'address' : 'account' }}</div>
                </td>
                <td>{{ b.reason }}</td>
                <td>{{ b.by }}</td>
                <td class="when" [title]="b.created">{{ ago(b.created) }}</td>
                <td class="when" [title]="b.expires ?? ''">
                  {{ b.expires ? until(b.expires) : 'Never' }}
                </td>
                <td class="actions">
                  <button mat-button (click)="lift(b)" [disabled]="busy()">Lift</button>
                </td>
              </tr>
            } @empty {
              <tr>
                <td colspan="6" class="ds-muted">No bans.</td>
              </tr>
            }
          </tbody>
        </table>
      </div>
    </section>

    <section class="ds-card block" aria-labelledby="bc-h">
      <h2 id="bc-h">Announcement</h2>
      <p class="ds-card-subtitle">
        Sent now, from the server, to everyone online. For a note every user sees when they next
        sign in, set the message of the day in Settings.
      </p>
      <form class="broadcast" (ngSubmit)="broadcast()">
        <mat-form-field appearance="outline" subscriptSizing="dynamic">
          <mat-label>Message</mat-label>
          <textarea
            matInput
            name="text"
            rows="3"
            maxlength="4000"
            [(ngModel)]="announcement"
          ></textarea>
        </mat-form-field>
        <div>
          <button mat-flat-button type="submit" [disabled]="busy() || !announcement.trim()">
            Send to everyone online
          </button>
        </div>
      </form>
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
    h2 {
      font: var(--ds-h3);
      margin: 0 0 var(--ds-space-1);
    }
    .block {
      position: relative;
      margin-bottom: var(--ds-space-5);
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
    .report {
      border-top: 1px solid var(--mat-sys-outline-variant);
      padding: var(--ds-space-3) 0;
    }
    .report.resolved {
      opacity: 0.7;
    }
    .report-head {
      display: flex;
      align-items: center;
      gap: var(--ds-space-4);
      flex-wrap: wrap;
    }
    .spacer {
      flex: 1;
    }
    .tag {
      font: var(--mat-sys-label-medium);
      padding: 2px var(--ds-space-2);
      border-radius: 8px;
      background: var(--mat-sys-secondary-container);
      color: var(--mat-sys-on-secondary-container);
    }
    .tag.abuse {
      background: var(--mat-sys-error-container);
      color: var(--mat-sys-on-error-container);
    }
    .text {
      margin: var(--ds-space-3) 0 0;
    }
    details {
      margin-top: var(--ds-space-3);
    }
    summary {
      cursor: pointer;
      font: var(--mat-sys-body-small);
    }
    .stanza {
      white-space: pre-wrap;
      word-break: break-word;
      background: var(--mat-sys-surface-container);
      padding: var(--ds-space-2);
      border-radius: 8px;
      margin: var(--ds-space-2) 0 0;
      font-size: 12px;
    }
    .ban-form {
      display: flex;
      gap: var(--ds-space-4);
      align-items: center;
      flex-wrap: wrap;
      margin: var(--ds-space-5) 0;
    }
    .target {
      width: 240px;
    }
    .reason-field {
      width: 240px;
    }
    .duration {
      width: 140px;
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
    .actions {
      text-align: right;
    }
    .broadcast {
      display: flex;
      flex-direction: column;
      gap: var(--ds-space-4);
      margin-top: var(--ds-space-4);
      max-width: 720px;
    }
  `,
})
export class ModerationPage {
  private readonly api = inject(Api);
  private readonly dialog = inject(MatDialog);
  private readonly snack = inject(MatSnackBar);

  protected readonly reports = signal<Report[]>([]);
  protected readonly bans = signal<Ban[]>([]);
  protected readonly problem = signal<Problem | null>(null);
  protected readonly loadingReports = signal(false);
  protected readonly loadingBans = signal(false);
  protected readonly showResolved = signal(false);
  protected readonly busy = signal(false);
  protected readonly durations = durations;
  protected draft: NewBan = { kind: 'account', target: '', reason: '', duration: '24h' };
  protected announcement = '';

  protected readonly ago = (iso: string) => formatAgo(iso);

  constructor() {
    this.loadReports();
    this.loadBans();
  }

  protected reasonLabel(r: Report['reason']): string {
    return { spam: 'Spam', abuse: 'Abuse', other: 'Other' }[r];
  }

  protected until(iso: string): string {
    const ms = new Date(iso).getTime() - Date.now();
    if (ms <= 0) return 'Expired';
    const h = Math.round(ms / 3600000);
    return h < 1 ? 'in under an hour' : h < 48 ? `in ${h} hours` : `in ${Math.round(h / 24)} days`;
  }

  /** The readable part of a reported stanza: its body, or the whole stanza. */
  protected bodyOf(xml: string): string {
    const doc = new DOMParser().parseFromString(xml, 'application/xml');
    const body = doc.getElementsByTagName('body')[0]?.textContent;
    return body ?? xml;
  }

  loadReports(): void {
    this.loadingReports.set(true);
    this.api.reports(this.showResolved()).subscribe({
      next: (r) => {
        this.reports.set(r);
        this.loadingReports.set(false);
      },
      error: (e) => {
        this.problem.set(problemOf(e));
        this.loadingReports.set(false);
      },
    });
  }

  private loadBans(): void {
    this.loadingBans.set(true);
    this.api.bans().subscribe({
      next: (b) => {
        this.bans.set(b);
        this.loadingBans.set(false);
      },
      error: (e) => {
        this.problem.set(problemOf(e));
        this.loadingBans.set(false);
      },
    });
  }

  protected resolve(r: Report): void {
    this.busy.set(true);
    this.api.resolveReport(r.id).subscribe({
      next: () => {
        this.done('Report resolved');
        this.loadReports();
      },
      error: (e) => this.failed(e),
    });
  }

  protected banFrom(r: Report): void {
    this.draft = {
      kind: 'account',
      target: r.reported,
      reason: r.text ? `Reported: ${r.text}`.slice(0, 500) : `Reported for ${r.reason}`,
      duration: '24h',
    };
    this.snack.open('Ban details filled in below; check them and press Ban', undefined, {
      duration: 4000,
    });
    document.getElementById('bans-h')?.scrollIntoView({ behavior: 'smooth' });
  }

  protected addBan(): void {
    this.busy.set(true);
    this.api.addBan({ ...this.draft, target: this.draft.target.trim() }).subscribe({
      next: (b) => {
        this.draft = { ...this.draft, target: '', reason: '' };
        this.done(`Banned ${b.target}`);
        this.loadBans();
      },
      error: (e) => this.failed(e),
    });
  }

  protected lift(b: Ban): void {
    const data: ReasonData = {
      title: `Lift the ban on ${b.target}?`,
      text: 'Connections and sign-ins it refused are allowed again.',
      action: 'Lift',
      label: 'Note (optional)',
    };
    this.dialog
      .open(ReasonDialog, { data, autoFocus: 'first-tabbable' })
      .afterClosed()
      .subscribe((reason?: string) => {
        if (reason === undefined) return;
        this.busy.set(true);
        this.api.removeBan(b.id, reason).subscribe({
          next: () => {
            this.done('Ban lifted');
            this.loadBans();
          },
          error: (e) => this.failed(e),
        });
      });
  }

  protected broadcast(): void {
    const text = this.announcement.trim();
    this.busy.set(true);
    this.api.broadcast(text).subscribe({
      next: (r) => {
        this.announcement = '';
        this.done(`Sent to ${r.recipients} session${r.recipients === 1 ? '' : 's'}`);
      },
      error: (e) => this.failed(e),
    });
  }

  private done(msg: string): void {
    this.busy.set(false);
    this.snack.open(msg, undefined, { duration: 3000 });
  }

  private failed(e: unknown): void {
    this.busy.set(false);
    const p = problemOf(e);
    this.snack.open(`${p.title}${p.detail ? ': ' + p.detail : ''}`, 'Dismiss');
  }
}
