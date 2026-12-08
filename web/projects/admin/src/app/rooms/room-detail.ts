import {
  ChangeDetectionStrategy,
  Component,
  DestroyRef,
  OnInit,
  computed,
  inject,
  input,
  signal,
} from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Router, RouterLink } from '@angular/router';
import { MatButtonModule } from '@angular/material/button';
import {
  MAT_DIALOG_DATA,
  MatDialog,
  MatDialogModule,
  MatDialogRef,
} from '@angular/material/dialog';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';
import { MatProgressBarModule } from '@angular/material/progress-bar';
import { MatSnackBar } from '@angular/material/snack-bar';
import { formatAgo, formatCount } from '@xmppd/design-system';
import { Api, Occupant, Problem, Room, problemOf } from '../api';
import { Session } from '../session';
import { accessTags, roomLabel, rulesOf } from './describe';

const REFRESH_MS = 5000;

/** One room: who is in it, its rules, and the operator's actions. */
@Component({
  selector: 'adm-room-detail',
  imports: [RouterLink, MatButtonModule, MatProgressBarModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <a mat-button routerLink="/rooms" class="back"
      ><span class="material-symbols-outlined">arrow_back</span> All rooms</a
    >
    @if (problem(); as p) {
      <div class="ds-card" role="alert">
        <strong>{{ p.title }}</strong> {{ p.detail }}
      </div>
    }
    @if (room(); as r) {
      <div class="head">
        <div>
          <h1>{{ label(r) }}</h1>
          <div class="ds-mono ds-muted">{{ r.jid }}</div>
        </div>
        <span class="spacer"></span>
        @if (canAct()) {
          <button mat-stroked-button class="danger" (click)="destroy(r)">Destroy room</button>
        }
      </div>

      <div class="grid">
        <div class="ds-card">
          <h2>About</h2>
          <dl class="facts">
            <dt>Subject</dt>
            <dd>
              @if (r.subject) {
                {{ r.subject }}
              } @else {
                <span class="ds-muted">none</span>
              }
            </dd>
            @if (r.config.description) {
              <dt>Description</dt>
              <dd>{{ r.config.description }}</dd>
            }
            <dt>Access</dt>
            <dd>{{ tags(r).join(' · ') }}</dd>
            <dt>Owners</dt>
            <dd>
              @for (o of r.owners; track o) {
                <div class="ds-mono">{{ o }}</div>
              } @empty {
                <span class="ds-muted">none</span>
              }
            </dd>
            <dt>Members</dt>
            <dd>{{ count(r.members) }} members and admins, {{ count(r.banned) }} banned</dd>
            <dt>Created</dt>
            <dd [title]="r.created">{{ ago(r.created) }}</dd>
          </dl>
        </div>
        <div class="ds-card">
          <h2>Rules</h2>
          <ul class="rules">
            @for (x of rules(); track x) {
              <li>{{ x }}</li>
            }
          </ul>
          <p class="ds-muted small">Owners change these from their chat client.</p>
        </div>
      </div>

      <div class="ds-card list">
        @if (loading()) {
          <mat-progress-bar mode="indeterminate" class="bar" />
        }
        <h2>Occupants</h2>
        <p class="ds-card-subtitle">
          {{ count(r.occupants.length) }} in the room. Refreshed every {{ refreshSeconds }} seconds.
        </p>
        <div class="scroll">
          <table class="ds-table">
            <thead>
              <tr>
                <th>Nickname</th>
                <th>Address</th>
                <th>Role</th>
                <th>Affiliation</th>
                <th class="num">Sessions</th>
                @if (canAct()) {
                  <th><span class="cdk-visually-hidden">Actions</span></th>
                }
              </tr>
            </thead>
            <tbody>
              @for (o of r.occupants; track o.nick) {
                <tr>
                  <td class="nick">{{ o.nick }}</td>
                  <td class="ds-mono">{{ o.jid }}</td>
                  <td>{{ o.role }}</td>
                  <td>{{ o.affiliation }}</td>
                  <td class="num">{{ o.sessions }}</td>
                  @if (canAct()) {
                    <td>
                      <button mat-button (click)="kick(r, o)" [disabled]="busy() === o.nick">
                        Kick
                      </button>
                    </td>
                  }
                </tr>
              } @empty {
                <tr>
                  <td [attr.colspan]="canAct() ? 6 : 5" class="ds-muted">Nobody is in the room.</td>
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
    .back {
      margin: 0 0 var(--ds-space-3) -8px;
    }
    .head {
      display: flex;
      align-items: center;
      gap: var(--ds-space-5);
      margin: 0 0 var(--ds-space-5);
      flex-wrap: wrap;
    }
    .head > div {
      min-width: 0;
      overflow-wrap: anywhere;
    }
    .head button {
      white-space: nowrap;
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
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
      gap: var(--ds-space-5);
      margin-bottom: var(--ds-space-5);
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
      overflow-wrap: anywhere;
    }
    .rules {
      margin: 0 0 var(--ds-space-3);
      padding-left: 20px;
    }
    .rules li {
      margin-bottom: var(--ds-space-2);
    }
    .small {
      font: var(--mat-sys-body-small);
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
    .scroll {
      overflow-x: auto;
    }
    .nick {
      font-weight: 500;
    }
    table.ds-table td {
      vertical-align: middle;
    }
    .num {
      text-align: right;
      font-variant-numeric: tabular-nums;
    }
    .danger {
      color: var(--mat-sys-error);
    }
  `,
})
export class RoomDetail implements OnInit {
  /** The room JID, from the route. */
  readonly jid = input.required<string>();

  protected readonly session = inject(Session);
  private readonly api = inject(Api);
  private readonly dialog = inject(MatDialog);
  private readonly snack = inject(MatSnackBar);
  private readonly router = inject(Router);

  protected readonly room = signal<Room | null>(null);
  protected readonly problem = signal<Problem | null>(null);
  protected readonly loading = signal(false);
  protected readonly busy = signal('');
  protected readonly refreshSeconds = REFRESH_MS / 1000;

  protected readonly canAct = computed(() => this.session.can('operator'));
  protected readonly rules = computed(() => {
    const r = this.room();
    return r ? rulesOf(r.config) : [];
  });

  protected readonly count = (n: number) => formatCount(n);
  protected readonly ago = (iso: string) => formatAgo(iso);
  protected readonly label = roomLabel;
  protected readonly tags = (r: Room) => accessTags({ ...r.config, has_password: r.has_password });

  private gone = false;

  constructor() {
    const timer = setInterval(() => {
      if (document.visibilityState === 'visible' && !this.gone) this.load();
    }, REFRESH_MS);
    inject(DestroyRef).onDestroy(() => clearInterval(timer));
  }

  ngOnInit(): void {
    this.load();
  }

  private load(): void {
    if (this.loading()) return;
    this.loading.set(true);
    this.api.room(this.jid()).subscribe({
      next: (r) => {
        this.room.set(r);
        this.problem.set(null);
        this.loading.set(false);
      },
      error: (e) => {
        const p = problemOf(e);
        if (p.status === 404) {
          this.gone = true;
          this.room.set(null);
        }
        this.problem.set(p);
        this.loading.set(false);
      },
    });
  }

  protected kick(r: Room, o: Occupant): void {
    this.ask({
      title: `Kick ${o.nick}?`,
      text: 'Every session of this occupant leaves the room. They can join again.',
      action: 'Kick',
    }).subscribe((reason) => {
      if (reason === undefined) return;
      this.busy.set(o.nick);
      this.api.kickOccupant(r.jid, o.nick, reason).subscribe({
        next: () => this.done(`Kicked ${o.nick}`),
        error: (e) => this.failed(e),
      });
    });
  }

  protected destroy(r: Room): void {
    this.ask({
      title: `Destroy ${roomLabel(r)}?`,
      text: 'Everyone in the room is told it is gone, with your reason. Its settings, members and bans are deleted. This cannot be undone.',
      action: 'Destroy',
    }).subscribe((reason) => {
      if (reason === undefined) return;
      this.busy.set('*');
      this.api.destroyRoom(r.jid, reason).subscribe({
        next: () => {
          this.snack.open(`Destroyed ${roomLabel(r)}`, undefined, { duration: 3000 });
          void this.router.navigate(['/rooms']);
        },
        error: (e) => this.failed(e),
      });
    });
  }

  private ask(data: ReasonData) {
    return this.dialog.open(ReasonDialog, { data, autoFocus: 'first-tabbable' }).afterClosed();
  }

  private done(msg: string): void {
    this.busy.set('');
    this.snack.open(msg, undefined, { duration: 3000 });
    this.load();
  }

  private failed(e: unknown): void {
    this.busy.set('');
    const p = problemOf(e);
    this.snack.open(`${p.title}${p.detail ? ': ' + p.detail : ''}`, 'Dismiss');
    this.load();
  }
}

export interface ReasonData {
  title: string;
  text: string;
  action: string;
  label?: string;
}

/** Confirms an action and asks for an optional reason; closes with the reason, or undefined. */
@Component({
  selector: 'adm-reason-dialog',
  imports: [MatDialogModule, MatButtonModule, MatFormFieldModule, MatInputModule, FormsModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2 mat-dialog-title>{{ data.title }}</h2>
    <mat-dialog-content>
      <p>{{ data.text }}</p>
      <mat-form-field appearance="outline" class="reason">
        <mat-label>{{ data.label ?? 'Reason (optional, shown to occupants)' }}</mat-label>
        <input
          matInput
          [(ngModel)]="reason"
          maxlength="500"
          (keydown.enter)="ref.close(reason.trim())"
        />
      </mat-form-field>
    </mat-dialog-content>
    <mat-dialog-actions align="end">
      <button mat-button mat-dialog-close>Cancel</button>
      <button mat-flat-button (click)="ref.close(reason.trim())">{{ data.action }}</button>
    </mat-dialog-actions>
  `,
  styles: `
    .reason {
      width: 100%;
    }
  `,
})
export class ReasonDialog {
  protected readonly data = inject<ReasonData>(MAT_DIALOG_DATA);
  protected readonly ref = inject<MatDialogRef<ReasonDialog, string>>(MatDialogRef);
  protected reason = '';
}
