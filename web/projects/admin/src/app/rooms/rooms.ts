import {
  ChangeDetectionStrategy,
  Component,
  DestroyRef,
  computed,
  inject,
  signal,
} from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import { MatButtonModule } from '@angular/material/button';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';
import { MatProgressBarModule } from '@angular/material/progress-bar';
import { StatTile, StatusBadge, formatAgo, formatCount } from '@xmppd/design-system';
import { Api, Problem, Rooms, problemOf } from '../api';
import { Session } from '../session';
import { accessTags, roomLabel } from './describe';

const REFRESH_MS = 10000;

/** Every group chat room, with a filter. */
@Component({
  selector: 'adm-rooms',
  imports: [
    StatTile,
    StatusBadge,
    RouterLink,
    FormsModule,
    MatButtonModule,
    MatFormFieldModule,
    MatInputModule,
    MatProgressBarModule,
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="head">
      <h1>Group chat</h1>
      @if (data(); as d) {
        <ds-status [status]="d.enabled ? 'ok' : 'warn'" [label]="d.enabled ? 'On' : 'Off'" />
      }
      <span class="spacer"></span>
      @if (session.isAdmin()) {
        <a mat-button routerLink="/config"
          ><span class="material-symbols-outlined">tune</span> Settings</a
        >
      }
    </div>
    @if (problem(); as p) {
      <div class="ds-card" role="alert">
        <strong>{{ p.title }}</strong> {{ p.detail }}
      </div>
    }

    @if (data(); as d) {
      @if (!d.enabled) {
        <div class="ds-card note" role="status">
          Group chat is off: rooms do not answer, and persistent rooms are kept until it is turned
          back on.
        </div>
      }
      <section class="tiles" aria-label="Summary">
        <ds-stat-tile
          label="Rooms"
          [value]="count(d.rooms.length)"
          [detail]="count(persistent()) + ' persistent'"
        />
        <ds-stat-tile
          label="Occupied"
          [value]="count(occupied())"
          detail="rooms with someone in them"
        />
        <ds-stat-tile label="Occupants" [value]="count(occupants())" detail="across every room" />
      </section>

      <div class="ds-card list">
        @if (loading()) {
          <mat-progress-bar mode="indeterminate" class="bar" />
        }
        <div class="list-head">
          <div>
            <h2>Rooms</h2>
            <p class="ds-card-subtitle">
              On {{ d.hosts.join(', ') || 'no service' }}. Temporary rooms are listed only while
              someone is in them.
            </p>
          </div>
          <mat-form-field appearance="outline" subscriptSizing="dynamic" class="filter">
            <mat-label>Filter</mat-label>
            <input
              matInput
              [ngModel]="filter()"
              (ngModelChange)="filter.set($event)"
              placeholder="Name, address or subject"
            />
          </mat-form-field>
        </div>
        <div class="scroll">
          <table class="ds-table">
            <thead>
              <tr>
                <th>Room</th>
                <th>Subject</th>
                <th class="num">Occupants</th>
                <th>Access</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              @for (r of shown(); track r.jid) {
                <tr>
                  <td>
                    <a class="name" [routerLink]="['/rooms', r.jid]">{{ label(r) }}</a>
                    <div class="ds-muted ds-mono small">{{ r.jid }}</div>
                  </td>
                  <td class="subject">{{ r.subject }}</td>
                  <td class="num">{{ count(r.occupants) }}</td>
                  <td class="small">{{ tags(r).join(' · ') }}</td>
                  <td class="when" [title]="r.created">{{ ago(r.created) }}</td>
                </tr>
              } @empty {
                <tr>
                  <td colspan="5" class="ds-muted">
                    @if (filter()) {
                      No rooms match “{{ filter() }}”.
                    } @else {
                      No rooms yet. A room is created when a user here joins one.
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
    .spacer {
      flex: 1;
    }
    h1 {
      font: var(--ds-h1);
      margin: 0;
    }
    h2 {
      font: var(--ds-h3);
      margin: 0 0 var(--ds-space-1);
    }
    .note {
      margin-bottom: var(--ds-space-5);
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
    .name {
      font-weight: 500;
    }
    .subject {
      max-width: 360px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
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
    td {
      vertical-align: top;
    }
  `,
})
export class RoomsPage {
  protected readonly session = inject(Session);
  private readonly api = inject(Api);

  protected readonly data = signal<Rooms | null>(null);
  protected readonly problem = signal<Problem | null>(null);
  protected readonly loading = signal(false);
  protected readonly filter = signal('');

  protected readonly shown = computed(() => {
    const q = this.filter().trim().toLowerCase();
    const rooms = this.data()?.rooms ?? [];
    if (!q) return rooms;
    return rooms.filter((r) => [r.jid, r.name, r.subject].some((s) => s.toLowerCase().includes(q)));
  });
  protected readonly persistent = computed(
    () => (this.data()?.rooms ?? []).filter((r) => r.persistent).length,
  );
  protected readonly occupied = computed(
    () => (this.data()?.rooms ?? []).filter((r) => r.occupants > 0).length,
  );
  protected readonly occupants = computed(() =>
    (this.data()?.rooms ?? []).reduce((n, r) => n + r.occupants, 0),
  );

  protected readonly count = (n: number) => formatCount(n);
  protected readonly ago = (iso: string) => formatAgo(iso);
  protected readonly label = roomLabel;
  protected readonly tags = accessTags;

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
    this.api.rooms().subscribe({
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
}
