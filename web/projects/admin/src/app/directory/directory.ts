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
import { MatSlideToggleModule } from '@angular/material/slide-toggle';
import { MatSnackBar } from '@angular/material/snack-bar';
import { MatTooltipModule } from '@angular/material/tooltip';
import { StatTile, StatusBadge, formatAgo, formatCount } from '@xmppd/design-system';
import { Api, Directory, Problem, problemOf } from '../api';
import { isNever } from '../rooms/describe';
import { humanDuration } from './interval';
import { Session } from '../session';

/** The LDAP provisioning sync and the shared roster groups it builds. */
@Component({
  selector: 'adm-directory',
  imports: [
    StatTile,
    StatusBadge,
    RouterLink,
    FormsModule,
    MatButtonModule,
    MatFormFieldModule,
    MatInputModule,
    MatProgressBarModule,
    MatSlideToggleModule,
    MatTooltipModule,
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="head">
      <h1>Directory</h1>
      @if (data(); as d) {
        <ds-status [status]="health().status" [label]="health().label" />
      }
      <span class="spacer"></span>
      @if (session.isAdmin()) {
        <a mat-button routerLink="/config"
          ><span class="material-symbols-outlined">tune</span> LDAP settings</a
        >
      }
      @if (canSync() && data()?.configured) {
        <button
          mat-stroked-button
          (click)="sync(false)"
          [disabled]="running()"
          matTooltip="Fetch entries changed since the last sync"
        >
          Sync now
        </button>
        <button
          mat-stroked-button
          (click)="sync(true)"
          [disabled]="running()"
          matTooltip="Fetch every entry, which also finds deleted accounts"
        >
          Full sync
        </button>
      }
    </div>
    @if (problem(); as p) {
      <div class="ds-card" role="alert">
        <strong>{{ p.title }}</strong> {{ p.detail }}
      </div>
    }

    @if (data(); as d) {
      @if (!d.configured) {
        <div class="ds-card note" role="status">
          LDAP is not configured, so nobody can sign in. Add the directory servers in Settings.
        </div>
      } @else {
        @if (d.status.last_error; as err) {
          <div class="ds-card error" role="alert">
            <strong>The last sync failed</strong>
            <span [title]="d.status.last_error_at">{{ ago(d.status.last_error_at) }}</span>:
            <span class="ds-mono">{{ err }}</span>
            <div class="ds-muted small">
              Sign-ins still work; rosters keep the groups from the last good sync.
            </div>
          </div>
        }
        <section class="tiles" aria-label="Summary">
          <ds-stat-tile label="Users" [value]="count(d.status.users)" [detail]="removedText()" />
          <ds-stat-tile
            label="Shared groups"
            [value]="count(d.status.shared_groups)"
            [detail]="'of ' + count(d.status.groups) + ' groups found'"
          />
          <ds-stat-tile
            label="Last sync"
            [value]="when(d.status.last_sync)"
            [detail]="durationText()"
          />
          <ds-stat-tile
            label="Last full sync"
            [value]="when(d.status.last_full)"
            [detail]="'incremental every ' + interval(d.sync_interval)"
          />
        </section>

        @if (d.status.oversized_groups.length) {
          <div class="ds-card note" role="status">
            {{
              d.status.oversized_groups.length === 1
                ? 'One group has'
                : count(d.status.oversized_groups.length) + ' groups have'
            }}
            more than {{ count(d.shared_group_max_size) }} members, so
            {{ d.status.oversized_groups.length === 1 ? 'it is' : 'they are' }} not shared as a
            roster group: {{ d.status.oversized_groups.join(', ') }}.
          </div>
        }

        <div class="ds-card list">
          @if (running()) {
            <mat-progress-bar mode="indeterminate" class="bar" aria-label="Syncing" />
          }
          <div class="list-head">
            <div>
              <h2>Groups</h2>
              <p class="ds-card-subtitle">
                Members of a shared group see each other in their rosters, subscribed both ways.
              </p>
            </div>
            <mat-slide-toggle [ngModel]="sharedOnly()" (ngModelChange)="sharedOnly.set($event)"
              >Shared only</mat-slide-toggle
            >
            <mat-form-field appearance="outline" subscriptSizing="dynamic" class="filter">
              <mat-label>Filter</mat-label>
              <input
                matInput
                [ngModel]="filter()"
                (ngModelChange)="filter.set($event)"
                placeholder="Name or DN"
              />
            </mat-form-field>
          </div>
          <div class="scroll">
            <table class="ds-table">
              <thead>
                <tr>
                  <th>Group</th>
                  <th class="num">Members</th>
                  <th>Roster</th>
                  <th>Clearance</th>
                </tr>
              </thead>
              <tbody>
                @for (g of groups(); track g.dn) {
                  <tr>
                    <td>
                      <div class="name">{{ g.name }}</div>
                      <div class="ds-muted ds-mono small">{{ g.dn }}</div>
                    </td>
                    <td class="num">{{ count(g.members) }}</td>
                    <td>
                      @if (g.shared) {
                        <ds-status status="ok" label="Shared" />
                      } @else if (g.members > d.shared_group_max_size) {
                        <ds-status status="warn" label="Too large" />
                      } @else {
                        <span class="ds-muted">Not shared</span>
                      }
                    </td>
                    <td>
                      @if (g.clearance) {
                        <strong>{{ g.clearance }}</strong>
                      } @else {
                        <span class="ds-muted">Default</span>
                      }
                    </td>
                  </tr>
                } @empty {
                  <tr>
                    <td colspan="4" class="ds-muted">
                      @if (filter() || sharedOnly()) {
                        No groups match.
                      } @else {
                        No groups found under the group base DN.
                      }
                    </td>
                  </tr>
                }
              </tbody>
            </table>
          </div>
        </div>
      }
    } @else if (!problem()) {
      <mat-progress-bar mode="indeterminate" aria-label="Loading" />
    }
  `,
  styles: `
    .head {
      display: flex;
      align-items: center;
      gap: var(--ds-space-4);
      margin: var(--ds-space-3) 0 var(--ds-space-5);
      flex-wrap: wrap;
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
    .note,
    .error {
      margin-bottom: var(--ds-space-5);
    }
    .error {
      border-left: 4px solid var(--mat-sys-error);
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
      align-items: center;
      gap: var(--ds-space-5);
      flex-wrap: wrap;
      margin-bottom: var(--ds-space-4);
    }
    .list-head > div {
      flex: 1;
      min-width: 240px;
    }
    .filter {
      width: 260px;
      max-width: 100%;
    }
    .scroll {
      overflow-x: auto;
    }
    .name {
      font-weight: 500;
    }
    .small {
      font: var(--mat-sys-body-small);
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
export class DirectoryPage {
  protected readonly session = inject(Session);
  private readonly api = inject(Api);
  private readonly snack = inject(MatSnackBar);

  protected readonly data = signal<Directory | null>(null);
  protected readonly problem = signal<Problem | null>(null);
  protected readonly filter = signal('');
  protected readonly sharedOnly = signal(false);
  private readonly requested = signal(false);

  protected readonly canSync = computed(() => this.session.can('operator'));
  protected readonly running = computed(() => this.requested() || !!this.data()?.status.running);
  protected readonly groups = computed(() => {
    const q = this.filter().trim().toLowerCase();
    return (this.data()?.groups ?? [])
      .filter((g) => !this.sharedOnly() || g.shared)
      .filter((g) => !q || g.name.toLowerCase().includes(q) || g.dn.toLowerCase().includes(q))
      .sort((a, b) => a.name.localeCompare(b.name));
  });
  protected readonly health = computed((): { status: 'ok' | 'warn' | 'fail'; label: string } => {
    const d = this.data();
    if (!d?.configured) return { status: 'fail', label: 'Not configured' };
    if (d.status.last_error) return { status: 'warn', label: 'Sync failing' };
    if (isNever(d.status.last_sync)) return { status: 'warn', label: 'Not synced yet' };
    return { status: 'ok', label: 'In sync' };
  });
  protected readonly removedText = computed(() => {
    const n = this.data()?.status.removed_last_sync ?? 0;
    return n ? `${formatCount(n)} removed by the last sync` : 'provisioned from LDAP';
  });
  protected readonly durationText = computed(() => {
    const ns = this.data()?.status.duration_ns ?? 0;
    return ns ? `took ${(ns / 1e9).toFixed(ns < 1e9 ? 2 : 1)} s` : '';
  });

  protected readonly count = (n: number) => formatCount(n);
  protected readonly ago = (iso: string) => formatAgo(iso);
  protected readonly interval = humanDuration;
  protected readonly when = (iso: string) => (isNever(iso) ? 'never' : formatAgo(iso));

  constructor() {
    this.load();
    // Poll faster while a sync runs.
    let timer: ReturnType<typeof setTimeout>;
    const tick = () => {
      timer = setTimeout(
        () => {
          if (document.visibilityState === 'visible') this.load();
          tick();
        },
        this.running() ? 1000 : 15000,
      );
    };
    tick();
    inject(DestroyRef).onDestroy(() => clearTimeout(timer));
  }

  private load(): void {
    this.api.directory().subscribe({
      next: (d) => {
        this.data.set(d);
        this.problem.set(null);
        if (!d.status.running) this.requested.set(false);
      },
      error: (e) => this.problem.set(problemOf(e)),
    });
  }

  protected sync(full: boolean): void {
    this.requested.set(true);
    this.api.syncDirectory(full).subscribe({
      next: () => {
        this.snack.open(full ? 'Full sync started' : 'Sync started', undefined, { duration: 3000 });
        setTimeout(() => this.load(), 500);
      },
      error: (e) => {
        this.requested.set(false);
        const p = problemOf(e);
        this.snack.open(`${p.title}${p.detail ? ': ' + p.detail : ''}`, 'Dismiss');
      },
    });
  }
}
