import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { DatePipe, JsonPipe } from '@angular/common';
import { MatButtonModule } from '@angular/material/button';
import { MatButtonToggleModule } from '@angular/material/button-toggle';
import { MatProgressBarModule } from '@angular/material/progress-bar';
import { Api, AuditEntry, Problem, SchemaNode, problemOf } from '../api';
import { ChangesTable } from '../config/changes-table';

const ACTIONS: Record<string, { label: string; icon: string }> = {
  'config.update': { label: 'Changed settings', icon: 'tune' },
  'config.rollback': { label: 'Rolled back settings', icon: 'restore' },
  'secrets.rotate': { label: 'Re-sealed secrets under a new key', icon: 'key' },
  'admin.login': { label: 'Signed in', icon: 'login' },
  'admin.logout': { label: 'Signed out', icon: 'logout' },
  'admin.login_denied': { label: 'Sign-in refused (no role)', icon: 'block' },
  'certificates.reload': { label: 'Reloaded certificates', icon: 'encrypted' },
  'federation.disconnect': { label: 'Disconnected a server', icon: 'link_off' },
};

/** Who did what, newest first. */
@Component({
  selector: 'adm-audit',
  imports: [
    DatePipe,
    JsonPipe,
    MatButtonModule,
    MatButtonToggleModule,
    MatProgressBarModule,
    ChangesTable,
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="head">
      <h1>Audit log</h1>
      <mat-button-toggle-group
        [value]="filter()"
        (change)="setFilter($event.value)"
        aria-label="Show"
        hideSingleSelectionIndicator
      >
        <mat-button-toggle value="">Everything</mat-button-toggle>
        <mat-button-toggle value="config.">Settings</mat-button-toggle>
        <mat-button-toggle value="admin.">Sign-ins</mat-button-toggle>
        <mat-button-toggle value="certificates.">Certificates</mat-button-toggle>
        <mat-button-toggle value="federation.">Federation</mat-button-toggle>
      </mat-button-toggle-group>
    </div>
    @if (problem(); as p) {
      <div class="ds-card" role="alert">
        <strong>{{ p.title }}</strong> {{ p.detail }}
      </div>
    }
    <div class="ds-card list">
      @if (loading()) {
        <mat-progress-bar mode="indeterminate" class="bar" />
      }
      @for (e of entries(); track e.id) {
        <details class="entry" [class.expandable]="!!(e.changes?.length || e.details)">
          <summary>
            <span class="icon material-symbols-outlined" aria-hidden="true">{{
              meta(e.action).icon
            }}</span>
            <span class="what"
              ><strong>{{ e.actor_name }}</strong> {{ meta(e.action).label.toLowerCase() }}
              @if (e.changes?.length) {
                <span class="ds-muted">
                  · {{ e.changes!.length }}
                  {{ e.changes!.length === 1 ? 'setting' : 'settings' }}</span
                >
              }
            </span>
            <span class="ip ds-mono ds-muted">{{ e.ip }}</span>
            <time class="ds-muted" [attr.datetime]="e.at">{{ e.at | date: 'medium' }}</time>
          </summary>
          <div class="body">
            <p class="ds-muted small">
              Action <code>{{ e.action }}</code>
              @if (e.target) {
                on <code>{{ e.target }}</code>
              }
              · subject <code>{{ e.actor }}</code>
              @if (e.host) {
                · recorded by <code>{{ e.host }}</code>
              }
            </p>
            @if (e.changes) {
              <adm-changes-table [changes]="e.changes" [schema]="schema()" />
            }
            @if (e.details) {
              <pre>{{ e.details | json }}</pre>
            }
          </div>
        </details>
      } @empty {
        @if (!loading()) {
          <p class="ds-muted empty">Nothing recorded yet.</p>
        }
      }
      @if (more()) {
        <button mat-button (click)="load()" [disabled]="loading()">Show older entries</button>
      }
    </div>
  `,
  styles: `
    .head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: var(--ds-space-5);
      flex-wrap: wrap;
      margin: var(--ds-space-3) 0 var(--ds-space-5);
    }
    h1 {
      font: var(--ds-h1);
      margin: 0;
    }
    .list {
      padding: var(--ds-space-2);
      position: relative;
    }
    .bar {
      position: absolute;
      top: 0;
      left: 16px;
      right: 16px;
    }
    .entry {
      border-radius: 12px;
    }
    .entry summary {
      display: grid;
      grid-template-columns: 24px 1fr auto auto;
      gap: var(--ds-space-5);
      align-items: center;
      padding: var(--ds-space-3) var(--ds-space-4);
      cursor: pointer;
      list-style: none;
      border-radius: 12px;
    }
    .entry summary::-webkit-details-marker {
      display: none;
    }
    .entry summary:hover {
      background: color-mix(in srgb, var(--mat-sys-on-surface) 5%, transparent);
    }
    .entry:not(.expandable) summary {
      cursor: default;
    }
    .icon {
      color: var(--mat-sys-primary);
    }
    .body {
      padding: 0 var(--ds-space-4) var(--ds-space-4) 56px;
    }
    .small {
      font: var(--mat-sys-body-small);
    }
    code {
      font-family: var(--ds-font-mono);
      font-size: 12px;
    }
    pre {
      font-family: var(--ds-font-mono);
      font-size: 12px;
      margin: 0;
    }
    .empty {
      padding: var(--ds-space-4);
    }
    @media (max-width: 720px) {
      .entry summary {
        grid-template-columns: 24px 1fr;
      }
      .ip,
      time {
        grid-column: 2;
      }
    }
  `,
})
export class Audit {
  private readonly api = inject(Api);
  protected readonly entries = signal<AuditEntry[]>([]);
  protected readonly filter = signal('');
  protected readonly loading = signal(false);
  protected readonly more = signal(false);
  protected readonly problem = signal<Problem | null>(null);
  protected readonly schema = signal<SchemaNode | null>(null);

  constructor() {
    this.api.schema().subscribe((s) => this.schema.set(s));
    this.load();
  }

  protected meta(action: string): { label: string; icon: string } {
    return ACTIONS[action] ?? { label: action, icon: 'info' };
  }

  protected setFilter(f: string): void {
    this.filter.set(f);
    this.entries.set([]);
    this.load();
  }

  protected load(): void {
    this.loading.set(true);
    const f = this.filter();
    this.api.audit({ action: f || undefined, before: this.entries().at(-1)?.id }).subscribe({
      next: (es) => {
        if (f !== this.filter()) return; // a newer filter is loading
        this.entries.update((cur) => [...cur, ...es]);
        this.more.set(es.length === 50);
        this.loading.set(false);
      },
      error: (e) => {
        this.problem.set(problemOf(e));
        this.loading.set(false);
      },
    });
  }
}
