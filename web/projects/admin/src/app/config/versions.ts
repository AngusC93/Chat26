import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { DatePipe } from '@angular/common';
import { RouterLink } from '@angular/router';
import { MatButtonModule } from '@angular/material/button';
import { MatProgressBarModule } from '@angular/material/progress-bar';
import { MatTooltipModule } from '@angular/material/tooltip';
import { formatAgo } from '@xmppd/design-system';
import { Api, Problem, VersionInfo, problemOf } from '../api';

/** Every saved configuration version, newest first. */
@Component({
  selector: 'adm-versions',
  imports: [RouterLink, DatePipe, MatButtonModule, MatProgressBarModule, MatTooltipModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="head">
      <h1>History</h1>
      <p class="ds-muted">
        Every saved configuration. Open one to see what changed or to roll back to it.
      </p>
    </div>
    @if (problem(); as p) {
      <div class="ds-card" role="alert">
        <strong>{{ p.title }}</strong> {{ p.detail }}
      </div>
    }
    <div class="ds-card list">
      @if (loading() && !versions().length) {
        <mat-progress-bar mode="indeterminate" />
      }
      <ol class="timeline">
        @for (v of versions(); track v.id) {
          <li>
            <a [routerLink]="['/config/versions', v.id]" class="row">
              <span class="node" [class.active]="v.active" aria-hidden="true"></span>
              <span class="main">
                <span class="title">
                  <strong>Version {{ v.id }}</strong>
                  @if (v.active) {
                    <span class="chip">Active</span>
                  }
                  @if (v.comment) {
                    <span class="comment">{{ v.comment }}</span>
                  }
                </span>
                <span class="meta"
                  >{{ v.author_name }} ·
                  <time
                    [attr.datetime]="v.created_at"
                    [matTooltip]="(v.created_at | date: 'medium') ?? ''"
                    >{{ ago(v.created_at) }}</time
                  >
                  @if (v.based_on && v.based_on !== v.id - 1) {
                    · restored version {{ v.based_on }}
                  }
                </span>
              </span>
              <span class="material-symbols-outlined chev" aria-hidden="true">chevron_right</span>
            </a>
          </li>
        }
      </ol>
      @if (more()) {
        <button mat-button (click)="load()" [disabled]="loading()">Show older versions</button>
      }
    </div>
  `,
  styles: `
    .head {
      margin: var(--ds-space-3) 0 var(--ds-space-5);
    }
    h1 {
      font: var(--ds-h1);
      margin: 0 0 var(--ds-space-2);
    }
    .head p {
      margin: 0;
    }
    .list {
      padding: var(--ds-space-2);
    }
    .timeline {
      list-style: none;
      margin: 0;
      padding: 0;
    }
    .row {
      display: flex;
      align-items: center;
      gap: var(--ds-space-5);
      padding: var(--ds-space-3) var(--ds-space-4);
      border-radius: 12px;
      text-decoration: none;
      color: inherit;
      position: relative;
    }
    .row:hover {
      background: color-mix(in srgb, var(--mat-sys-on-surface) 5%, transparent);
    }
    li:not(:last-child) .row::after {
      content: '';
      position: absolute;
      left: 21px;
      top: 36px;
      bottom: -12px;
      width: 2px;
      background: var(--ds-grid);
    }
    .node {
      width: 12px;
      height: 12px;
      border-radius: 50%;
      border: 2px solid var(--ds-axis);
      background: var(--ds-surface);
      flex: none;
      z-index: 1;
    }
    .node.active {
      border-color: var(--mat-sys-primary);
      background: var(--mat-sys-primary);
    }
    .main {
      flex: 1;
      display: grid;
      gap: 2px;
      min-width: 0;
    }
    .title {
      display: flex;
      align-items: center;
      gap: var(--ds-space-3);
      flex-wrap: wrap;
    }
    .comment {
      color: var(--ds-text);
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .meta {
      color: var(--ds-text-2);
      font: var(--mat-sys-body-small);
    }
    .chip {
      font: var(--mat-sys-label-small);
      padding: 2px var(--ds-space-2);
      border-radius: 8px;
      background: var(--mat-sys-primary-container);
      color: var(--mat-sys-on-primary-container);
    }
    .chev {
      color: var(--ds-text-2);
    }
  `,
})
export class Versions {
  private readonly api = inject(Api);
  protected readonly versions = signal<VersionInfo[]>([]);
  protected readonly loading = signal(false);
  protected readonly more = signal(false);
  protected readonly problem = signal<Problem | null>(null);
  protected readonly ago = (t: string) => formatAgo(t);

  constructor() {
    this.load();
  }

  protected load(): void {
    this.loading.set(true);
    const before = this.versions().at(-1)?.id;
    this.api.versions(before).subscribe({
      next: (vs) => {
        this.versions.update((cur) => [...cur, ...vs]);
        this.more.set(vs.length === 50);
        this.loading.set(false);
      },
      error: (e) => {
        this.problem.set(problemOf(e));
        this.loading.set(false);
      },
    });
  }
}
