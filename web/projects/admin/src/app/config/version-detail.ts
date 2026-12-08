import {
  ChangeDetectionStrategy,
  Component,
  computed,
  effect,
  inject,
  input,
  signal,
} from '@angular/core';
import { DatePipe, JsonPipe } from '@angular/common';
import { Router, RouterLink } from '@angular/router';
import { MatButtonModule } from '@angular/material/button';
import { MatSnackBar } from '@angular/material/snack-bar';
import { MatProgressBarModule } from '@angular/material/progress-bar';
import { forkJoin } from 'rxjs';
import { Api, Problem, SchemaNode, VersionDetail, problemOf } from '../api';
import { Session } from '../session';
import { ChangesTable } from './changes-table';

/** One configuration version: what it changed, and rolling back to it. */
@Component({
  selector: 'adm-version-detail',
  imports: [RouterLink, DatePipe, JsonPipe, MatButtonModule, MatProgressBarModule, ChangesTable],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <a routerLink="/config/versions" class="back"
      ><span class="material-symbols-outlined" aria-hidden="true">arrow_back</span>History</a
    >
    @if (problem(); as p) {
      <div class="ds-card" role="alert">
        <strong>{{ p.title }}</strong> {{ p.detail }}
      </div>
    }
    @if (v(); as v) {
      <div class="head">
        <div>
          <h1>
            Version {{ v.id }}
            @if (v.active) {
              <span class="chip">Active</span>
            }
          </h1>
          <p class="ds-muted">
            Saved by {{ v.author_name }} on {{ v.created_at | date: 'medium' }}
            @if (v.comment) {
              — “{{ v.comment }}”
            }
          </p>
        </div>
        @if (session.isAdmin() && !v.active) {
          <button mat-flat-button (click)="activate()" [disabled]="busy()">
            <span class="material-symbols-outlined">restore</span> Roll back to this version
          </button>
        }
      </div>
      <div class="ds-card">
        <h2>Changes</h2>
        <p class="ds-card-subtitle">
          @if (v.based_on) {
            Compared with version {{ v.based_on }}, which it was based on.
          } @else {
            The first version.
          }
        </p>
        <adm-changes-table
          [changes]="v.changes"
          [schema]="schema()"
          [emptyText]="
            v.based_on ? 'Identical to version ' + v.based_on + '.' : 'Nothing to compare with.'
          "
        />
      </div>
      <details class="ds-card raw">
        <summary>Full configuration (secrets hidden)</summary>
        <pre>{{ v.config | json }}</pre>
      </details>
    } @else if (!problem()) {
      <mat-progress-bar mode="indeterminate" />
    }
  `,
  styles: `
    .back {
      display: inline-flex;
      align-items: center;
      gap: var(--ds-space-2);
      color: var(--mat-sys-primary);
      text-decoration: none;
      margin: var(--ds-space-3) 0 var(--ds-space-4);
      font: var(--mat-sys-label-large);
    }
    .head {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: var(--ds-space-5);
      margin-bottom: var(--ds-space-5);
    }
    h1 {
      font: var(--ds-h1);
      margin: 0 0 var(--ds-space-2);
      display: flex;
      align-items: center;
      gap: var(--ds-space-4);
    }
    .head p {
      margin: 0;
    }
    .chip {
      font: var(--mat-sys-label-medium);
      padding: 2px 10px;
      border-radius: 8px;
      background: var(--mat-sys-primary-container);
      color: var(--mat-sys-on-primary-container);
    }
    .raw {
      margin-top: var(--ds-space-5);
    }
    .raw summary {
      cursor: pointer;
      font: var(--mat-sys-title-small);
    }
    pre {
      font-family: var(--ds-font-mono);
      font-size: 12px;
      overflow: auto;
      max-height: 480px;
    }
  `,
})
export class VersionDetailPage {
  readonly id = input.required<string>();
  protected readonly session = inject(Session);
  private readonly api = inject(Api);
  private readonly router = inject(Router);
  private readonly snack = inject(MatSnackBar);
  protected readonly v = signal<VersionDetail | null>(null);
  protected readonly schema = signal<SchemaNode | null>(null);
  protected readonly problem = signal<Problem | null>(null);
  protected readonly busy = signal(false);
  private readonly numericId = computed(() => Number(this.id()));

  constructor() {
    effect(() => {
      const id = this.numericId();
      this.v.set(null);
      forkJoin([this.api.version(id), this.api.schema()]).subscribe({
        next: ([v, s]) => {
          this.v.set(v);
          this.schema.set(s);
        },
        error: (e) => this.problem.set(problemOf(e)),
      });
    });
  }

  protected activate(): void {
    const v = this.v()!;
    if (
      !confirm(
        `Roll back to version ${v.id}? Its settings are saved as a new version and applied now.`,
      )
    )
      return;
    this.busy.set(true);
    this.api.config().subscribe({
      next: (cur) =>
        this.api.activate(v.id, cur.version).subscribe({
          next: (r) => {
            this.snack.open(`Rolled back: version ${r.version} is now active.`, undefined, {
              duration: 5000,
            });
            void this.router.navigate(['/config/versions', r.version]);
            this.busy.set(false);
          },
          error: (e) => {
            const p = problemOf(e);
            this.snack.open(p.title, 'Dismiss');
            this.busy.set(false);
          },
        }),
      error: (e) => {
        this.snack.open(problemOf(e).title, 'Dismiss');
        this.busy.set(false);
      },
    });
  }
}
