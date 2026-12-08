import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { MAT_DIALOG_DATA, MatDialogModule, MatDialogRef } from '@angular/material/dialog';
import { MatButtonModule } from '@angular/material/button';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';
import { MatProgressBarModule } from '@angular/material/progress-bar';
import {
  Api,
  ConfigResponse,
  FieldError,
  Preview,
  Problem,
  RuntimeConfig,
  SchemaNode,
  problemOf,
} from '../api';
import { ChangesTable } from './changes-table';

export interface ReviewData {
  draft: RuntimeConfig;
  version: number;
  schema: SchemaNode;
}

export type ReviewResult =
  { saved: ConfigResponse } | { errors: FieldError[] } | { conflict: true };

/** Shows what saving would change (validated by the server), then saves with a comment. */
@Component({
  selector: 'adm-review-dialog',
  imports: [
    MatDialogModule,
    MatButtonModule,
    MatFormFieldModule,
    MatInputModule,
    MatProgressBarModule,
    FormsModule,
    ChangesTable,
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2 mat-dialog-title>Review changes</h2>
    <mat-dialog-content>
      @if (busy()) {
        <mat-progress-bar mode="indeterminate" />
      }
      @if (problem(); as p) {
        <div class="problem" role="alert">
          <strong>{{ p.title }}</strong>
          @if (p.detail) {
            <div>{{ p.detail }}</div>
          }
        </div>
      }
      @if (preview(); as pv) {
        @if (pv.errors.length) {
          <div class="problem" role="alert">
            <strong>Fix these before saving</strong>
            <ul>
              @for (e of pv.errors; track $index) {
                <li>
                  @if (e.path) {
                    <span class="path">{{ e.path }}</span>:
                  }
                  {{ e.message }}
                </li>
              }
            </ul>
          </div>
        }
        <adm-changes-table [changes]="pv.changes" [schema]="data.schema" />
        @if (restartCount() > 0) {
          <p class="note">
            <span class="material-symbols-outlined" aria-hidden="true">restart_alt</span>
            {{ restartCount() }} of these take effect only after the server restarts. Everything
            else applies as soon as you save.
          </p>
        } @else if (pv.changes.length) {
          <p class="note">
            <span class="material-symbols-outlined" aria-hidden="true">bolt</span> These apply to
            the running server as soon as you save. Nobody is disconnected.
          </p>
        }
        <mat-form-field class="comment">
          <mat-label>Comment for the history (optional)</mat-label>
          <input matInput [(ngModel)]="comment" maxlength="500" (keydown.enter)="save()" />
        </mat-form-field>
      }
    </mat-dialog-content>
    <mat-dialog-actions align="end">
      <button mat-button mat-dialog-close>Keep editing</button>
      <button
        mat-flat-button
        (click)="save()"
        [disabled]="
          busy() || !preview() || preview()!.errors.length > 0 || preview()!.changes.length === 0
        "
      >
        Save and apply
      </button>
    </mat-dialog-actions>
  `,
  styles: `
    mat-dialog-content {
      min-width: min(720px, 80vw);
    }
    .problem {
      background: color-mix(in srgb, var(--ds-critical) 10%, transparent);
      border-radius: 8px;
      padding: 10px 14px;
      margin-bottom: var(--ds-space-4);
    }
    .problem ul {
      margin: var(--ds-space-2) 0 0;
      padding-left: 20px;
    }
    .path {
      font-family: var(--ds-font-mono);
      font-size: 0.9em;
    }
    .note {
      display: flex;
      gap: var(--ds-space-3);
      align-items: center;
      color: var(--ds-text-2);
      margin: var(--ds-space-4) 0;
    }
    .comment {
      width: 100%;
      margin-top: var(--ds-space-3);
    }
  `,
})
export class ReviewDialog {
  protected readonly data = inject<ReviewData>(MAT_DIALOG_DATA);
  private readonly ref = inject(MatDialogRef<ReviewDialog, ReviewResult>);
  private readonly api = inject(Api);
  protected readonly preview = signal<Preview | null>(null);
  protected readonly problem = signal<Problem | null>(null);
  protected readonly busy = signal(true);
  protected readonly restartCount = signal(0);
  protected comment = '';

  constructor() {
    this.api.preview(this.data.draft).subscribe({
      next: (pv) => {
        this.preview.set(pv);
        this.restartCount.set(pv.changes.filter((c) => c.restart).length);
        this.busy.set(false);
      },
      error: (e) => {
        this.problem.set(problemOf(e));
        this.busy.set(false);
      },
    });
  }

  protected save(): void {
    const pv = this.preview();
    if (this.busy() || !pv || pv.errors.length || !pv.changes.length) return;
    this.busy.set(true);
    this.api.saveConfig(this.data.draft, this.data.version, this.comment.trim()).subscribe({
      next: (saved) => this.ref.close({ saved }),
      error: (e) => {
        const p = problemOf(e);
        if (p.status === 412) return this.ref.close({ conflict: true });
        if (p.status === 422 && p.errors) return this.ref.close({ errors: p.errors });
        this.problem.set(p);
        this.busy.set(false);
      },
    });
  }
}
