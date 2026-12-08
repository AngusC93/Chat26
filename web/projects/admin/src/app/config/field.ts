import { ChangeDetectionStrategy, Component, computed, input, output, signal } from '@angular/core';
import { NgTemplateOutlet } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';
import { MatSelectModule } from '@angular/material/select';
import { MatSlideToggleModule } from '@angular/material/slide-toggle';
import { MatChipInputEvent, MatChipsModule } from '@angular/material/chips';
import { MatButtonModule } from '@angular/material/button';
import { MatTooltipModule } from '@angular/material/tooltip';
import { formatBytes } from '@xmppd/design-system';
import { FieldError, Json, SchemaNode } from '../api';
import { DURATION, kindOf, ordered } from './schema';

let uid = 0;

/** Edits one configuration value according to its schema; recursive for objects and lists. */
@Component({
  selector: 'adm-field',
  imports: [
    NgTemplateOutlet,
    FormsModule,
    MatFormFieldModule,
    MatInputModule,
    MatSelectModule,
    MatSlideToggleModule,
    MatChipsModule,
    MatButtonModule,
    MatTooltipModule,
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: {
    '[class]': '"field kind-" + kind()',
    '[class.changed]': 'changed()',
    '[class.has-error]': 'ownErrors().length > 0',
  },
  template: `
    @let s = schema();
    @let v = value();
    @switch (kind()) {
      @case ('object') {
        <fieldset>
          <legend>
            {{ s.title }}
            @if (restart()) {
              <ng-container *ngTemplateOutlet="restartBadge" />
            }
          </legend>
          @if (s.description) {
            <p class="help">{{ s.description }}</p>
          }
          @for (k of keys(); track k) {
            <adm-field
              [schema]="s.properties![k]"
              [value]="obj()[k] ?? null"
              [original]="origObj()[k] ?? null"
              [path]="path() + '.' + k"
              [readonly]="readonly()"
              [errors]="errors()"
              [changedPaths]="changedPaths()"
              [restartInherited]="restart()"
              (valueChange)="setKey(k, $event)"
            />
          }
        </fieldset>
      }
      @case ('boolean') {
        <div class="toggle-row">
          <div class="text">
            <label [for]="id" class="label"
              >{{ s.title }}
              @if (restart()) {
                <ng-container *ngTemplateOutlet="restartBadge" />
              }
            </label>
            @if (s.description) {
              <p class="help">{{ s.description }}</p>
            }
          </div>
          <mat-slide-toggle
            [id]="id"
            [checked]="v === true"
            [disabled]="readonly()"
            (change)="valueChange.emit($event.checked)"
            [attr.aria-describedby]="null"
            hideIcon="false"
          />
        </div>
      }
      @case ('secret') {
        <div class="secret">
          <div class="label">
            {{ s.title }}
            @if (restart()) {
              <ng-container *ngTemplateOutlet="restartBadge" />
            }
          </div>
          @if (secretMode() === 'replace') {
            <mat-form-field class="grow">
              <mat-label>New value</mat-label>
              <input
                matInput
                type="password"
                autocomplete="new-password"
                [ngModel]="plain()"
                (ngModelChange)="setPlain($event)"
                [disabled]="readonly()"
              />
              <mat-hint>Stored encrypted. It cannot be read back, only replaced.</mat-hint>
            </mat-form-field>
            <button mat-button type="button" (click)="keepSecret()">Cancel</button>
          } @else {
            <span class="secret-state">
              <span class="material-symbols-outlined" aria-hidden="true">{{
                secretMode() === 'clear' ? 'remove_circle' : stored() ? 'lock' : 'lock_open'
              }}</span>
              {{ secretMode() === 'clear' ? 'Will be removed' : stored() ? 'Stored' : 'Not set' }}
            </span>
            @if (!readonly()) {
              <button mat-stroked-button type="button" (click)="secretMode.set('replace')">
                {{ stored() ? 'Replace' : 'Set' }}
              </button>
              @if (stored() && secretMode() !== 'clear') {
                <button mat-button type="button" (click)="clearSecret()">Remove</button>
              }
              @if (secretMode() === 'clear') {
                <button mat-button type="button" (click)="keepSecret()">Undo</button>
              }
            }
          }
        </div>
      }
      @case ('enum') {
        <mat-form-field>
          <mat-label>{{ s.title }}</mat-label>
          <mat-select [value]="v" (valueChange)="valueChange.emit($event)" [disabled]="readonly()">
            @for (o of s.enum!; track o) {
              <mat-option [value]="o">{{ o }}</mat-option>
            }
          </mat-select>
          @if (s.description) {
            <mat-hint>{{ s.description }}</mat-hint>
          }
          @if (restart()) {
            <span matSuffix><ng-container *ngTemplateOutlet="restartBadge" /></span>
          }
        </mat-form-field>
      }
      @case ('number') {
        <mat-form-field>
          <mat-label>{{ s.title }}</mat-label>
          <input
            matInput
            type="number"
            [min]="s.minimum ?? null"
            [ngModel]="v"
            (ngModelChange)="setNumber($event)"
            [disabled]="readonly()"
            [step]="isInteger() ? 1 : 'any'"
            inputmode="decimal"
          />
          @if (s['x-unit']) {
            <span matTextSuffix>&nbsp;{{ s['x-unit'] }}</span>
          }
          <mat-hint>{{ numberHint() }}</mat-hint>
          @if (restart()) {
            <span matSuffix><ng-container *ngTemplateOutlet="restartBadge" /></span>
          }
        </mat-form-field>
      }
      @case ('duration') {
        <mat-form-field>
          <mat-label>{{ s.title }}</mat-label>
          <input
            matInput
            [ngModel]="v"
            (ngModelChange)="valueChange.emit($event)"
            [disabled]="readonly()"
            spellcheck="false"
            autocomplete="off"
          />
          <mat-hint>{{ s.description ? s.description + ' ' : '' }}Like 90s, 5m or 1h30m.</mat-hint>
          @if (badDuration()) {
            <mat-error>Use a duration like 90s, 5m or 1h30m</mat-error>
          }
          @if (restart()) {
            <span matSuffix><ng-container *ngTemplateOutlet="restartBadge" /></span>
          }
        </mat-form-field>
      }
      @case ('multiline') {
        <mat-form-field>
          <mat-label>{{ s.title }}</mat-label>
          <textarea
            matInput
            rows="3"
            [ngModel]="v"
            (ngModelChange)="valueChange.emit($event)"
            [disabled]="readonly()"
          ></textarea>
          @if (s.description) {
            <mat-hint>{{ s.description }}</mat-hint>
          }
        </mat-form-field>
      }
      @case ('strings') {
        <mat-form-field>
          <mat-label>{{ s.title }}</mat-label>
          <mat-chip-grid #grid [disabled]="readonly()" [attr.aria-label]="s.title">
            @for (item of list(); track $index) {
              <mat-chip-row
                (removed)="removeAt($index)"
                [editable]="!readonly()"
                (edited)="editAt($index, $event.value)"
              >
                {{ item }}
                <button matChipRemove [attr.aria-label]="'Remove ' + item">
                  <span class="material-symbols-outlined">cancel</span>
                </button>
              </mat-chip-row>
            }
            <input
              [placeholder]="readonly() ? '' : 'Add, then press Enter'"
              [matChipInputFor]="grid"
              (matChipInputTokenEnd)="addChip($event)"
              [matChipInputAddOnBlur]="true"
              spellcheck="false"
            />
          </mat-chip-grid>
          @if (s.description) {
            <mat-hint>{{ s.description }}</mat-hint>
          }
          @if (restart()) {
            <span matSuffix><ng-container *ngTemplateOutlet="restartBadge" /></span>
          }
        </mat-form-field>
      }
      @case ('objects') {
        <fieldset>
          <legend>
            {{ s.title }}
            @if (restart()) {
              <ng-container *ngTemplateOutlet="restartBadge" />
            }
          </legend>
          @if (s.description) {
            <p class="help">{{ s.description }}</p>
          }
          @for (item of objList(); track $index) {
            <div class="item">
              <div class="item-fields">
                @for (k of itemKeys(); track k) {
                  <adm-field
                    [schema]="s.items!.properties![k]"
                    [value]="item[k] ?? null"
                    [original]="null"
                    [path]="path() + '.' + $index + '.' + k"
                    [readonly]="readonly()"
                    [errors]="errors()"
                    [changedPaths]="changedPaths()"
                    (valueChange)="setItem($index, k, $event)"
                  />
                }
              </div>
              @if (!readonly()) {
                <button
                  mat-icon-button
                  type="button"
                  (click)="removeAt($index)"
                  [attr.aria-label]="'Remove item ' + ($index + 1)"
                  matTooltip="Remove"
                >
                  <span class="material-symbols-outlined">delete</span>
                </button>
              }
            </div>
          }
          @if (!readonly()) {
            <button mat-button type="button" (click)="addItem()">
              <span class="material-symbols-outlined">add</span> Add
            </button>
          }
        </fieldset>
      }
      @case ('map') {
        <fieldset>
          <legend>{{ s.title }}</legend>
          @if (s.description) {
            <p class="help">{{ s.description }}</p>
          }
          @for (e of entries(); track e[0]) {
            <div class="pair">
              <mat-form-field class="key"
                ><mat-label>Key</mat-label
                ><input
                  matInput
                  [ngModel]="e[0]"
                  (change)="renameKey(e[0], $any($event.target).value)"
                  [disabled]="readonly()"
              /></mat-form-field>
              <mat-form-field class="grow"
                ><mat-label>Value</mat-label
                ><input
                  matInput
                  [ngModel]="e[1]"
                  (ngModelChange)="setKey(e[0], $event)"
                  [disabled]="readonly()"
              /></mat-form-field>
              @if (!readonly()) {
                <button
                  mat-icon-button
                  type="button"
                  (click)="deleteKey(e[0])"
                  [attr.aria-label]="'Remove ' + e[0]"
                >
                  <span class="material-symbols-outlined">delete</span>
                </button>
              }
            </div>
          }
          @if (!readonly()) {
            <button mat-button type="button" (click)="addKey()">
              <span class="material-symbols-outlined">add</span> Add mapping
            </button>
          }
        </fieldset>
      }
      @default {
        <mat-form-field>
          <mat-label>{{ s.title }}</mat-label>
          <input
            matInput
            [ngModel]="v"
            (ngModelChange)="valueChange.emit($event)"
            [disabled]="readonly()"
            spellcheck="false"
            autocomplete="off"
          />
          @if (s.description) {
            <mat-hint>{{ s.description }}</mat-hint>
          }
          @if (restart()) {
            <span matSuffix><ng-container *ngTemplateOutlet="restartBadge" /></span>
          }
        </mat-form-field>
      }
    }
    @for (e of ownErrors(); track $index) {
      <p class="error" role="alert">
        <span class="material-symbols-outlined">error</span>{{ e.message }}
      </p>
    }

    <ng-template #restartBadge>
      <span class="restart" matTooltip="Takes effect after the server restarts">
        <span class="material-symbols-outlined" aria-hidden="true">restart_alt</span
        ><span class="ds-sr-only">Needs a restart</span>
      </span>
    </ng-template>
  `,
  styles: `
    :host {
      display: block;
      position: relative;
    }
    :host(.changed)::before {
      content: '';
      position: absolute;
      left: -14px;
      top: 6px;
      bottom: 6px;
      width: 3px;
      border-radius: 2px;
      background: var(--mat-sys-primary);
    }
    :host(.kind-object)::before,
    :host(.kind-objects)::before,
    :host(.kind-map)::before {
      display: none;
    }
    mat-form-field {
      width: 100%;
      margin-bottom: var(--ds-space-3);
    }
    fieldset {
      border: 1px solid var(--ds-border);
      border-radius: var(--ds-radius);
      padding: var(--ds-space-4) var(--ds-space-5) var(--ds-space-3);
      margin: var(--ds-space-2) 0 var(--ds-stack-loose);
      display: grid;
      gap: var(--ds-space-2);
    }
    legend {
      font: var(--mat-sys-title-small);
      padding: 0 6px;
      display: inline-flex;
      align-items: center;
      gap: var(--ds-space-2);
    }
    .help {
      margin: 0 0 var(--ds-space-3);
      color: var(--ds-text-2);
      font: var(--mat-sys-body-small);
    }
    .label {
      font: var(--mat-sys-body-large);
      display: inline-flex;
      align-items: center;
      gap: var(--ds-space-2);
    }
    .toggle-row {
      display: flex;
      align-items: center;
      gap: var(--ds-space-6);
      padding: var(--ds-space-2) 0 var(--ds-space-5);
    }
    .toggle-row .text {
      flex: 1;
    }
    .toggle-row .help {
      margin: 2px 0 0;
    }
    .secret {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: var(--ds-space-3) var(--ds-space-4);
      padding: var(--ds-space-1) 0 var(--ds-space-4);
    }
    .secret .label {
      flex-basis: 100%;
    }
    .secret-state {
      display: inline-flex;
      align-items: center;
      gap: var(--ds-space-2);
      color: var(--ds-text-2);
      margin-right: var(--ds-space-3);
    }
    .secret .grow {
      flex: 1;
      min-width: 240px;
    }
    .item {
      display: flex;
      gap: var(--ds-space-3);
      align-items: flex-start;
      border-bottom: 1px dashed var(--ds-border);
      padding-top: var(--ds-space-2);
    }
    .item-fields {
      flex: 1;
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 0 var(--ds-space-4);
    }
    .pair {
      display: flex;
      gap: var(--ds-space-3);
      align-items: flex-start;
    }
    .pair .key {
      flex: 0 0 140px;
    }
    .pair .grow {
      flex: 1;
    }
    .restart {
      display: inline-flex;
      color: var(--mat-sys-tertiary);
      vertical-align: middle;
    }
    .restart .material-symbols-outlined {
      font-size: 18px;
    }
    .error {
      display: flex;
      align-items: center;
      gap: var(--ds-space-2);
      color: var(--ds-critical-text);
      font: var(--mat-sys-body-small);
      margin: -2px 0 var(--ds-space-3);
    }
    .error .material-symbols-outlined {
      font-size: 16px;
    }
  `,
})
export class Field {
  readonly schema = input.required<SchemaNode>();
  readonly value = input.required<Json>();
  /** The active (saved) value at this path. */
  readonly original = input<Json>(null);
  readonly path = input.required<string>();
  readonly readonly = input(false);
  readonly errors = input<FieldError[]>([]);
  readonly changedPaths = input<string[]>([]);
  readonly restartInherited = input(false);
  readonly valueChange = output<Json>();

  protected readonly id = `fld-${++uid}`;
  protected readonly kind = computed(() => kindOf(this.schema()));
  protected readonly restart = computed(
    () => this.schema()['x-reload'] === 'restart' && !this.restartInherited(),
  );
  protected readonly keys = computed(() => ordered(this.schema()));
  protected readonly itemKeys = computed(() => ordered(this.schema().items ?? {}));
  protected readonly obj = computed(() => (this.value() ?? {}) as { [k: string]: Json });
  protected readonly list = computed(() =>
    Array.isArray(this.value()) ? (this.value() as Json[]) : [],
  );
  protected readonly objList = computed(() => this.list() as { [k: string]: Json }[]);
  protected readonly entries = computed(() =>
    Object.entries(this.obj()).sort(([a], [b]) => a.localeCompare(b)),
  );
  protected readonly changed = computed(() => this.changedPaths().includes(this.path()));
  protected readonly ownErrors = computed(() =>
    this.errors().filter((e) => e.path === this.path()),
  );
  protected readonly isInteger = computed(() => this.schema().type === 'integer');
  protected readonly badDuration = computed(
    () => typeof this.value() === 'string' && !DURATION.test(this.value() as string),
  );

  // Secrets: 'keep' the stored value, 'replace' it, or 'clear' it.
  protected readonly secretMode = signal<'keep' | 'replace' | 'clear'>('keep');
  protected readonly plain = signal('');
  protected readonly origObj = computed(() => (this.original() ?? {}) as { [k: string]: Json });
  protected readonly stored = computed(
    () => (this.original() as { set?: boolean } | null)?.set === true,
  );

  protected readonly numberHint = computed(() => {
    const s = this.schema(),
      v = this.value();
    const parts = [s.description ?? ''];
    if (s['x-unit'] === 'bytes' && typeof v === 'number' && v >= 1024)
      parts.push(`= ${formatBytes(v)}`);
    return parts.filter(Boolean).join(' ');
  });

  protected setKey(k: string, v: Json): void {
    this.valueChange.emit({ ...this.obj(), [k]: v });
  }

  protected setNumber(v: number | string | null): void {
    this.valueChange.emit(v === '' || v === null ? 0 : Number(v));
  }

  protected removeAt(i: number): void {
    const l = this.list().slice();
    l.splice(i, 1);
    this.valueChange.emit(l);
  }

  protected editAt(i: number, v: string): void {
    const t = v.trim();
    if (!t) return this.removeAt(i);
    const l = this.list().slice();
    l[i] = t;
    this.valueChange.emit(l);
  }

  protected addChip(e: MatChipInputEvent): void {
    const vals = e.value
      .split(/[\s,]+/)
      .map((x) => x.trim())
      .filter(Boolean);
    if (vals.length)
      this.valueChange.emit([...this.list(), ...vals.filter((x) => !this.list().includes(x))]);
    e.chipInput.clear();
  }

  protected setItem(i: number, k: string, v: Json): void {
    const l = this.objList().slice();
    l[i] = { ...l[i], [k]: v };
    this.valueChange.emit(l);
  }

  protected addItem(): void {
    const blank: { [k: string]: Json } = {};
    for (const k of this.itemKeys()) blank[k] = '';
    this.valueChange.emit([...this.objList(), blank]);
  }

  protected renameKey(from: string, to: string): void {
    to = to.trim();
    if (!to || to === from || to in this.obj()) return;
    const o: { [k: string]: Json } = {};
    for (const [k, v] of Object.entries(this.obj())) o[k === from ? to : k] = v;
    this.valueChange.emit(o);
  }

  protected deleteKey(k: string): void {
    const o = { ...this.obj() };
    delete o[k];
    this.valueChange.emit(o);
  }

  protected addKey(): void {
    let k = 'FIELD',
      n = 1;
    while (k in this.obj()) k = `FIELD${++n}`;
    this.valueChange.emit({ ...this.obj(), [k]: '' });
  }

  protected setPlain(v: string): void {
    this.plain.set(v);
    this.valueChange.emit(v ? { plain: v } : this.stored() ? { set: true } : {});
  }

  protected clearSecret(): void {
    this.secretMode.set('clear');
    this.valueChange.emit({ clear: true });
  }

  protected keepSecret(): void {
    this.secretMode.set('keep');
    this.plain.set('');
    this.valueChange.emit(this.stored() ? { set: true } : {});
  }
}
