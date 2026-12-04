import { ChangeDetectionStrategy, Component, input } from '@angular/core';

/** A headline number with its label and an optional line of context. */
@Component({
  selector: 'ds-stat-tile',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'ds-card' },
  template: `
    <div class="label">{{ label() }}</div>
    <div class="value">
      {{ value() }}
      @if (unit()) {
        <span class="unit">{{ unit() }}</span>
      }
    </div>
    @if (detail()) {
      <div class="detail">{{ detail() }}</div>
    }
  `,
  styles: `
    :host {
      display: block;
      padding: var(--ds-space-4) var(--ds-space-5);
    }
    .label {
      font: var(--mat-sys-label-large);
      color: var(--ds-text-2);
    }
    .value {
      font: var(--mat-sys-headline-medium);
      font-weight: 500;
      margin-top: var(--ds-space-1);
    }
    .unit {
      font: var(--mat-sys-title-medium);
      color: var(--ds-text-2);
      margin-left: 4px;
    }
    .detail {
      font: var(--mat-sys-body-small);
      color: var(--ds-text-2);
      margin-top: var(--ds-space-1);
    }
  `,
})
export class StatTile {
  readonly label = input.required<string>();
  readonly value = input.required<string>();
  readonly unit = input<string>('');
  readonly detail = input<string>('');
}
