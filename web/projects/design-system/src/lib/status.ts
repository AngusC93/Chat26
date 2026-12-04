import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';

export type Status = 'ok' | 'warn' | 'fail';

/** A state, shown as icon + label (never color alone). */
@Component({
  selector: 'ds-status',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'ds-status', '[attr.data-status]': 'status()' },
  template: `<span class="material-symbols-outlined" aria-hidden="true">{{ icon() }}</span
    ><span>{{ label() || defaultLabel() }}</span>`,
  styles: `
    :host {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font: var(--mat-sys-label-large);
    }
    .material-symbols-outlined {
      font-size: 18px;
      font-variation-settings: 'FILL' 1;
    }
    :host([data-status='ok']) .material-symbols-outlined {
      color: var(--ds-good);
    }
    :host([data-status='warn']) .material-symbols-outlined {
      color: var(--ds-warning);
    }
    :host([data-status='fail']) .material-symbols-outlined {
      color: var(--ds-critical);
    }
  `,
})
export class StatusBadge {
  readonly status = input.required<Status>();
  readonly label = input<string>('');
  protected readonly icon = computed(
    () => ({ ok: 'check_circle', warn: 'warning', fail: 'error' })[this.status()],
  );
  protected readonly defaultLabel = computed(
    () => ({ ok: 'Healthy', warn: 'Warning', fail: 'Failing' })[this.status()],
  );
}
