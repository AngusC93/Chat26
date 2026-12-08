import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { MatTooltipModule } from '@angular/material/tooltip';
import { Change, SchemaNode } from '../api';
import { labelFor, show } from './schema';

/** A list of configuration changes: setting, old value, new value. */
@Component({
  selector: 'adm-changes-table',
  imports: [MatTooltipModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (changes().length) {
      <table class="ds-table">
        <thead>
          <tr>
            <th>Setting</th>
            <th>Before</th>
            <th>After</th>
          </tr>
        </thead>
        <tbody>
          @for (c of changes(); track c.path) {
            <tr>
              <td>
                <div class="label">
                  {{ schema() ? labelOf(c.path) : c.path }}
                  @if (c.restart) {
                    <span class="restart" matTooltip="Takes effect after a restart"
                      ><span class="material-symbols-outlined" aria-hidden="true">restart_alt</span
                      ><span class="ds-sr-only">needs a restart</span></span
                    >
                  }
                </div>
                <div class="path">{{ c.path }}</div>
              </td>
              <td class="old">{{ show(c.old) }}</td>
              <td class="new">{{ show(c.new) }}</td>
            </tr>
          }
        </tbody>
      </table>
    } @else {
      <p class="ds-muted">{{ emptyText() }}</p>
    }
  `,
  styles: `
    .label {
      display: inline-flex;
      align-items: center;
      gap: var(--ds-space-2);
    }
    .path {
      font-family: var(--ds-font-mono);
      font-size: 11px;
      color: var(--ds-text-2);
    }
    .old {
      color: var(--ds-text-2);
      text-decoration: line-through;
      text-decoration-color: color-mix(in srgb, var(--ds-text-2) 50%, transparent);
    }
    .old,
    .new {
      overflow-wrap: anywhere;
      max-width: 280px;
    }
    .new {
      font-weight: 500;
    }
    .restart {
      color: var(--mat-sys-tertiary);
      display: inline-flex;
    }
    .restart .material-symbols-outlined {
      font-size: 16px;
    }
  `,
})
export class ChangesTable {
  readonly changes = input.required<Change[]>();
  readonly schema = input<SchemaNode | null>(null);
  readonly emptyText = input('No changes.');
  protected readonly show = show;
  protected labelOf(p: string): string {
    return labelFor(this.schema()!, p);
  }
}
