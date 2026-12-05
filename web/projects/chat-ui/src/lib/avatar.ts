import { ChangeDetectionStrategy, Component, input } from '@angular/core';

/** A round avatar: the picture if there is one, else the name's initial. */
@Component({
  selector: 'xc-avatar',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (src()) {
      <img [src]="src()" alt="" />
    } @else if (room()) {
      <span class="material-symbols-outlined" aria-hidden="true">group</span>
    } @else {
      {{ (label()[0] ?? '?').toUpperCase() }}
    }
    <ng-content />
  `,
  styles: `
    :host {
      position: relative;
      flex: none;
      display: grid;
      place-items: center;
      width: var(--xc-avatar-size, 36px);
      height: var(--xc-avatar-size, 36px);
      border-radius: 50%;
      background: var(--mat-sys-secondary-container);
      color: var(--mat-sys-on-secondary-container);
      font-weight: 600;
    }
    img {
      width: 100%;
      height: 100%;
      border-radius: 50%;
      object-fit: cover;
    }
  `,
})
export class Avatar {
  readonly src = input<string | undefined>(undefined);
  readonly label = input('');
  readonly room = input(false);
}
