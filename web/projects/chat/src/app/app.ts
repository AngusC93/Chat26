import { ChangeDetectionStrategy, Component } from '@angular/core';
import { XcClient } from '@xmppd/chat';

/** Shell for /chat/: the full client, filling the page. */
@Component({
  selector: 'xc-root',
  imports: [XcClient],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `<xc-client />`,
  styles: `
    :host {
      display: block;
      height: 100%;
    }
  `,
})
export class App {}
