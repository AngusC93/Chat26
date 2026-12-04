import { Component } from '@angular/core';
import { MatButtonModule } from '@angular/material/button';

@Component({
  selector: 'adm-signed-out',
  imports: [MatButtonModule],
  template: `<div class="ds-card center">
    <h2>You have signed out</h2>
    <p class="ds-muted">Close this tab, or sign in again.</p>
    <a mat-flat-button href="/auth/login">Sign in</a>
  </div>`,
  styles: `
    .center {
      max-width: 420px;
      margin: 10vh auto;
      text-align: center;
    }
  `,
})
export class SignedOut {}
