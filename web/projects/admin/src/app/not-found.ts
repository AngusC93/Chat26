import { Component } from '@angular/core';
import { RouterLink } from '@angular/router';
import { MatButtonModule } from '@angular/material/button';

@Component({
  selector: 'adm-not-found',
  imports: [RouterLink, MatButtonModule],
  template: `<div class="ds-card center">
    <h2>Page not found</h2>
    <a mat-button routerLink="/">Go to the dashboard</a>
  </div>`,
  styles: `
    .center {
      max-width: 420px;
      margin: 10vh auto;
      text-align: center;
    }
  `,
})
export class NotFound {}
