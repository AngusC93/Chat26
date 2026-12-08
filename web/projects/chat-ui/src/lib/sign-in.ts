import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { MatButtonModule } from '@angular/material/button';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';
import { MatProgressBarModule } from '@angular/material/progress-bar';
import { ChatService } from './chat.service';
import { describeError } from './errors';
import { bannerParagraphs, type LoginMethod } from '@xmppd/xmpp';

@Component({
  selector: 'xc-sign-in',
  imports: [FormsModule, MatButtonModule, MatFormFieldModule, MatInputModule, MatProgressBarModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <main class="card">
      <header class="head">
        <img src="favicon.svg" alt="" width="40" height="40" />
        <h1>Sign in to chat</h1>
        @if (domain()) {
          <p class="sub">{{ domain() }}</p>
        }
      </header>
      @if (banner().length) {
        <section class="banner" aria-label="Before you sign in">
          @for (p of banner(); track $index) {
            <p>{{ p }}</p>
          }
        </section>
      }
      @if (busy()) {
        <mat-progress-bar mode="indeterminate" />
      }
      @for (m of ssoMethods(); track m.name) {
        <button mat-flat-button type="button" (click)="sso(m)" [disabled]="busy()">
          {{ m.label }}
        </button>
      }
      @if (ssoMethods().length && passwordOffered()) {
        <p class="or">or with a password</p>
      }
      @if (passwordOffered()) {
        <form (ngSubmit)="submit()" #f="ngForm">
          <mat-form-field>
            <mat-label>Username</mat-label>
            <input
              matInput
              name="username"
              [(ngModel)]="username"
              required
              autocomplete="username"
              autocapitalize="none"
              spellcheck="false"
            />
            @if (domain()) {
              <span matTextSuffix>&#64;{{ domain() }}</span>
            }
          </mat-form-field>
          <mat-form-field>
            <mat-label>Password</mat-label>
            <input
              matInput
              type="password"
              name="password"
              [(ngModel)]="password"
              required
              autocomplete="current-password"
            />
          </mat-form-field>
          @if (error()) {
            <p class="error" role="alert">{{ error() }}</p>
          }
          @if (ssoMethods().length) {
            <button mat-stroked-button type="submit" [disabled]="busy() || f.invalid">
              Sign in
            </button>
          } @else {
            <button mat-flat-button type="submit" [disabled]="busy() || f.invalid">Sign in</button>
          }
        </form>
      } @else if (!ssoMethods().length) {
        <p class="sub">This server offers no sign-in for the web client yet.</p>
      }
      @if (chat.notice()) {
        <p class="error" role="status">{{ chat.notice() }}</p>
      }
      @if (chat.ssoError()) {
        <p class="error" role="alert">Single sign-on failed: {{ chat.ssoError() }}</p>
      }
    </main>
  `,
  styles: `
    :host {
      display: grid;
      place-items: center;
      height: 100%;
      padding: var(--ds-space-4);
      box-sizing: border-box;
    }
    .card {
      width: min(420px, 100%);
      box-sizing: border-box;
      display: flex;
      flex-direction: column;
      gap: var(--ds-stack-loose);
      padding: 40px var(--ds-space-6) var(--ds-space-6);
      background: var(--ds-surface);
      border: 1px solid var(--ds-border);
      border-radius: var(--ds-radius);
      box-shadow: var(--ds-shadow-2);
    }
    h1 {
      margin: 0;
      font: var(--ds-h1);
      font-size: 1.5rem;
    }
    .head {
      display: flex;
      flex-direction: column;
      gap: var(--ds-space-1);
    }
    .head img {
      margin-bottom: var(--ds-space-3);
    }
    .sub {
      margin: 0;
      color: var(--ds-text-2);
    }
    form button {
      height: 44px;
      margin-top: var(--ds-space-2);
    }
    form {
      display: flex;
      flex-direction: column;
      gap: var(--ds-space-2);
    }
    .or {
      margin: 0;
      text-align: center;
      color: var(--ds-text-2);
      font-size: 13px;
    }
    .error {
      margin: 0;
      color: var(--ds-critical-text);
    }
    .banner {
      max-height: 40vh;
      overflow-y: auto;
      padding: var(--ds-space-3);
      border: 1px solid var(--ds-border);
      border-radius: 8px;
      font-size: 14px;
    }
    .banner p {
      margin: 0 0 var(--ds-space-2);
      white-space: pre-line;
    }
    .banner p:last-child {
      margin: 0;
    }
  `,
})
export class SignIn {
  protected readonly chat = inject(ChatService);
  protected username = '';
  protected password = '';
  protected readonly busy = signal(false);
  protected readonly error = signal('');
  protected readonly banner = computed(() => bannerParagraphs(this.chat.info()?.banner));
  protected readonly domain = computed(() => this.chat.info()?.domain ?? '');
  // Servers without the discovery document still take a password.
  protected readonly passwordOffered = computed(
    () => !this.chat.info() || this.chat.info()!.methods.some((m) => m.kind === 'password'),
  );

  protected readonly ssoMethods = computed(
    () =>
      this.chat.info()?.methods.filter((m) => m.kind === 'oidc' && m.issuer && m.client_id) ?? [],
  );

  protected async sso(m: LoginMethod): Promise<void> {
    this.busy.set(true);
    try {
      await this.chat.signInSso(m);
    } catch (e) {
      this.error.set(describeError(e));
      this.busy.set(false);
    }
  }

  protected async submit(): Promise<void> {
    this.busy.set(true);
    this.error.set('');
    try {
      const user = this.username.trim().split('@')[0]!.toLowerCase();
      await this.chat.signIn(user, this.password);
      this.password = '';
    } catch (e) {
      this.error.set(describeError(e));
    } finally {
      this.busy.set(false);
    }
  }
}
