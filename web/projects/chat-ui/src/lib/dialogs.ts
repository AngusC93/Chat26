import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { MatButtonModule } from '@angular/material/button';
import { MAT_DIALOG_DATA, MatDialogModule, MatDialogRef } from '@angular/material/dialog';
import { MatExpansionModule } from '@angular/material/expansion';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';
import { MatProgressBarModule } from '@angular/material/progress-bar';
import { MatSlideToggleModule } from '@angular/material/slide-toggle';
import { AccountSession } from '@xmppd/chat-state';
import { isIP, Profile, publishAvatar, splitServer } from '@xmppd/xmpp';
import { Avatar } from './avatar';
import { ChatService } from './chat.service';
import { describeError } from './errors';

const COMMON = [
  FormsModule,
  MatButtonModule,
  MatDialogModule,
  MatFormFieldModule,
  MatInputModule,
  MatProgressBarModule,
];

/** Settings → Add account: a login on another server (or another login on this one). */
@Component({
  selector: 'xc-add-account',
  imports: [...COMMON, MatExpansionModule, MatSlideToggleModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2 mat-dialog-title>Add account</h2>
    <form (ngSubmit)="submit()" #f="ngForm">
      <mat-dialog-content>
        @if (busy()) {
          <mat-progress-bar mode="indeterminate" />
        }
        <p class="hint">Sign in to another XMPP server: xmppd, Prosody, ejabberd and others.</p>
        <mat-form-field>
          <mat-label>Server</mat-label>
          <input
            matInput
            name="server"
            [(ngModel)]="server"
            required
            placeholder="chat.example.com or 192.0.2.10:5222"
            autocapitalize="none"
            spellcheck="false"
          />
        </mat-form-field>
        <mat-form-field>
          <mat-label>Username</mat-label>
          <input
            matInput
            name="username"
            [(ngModel)]="username"
            required
            placeholder="name or name@domain"
            autocapitalize="none"
            spellcheck="false"
          />
        </mat-form-field>
        <mat-form-field>
          <mat-label>Password</mat-label>
          <input matInput type="password" name="password" [(ngModel)]="password" required />
        </mat-form-field>
        <mat-expansion-panel [expanded]="needsDomain()">
          <mat-expansion-panel-header>Advanced</mat-expansion-panel-header>
          <mat-form-field>
            <mat-label>XMPP domain</mat-label>
            <input
              matInput
              name="domain"
              [(ngModel)]="domain"
              [required]="needsDomain()"
              placeholder="example.com"
              autocapitalize="none"
            />
            <mat-hint
              >Needed when the server is an IP address: certificates name the domain.</mat-hint
            >
          </mat-form-field>
          <mat-slide-toggle name="directTLS" [(ngModel)]="directTLS"
            >Direct TLS (port 5223), for the relay</mat-slide-toggle
          >
        </mat-expansion-panel>
        @if (error()) {
          <p class="error" role="alert">{{ error() }}</p>
        }
      </mat-dialog-content>
      <mat-dialog-actions align="end">
        <button mat-button type="button" mat-dialog-close>Cancel</button>
        <button mat-flat-button type="submit" [disabled]="busy() || f.invalid">Add</button>
      </mat-dialog-actions>
    </form>
  `,
  styles: `
    mat-dialog-content {
      display: flex;
      flex-direction: column;
      gap: var(--ds-space-3);
      min-width: min(420px, 80vw);
    }
    .hint {
      margin: 0;
      color: var(--ds-text-2);
    }
    .error {
      color: var(--ds-critical-text);
    }
    mat-expansion-panel mat-form-field {
      width: 100%;
      margin-bottom: var(--ds-space-3);
    }
  `,
})
export class AddAccountDialog {
  private readonly chat = inject(ChatService);
  private readonly ref = inject(MatDialogRef<AddAccountDialog, AccountSession>);
  protected server = '';
  protected username = '';
  protected password = '';
  protected domain = '';
  protected directTLS = false;
  protected readonly busy = signal(false);
  protected readonly error = signal('');

  protected needsDomain(): boolean {
    return (
      !!this.server && isIP(splitServer(this.server.trim()).host) && !this.username.includes('@')
    );
  }

  protected async submit(): Promise<void> {
    const server = this.server.trim();
    let [username, userDomain] = this.username.trim().toLowerCase().split('@');
    const domain = (this.domain.trim() || userDomain || splitServer(server).host).toLowerCase();
    this.busy.set(true);
    this.error.set('');
    try {
      const a = await this.chat.client!.addAccount(
        { username: username!, domain, server, directTLS: this.directTLS },
        { password: this.password },
      );
      this.ref.close(a);
    } catch (e) {
      this.error.set(describeError(e));
    } finally {
      this.busy.set(false);
    }
  }
}

/** Adds a contact (and asks to see their presence) or joins a room. */
@Component({
  selector: 'xc-address-dialog',
  imports: COMMON,
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2 mat-dialog-title>{{ data.kind === 'room' ? 'Join a group chat' : 'Add contact' }}</h2>
    <form (ngSubmit)="submit()" #f="ngForm">
      <mat-dialog-content>
        @if (busy()) {
          <mat-progress-bar mode="indeterminate" />
        }
        <mat-form-field>
          <mat-label>{{ data.kind === 'room' ? 'Room address' : 'Address' }}</mat-label>
          <input
            matInput
            name="jid"
            [(ngModel)]="jid"
            required
            [placeholder]="data.kind === 'room' ? 'room@conference.' + domain : 'name@' + domain"
            autocapitalize="none"
            spellcheck="false"
          />
        </mat-form-field>
        <mat-form-field>
          <mat-label>{{ data.kind === 'room' ? 'Your nickname' : 'Name (optional)' }}</mat-label>
          <input matInput name="name" [(ngModel)]="name" [required]="data.kind === 'room'" />
        </mat-form-field>
        @if (error()) {
          <p class="error" role="alert">{{ error() }}</p>
        }
      </mat-dialog-content>
      <mat-dialog-actions align="end">
        <button mat-button type="button" mat-dialog-close>Cancel</button>
        <button mat-flat-button type="submit" [disabled]="busy() || f.invalid">
          {{ data.kind === 'room' ? 'Join' : 'Add' }}
        </button>
      </mat-dialog-actions>
    </form>
  `,
  styles: `
    mat-dialog-content {
      display: flex;
      flex-direction: column;
      gap: var(--ds-space-3);
      min-width: min(380px, 80vw);
    }
    .error {
      color: var(--ds-critical-text);
    }
  `,
})
export class AddressDialog {
  protected readonly data = inject<{ kind: 'contact' | 'room'; account: AccountSession }>(
    MAT_DIALOG_DATA,
  );
  private readonly ref = inject(MatDialogRef<AddressDialog>);
  private readonly chat = inject(ChatService);
  protected jid = '';
  protected name = this.data.account.id.split('@')[0]!;
  protected readonly domain = this.data.account.id.split('@')[1] ?? '';
  protected readonly busy = signal(false);
  protected readonly error = signal('');

  constructor() {
    if (this.data.kind === 'contact') this.name = '';
  }

  protected async submit(): Promise<void> {
    this.busy.set(true);
    this.error.set('');
    const jid = this.jid.trim().toLowerCase();
    try {
      if (this.data.kind === 'room') {
        const conv = await this.data.account.join(jid, this.name.trim());
        this.chat.select(this.data.account, conv);
      } else {
        await this.data.account.addContact(jid, this.name.trim() || undefined);
        this.chat.select(this.data.account, this.data.account.open(jid));
      }
      this.ref.close();
    } catch (e) {
      this.error.set(describeError(e));
    } finally {
      this.busy.set(false);
    }
  }
}

/** Asks for a password for an account synced from another device. */
@Component({
  selector: 'xc-password-dialog',
  imports: COMMON,
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2 mat-dialog-title>Sign in to {{ data.account.id }}</h2>
    <form (ngSubmit)="submit()" #f="ngForm">
      <mat-dialog-content>
        <p>This account was added on another device. Passwords stay on each device.</p>
        <mat-form-field>
          <mat-label>Password</mat-label>
          <input matInput type="password" name="password" [(ngModel)]="password" required />
        </mat-form-field>
        @if (error()) {
          <p class="error" role="alert">{{ error() }}</p>
        }
      </mat-dialog-content>
      <mat-dialog-actions align="end">
        <button mat-button type="button" mat-dialog-close>Cancel</button>
        <button mat-flat-button type="submit" [disabled]="busy() || f.invalid">Sign in</button>
      </mat-dialog-actions>
    </form>
  `,
  styles: `
    .error {
      color: var(--ds-critical-text);
    }
    mat-form-field {
      width: 100%;
    }
  `,
})
export class PasswordDialog {
  protected readonly data = inject<{ account: AccountSession }>(MAT_DIALOG_DATA);
  private readonly ref = inject(MatDialogRef<PasswordDialog>);
  private readonly chat = inject(ChatService);
  protected password = '';
  protected readonly busy = signal(false);
  protected readonly error = signal('');

  protected async submit(): Promise<void> {
    const st = this.chat.client!.manager.accounts.get(this.data.account.id);
    if (!st) return;
    this.busy.set(true);
    try {
      const { username, domain, server, directTLS } = st.config;
      await this.chat.client!.addAccount(
        { username, domain, server, directTLS },
        { password: this.password },
      );
      this.ref.close();
    } catch (e) {
      this.error.set(describeError(e));
    } finally {
      this.busy.set(false);
    }
  }
}

/** A contact's profile (vCard), or our own with a picture to change. */
@Component({
  selector: 'xc-profile-dialog',
  imports: [...COMMON, Avatar],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2 mat-dialog-title>{{ data.jid ?? data.account.id }}</h2>
    <mat-dialog-content>
      @if (busy()) {
        <mat-progress-bar mode="indeterminate" />
      }
      <div class="head">
        <xc-avatar [src]="avatar()" [label]="data.jid ?? data.account.id" class="big" />
        @if (!data.jid) {
          <input #pick type="file" accept="image/*" hidden (change)="setPicture(pick)" />
          <button mat-stroked-button (click)="pick.click()">Change picture</button>
        }
      </div>
      @if (p(); as p) {
        <dl>
          @if (p.fullName) {
            <dt>Name</dt>
            <dd>{{ p.fullName }}</dd>
          }
          @if (p.nickname) {
            <dt>Nickname</dt>
            <dd>{{ p.nickname }}</dd>
          }
          @if (p.email) {
            <dt>Email</dt>
            <dd>{{ p.email }}</dd>
          }
          @if (p.org) {
            <dt>Organisation</dt>
            <dd>{{ p.org }}</dd>
          }
          @if (p.title) {
            <dt>Title</dt>
            <dd>{{ p.title }}</dd>
          }
        </dl>
      }
      @if (error()) {
        <p class="error" role="alert">{{ error() }}</p>
      }
    </mat-dialog-content>
    <mat-dialog-actions align="end">
      <button mat-button mat-dialog-close>Close</button>
    </mat-dialog-actions>
  `,
  styles: `
    .big {
      --xc-avatar-size: 72px;
    }
    .head {
      display: flex;
      align-items: center;
      gap: var(--ds-space-4);
      margin-bottom: var(--ds-space-3);
    }
    dl {
      display: grid;
      grid-template-columns: auto 1fr;
      gap: var(--ds-space-1) var(--ds-space-4);
      margin: 0;
    }
    dt {
      color: var(--ds-text-2);
    }
    dd {
      margin: 0;
    }
    .error {
      color: var(--ds-critical-text);
    }
  `,
})
export class ProfileDialog {
  protected readonly data = inject<{ account: AccountSession; jid?: string }>(MAT_DIALOG_DATA);
  private readonly chat = inject(ChatService);
  protected readonly p = signal<Profile | undefined>(undefined);
  protected readonly busy = signal(true);
  protected readonly error = signal('');
  protected readonly avatar = computed(
    () => (
      this.chat.tick(),
      this.data.account.avatars.value[this.data.jid ?? this.data.account.id]
    ),
  );

  constructor() {
    this.data.account
      .profile(this.data.jid)
      .then((p) => this.p.set(p))
      .catch((e) => this.error.set(describeError(e)))
      .finally(() => this.busy.set(false));
  }

  /** Scales the picture to at most 192 px and publishes it as PNG. */
  protected async setPicture(input: HTMLInputElement): Promise<void> {
    const f = input.files?.[0];
    input.value = '';
    if (!f) return;
    this.busy.set(true);
    this.error.set('');
    try {
      const bmp = await createImageBitmap(f);
      const scale = Math.min(1, 192 / Math.max(bmp.width, bmp.height));
      const w = Math.round(bmp.width * scale);
      const h = Math.round(bmp.height * scale);
      const canvas = new OffscreenCanvas(w, h);
      canvas.getContext('2d')!.drawImage(bmp, 0, 0, w, h);
      const blob = await canvas.convertToBlob({ type: 'image/png' });
      const bytes = new Uint8Array(await blob.arrayBuffer());
      await publishAvatar(this.data.account.connection!, {
        bytes,
        type: 'image/png',
        width: w,
        height: h,
      });
    } catch (e) {
      this.error.set(e instanceof DOMException ? 'That file is not an image.' : describeError(e));
    } finally {
      this.busy.set(false);
    }
  }
}

/** Addresses this account blocks, with unblock. */
@Component({
  selector: 'xc-blocked-dialog',
  imports: COMMON,
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2 mat-dialog-title>Blocked</h2>
    <mat-dialog-content>
      <ul>
        @for (j of blocked(); track j) {
          <li>
            <span>{{ j }}</span>
            <button mat-button (click)="data.account.unblock(j)">Unblock</button>
          </li>
        } @empty {
          <li class="empty">Nobody is blocked.</li>
        }
      </ul>
    </mat-dialog-content>
    <mat-dialog-actions align="end">
      <button mat-button mat-dialog-close>Close</button>
    </mat-dialog-actions>
  `,
  styles: `
    ul {
      list-style: none;
      margin: 0;
      padding: 0;
      min-width: min(360px, 80vw);
    }
    li {
      display: flex;
      align-items: center;
      justify-content: space-between;
    }
    .empty {
      color: var(--ds-text-2);
    }
  `,
})
export class BlockedDialog {
  protected readonly data = inject<{ account: AccountSession }>(MAT_DIALOG_DATA);
  private readonly chat = inject(ChatService);
  protected readonly blocked = computed(() => (this.chat.tick(), this.data.account.blocked.value));
}
