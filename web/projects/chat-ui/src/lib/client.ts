import {
  ChangeDetectionStrategy,
  Component,
  computed,
  inject,
  input,
  OnInit,
  signal,
} from '@angular/core';
import { MatButtonModule } from '@angular/material/button';
import { MatDialog } from '@angular/material/dialog';
import { MatMenuModule } from '@angular/material/menu';
import { MatProgressBarModule } from '@angular/material/progress-bar';
import { MatTooltipModule } from '@angular/material/tooltip';
import { AccountSession, Contact, Conversation, Theme } from '@xmppd/chat-state';
import type { Invitation } from '@xmppd/xmpp';
import { ChatService } from './chat.service';
import { ConversationView } from './conversation-view';
import {
  AddAccountDialog,
  AddressDialog,
  AccessDialog,
  BlockedDialog,
  KeysDialog,
  PasswordDialog,
  ProfileDialog,
} from './dialogs';
import { Avatar } from './avatar';
import { describeError } from './errors';
import { SignIn } from './sign-in';

/** One line for the conversation list: files by name, not by link. */
function preview(e: Conversation['messages']['value'][number]): string {
  if (e.transfer) return e.transfer.file.name;
  if (e.uploading) return e.uploading;
  if (e.file) {
    const path = e.file.split('#')[0]!;
    try {
      return decodeURIComponent(path.slice(path.lastIndexOf('/') + 1)) || 'File';
    } catch {
      return 'File';
    }
  }
  return e.body;
}

interface Row {
  peer: string;
  label: string;
  kind: 'chat' | 'room';
  conv?: Conversation;
  contact?: Contact;
  unread: number;
  last?: string;
  time: number;
}

/**
 * The full chat client: an accounts rail, the selected account's
 * conversations and contacts, and the open conversation.
 */
@Component({
  selector: 'xc-client',
  imports: [
    MatButtonModule,
    MatMenuModule,
    MatProgressBarModule,
    MatTooltipModule,
    ConversationView,
    SignIn,
    Avatar,
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @switch (chat.signedIn()) {
      @case (undefined) {
        <mat-progress-bar mode="indeterminate" aria-label="Starting" />
      }
      @case (false) {
        <xc-sign-in />
      }
      @default {
        <div class="layout">
          <nav class="rail" aria-label="Accounts">
            @for (a of accounts(); track a.id) {
              <button
                class="acct"
                [class.active]="a === account()"
                (click)="pick(a)"
                [matTooltip]="a.id + (a.relayed ? ' (through the relay)' : '')"
                matTooltipPosition="right"
                [attr.aria-label]="a.id + ', ' + a.status.value"
                [attr.aria-current]="a === account()"
              >
                @if (a.avatars.value[a.id]; as src) {
                  <img class="own" [src]="src" alt="" />
                } @else {
                  {{ initial(a) }}
                }
                <span class="dot" [class]="a.status.value"></span>
                @if (unreadOf(a); as n) {
                  <span class="badge" aria-hidden="true">{{ n }}</span>
                }
              </button>
            }
            <button
              mat-icon-button
              (click)="addAccount()"
              matTooltip="Add account"
              matTooltipPosition="right"
              aria-label="Add account"
            >
              <span class="material-symbols-outlined">add</span>
            </button>
            <span class="spacer"></span>
            <button mat-icon-button [matMenuTriggerFor]="settings" aria-label="Settings">
              <span class="material-symbols-outlined">settings</span>
            </button>
            <mat-menu #settings>
              @for (t of themes; track t.value) {
                <button mat-menu-item (click)="chat.setTheme(t.value)">
                  <span class="material-symbols-outlined">{{ t.icon }}</span>
                  {{ t.label }}{{ theme() === t.value ? ' ✓' : '' }}
                </button>
              }
              <button mat-menu-item (click)="chat.signOut()">
                <span class="material-symbols-outlined">logout</span> Sign out
              </button>
            </mat-menu>
          </nav>

          @if (account(); as a) {
            <aside class="list" [class.hidden-narrow]="!!chat.selected()">
              <header>
                <div class="me">
                  <strong>{{ a.id }}</strong>
                  <span class="sub">
                    {{ statusText(a) }}
                    @if (a.relayed) {
                      · via relay
                    }
                  </span>
                </div>
                <button mat-icon-button [matMenuTriggerFor]="acctMenu" aria-label="Account actions">
                  <span class="material-symbols-outlined">more_vert</span>
                </button>
                <mat-menu #acctMenu>
                  <button mat-menu-item (click)="address('contact', a)">
                    <span class="material-symbols-outlined">person_add</span> Add contact
                  </button>
                  <button mat-menu-item (click)="address('room', a)">
                    <span class="material-symbols-outlined">group_add</span> Join group chat
                  </button>
                  <button mat-menu-item (click)="profile(a)">
                    <span class="material-symbols-outlined">account_circle</span> Your profile
                  </button>
                  <button mat-menu-item (click)="blockedList(a)">
                    <span class="material-symbols-outlined">block</span> Blocked
                  </button>
                  <button mat-menu-item (click)="signedInApps(a)">
                    <span class="material-symbols-outlined">devices</span> Signed-in apps
                  </button>
                  <button mat-menu-item (click)="ownKeys(a)">
                    <span class="material-symbols-outlined">key</span> Encryption keys
                  </button>
                  @if (!a.home) {
                    <button mat-menu-item (click)="removeAccount(a)">
                      <span class="material-symbols-outlined">delete</span> Remove account
                    </button>
                  }
                </mat-menu>
              </header>
              @if (a.relayed && !relayNoticeSeen()) {
                <p class="notice" role="note">
                  This account connects through your home server, which can read its messages unless
                  they are end-to-end encrypted.
                  <button mat-button (click)="seenRelayNotice()">OK</button>
                </p>
              }
              @if (a.error.value === 'needs-password') {
                <p class="notice">
                  Sign in to use this account on this device.
                  <button mat-button (click)="password(a)">Sign in</button>
                </p>
              } @else if (a.status.value === 'error' && a.error.value) {
                <p class="notice error">{{ describe(a.error.value) }}</p>
              }
              @for (r of requests(); track r) {
                <div class="request">
                  <span
                    ><strong>{{ r }}</strong> wants to add you</span
                  >
                  <button mat-button (click)="a.answerRequest(r, true)">Accept</button>
                  <button mat-button (click)="a.answerRequest(r, false)">Decline</button>
                  <button mat-button (click)="reportSpam(a, r)">Report spam</button>
                </div>
              }
              @for (i of invitations(); track i.room) {
                <div class="request">
                  <span
                    ><strong>{{ i.from }}</strong> invites you to <strong>{{ i.room }}</strong>
                    @if (i.reason) {
                      : “{{ i.reason }}”
                    }
                  </span>
                  <button mat-button (click)="acceptInvitation(a, i)">Join</button>
                  <button mat-button (click)="a.declineInvitation(i)">Decline</button>
                </div>
              }
              <ul role="list">
                @for (row of rows(); track row.peer) {
                  <li>
                    <button
                      class="row"
                      [class.active]="chat.selected()?.conv?.peer === row.peer"
                      (click)="open(a, row)"
                    >
                      <xc-avatar
                        [src]="avatars()[row.peer]"
                        [label]="row.label"
                        [room]="row.kind === 'room'"
                      >
                        @if (row.kind === 'chat') {
                          <span
                            class="dot"
                            [class]="row.contact?.presence?.show ?? 'offline'"
                          ></span>
                        }
                      </xc-avatar>
                      <span class="text">
                        <span class="name">{{ row.label }}</span>
                        <span class="last">{{ row.last ?? row.peer }}</span>
                      </span>
                      @if (row.unread) {
                        <span class="badge" [attr.aria-label]="row.unread + ' unread'">{{
                          row.unread
                        }}</span>
                      }
                    </button>
                  </li>
                } @empty {
                  <li class="empty">No conversations yet. Add a contact or join a group chat.</li>
                }
              </ul>
            </aside>
          }

          <main class="conv">
            @if (chat.selected(); as s) {
              <button class="back" mat-button (click)="chat.selected.set(undefined)">
                <span class="material-symbols-outlined">arrow_back</span> Back
              </button>
              <xc-conversation [conv]="s.conv" [account]="s.account" />
            } @else {
              <p class="placeholder">Choose a conversation</p>
            }
          </main>
        </div>
      }
    }
  `,
  styles: `
    :host {
      display: block;
      height: 100%;
    }
    .layout {
      display: grid;
      grid-template-columns: 72px 300px 1fr;
      height: 100%;
    }
    .rail {
      display: flex;
      flex-direction: column;
      align-items: center;
      gap: var(--ds-space-2);
      padding: var(--ds-space-3) 0;
      border-right: 1px solid var(--ds-border);
    }
    .spacer {
      flex: 1;
    }
    .acct {
      position: relative;
      width: 44px;
      height: 44px;
      border-radius: 50%;
      border: 2px solid transparent;
      background: var(--ds-surface-raised);
      color: var(--ds-text);
      font: inherit;
      font-weight: 600;
      cursor: pointer;
    }
    .acct.active {
      border-color: var(--mat-sys-primary);
    }
    .dot {
      position: absolute;
      right: -1px;
      bottom: -1px;
      width: 10px;
      height: 10px;
      border-radius: 50%;
      border: 2px solid var(--ds-page);
      background: var(--ds-text-2);
    }
    .dot.online,
    .dot.chat {
      background: var(--ds-good);
    }
    .dot.away,
    .dot.xa,
    .dot.connecting {
      background: var(--ds-warning);
    }
    .dot.dnd,
    .dot.error {
      background: var(--ds-critical);
    }
    .badge {
      min-width: 18px;
      height: 18px;
      padding: 0 5px;
      box-sizing: border-box;
      border-radius: 9px;
      background: var(--mat-sys-primary);
      color: var(--mat-sys-on-primary);
      font-size: 11px;
      line-height: 18px;
      text-align: center;
    }
    .acct .badge {
      position: absolute;
      top: -4px;
      right: -6px;
    }
    .list {
      display: flex;
      flex-direction: column;
      border-right: 1px solid var(--ds-border);
      overflow-y: auto;
      min-width: 0;
    }
    .list header {
      display: flex;
      align-items: center;
      padding: var(--ds-space-3) var(--ds-space-2) var(--ds-space-3) var(--ds-space-5);
      min-height: 64px;
      box-sizing: border-box;
      border-bottom: 1px solid var(--ds-border);
    }
    .me {
      flex: 1;
      display: flex;
      flex-direction: column;
      min-width: 0;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .sub {
      color: var(--ds-text-2);
      font-size: 12px;
    }
    .notice,
    .request {
      margin: var(--ds-space-2);
      padding: var(--ds-space-2) var(--ds-space-3);
      border-radius: var(--ds-radius-sm);
      background: var(--ds-surface-raised);
      font-size: 13px;
    }
    .notice.error {
      color: var(--ds-critical-text);
    }
    ul {
      list-style: none;
      margin: 0;
      padding: var(--ds-space-2);
    }
    .row {
      display: flex;
      align-items: center;
      gap: var(--ds-space-3);
      width: 100%;
      padding: 10px var(--ds-space-3);
      border: 0;
      border-radius: var(--ds-radius-sm);
      background: none;
      color: inherit;
      font: inherit;
      text-align: left;
      cursor: pointer;
    }
    .row:hover,
    .row.active {
      background: var(--ds-surface-raised);
    }
    .own {
      width: 100%;
      height: 100%;
      border-radius: 50%;
      object-fit: cover;
    }
    .avatar {
      position: relative;
      flex: none;
      display: grid;
      place-items: center;
      width: 36px;
      height: 36px;
      border-radius: 50%;
      background: var(--mat-sys-secondary-container);
      color: var(--mat-sys-on-secondary-container);
      font-weight: 600;
    }
    .text {
      flex: 1;
      display: flex;
      flex-direction: column;
      min-width: 0;
    }
    .name,
    .last {
      overflow: hidden;
      white-space: nowrap;
      text-overflow: ellipsis;
    }
    .last {
      color: var(--ds-text-2);
      font: var(--ds-small);
    }
    .empty,
    .placeholder {
      padding: var(--ds-space-4);
      color: var(--ds-text-2);
    }
    .placeholder {
      text-align: center;
      margin-top: 30vh;
    }
    .conv {
      display: flex;
      flex-direction: column;
      min-width: 0;
      min-height: 0;
    }
    .conv xc-conversation {
      flex: 1;
      min-height: 0;
    }
    .back {
      display: none;
    }
    @media (max-width: 760px) {
      .layout {
        grid-template-columns: 64px 1fr;
      }
      .list.hidden-narrow {
        display: none;
      }
      .layout:has(.list:not(.hidden-narrow)) .conv {
        display: none;
      }
      .back {
        display: inline-flex;
        align-self: flex-start;
      }
    }
  `,
})
export class XcClient implements OnInit {
  protected readonly chat = inject(ChatService);
  private readonly dialog = inject(MatDialog);
  /** Overrides the user's theme (for embedding hosts). */
  readonly theme_ = input<Theme | undefined>(undefined, { alias: 'theme' });
  protected readonly current = signal<string | undefined>(undefined);
  protected readonly relayNoticeSeen = signal(localStorage.getItem('xc.relayNotice') === '1');
  protected readonly themes: { value: Theme; label: string; icon: string }[] = [
    { value: 'dark', label: 'Dark', icon: 'dark_mode' },
    { value: 'light', label: 'Light', icon: 'light_mode' },
    { value: 'system', label: 'Match system', icon: 'contrast' },
  ];

  protected readonly accounts = computed(
    () => (this.chat.tick(), this.chat.client?.accounts.value ?? []),
  );
  protected readonly account = computed(() => {
    const all = this.accounts();
    return all.find((a) => a.id === this.current()) ?? all[0];
  });
  protected readonly theme = computed(() => (this.chat.tick(), this.chat.client?.theme.value));
  protected readonly avatars = computed(
    () => (this.chat.tick(), this.account()?.avatars.value ?? {}),
  );
  protected readonly invitations = computed(
    () => (this.chat.tick(), this.account()?.invitations.value ?? []),
  );
  protected readonly requests = computed(
    () => (this.chat.tick(), this.account()?.requests.value ?? []),
  );

  /** Conversations (newest first), then contacts without one. */
  protected readonly rows = computed<Row[]>(() => {
    this.chat.tick();
    const a = this.account();
    if (!a) return [];
    const contacts = a.contacts.value;
    const rows: Row[] = a.conversations.value.map((c) => {
      const msgs = c.messages.value;
      const last = msgs[msgs.length - 1];
      const contact = contacts.find((x) => x.jid === c.peer);
      return {
        peer: c.peer,
        label:
          contact?.name || (c.kind === 'room' && a.room(c.peer)?.name) || c.peer.split('@')[0]!,
        kind: c.kind,
        conv: c,
        contact,
        unread: c.unread.value,
        last: c.typing.value ? 'typing…' : last && (last.outgoing ? 'You: ' : '') + preview(last),
        time: last?.time.getTime() ?? 0,
      };
    });
    rows.sort((x, y) => y.time - x.time);
    for (const c of [...contacts].sort((x, y) => (x.name || x.jid).localeCompare(y.name || y.jid)))
      if (!rows.some((r) => r.peer === c.jid))
        rows.push({
          peer: c.jid,
          label: c.name || c.jid.split('@')[0]!,
          kind: 'chat',
          contact: c,
          unread: 0,
          time: 0,
        });
    return rows;
  });

  ngOnInit(): void {
    void this.chat.start().then(() => {
      const t = this.theme_();
      if (t) void this.chat.setTheme(t);
    });
  }

  protected async acceptInvitation(a: AccountSession, i: Invitation): Promise<void> {
    try {
      this.chat.select(a, await a.acceptInvitation(i));
    } catch (e) {
      alert(describeError(e));
    }
  }

  protected profile(account: AccountSession, jid?: string): void {
    this.dialog.open(ProfileDialog, { data: { account, jid } });
  }

  protected signedInApps(account: AccountSession): void {
    this.dialog.open(AccessDialog, { data: { account } });
  }

  protected blockedList(account: AccountSession): void {
    this.dialog.open(BlockedDialog, { data: { account } });
  }

  /** This device's fingerprint and the account's other devices. */
  protected ownKeys(account: AccountSession): void {
    const jid = account.connection?.address.split('/')[0] ?? account.id;
    this.dialog.open(KeysDialog, { data: { account, jid } });
  }

  protected async reportSpam(a: AccountSession, jid: string): Promise<void> {
    if (!confirm(`Block ${jid} and report it as spam to your server's moderators?`)) return;
    await a.block(jid, 'spam').catch((e) => alert(describeError(e)));
  }

  protected seenRelayNotice(): void {
    localStorage.setItem('xc.relayNotice', '1');
    this.relayNoticeSeen.set(true);
  }

  protected pick(a: AccountSession): void {
    this.current.set(a.id);
    if (this.chat.selected()?.account !== a) this.chat.selected.set(undefined);
  }

  protected open(a: AccountSession, row: Row): void {
    this.chat.select(a, row.conv ?? a.open(row.peer, row.kind));
  }

  protected initial(a: AccountSession): string {
    return a.id[0]!.toUpperCase();
  }

  protected unreadOf(a: AccountSession): number {
    this.chat.tick();
    return a.conversations.value.reduce((n, c) => n + c.unread.value, 0);
  }

  protected statusText(a: AccountSession): string {
    const s = a.status.value;
    return s === 'online'
      ? 'Online'
      : s === 'connecting'
        ? 'Connecting…'
        : s === 'error'
          ? 'Not connected'
          : 'Offline';
  }

  protected describe(e: string): string {
    return describeError(e);
  }

  protected addAccount(): void {
    this.dialog
      .open(AddAccountDialog)
      .afterClosed()
      .subscribe((a?: AccountSession) => {
        if (a) this.current.set(a.id);
      });
  }

  protected address(kind: 'contact' | 'room', account: AccountSession): void {
    this.dialog.open(AddressDialog, { data: { kind, account } });
  }

  protected password(account: AccountSession): void {
    this.dialog.open(PasswordDialog, { data: { account } });
  }

  protected async removeAccount(a: AccountSession): Promise<void> {
    if (!confirm(`Remove ${a.id} from this client? It is removed on your other devices too.`))
      return;
    if (this.chat.selected()?.account === a) this.chat.selected.set(undefined);
    await this.chat.client!.removeAccount(a.id);
    this.current.set(undefined);
  }
}
