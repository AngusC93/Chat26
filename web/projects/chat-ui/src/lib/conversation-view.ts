import {
  afterRenderEffect,
  ChangeDetectionStrategy,
  Component,
  computed,
  ElementRef,
  inject,
  input,
  signal,
  viewChild,
} from '@angular/core';
import { DatePipe } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { MatButtonModule } from '@angular/material/button';
import { MatTooltipModule } from '@angular/material/tooltip';
import { MatMenuModule } from '@angular/material/menu';
import { MatDialog } from '@angular/material/dialog';
import { KeysDialog, ProfileDialog } from './dialogs';
import { describeError, describeTransferError } from './errors';
import { AccountSession, Conversation, Entry, OmemoError } from '@xmppd/chat-state';
import type { Transfer } from '@xmppd/xmpp';
import { ChatService } from './chat.service';
import { StyledText } from './styled-text';
import { EncryptedFile } from './encrypted-file';
import { nameHue } from '@xmppd/xmpp';

const WINDOW = 200;

@Component({
  selector: 'xc-conversation',
  imports: [
    DatePipe,
    EncryptedFile,
    FormsModule,
    MatButtonModule,
    MatMenuModule,
    MatTooltipModule,
    StyledText,
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <header>
      <div class="who">
        <h2>{{ title() }}</h2>
        <span class="sub" aria-live="polite">{{ subtitle() }}</span>
      </div>
      @if (conv().kind === 'chat') {
        <button mat-icon-button [matMenuTriggerFor]="contactMenu" aria-label="Contact actions">
          <span class="material-symbols-outlined">more_vert</span>
        </button>
        <mat-menu #contactMenu>
          <button mat-menu-item (click)="showProfile()">
            <span class="material-symbols-outlined">account_circle</span> Profile
          </button>
          @if (omemoReady()) {
            <button mat-menu-item (click)="showKeys(conv().peer)">
              <span class="material-symbols-outlined">key</span> Encryption keys
            </button>
          }
          @if (isBlocked()) {
            <button mat-menu-item (click)="account().unblock(conv().peer)">
              <span class="material-symbols-outlined">lock_open</span> Unblock
            </button>
          } @else {
            <button mat-menu-item (click)="blockPeer()">
              <span class="material-symbols-outlined">block</span> Block
            </button>
            <button mat-menu-item (click)="blockPeer('spam')">
              <span class="material-symbols-outlined">report</span> Report spam and block
            </button>
          }
        </mat-menu>
      }
      @if (conv().kind === 'room') {
        <button
          mat-icon-button
          (click)="inviting.set(true)"
          aria-label="Invite a contact"
          matTooltip="Invite a contact"
        >
          <span class="material-symbols-outlined">person_add</span>
        </button>
        <button
          mat-icon-button
          (click)="showPeople.set(!showPeople())"
          [attr.aria-pressed]="showPeople()"
          aria-label="People in this room"
          matTooltip="People"
        >
          <span class="material-symbols-outlined">group</span>
        </button>
        <button mat-button (click)="leave()">Leave</button>
      }
    </header>
    @if (room()?.problem; as p) {
      <p class="banner" role="alert">
        {{ p }}
        <button mat-button (click)="rejoin()">Rejoin</button>
      </p>
    }
    @if (inviting()) {
      <form class="banner" (ngSubmit)="sendInvite()">
        <label
          >Invite
          <select name="invitee" [(ngModel)]="invitee" required>
            <option value="" disabled>Choose a contact</option>
            @for (c of contacts(); track c.jid) {
              <option [value]="c.jid">{{ c.name || c.jid }}</option>
            }
          </select>
        </label>
        <button mat-button type="submit" [disabled]="!invitee">Send invitation</button>
        <button mat-button type="button" (click)="inviting.set(false)">Cancel</button>
      </form>
    }
    @if (classification(); as c) {
      <div
        class="classification"
        role="note"
        [attr.aria-label]="'Highest classification in this conversation: ' + c.marking"
        [style.color]="c.fg"
        [style.background]="c.bg"
      >
        {{ c.marking }}
      </div>
    }
    <div class="body">
      <!-- Focusable, so the history can be scrolled with the keyboard. -->
      <div
        class="scroll"
        #scroll
        (scroll)="onScroll()"
        tabindex="0"
        role="region"
        [attr.aria-label]="'Messages with ' + title()"
      >
        @if (loading()) {
          <p class="note">Loading history…</p>
        } @else if (complete()) {
          <p class="note">Start of the conversation</p>
        }
        <ol class="messages" aria-live="polite" aria-relevant="additions">
          @if (hidden() > 0) {
            <li class="more">
              <button mat-button (click)="showMore()">Show {{ hidden() }} earlier messages</button>
            </li>
          }
          @for (m of shown(); track m.key) {
            <li [class.out]="m.outgoing" [class.me]="m.me">
              @if (conv().kind === 'room' && !m.outgoing) {
                <span class="nick" [style.color]="nickColour(nickOf(m))">{{ nickOf(m) }}</span>
              }
              <div class="bubble">
                @if (m.transfer; as t) {
                  <div class="transfer">
                    <span class="file"
                      ><span class="material-symbols-outlined">{{
                        t.incoming ? 'download' : 'devices'
                      }}</span>
                      {{ t.file.name }} · {{ size(t.file.size) }}</span
                    >
                    @switch (t.state) {
                      @case ('pending') {
                        @if (t.incoming) {
                          <span class="actions">
                            <button mat-button (click)="t.accept()">Accept</button>
                            <button mat-button (click)="t.cancel()">Decline</button>
                          </span>
                        } @else {
                          <span class="sub">Waiting for them to accept…</span>
                        }
                      }
                      @case ('active') {
                        <progress [value]="t.transferred" [max]="t.file.size"></progress>
                        <button mat-button (click)="t.cancel()">Cancel</button>
                      }
                      @case ('done') {
                        @if (t.blob) {
                          <a mat-button [href]="blobUrl(t)" [download]="t.file.name">Save</a>
                        } @else {
                          <span class="sub">Sent</span>
                        }
                      }
                      @default {
                        <span class="sub">{{ transferProblem(t) }}</span>
                      }
                    }
                  </div>
                } @else if (m.uploading) {
                  <span class="file"
                    ><span class="material-symbols-outlined">upload</span> Uploading
                    {{ m.uploading }}…</span
                  >
                } @else if (m.file && m.file.startsWith('aesgcm://')) {
                  <xc-encrypted-file [link]="m.file" />
                } @else if (m.file) {
                  @if (isImage(m.file)) {
                    <a [href]="m.file" target="_blank" rel="noopener noreferrer"
                      ><img [src]="m.file" alt="Image" loading="lazy"
                    /></a>
                  } @else {
                    <a class="file" [href]="m.file" target="_blank" rel="noopener noreferrer"
                      ><span class="material-symbols-outlined">description</span>
                      {{ fileName(m.file) }}</a
                    >
                  }
                } @else if (m.encryption === 'failed') {
                  <em class="undecryptable">{{ m.body }}</em>
                } @else if (m.me) {
                  <em>* {{ m.outgoing ? 'you' : nickOf(m) }} {{ m.body }}</em>
                } @else {
                  <xc-styled-text [body]="m.body" />
                }
                @if (m.error) {
                  <span class="refused" role="alert">Not delivered: {{ m.error }}</span>
                }
                @if (m.label; as l) {
                  <span
                    class="marking"
                    [style.color]="l.fg"
                    [style.background]="l.bg"
                    [attr.aria-label]="'Classification ' + l.marking"
                    >{{ l.marking }}</span
                  >
                }
                <span class="meta">
                  @if (m.encryption && m.encryption !== 'failed') {
                    <span
                      class="material-symbols-outlined lock"
                      [class.warn]="m.encryption === 'untrusted'"
                      role="img"
                      [attr.aria-label]="lockLabel(m)"
                      [matTooltip]="lockLabel(m)"
                      >{{
                        m.encryption === 'untrusted'
                          ? 'gpp_maybe'
                          : m.encryption === 'verified' && !m.outgoing
                            ? 'verified_user'
                            : 'lock'
                      }}</span
                    >
                  }
                  @if (m.edited) {
                    <span>edited</span>
                  }
                  <time [attr.datetime]="m.time.toISOString()">{{
                    m.time | date: 'shortTime'
                  }}</time>
                  @if (m.outgoing && conv().kind === 'chat') {
                    <span
                      class="material-symbols-outlined tick"
                      [attr.aria-label]="m.delivery"
                      [matTooltip]="m.delivery ?? ''"
                      >{{ tickIcon(m) }}</span
                    >
                  }
                </span>
              </div>
            </li>
          }
        </ol>
      </div>
      @if (showPeople() && room(); as r) {
        <aside class="people" aria-label="People in this room">
          <h3>{{ r.occupants.length }} {{ r.occupants.length === 1 ? 'person' : 'people' }}</h3>
          <ul>
            @for (o of r.occupants; track o.nick) {
              <li>
                <span class="nick-name">{{ o.nick }}</span>
                @if (o.affiliation === 'owner' || o.affiliation === 'admin') {
                  <span class="role">{{ o.affiliation }}</span>
                } @else if (o.role === 'moderator') {
                  <span class="role">moderator</span>
                }
              </li>
            }
          </ul>
        </aside>
      }
    </div>
    <form
      class="composer"
      (ngSubmit)="send()"
      (dragover)="$event.preventDefault()"
      (drop)="drop($event)"
    >
      @if (editing()) {
        <div class="editing">
          Editing message
          <button mat-button type="button" (click)="cancelEdit()">Cancel</button>
        </div>
      }
      <input #picker type="file" hidden (change)="picked(picker)" />
      @if (conv().kind === 'chat' && (account().upload.value || account().directAllowed.value)) {
        <!-- 1:1: upload and share, or send straight to the contact's device. -->
        <button
          mat-icon-button
          type="button"
          [matMenuTriggerFor]="attachMenu"
          aria-label="Attach a file"
          matTooltip="Attach a file"
        >
          <span class="material-symbols-outlined">attach_file</span>
        </button>
        <mat-menu #attachMenu>
          @if (account().upload.value) {
            <button mat-menu-item (click)="pickFor('upload', picker)">
              <span class="material-symbols-outlined">cloud_upload</span> Upload and share
            </button>
          }
          @if (account().directAllowed.value) {
            <button mat-menu-item (click)="pickFor('direct', picker)">
              <span class="material-symbols-outlined">devices</span> Send to their device
            </button>
          }
        </mat-menu>
      } @else if (conv().kind === 'room' && account().upload.value) {
        <button
          mat-icon-button
          type="button"
          (click)="pickFor('upload', picker)"
          aria-label="Attach a file"
          matTooltip="Attach a file"
        >
          <span class="material-symbols-outlined">attach_file</span>
        </button>
      } @else if (account().directAllowed.value === false) {
        <!-- Switched off on the server: say so rather than offer what will fail. -->
        <span
          class="ft-off material-symbols-outlined"
          role="img"
          aria-label="File sharing is turned off by your administrator"
          matTooltip="File sharing is turned off by your administrator"
          tabindex="0"
          >attach_file_off</span
        >
      }
      @if (fileError()) {
        <p class="file-error" role="alert">{{ fileError() }}</p>
      }
      @if (encryptProblem(); as p) {
        <p class="file-error" role="alert">
          {{ p.text }}
          @if (p.keysFor) {
            <button mat-button type="button" (click)="showKeys(p.keysFor)">Review keys</button>
          }
        </p>
      }
      @if (canEncrypt()) {
        <button
          mat-icon-button
          type="button"
          class="lock-toggle"
          [class.on]="encrypted()"
          (click)="toggleEncryption()"
          [attr.aria-pressed]="encrypted()"
          [attr.aria-label]="
            encrypted()
              ? 'End-to-end encrypted (OMEMO). Turn off'
              : 'Not encrypted. Turn on end-to-end encryption'
          "
          [matTooltip]="encrypted() ? 'End-to-end encrypted (OMEMO)' : 'Not end-to-end encrypted'"
        >
          <span class="material-symbols-outlined">{{ encrypted() ? 'lock' : 'lock_open' }}</span>
        </button>
      }
      @if (labels().length) {
        <select
          class="label-picker"
          name="label"
          aria-label="Classification of your next message"
          matTooltip="Classification"
          [ngModel]="selectedLabel()"
          (ngModelChange)="chooseLabel($event)"
          [style.color]="selectedStyle()?.fg"
          [style.background]="selectedStyle()?.bg"
        >
          @for (l of labels(); track l.id) {
            <option [value]="l.id">{{ l.marking }}</option>
          }
        </select>
      }
      <textarea
        (paste)="paste($event)"
        #box
        name="draft"
        rows="1"
        [(ngModel)]="draft"
        (input)="typed()"
        (keydown)="keydown($event)"
        [attr.aria-label]="(encrypted() ? 'Encrypted message to ' : 'Message ') + title()"
        [placeholder]="encrypted() ? 'Encrypted message' : 'Message'"
      ></textarea>
      <button mat-icon-button type="submit" aria-label="Send" [disabled]="!draft.trim()">
        <span class="material-symbols-outlined">send</span>
      </button>
    </form>
    @if (classification(); as c) {
      <div class="classification" aria-hidden="true" [style.color]="c.fg" [style.background]="c.bg">
        {{ c.marking }}
      </div>
    }
  `,
  styles: `
    .classification {
      text-align: center;
      font-weight: 700;
      letter-spacing: 0.05em;
      padding: 2px var(--ds-space-2);
      background: var(--mat-sys-surface-variant);
      color: var(--mat-sys-on-surface-variant);
    }
    /* Outside .meta, so it is not faded; the outline keeps dark markings
       visible on dark bubbles and light ones on light bubbles. */
    .marking {
      display: inline-block;
      margin-left: var(--ds-space-2);
      font-size: 0.7rem;
      font-weight: 700;
      line-height: 1.4;
      padding: 0 5px;
      border-radius: 3px;
      vertical-align: middle;
      box-shadow: 0 0 0 1px var(--mat-sys-outline);
    }
    .refused {
      display: block;
      color: var(--mat-sys-error);
      font-size: 0.8rem;
    }
    .label-picker {
      max-width: 12rem;
      font-weight: 700;
      border-radius: 4px;
      padding: 4px;
    }
    :host {
      display: flex;
      flex-direction: column;
      height: 100%;
      min-width: 0;
    }
    header {
      display: flex;
      align-items: center;
      gap: var(--ds-space-3);
      padding: var(--ds-space-3) var(--ds-space-4);
      border-bottom: 1px solid var(--ds-border);
    }
    .who {
      flex: 1;
      min-width: 0;
    }
    h2 {
      margin: 0;
      font-size: 16px;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .sub {
      color: var(--ds-text-2);
      font-size: 13px;
    }
    .body {
      flex: 1;
      display: flex;
      min-height: 0;
    }
    .people {
      width: 220px;
      border-left: 1px solid var(--ds-border);
      overflow-y: auto;
      padding: var(--ds-space-3);
    }
    .people h3 {
      margin: 0 0 var(--ds-space-2);
      font-size: 13px;
      color: var(--ds-text-2);
    }
    .people ul {
      list-style: none;
      margin: 0;
      padding: 0;
    }
    .people li {
      display: flex;
      justify-content: space-between;
      padding: var(--ds-space-1) 0;
    }
    .role {
      font-size: 11px;
      color: var(--ds-text-2);
    }
    .banner {
      margin: 0;
      padding: var(--ds-space-2) var(--ds-space-4);
      background: var(--ds-surface-raised);
      border-bottom: 1px solid var(--ds-border);
      display: flex;
      align-items: center;
      gap: var(--ds-space-2);
      flex-wrap: wrap;
    }
    select {
      font: inherit;
      color: inherit;
      background: var(--ds-surface);
      border: 1px solid var(--ds-border);
      border-radius: var(--ds-radius-sm);
      padding: var(--ds-space-1) var(--ds-space-2);
      margin-left: var(--ds-space-2);
    }
    .bubble img {
      display: block;
      max-width: min(320px, 100%);
      max-height: 320px;
      border-radius: var(--ds-radius-sm);
    }
    .file {
      display: inline-flex;
      align-items: center;
      gap: var(--ds-space-1);
    }
    .bubble a {
      color: inherit;
    }
    .transfer {
      display: flex;
      flex-direction: column;
      align-items: flex-start;
      gap: var(--ds-space-1);
      min-width: 220px;
    }
    .transfer .sub {
      font-size: 12px;
      opacity: 0.75;
    }
    progress {
      width: 100%;
    }
    .ft-off {
      padding: 10px;
      opacity: 0.4;
      cursor: help;
    }
    .file-error {
      /* Below the input, so the buttons keep their row. */
      order: 10;
      flex-basis: 100%;
      margin: 0;
      color: var(--ds-critical-text);
      font-size: 12px;
    }
    .scroll {
      flex: 1;
      overflow-y: auto;
      padding: var(--ds-space-3) var(--ds-space-4);
    }
    .note {
      text-align: center;
      color: var(--ds-text-2);
      font-size: 12px;
    }
    .messages {
      list-style: none;
      margin: 0;
      padding: 0;
      display: flex;
      flex-direction: column;
      gap: var(--ds-space-1);
    }
    li {
      /* The browser skips rendering messages off screen (long conversations). */
      content-visibility: auto;
      contain-intrinsic-size: auto 48px;
      display: flex;
      flex-direction: column;
      align-items: flex-start;
      max-width: 75%;
    }
    li.out {
      align-self: flex-end;
      align-items: flex-end;
    }
    .nick {
      font-size: 12px;
      color: var(--ds-text-2);
      margin: var(--ds-space-1) var(--ds-space-2) 0;
    }
    .bubble {
      background: var(--ds-surface-raised);
      border: 1px solid var(--ds-border);
      border-radius: var(--ds-radius);
      padding: var(--ds-space-2) var(--ds-space-3);
      white-space: pre-wrap;
      overflow-wrap: anywhere;
    }
    li.out .bubble {
      background: var(--mat-sys-primary-container);
      color: var(--mat-sys-on-primary-container);
      border-color: transparent;
    }
    .meta {
      display: inline-flex;
      gap: var(--ds-space-1);
      align-items: center;
      margin-left: var(--ds-space-2);
      font-size: 11px;
      opacity: 0.7;
      vertical-align: bottom;
    }
    .tick,
    .lock {
      font-size: 14px;
    }
    .lock.warn {
      color: var(--mat-sys-error);
    }
    .undecryptable {
      color: var(--ds-text-2);
    }
    /* On the accent background, dimmed or grey text falls below 4.5:1 (WCAG AA). */
    li.out .meta {
      opacity: 1;
    }
    li.out .undecryptable {
      color: inherit;
    }
    .lock-toggle.on {
      color: var(--ds-success, #3fb950);
    }
    .composer {
      display: flex;
      flex-wrap: wrap;
      align-items: flex-end;
      gap: var(--ds-space-2);
      padding: var(--ds-space-3) var(--ds-space-4);
      border-top: 1px solid var(--ds-border);
    }
    .editing {
      flex-basis: 100%;
      font-size: 12px;
      color: var(--ds-text-2);
    }
    textarea {
      flex: 1;
      resize: none;
      max-height: 160px;
      font: inherit;
      color: inherit;
      background: var(--ds-surface);
      border: 1px solid var(--ds-border);
      border-radius: var(--ds-radius-sm);
      padding: var(--ds-space-2) var(--ds-space-3);
      field-sizing: content;
    }
  `,
})
export class ConversationView {
  private readonly chat = inject(ChatService);
  readonly conv = input.required<Conversation>();
  readonly account = input.required<AccountSession>();
  private readonly scroll = viewChild.required<ElementRef<HTMLElement>>('scroll');
  private readonly box = viewChild.required<ElementRef<HTMLTextAreaElement>>('box');

  protected draft = '';
  protected invitee = '';
  protected readonly showPeople = signal(false);
  protected readonly inviting = signal(false);
  protected readonly fileError = signal('');
  protected readonly room = computed(() => {
    this.chat.tick();
    return this.conv().kind === 'room' ? this.account().room(this.conv().peer) : undefined;
  });
  protected readonly contacts = computed(() => (this.chat.tick(), this.account().contacts.value));
  protected readonly editing = signal<Entry | undefined>(undefined);
  private pausedTimer?: ReturnType<typeof setTimeout>;
  private atBottom = true;
  private lastCount = 0;
  private lastConv?: Conversation;

  protected readonly messages = computed(() => (this.chat.tick(), this.conv().messages.value));
  /** Only the newest messages are in the DOM; more come in as the user scrolls up. */
  private readonly window = signal(WINDOW);
  protected readonly shown = computed(() => this.messages().slice(-this.window()));
  protected readonly hidden = computed(() => Math.max(0, this.messages().length - this.window()));
  private readonly hues = signal<Record<string, number>>({});
  protected readonly loading = computed(() => (this.chat.tick(), this.conv().loading.value));
  protected readonly complete = computed(() => (this.chat.tick(), this.conv().complete.value));
  protected readonly title = computed(() => {
    this.chat.tick();
    const c = this.conv();
    const contact = this.account().contacts.value.find((x) => x.jid === c.peer);
    return contact?.name || c.peer;
  });
  protected readonly subtitle = computed(() => {
    this.chat.tick();
    const c = this.conv();
    if (c.typing.value) return 'typing…';
    if (c.kind === 'room') return this.account().room(c.peer)?.subject || c.peer;
    const p = this.account().contacts.value.find((x) => x.jid === c.peer)?.presence;
    if (!p) return 'offline';
    return [p.show === 'online' ? 'online' : p.show, p.status].filter(Boolean).join(' · ');
  });

  constructor() {
    // Keep the newest message in view, unless the user scrolled up to read history.
    afterRenderEffect(() => {
      const c = this.conv();
      const n = this.messages().length;
      const el = this.scroll().nativeElement;
      if (c !== this.lastConv) {
        this.lastConv = c;
        this.lastCount = 0;
        this.window.set(WINDOW);
        this.atBottom = true;
        this.draft = '';
        this.editing.set(undefined);
        if (n === 0) void c.loadOlder();
        this.box().nativeElement.focus();
      }
      if (n !== this.lastCount && this.atBottom) el.scrollTop = el.scrollHeight;
      this.lastCount = n;
    });
  }

  protected onScroll(): void {
    const el = this.scroll().nativeElement;
    this.atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
    if (el.scrollTop >= 80) return;
    if (this.hidden() > 0) this.showMore();
    else void this.loadOlder();
  }

  private async loadOlder(): Promise<void> {
    const el = this.scroll().nativeElement;
    const before = el.scrollHeight;
    const n = this.messages().length;
    await this.conv().loadOlder();
    // History arrives above: widen the window to show it.
    this.window.update((w) => w + this.conv().messages.value.length - n);
    // Keep the message the user was reading in place.
    requestAnimationFrame(() => (el.scrollTop += el.scrollHeight - before));
  }

  protected nickOf(m: Entry): string {
    const slash = m.from.indexOf('/');
    return slash >= 0 ? m.from.slice(slash + 1) : m.from.split('@')[0]!;
  }

  protected tickIcon(m: Entry): string {
    return m.delivery === 'delivered'
      ? 'done_all'
      : m.delivery === 'failed'
        ? 'error'
        : m.delivery === 'sending'
          ? 'schedule'
          : 'check';
  }

  protected typed(): void {
    const c = this.conv();
    c.setComposing(this.draft.length > 0);
    clearTimeout(this.pausedTimer);
    this.pausedTimer = setTimeout(() => c.setComposing(false), 5000);
  }

  protected keydown(e: KeyboardEvent): void {
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
      e.preventDefault();
      this.send();
    } else if (e.key === 'ArrowUp' && !this.draft) {
      // Up on an empty composer edits the last message we sent (XEP-0308).
      const last = [...this.messages()].reverse().find((m) => m.outgoing && m.id);
      if (last) {
        e.preventDefault();
        this.editing.set(last);
        this.draft = (last.me ? '/me ' : '') + last.body;
      }
    } else if (e.key === 'Escape' && this.editing()) {
      this.cancelEdit();
    }
  }

  protected cancelEdit(): void {
    this.editing.set(undefined);
    this.draft = '';
  }

  protected send(): void {
    const body = this.draft.trim();
    if (!body) return;
    const ed = this.editing();
    if (ed) this.conv().correct(ed, body);
    else this.conv().send(body);
    this.atBottom = true;
    this.cancelEdit();
    clearTimeout(this.pausedTimer);
  }

  /** XEP-0392 colour, readable on both themes. */
  protected nickColour(nick: string): string | null {
    const h = this.hues()[nick];
    if (h === undefined) {
      void nameHue(nick).then((v) => this.hues.update((m) => ({ ...m, [nick]: v })));
      return null;
    }
    return `oklch(from light-dark(oklch(0.5 0.14 0), oklch(0.78 0.12 0)) l c ${h.toFixed(1)})`;
  }

  protected showMore(): void {
    const el = this.scroll().nativeElement;
    const before = el.scrollHeight;
    this.window.update((n) => n + WINDOW);
    requestAnimationFrame(() => (el.scrollTop += el.scrollHeight - before));
  }

  protected isImage(url: string): boolean {
    return /\.(png|jpe?g|gif|webp|avif)$/i.test(new URL(url).pathname);
  }

  protected fileName(url: string): string {
    return decodeURIComponent(new URL(url).pathname.split('/').pop() || url);
  }

  private pickMode: 'upload' | 'direct' = 'upload';

  protected pickFor(mode: 'upload' | 'direct', input: HTMLInputElement): void {
    this.pickMode = mode;
    input.click();
  }

  protected picked(input: HTMLInputElement): void {
    for (const f of Array.from(input.files ?? []))
      if (this.pickMode === 'direct') this.direct(f);
      else this.upload(f);
    input.value = '';
  }

  private direct(f: File): void {
    this.fileError.set('');
    this.atBottom = true;
    this.account()
      .sendDirect(this.conv().peer, f)
      .catch((e: Error) =>
        this.fileError.set(`Could not send ${f.name}: ${describeTransferError(e)}`),
      );
  }

  protected size(n: number): string {
    return n < 1024
      ? `${n} B`
      : n < 1048576
        ? `${(n / 1024).toFixed(0)} KB`
        : `${(n / 1048576).toFixed(1)} MB`;
  }

  private urls = new WeakMap<Transfer, string>();

  protected blobUrl(t: Transfer): string {
    let u = this.urls.get(t);
    if (!u && t.blob) this.urls.set(t, (u = URL.createObjectURL(t.blob)));
    return u ?? '';
  }

  protected transferProblem(t: Transfer): string {
    switch (t.state) {
      case 'declined':
        return 'Declined';
      case 'cancelled':
        return 'Cancelled';
      default:
        return describeTransferError(t.error ?? 'failed');
    }
  }

  protected drop(e: DragEvent): void {
    const files = Array.from(e.dataTransfer?.files ?? []);
    if (!files.length || !this.account().upload.value) return;
    e.preventDefault();
    for (const f of files) this.upload(f);
  }

  protected paste(e: ClipboardEvent): void {
    const files = Array.from(e.clipboardData?.files ?? []);
    if (!files.length || !this.account().upload.value) return;
    e.preventDefault();
    for (const f of files) this.upload(f);
  }

  private upload(f: File): void {
    const svc = this.account().upload.value;
    if (!svc) return;
    this.fileError.set('');
    if (svc.maxSize !== undefined && f.size > svc.maxSize) {
      this.fileError.set(
        `${f.name} is larger than the server allows (${Math.floor(svc.maxSize / 1048576)} MB).`,
      );
      return;
    }
    this.atBottom = true;
    this.conv()
      .sendFile(f, svc)
      .catch((e: Error) => this.fileError.set(`Could not send ${f.name}: ${e.message}`));
  }

  private readonly dialog = inject(MatDialog);
  protected readonly isBlocked = computed(
    () => (this.chat.tick(), this.account().blocked.value.includes(this.conv().peer)),
  );

  protected readonly omemoReady = computed(
    () => (this.chat.tick(), !!this.account().omemoReady.value),
  );
  protected readonly encrypted = computed(() => (this.chat.tick(), this.conv().encrypt.value));
  /** The markings this account may use (XEP-0258); empty without labels. */
  protected readonly labels = computed(
    () => (this.chat.tick(), this.account().labels.value.labels),
  );
  protected readonly selectedLabel = computed(
    () => (this.chat.tick(), this.conv().selectedLabel()?.id ?? ''),
  );
  protected readonly selectedStyle = computed(() =>
    this.labels().find((l) => l.id === this.selectedLabel()),
  );
  /**
   * The highest marking among the messages shown and the one chosen for the
   * next message, shown at the top and bottom of the conversation.
   */
  protected readonly classification = computed(() => {
    const cat = this.labels();
    if (!cat.length) return undefined;
    const rank = (id?: string) => cat.findIndex((l) => l.id === id);
    let best = this.selectedStyle();
    for (const m of this.shown()) {
      if (!m.label) continue;
      const r = rank(m.label.id);
      // A marking outside our catalogue is above anything we may use.
      if (r < 0 || r > rank(best?.id)) best = r < 0 ? m.label : cat[r];
      if (r < 0) break;
    }
    return best;
  });

  protected chooseLabel(id: string): void {
    this.conv().label.set(id || undefined);
    this.chat.tick.update((n) => n + 1);
  }
  /** Encryption can be switched on: our keys are ready, and it is 1:1 or an eligible room. */
  protected readonly canEncrypt = computed(() => {
    this.chat.tick();
    if (!this.account().omemoReady.value) return false;
    const c = this.conv();
    return c.kind === 'chat' || !!this.account().room(c.peer)?.omemo || c.encrypt.value;
  });
  protected readonly encryptProblem = computed(() => {
    this.chat.tick();
    const e = this.conv().encryptError.value;
    if (!e) return undefined;
    if (e instanceof OmemoError) {
      if (e.code === 'undecided')
        return {
          text: 'Not sent: there are new encryption keys to decide on.',
          keysFor: e.devices[0]?.jid,
        };
      if (e.code === 'no-devices' || e.code === 'no-trusted-devices')
        return {
          text: `Not sent: ${e.message} Turn encryption off to send it unencrypted.`,
          keysFor: e.code === 'no-trusted-devices' ? this.conv().peer : undefined,
        };
      return { text: `Not sent: ${e.message}` };
    }
    return { text: `Not sent: ${describeError(e)}` };
  });

  protected toggleEncryption(): void {
    void this.account().setEncrypted(this.conv().peer, !this.conv().encrypt.value);
  }

  protected lockLabel(m: Entry): string {
    switch (m.encryption) {
      case 'verified':
        return m.outgoing ? 'End-to-end encrypted' : 'End-to-end encrypted, verified sender';
      case 'blind':
        return 'End-to-end encrypted, sender’s key not verified';
      case 'untrusted':
        return 'End-to-end encrypted with a key you have not trusted';
      default:
        return '';
    }
  }

  protected showKeys(jid: string): void {
    this.dialog.open(KeysDialog, { data: { account: this.account(), jid } });
  }

  protected showProfile(): void {
    this.dialog.open(ProfileDialog, { data: { account: this.account(), jid: this.conv().peer } });
  }

  protected async blockPeer(report?: 'spam'): Promise<void> {
    const peer = this.conv().peer;
    const q = report
      ? `Block ${peer} and report it as spam to your server's moderators?`
      : `Block ${peer}? You will not get their messages or presence.`;
    if (!confirm(q)) return;
    try {
      await this.account().block(peer, report);
      if (report) this.chat.selected.set(undefined);
    } catch (e) {
      alert(describeError(e));
    }
  }

  protected sendInvite(): void {
    if (!this.invitee) return;
    this.account().invite(this.conv().peer, this.invitee);
    this.invitee = '';
    this.inviting.set(false);
  }

  protected rejoin(): void {
    const r = this.room();
    if (r)
      void this.account()
        .join(r.jid, r.nick, { bookmark: false })
        .catch(() => undefined);
  }

  protected leave(): void {
    this.account().leave(this.conv().peer);
    this.chat.selected.set(undefined);
  }
}
