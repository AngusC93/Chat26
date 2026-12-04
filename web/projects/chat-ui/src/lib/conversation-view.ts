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
import { AccountSession, Conversation, Entry } from '@xmppd/chat-state';
import { ChatService } from './chat.service';

@Component({
  selector: 'xc-conversation',
  imports: [DatePipe, FormsModule, MatButtonModule, MatTooltipModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <header>
      <div class="who">
        <h2>{{ title() }}</h2>
        <span class="sub" aria-live="polite">{{ subtitle() }}</span>
      </div>
      @if (conv().kind === 'room') {
        <button mat-button (click)="leave()">Leave</button>
      }
    </header>
    <div class="scroll" #scroll (scroll)="onScroll()">
      @if (loading()) {
        <p class="note">Loading history…</p>
      } @else if (complete()) {
        <p class="note">Start of the conversation</p>
      }
      <ol class="messages" aria-live="polite" aria-relevant="additions">
        @for (m of messages(); track m.key) {
          <li [class.out]="m.outgoing" [class.me]="m.me">
            @if (conv().kind === 'room' && !m.outgoing) {
              <span class="nick">{{ nickOf(m) }}</span>
            }
            <div class="bubble">
              @if (m.me) {
                <em>* {{ m.outgoing ? 'you' : nickOf(m) }} {{ m.body }}</em>
              } @else {
                <span class="body">{{ m.body }}</span>
              }
              <span class="meta">
                @if (m.edited) {
                  <span>edited</span>
                }
                <time [attr.datetime]="m.time.toISOString()">{{ m.time | date: 'shortTime' }}</time>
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
    <form class="composer" (ngSubmit)="send()">
      @if (editing()) {
        <div class="editing">
          Editing message
          <button mat-button type="button" (click)="cancelEdit()">Cancel</button>
        </div>
      }
      <textarea
        #box
        name="draft"
        rows="1"
        [(ngModel)]="draft"
        (input)="typed()"
        (keydown)="keydown($event)"
        [attr.aria-label]="'Message ' + title()"
        placeholder="Message"
      ></textarea>
      <button mat-icon-button type="submit" aria-label="Send" [disabled]="!draft.trim()">
        <span class="material-symbols-outlined">send</span>
      </button>
    </form>
  `,
  styles: `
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
    .tick {
      font-size: 14px;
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
  protected readonly editing = signal<Entry | undefined>(undefined);
  private pausedTimer?: ReturnType<typeof setTimeout>;
  private atBottom = true;
  private lastCount = 0;
  private lastConv?: Conversation;

  protected readonly messages = computed(() => (this.chat.tick(), this.conv().messages.value));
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
    if (c.kind === 'room') return c.peer;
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
    if (el.scrollTop < 80) void this.loadOlder();
  }

  private async loadOlder(): Promise<void> {
    const el = this.scroll().nativeElement;
    const before = el.scrollHeight;
    await this.conv().loadOlder();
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

  protected leave(): void {
    this.account().leave(this.conv().peer);
    this.chat.selected.set(undefined);
  }
}
