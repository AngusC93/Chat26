import {
  ChangeDetectionStrategy,
  Component,
  DestroyRef,
  computed,
  effect,
  inject,
  input,
  signal,
} from '@angular/core';
import { MatButtonModule } from '@angular/material/button';
import { fetchEncryptedFile } from '@xmppd/omemo';
import { ChatService } from './chat.service';

const IMAGE = /\.(png|jpe?g|gif|webp|avif)$/i;
const TYPES: Record<string, string> = {
  png: 'image/png',
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  gif: 'image/gif',
  webp: 'image/webp',
  avif: 'image/avif',
};

/**
 * A file shared encrypted (aesgcm://): fetched and decrypted in the browser.
 * Images show at once; other files are fetched when the user saves them.
 */
@Component({
  selector: 'xc-encrypted-file',
  imports: [MatButtonModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (url(); as u) {
      @if (image()) {
        <a [href]="u" target="_blank" rel="noopener"><img [src]="u" [alt]="name()" /></a>
      } @else {
        <a mat-button [href]="u" [download]="name()">Save {{ name() }}</a>
      }
    } @else {
      <span class="file">
        <span class="material-symbols-outlined">enhanced_encryption</span>
        {{ name() }}
        @if (problem()) {
          <span class="problem" role="alert">{{ problem() }}</span>
        } @else if (busy()) {
          <span class="sub">Decrypting…</span>
        } @else {
          <button mat-button (click)="load()">Open</button>
        }
      </span>
    }
  `,
  styles: `
    img {
      max-width: min(320px, 100%);
      max-height: 320px;
      border-radius: var(--ds-radius-sm);
      display: block;
    }
    .file {
      display: inline-flex;
      align-items: center;
      gap: var(--ds-space-1);
    }
    .sub {
      color: var(--ds-text-2);
      font-size: 13px;
    }
    .problem {
      color: var(--mat-sys-error);
      font-size: 13px;
    }
  `,
})
export class EncryptedFile {
  private readonly chat = inject(ChatService);
  readonly link = input.required<string>();
  protected readonly url = signal<string | undefined>(undefined);
  protected readonly busy = signal(false);
  protected readonly problem = signal('');
  protected readonly name = computed(() => {
    const path = this.link().split('#')[0]!;
    try {
      return decodeURIComponent(path.slice(path.lastIndexOf('/') + 1)) || 'file';
    } catch {
      return 'file';
    }
  });
  protected readonly image = computed(() => IMAGE.test(this.name()));

  constructor() {
    effect(() => {
      if (this.image()) void this.load();
    });
    inject(DestroyRef).onDestroy(() => {
      const u = this.url();
      if (u) URL.revokeObjectURL(u);
    });
  }

  protected async load(): Promise<void> {
    if (this.busy() || this.url()) return;
    this.busy.set(true);
    this.problem.set('');
    try {
      const account = this.chat.selected()?.account;
      const bytes = await fetchEncryptedFile(this.link(), undefined, (u) =>
        account ? account.fileUrl(u) : Promise.resolve(u),
      );
      const ext = this.name().split('.').pop()?.toLowerCase() ?? '';
      const blob = new Blob([bytes as BlobPart], {
        type: TYPES[ext] ?? 'application/octet-stream',
      });
      this.url.set(URL.createObjectURL(blob));
    } catch (e) {
      this.problem.set(e instanceof Error ? e.message : String(e));
    } finally {
      this.busy.set(false);
    }
  }
}
