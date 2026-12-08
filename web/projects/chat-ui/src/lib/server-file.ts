import { ChangeDetectionStrategy, Component, effect, inject, input, signal } from '@angular/core';
import { ChatService } from './chat.service';
import { describeError } from './errors';

/**
 * A shared file: an image shown inline, or a link. A marked file on this
 * server needs a download ticket, fetched first (AccountSession.fileUrl).
 */
@Component({
  selector: 'xc-server-file',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (problem()) {
      <span class="file problem" role="alert"
        ><span class="material-symbols-outlined">block</span> {{ name() }}: {{ problem() }}</span
      >
    } @else if (!src()) {
      <span class="file"
        ><span class="material-symbols-outlined">description</span> {{ name() }}…</span
      >
    } @else if (image()) {
      <a [href]="src()" target="_blank" rel="noopener noreferrer"
        ><img [src]="src()" alt="Image" loading="lazy"
      /></a>
    } @else {
      <a class="file" [href]="src()" target="_blank" rel="noopener noreferrer"
        ><span class="material-symbols-outlined">description</span> {{ name() }}</a
      >
    }
  `,
  styles: `
    :host {
      display: contents;
    }
    .problem {
      color: var(--mat-sys-error);
    }
  `,
})
export class ServerFile {
  private readonly chat = inject(ChatService);
  readonly url = input.required<string>();
  readonly image = input(false);
  readonly name = input('file');
  protected readonly src = signal('');
  protected readonly problem = signal('');

  constructor() {
    effect(() => {
      const link = this.url();
      const account = this.chat.selected()?.account;
      this.src.set('');
      this.problem.set('');
      const resolved = account ? account.fileUrl(link) : Promise.resolve(link);
      resolved.then(
        (u) => {
          if (this.url() === link) this.src.set(u);
        },
        (e: unknown) => {
          if (this.url() !== link) return;
          this.problem.set(
            /forbidden/.test(String(e)) ? 'not cleared for its marking' : describeError(e),
          );
        },
      );
    });
  }
}
