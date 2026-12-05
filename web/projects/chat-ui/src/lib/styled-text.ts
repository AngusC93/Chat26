import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { NgTemplateOutlet } from '@angular/common';
import { Block, Span, styleBody } from '@xmppd/xmpp';

/** Splits plain text into text and https/http links. */
export function linkify(text: string): { text: string; link?: string }[] {
  const out: { text: string; link?: string }[] = [];
  let last = 0;
  for (const m of text.matchAll(/\bhttps?:\/\/[^\s<>"']+[^\s<>"'.,;:!?)\]]/g)) {
    if (m.index > last) out.push({ text: text.slice(last, m.index) });
    out.push({ text: m[0], link: m[0] });
    last = m.index + m[0].length;
  }
  if (last < text.length) out.push({ text: text.slice(last) });
  return out;
}

/**
 * A message body with XEP-0393 styling and links. Markup stays visible
 * (as the XEP recommends), dimmed, so nothing the sender typed is lost.
 * Everything is rendered as text nodes: nothing from the body becomes HTML.
 */
@Component({
  selector: 'xc-styled-text',
  imports: [NgTemplateOutlet],
  changeDetection: ChangeDetectionStrategy.OnPush,
  // prettier-ignore
  template: `<ng-template #blocksT let-blocks>@for (b of blocks; track $index) {@switch (b.kind) {@case ('pre') {<pre>{{ b.text }}</pre>} @case ('quote') {<blockquote><ng-container *ngTemplateOutlet="blocksT; context: { $implicit: b.blocks }" /></blockquote>} @default {<span class="line">@for (s of b.spans; track $index) {<ng-container *ngTemplateOutlet="spanT; context: { $implicit: s }" />}</span>@if (!$last) {{{ '\n' }}}}}}</ng-template><ng-template #spanT let-s>@switch (s.kind) {@case ('strong') {<strong><i class="mk">*</i>{{ s.text }}<i class="mk">*</i></strong>} @case ('emphasis') {<em><i class="mk">_</i>{{ s.text }}<i class="mk">_</i></em>} @case ('strike') {<s><i class="mk">~</i>{{ s.text }}<i class="mk">~</i></s>} @case ('code') {<code>{{ s.text }}</code>} @default {@for (seg of links(s.text); track $index) {@if (seg.link) {<a [href]="seg.link" target="_blank" rel="noopener noreferrer">{{ seg.text }}</a>} @else {{{ seg.text }}}}}}</ng-template><ng-container *ngTemplateOutlet="blocksT; context: { $implicit: blocks() }" />`,
  styles: `
    :host {
      white-space: pre-wrap;
    }
    .mk {
      font-style: normal;
      opacity: 0.45;
    }
    pre,
    code {
      font-family: var(--ds-font-mono);
      font-size: 0.92em;
    }
    pre {
      margin: var(--ds-space-1) 0;
      padding: var(--ds-space-2);
      border-radius: var(--ds-radius-sm);
      background: color-mix(in srgb, currentColor 8%, transparent);
      overflow-x: auto;
    }
    blockquote {
      margin: var(--ds-space-1) 0;
      padding-left: var(--ds-space-2);
      border-left: 3px solid color-mix(in srgb, currentColor 35%, transparent);
      opacity: 0.85;
    }
    a {
      color: inherit;
    }
  `,
})
export class StyledText {
  readonly body = input.required<string>();
  protected readonly blocks = computed<Block[]>(() => styleBody(this.body()));
  protected links(text: string) {
    return linkify(text);
  }
  protected readonly _span?: Span;
}
