/** The widget's templates: plain functions of what they show and what to call back. */
import { html, nothing } from 'lit';
import { live } from 'lit/directives/live.js';
import type { DeviceInfo, Entry } from '@xmppd/chat-state';
import type { LoginMethod } from '@xmppd/xmpp';
import { icon, LOCK, LOCK_OPEN, SEND } from './icons';

export const centered = (content: unknown) => html`<div class="center">${content}</div>`;

export const errorLine = (message: string) =>
  message ? html`<p class="error" role="alert">${message}</p>` : nothing;

export interface SignInView {
  sso: LoginMethod[];
  password: boolean;
  busy: boolean;
  error: string;
  /** The sign-in banner's paragraphs (ISM-0408). */
  banner: string[];
  onSso(m: LoginMethod): void;
  onPassword(e: SubmitEvent): void;
}

export function signInView(v: SignInView) {
  const ssoButton = (m: LoginMethod) =>
    html`<button class="primary" ?disabled=${v.busy} @click=${() => v.onSso(m)}>
      ${m.label || 'Single sign-on'}
    </button>`;
  const passwordForm = html`<form @submit=${v.onPassword}>
    <input
      name="user"
      autocomplete="username"
      placeholder="Username"
      aria-label="Username"
      required
    />
    <input
      name="password"
      type="password"
      autocomplete="current-password"
      placeholder="Password"
      aria-label="Password"
      required
    />
    <button class="primary" type="submit" ?disabled=${v.busy}>Sign in</button>
  </form>`;
  return centered(html`
    <h2>Sign in to chat</h2>
    ${
      v.banner.length
        ? html`<section class="banner" aria-label="Before you sign in">
            ${v.banner.map((p) => html`<p>${p}</p>`)}
          </section>`
        : nothing
    }
    ${v.sso.map(ssoButton)} ${v.password ? passwordForm : nothing} ${errorLine(v.error)}
  `);
}

export function headerView(title: string, subtitle: string, busy: boolean, onSignOut: () => void) {
  return html`<header>
    <div class="who">
      <h2>${title}</h2>
      <span class="sub" aria-live="polite">${subtitle}</span>
    </div>
    <button class="text" ?disabled=${busy} @click=${onSignOut}>Sign out</button>
  </header>`;
}

const time = (d: Date) => d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

const encryptedMark = html`<span role="img" aria-label="End-to-end encrypted">${icon(LOCK)}</span>`;

/** One message; nick is set for others' messages in a room. */
export function messageView(m: Entry, nick: string) {
  const decrypted = !!m.encryption && m.encryption !== 'failed';
  const classes = [m.outgoing ? 'out' : '', m.encryption === 'failed' ? 'failed' : ''].join(' ');
  const notSent = m.outgoing && m.delivery === 'failed' ? ' · not sent' : '';
  return html`<li class=${classes}>
    ${nick ? html`<div class="nick">${nick}</div>` : nothing}
    <div class="bubble">
      <span class="text">${messageBody(m, nick)}</span>
      <span class="meta">${decrypted ? encryptedMark : nothing}${time(m.time)}${notSent}</span>
    </div>
  </li>`;
}

function messageBody(m: Entry, nick: string) {
  if (m.me) {
    const who = m.outgoing ? 'you' : nick || m.from.split('@')[0];
    return html`<em>* ${who} ${m.body}</em>`;
  }
  // aesgcm:// links are not openable in a browser; show them as text.
  if (m.file && !m.file.startsWith('aesgcm:'))
    return html`<a href=${m.file} target="_blank" rel="noopener noreferrer">${m.body}</a>`;
  return m.body;
}

export function trustPromptView(
  devices: DeviceInfo[],
  decide: (trust: 'blind' | 'distrusted') => void,
) {
  const fingerprint = (d: DeviceInfo) => d.fingerprint.match(/.{1,8}/g)?.join(' ');
  return html`<div class="trust" role="alert">
    <strong>New encryption keys.</strong> Your message was not sent. Trust these keys only if you
    expected them (e.g. a new device):
    ${devices.map((d) => html`<code>${d.jid}: ${fingerprint(d)}</code>`)}
    <button class="text" @click=${() => decide('blind')}>Trust and continue</button>
    <button class="text" @click=${() => decide('distrusted')}>Distrust</button>
  </div>`;
}

export interface ComposerView {
  draft: string;
  peerName: string;
  /** undefined: encryption is not available here, so no toggle. */
  encrypted?: boolean;
  onToggleEncryption(): void;
  onInput(text: string): void;
  onSend(e: Event): void;
}

export function composerView(v: ComposerView) {
  const on = !!v.encrypted;
  const toggle =
    v.encrypted === undefined
      ? nothing
      : html`<button
          type="button"
          class="lock ${on ? 'on' : ''}"
          aria-pressed=${on}
          aria-label=${on ? 'End-to-end encrypted. Turn off' : 'Not encrypted. Turn on end-to-end encryption'}
          title=${on ? 'End-to-end encrypted (OMEMO)' : 'Not end-to-end encrypted'}
          @click=${v.onToggleEncryption}
        >
          ${icon(on ? LOCK : LOCK_OPEN)}
        </button>`;
  const keydown = (e: KeyboardEvent) => {
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) v.onSend(e);
  };
  return html`<form class="compose" @submit=${v.onSend}>
    ${toggle}
    <textarea
      rows="1"
      .value=${live(v.draft)}
      @input=${(e: InputEvent) => v.onInput((e.target as HTMLTextAreaElement).value)}
      @keydown=${keydown}
      placeholder=${on ? 'Encrypted message' : 'Message'}
      aria-label=${(on ? 'Encrypted message to ' : 'Message ') + v.peerName}
    ></textarea>
    <button type="submit" aria-label="Send">${icon(SEND)}</button>
  </form>`;
}
