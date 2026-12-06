/**
 * <xmpp-chat-widget>: one conversation (a contact or a room) with sign-in,
 * end-to-end encryption and its trust prompts, for any web page. See README.md.
 *
 *   <script src="https://chat.example.com/chat/widget.js"></script>
 *   <xmpp-chat-widget with="support@example.com" theme="dark"></xmpp-chat-widget>
 *
 * In isolated mode this element only renders an iframe of /chat/widget, where
 * a second instance (with `bridge`) does the work; see bridge.ts.
 */
import { html, LitElement, nothing, PropertyValues, unsafeCSS } from 'lit';
import {
  AccountSession,
  ChatClient,
  Conversation,
  IdbSecretStore,
  OmemoError,
  popupCallback,
  sessionEnded,
  ssoPopup,
  ssoLogoutUrl,
  watchIdle,
  type DeviceInfo,
} from '@xmppd/chat-state';
import { bannerParagraphs, bare, loginInfo, type LoginInfo, type LoginMethod } from '@xmppd/xmpp';
import {
  frameGuest,
  FrameHost,
  frameUrl,
  postToParent,
  type Command,
  type FrameGuest,
  type Theme,
} from './bridge';
import { agentId, isRoom, messageDetail } from './helpers';
import styles from './styles.css';
import {
  centered,
  composerView,
  errorLine,
  headerView,
  messageView,
  signInView,
  trustPromptView,
} from './views';

export type { Theme };

/** Where this script was loaded from: the default server. */
const scriptHost = (() => {
  const src = (document.currentScript as HTMLScriptElement | null)?.src;
  try {
    return src ? new URL(src).host : undefined;
  } catch {
    return undefined;
  }
})();

/** This page is a sign-in popup coming back: hand the result to the opener and close. */
const inPopup = popupCallback();

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

type Phase = 'starting' | 'unavailable' | 'signed-out' | 'ready';

export class XmppChatWidget extends LitElement {
  static override styles = unsafeCSS(styles);

  static override properties = {
    server: { type: String },
    with: { type: String },
    theme: { type: String, reflect: true },
    isolated: { type: Boolean },
    bridge: { type: Boolean },
    ssoRedirect: { type: String, attribute: 'sso-redirect' },
  };

  // declare: class fields would shadow Lit's reactive accessors.
  /** Web host (host[:port]) of the XMPP server. */
  declare server?: string;
  /** The contact or room to show. */
  declare with?: string;
  declare theme: Theme;
  /** Run in an iframe served by the XMPP server, out of the host page's reach. */
  declare isolated: boolean;
  /** We are that iframe: take commands from, and report to, the embedding page. */
  declare bridge: boolean;
  /** A page of the host's origin for the sign-in popup to return to. */
  declare ssoRedirect?: string;

  // Isolated mode, host page side.
  private frameHost?: FrameHost;
  /** Computed once: later changes go to the frame as commands, not reloads. */
  private frameSrc?: string;
  // Isolated mode, iframe side.
  private guest?: FrameGuest;

  // Session.
  private phase: Phase = 'starting';
  private info?: LoginInfo;
  private client?: ChatClient;
  private account?: AccountSession;
  /** Bumped when a session ends, so work started for it stops at its next step. */
  private generation = 0;
  private busy = false;
  private error = '';

  // The open conversation.
  private conv?: Conversation;
  private draft = '';
  private trustPrompt: DeviceInfo[] = [];
  /** Messages already reported in `message` events. */
  private seen = 0;

  /** Undo lists: for the element's time in the page, the account, the conversation. */
  private pageSubs: (() => void)[] = [];
  private accountSubs: (() => void)[] = [];
  private convSubs: (() => void)[] = [];

  constructor() {
    super();
    this.theme = 'dark';
    this.isolated = false;
    this.bridge = false;
  }

  private get serverHost(): string {
    return this.server || scriptHost || location.host;
  }

  /* ---------- lifecycle ---------- */

  override connectedCallback(): void {
    super.connectedCallback();
    if (inPopup) return;
    if (this.isolated) this.frameHost = new FrameHost(this, `https://${this.serverHost}`);
    if (this.bridge) this.becomeGuest();
    // Moved within the page: pick the session up again.
    if (this.client) void this.client.wake();
  }

  override disconnectedCallback(): void {
    super.disconnectedCallback();
    this.frameHost?.dispose();
    this.guest?.stop();
    for (const undo of this.pageSubs.splice(0)) undo();
    this.client?.suspend();
  }

  protected override firstUpdated(): void {
    if (!inPopup && !this.isolated) void this.start();
  }

  protected override updated(changed: PropertyValues<this>): void {
    if (this.isolated) {
      if (changed.has('theme')) this.frameHost?.command('theme', this.theme);
      if (changed.has('with') && this.with) this.frameHost?.command('open', this.with);
      return;
    }
    if (changed.has('with') && changed.get('with') !== undefined && this.account)
      void this.openConversation();
  }

  /* ---------- public API ---------- */

  /** Shows the conversation with jid (a contact or a room). */
  open(jid: string): void {
    if (this.isolated) return this.frameHost?.command('open', jid);
    this.with = jid;
  }

  /** Single sign-on if that is the only way in; otherwise focuses the form. */
  async signIn(): Promise<void> {
    if (this.isolated) return this.frameHost?.command('signIn');
    const sso = this.ssoMethods();
    if (sso.length === 1 && !this.passwordAllowed()) return this.signInWithSso(sso[0]!);
    this.renderRoot.querySelector<HTMLInputElement>('input[name=user]')?.focus();
  }

  /**
   * Signs out and, after a single sign-on, ends the provider's session too
   * in a popup (single logout; the host page stays). idpLogout is false when
   * the server ended the session. keepKeys keeps the encryption keys, for
   * the idle lock.
   */
  async signOut(idpLogout = true, keepKeys = false): Promise<void> {
    if (this.isolated) return this.frameHost?.command('signOut');
    if (this.phase !== 'ready' || this.busy) return;
    // Opened before any await, so popup blockers see the user's click.
    const logout = idpLogout ? ssoLogoutUrl() : undefined;
    if (logout) open(logout, 'xmppd-sso', 'popup,width=520,height=680');
    this.busy = true;
    this.requestUpdate();
    try {
      await this.client?.signOut({ keepKeys });
    } catch {
      // Offline or the like: the local session ends all the same.
    } finally {
      this.busy = false;
      this.endSession();
    }
  }

  /* ---------- isolated mode, iframe side ---------- */

  private becomeGuest(): void {
    this.guest = frameGuest((command: Command, arg?: string) => {
      if (command === 'open' && arg) this.open(arg);
      if (command === 'theme' && arg) this.theme = arg as Theme;
      if (command === 'signIn') void this.signIn();
      if (command === 'signOut') void this.signOut();
    });
    this.with ??= this.guest.with;
    if (this.guest.theme) this.theme = this.guest.theme;
  }

  /** A DOM event on the element, and in the iframe also a message to the embedding page. */
  private emit(event: string, detail?: unknown): void {
    this.dispatchEvent(new CustomEvent(event, { detail, bubbles: true, composed: true }));
    if (this.guest?.parentOrigin) postToParent(this.guest.parentOrigin, event, detail);
  }

  /* ---------- session ---------- */

  private async start(): Promise<void> {
    this.info = await loginInfo(this.serverHost);
    if (!this.info) {
      this.error = `Cannot reach the chat server at ${this.serverHost}.`;
      return this.setPhase('unavailable');
    }
    this.client = new ChatClient({
      homeUrl: `wss://${this.serverHost}/xmpp-websocket`,
      homeDomain: this.info.domain ?? this.serverHost.split(':')[0]!,
      secrets: new IdbSecretStore(),
      agentId: agentId(),
      remember: {
        get: () => localStorage.getItem('xc.home') ?? undefined,
        set: (v) => (v ? localStorage.setItem('xc.home', v) : localStorage.removeItem('xc.home')),
      },
    });
    this.followPage();
    if (await this.client.restore()) await this.signedIn();
    else this.setPhase('signed-out');
  }

  /** Suspend with the page, and report visibility (client state indication, read markers). */
  private followPage(): void {
    const onHide = () => this.client?.suspend();
    const onShow = (e: PageTransitionEvent) => e.persisted && void this.client?.wake();
    const onVisibility = () => {
      this.client?.setVisible(document.visibilityState === 'visible');
      this.markRead();
    };
    addEventListener('pagehide', onHide);
    addEventListener('pageshow', onShow);
    document.addEventListener('visibilitychange', onVisibility);
    this.pageSubs.push(
      () => removeEventListener('pagehide', onHide),
      () => removeEventListener('pageshow', onShow),
      () => document.removeEventListener('visibilitychange', onVisibility),
    );
  }

  private ssoMethods(): LoginMethod[] {
    return (this.info?.methods ?? []).filter((m) => m.kind === 'oidc');
  }

  private passwordAllowed(): boolean {
    return (this.info?.methods ?? []).some((m) => m.kind === 'password');
  }

  private async signInWithSso(m: LoginMethod): Promise<void> {
    await this.signingIn(async () => {
      const r = await ssoPopup(m, this.ssoRedirect ?? location.origin + location.pathname);
      await this.client!.signIn(r.username, { oauthToken: r.idToken });
    });
  }

  private async signInWithPassword(e: SubmitEvent): Promise<void> {
    e.preventDefault();
    const form = new FormData(e.target as HTMLFormElement);
    await this.signingIn(
      () =>
        this.client!.signIn(String(form.get('user')).trim(), {
          password: String(form.get('password')),
        }),
      (m) => (/not-authorized|credentials/.test(m) ? 'Wrong username or password.' : m),
    );
  }

  private async signingIn(
    attempt: () => Promise<unknown>,
    explain: (m: string) => string = (m) => m,
  ): Promise<void> {
    this.error = '';
    this.busy = true;
    this.requestUpdate();
    try {
      await attempt();
      await this.signedIn();
    } catch (e) {
      this.error = explain(message(e));
    } finally {
      this.busy = false;
      this.requestUpdate();
    }
  }

  private async signedIn(): Promise<void> {
    const a = this.client!.home!;
    this.account = a;
    this.error = '';
    this.setPhase('ready');
    this.client!.setVisible(document.visibilityState === 'visible');
    const refresh = () => this.requestUpdate();
    this.accountSubs.push(
      a.contacts.subscribe(refresh),
      a.rooms.subscribe(refresh),
      a.omemoReady.subscribe(refresh),
      // The server ended the session (account removed, token revoked): the
      // library would retry for ever; sign out and say so instead.
      a.error.subscribe((err) => {
        if (sessionEnded(err)) void this.sessionEndedByServer();
      }),
    );
    // The idle lock (ISM-0428). Input inside the widget reaches the
    // document too: the events are composed.
    const secs = this.info?.idle_lock_seconds;
    if (secs) this.accountSubs.push(watchIdle(secs * 1000, () => void this.idleLock(secs)));
    this.emit('signedin', { jid: a.id });
    await this.openConversation();
  }

  private async sessionEndedByServer(): Promise<void> {
    await this.signOut(false);
    this.error = 'You were signed out. Sign in again to continue.';
    this.requestUpdate();
  }

  private async idleLock(secs: number): Promise<void> {
    await this.signOut(false, true);
    const mins = Math.round(secs / 60);
    this.error = `Signed out after ${mins > 1 ? `${mins} minutes` : mins === 1 ? '1 minute' : `${secs} seconds`} without activity. Sign in again to continue.`;
    this.requestUpdate();
  }

  /** Back to the sign-in form, with nothing of the last user left on screen. */
  private endSession(): void {
    this.generation++;
    this.closeConversation();
    for (const undo of this.accountSubs.splice(0)) undo();
    this.account = undefined;
    this.draft = '';
    this.error = '';
    this.setPhase('signed-out');
    this.emit('unread', { count: 0 });
    this.emit('signedout');
  }

  private setPhase(p: Phase): void {
    this.phase = p;
    this.requestUpdate();
  }

  /* ---------- the conversation ---------- */

  private async openConversation(): Promise<void> {
    this.closeConversation();
    const a = this.account;
    if (!a || !this.with) return this.requestUpdate();
    const generation = this.generation;
    const ended = () => generation !== this.generation;
    const jid = bare(this.with);
    let conv: Conversation;
    try {
      await this.online(a, ended);
      if (ended()) return;
      conv = (await isRoom(a, jid))
        ? await a.join(jid, a.id.split('@')[0]!, { bookmark: false })
        : a.open(jid);
    } catch (e) {
      if (!ended()) this.error = message(e);
      return this.requestUpdate();
    }
    if (ended()) return;
    this.conv = conv;
    this.seen = conv.messages.value.length;
    this.followConversation(conv);
    if (conv.messages.value.length === 0) await conv.loadOlder().catch(() => undefined);
    this.requestUpdate();
    await this.updateComplete;
    this.scrollDown();
  }

  /** Resolves once the account is online, or once the session ends. */
  private online(a: AccountSession, ended: () => boolean): Promise<void> {
    if (a.connection?.status === 'online') return Promise.resolve();
    return new Promise((resolve) => {
      const stop = a.status.subscribe((s) => {
        if ((s === 'online' && a.connection) || ended()) {
          stop();
          resolve();
        }
      });
    });
  }

  private followConversation(c: Conversation): void {
    const refresh = () => this.requestUpdate();
    this.convSubs.push(
      c.messages.subscribe((list) => {
        for (const m of list.slice(this.seen))
          if (!m.outgoing) this.emit('message', messageDetail(m));
        this.seen = list.length;
        this.markRead();
        refresh();
        void this.updateComplete.then(() => this.scrollDown());
      }),
      c.unread.subscribe((n) => this.emit('unread', { count: n })),
      c.typing.subscribe(refresh),
      c.encrypt.subscribe(refresh),
      c.encryptError.subscribe((e) => this.onEncryptError(e)),
    );
  }

  private closeConversation(): void {
    for (const undo of this.convSubs.splice(0)) undo();
    this.conv = undefined;
    this.trustPrompt = [];
  }

  private send(e?: Event): void {
    e?.preventDefault();
    const body = this.draft.trim();
    if (!body || !this.conv) return;
    this.conv.send(body);
    this.draft = '';
    this.requestUpdate();
  }

  private markRead(): void {
    if (this.conv && document.visibilityState === 'visible') this.conv.markRead();
  }

  private scrollDown(): void {
    const ol = this.renderRoot.querySelector('ol');
    if (ol) ol.scrollTop = ol.scrollHeight;
  }

  /** Near the top: load older history, keeping the view where it was. */
  private onScroll(e: Event): void {
    const ol = e.target as HTMLElement;
    const c = this.conv;
    if (ol.scrollTop >= 40 || !c || c.complete.value || c.loading.value) return;
    const before = ol.scrollHeight;
    void c
      .loadOlder()
      .then(() => this.updateComplete)
      .then(() => (ol.scrollTop += ol.scrollHeight - before));
  }

  private onEncryptError(e: unknown): void {
    this.trustPrompt = e instanceof OmemoError && e.code === 'undecided' ? e.devices : [];
    // Put the unsent text back, so it can go again after a decision.
    const failed = this.conv?.messages.value.findLast((m) => m.outgoing && m.delivery === 'failed');
    if (e && failed && !this.draft) this.draft = failed.body;
    this.requestUpdate();
  }

  private async decide(trust: 'blind' | 'distrusted'): Promise<void> {
    const omemo = this.account?.omemo;
    if (!omemo) return;
    for (const d of this.trustPrompt) await omemo.setTrust(d.jid, d.fingerprint, trust);
    this.trustPrompt = [];
    this.conv?.encryptError.set(undefined);
    this.requestUpdate();
  }

  /* ---------- what to show ---------- */

  private peerName(): string {
    const a = this.account;
    const c = this.conv;
    if (!a || !c) return this.with ?? '';
    if (c.kind === 'room') return a.room(c.peer)?.name || c.peer.split('@')[0]!;
    return a.contacts.value.find((x) => x.jid === c.peer)?.name || c.peer;
  }

  private peerStatus(): string {
    const a = this.account;
    const c = this.conv;
    if (!a || !c) return '';
    if (c.typing.value) return 'typing…';
    if (c.kind === 'room') return a.room(c.peer)?.subject || c.peer;
    const p = a.contacts.value.find((x) => x.jid === c.peer)?.presence;
    if (!p) return 'offline';
    return p.show === 'online' ? 'online' : p.show;
  }

  /** On, off, or undefined where encryption is not possible (no OMEMO, open room). */
  private encryption(): boolean | undefined {
    const a = this.account;
    const c = this.conv;
    if (!a?.omemoReady.value || !c) return undefined;
    const possible = c.kind === 'chat' || !!a.room(c.peer)?.omemo || c.encrypt.value;
    return possible ? c.encrypt.value : undefined;
  }

  /** In a room, the sender's nickname for others' messages. */
  private nick(from: string, outgoing: boolean): string {
    return this.conv?.kind === 'room' && !outgoing ? from.slice(from.indexOf('/') + 1) : '';
  }

  /* ---------- rendering ---------- */

  protected override render() {
    if (this.isolated) return this.renderFrame();
    if (inPopup) return centered(html`<span class="hint">Signing in…</span>`);
    switch (this.phase) {
      case 'starting':
        return centered(html`<span class="hint">Connecting…</span>`);
      case 'unavailable':
        return centered(errorLine(this.error));
      case 'signed-out':
        return signInView({
          sso: this.ssoMethods(),
          password: this.passwordAllowed(),
          busy: this.busy,
          error: this.error,
          banner: bannerParagraphs(this.info?.banner),
          onSso: (m) => void this.signInWithSso(m),
          onPassword: (e) => void this.signInWithPassword(e),
        });
      case 'ready':
        return this.renderChat();
    }
  }

  private renderFrame() {
    this.frameSrc ??= frameUrl(this.serverHost, { with: this.with, theme: this.theme });
    const loaded = (e: Event) => {
      if (this.frameHost) this.frameHost.frame = e.target as HTMLIFrameElement;
    };
    return html`<iframe
      src=${this.frameSrc}
      title="Chat"
      allow="clipboard-write"
      @load=${loaded}
    ></iframe>`;
  }

  private renderChat() {
    const c = this.conv;
    return html`<div class="wrap">
      ${headerView(this.peerName(), this.peerStatus(), this.busy, () => void this.signOut())}
      ${this.with ? nothing : centered(html`<span class="hint">No conversation chosen.</span>`)}
      ${c ? this.renderMessages(c) : nothing} ${errorLine(this.error)}
      ${this.renderEncryptProblem(c)} ${c ? this.renderComposer(c) : nothing}
    </div>`;
  }

  private renderMessages(c: Conversation) {
    return html`<ol @scroll=${this.onScroll} tabindex="0" aria-live="polite" aria-label="Messages">
      ${c.messages.value.slice(-300).map((m) => messageView(m, this.nick(m.from, m.outgoing)))}
    </ol>`;
  }

  private renderEncryptProblem(c?: Conversation) {
    const e = c?.encryptError.value;
    if (!e) return nothing;
    if (this.trustPrompt.length)
      return trustPromptView(this.trustPrompt, (t) => void this.decide(t));
    return errorLine(`Not sent: ${message(e)}`);
  }

  private renderComposer(c: Conversation) {
    const encrypted = this.encryption();
    return composerView({
      draft: this.draft,
      peerName: this.peerName(),
      encrypted,
      onToggleEncryption: () => void this.account!.setEncrypted(c.peer, !encrypted),
      onInput: (text) => (this.draft = text),
      onSend: (e) => this.send(e),
    });
  }
}

if (!customElements.get('xmpp-chat-widget'))
  customElements.define('xmpp-chat-widget', XmppChatWidget);

declare global {
  interface HTMLElementTagNameMap {
    'xmpp-chat-widget': XmppChatWidget;
  }
}
