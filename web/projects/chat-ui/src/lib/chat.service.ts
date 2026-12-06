import {
  effect,
  EnvironmentProviders,
  Injector,
  inject,
  Injectable,
  InjectionToken,
  makeEnvironmentProviders,
  signal,
} from '@angular/core';
import {
  AccountSession,
  sessionEnded,
  ChatClient,
  Conversation,
  IdbSecretStore,
  finishSso,
  startSso,
  ssoLogoutUrl,
  watchIdle,
  State,
  Theme,
} from '@xmppd/chat-state';
import { LoginInfo, loginInfo, LoginMethod } from '@xmppd/xmpp';

export interface ChatConfig {
  /** The home server's web host (host[:port]); its WebSocket is wss://host/xmpp-websocket. */
  homeHost: string;
  /** The home XMPP domain, if not the one the server announces. */
  homeDomain?: string;
  /**
   * Development only: reach the home server through this origin instead,
   * e.g. `http://localhost:4200` with the dev server's proxy (no certificate
   * in the browser). Its WebSocket is ws(s)://origin/xmpp-websocket.
   */
  homeOrigin?: string;
}

export const CHAT_CONFIG = new InjectionToken<ChatConfig>('xc.config');

export function provideChat(config: ChatConfig): EnvironmentProviders {
  return makeEnvironmentProviders([{ provide: CHAT_CONFIG, useValue: config }]);
}

const REMEMBER = 'xc.home';
const THEME = 'xc.theme';

/**
 * The Angular face of ChatClient. Every store change bumps `tick`, so
 * computed() and templates that read the stores after reading tick()
 * update with OnPush and without zone.js.
 */
@Injectable({ providedIn: 'root' })
export class ChatService {
  private readonly cfg = inject(CHAT_CONFIG);
  private readonly injector = inject(Injector);
  readonly tick = signal(0);
  readonly info = signal<LoginInfo | undefined>(undefined);
  /** undefined while starting, then whether someone is signed in. */
  readonly signedIn = signal<boolean | undefined>(undefined);
  /** A sign-in error from the identity provider's redirect back. */
  readonly ssoError = signal('');
  /** Why the last session ended without the user signing out. */
  readonly notice = signal('');
  readonly selected = signal<{ account: AccountSession; conv: Conversation } | undefined>(
    undefined,
  );
  client?: ChatClient;
  private watched = new WeakSet<object>();
  private stopIdle?: () => void;

  /** Loads the server's sign-in options and restores the last session, if any. */
  async start(): Promise<void> {
    this.applyTheme((localStorage.getItem(THEME) as Theme | null) ?? 'dark');
    const info = await loginInfo(this.cfg.homeOrigin ?? this.cfg.homeHost);
    this.info.set(info);
    const domain = this.cfg.homeDomain ?? info?.domain ?? this.cfg.homeHost.split(':')[0]!;
    this.client = new ChatClient({
      homeUrl: this.cfg.homeOrigin
        ? `${this.cfg.homeOrigin.replace(/^http/, 'ws')}/xmpp-websocket`
        : `wss://${this.cfg.homeHost}/xmpp-websocket`,
      homeDomain: domain,
      secrets: new IdbSecretStore(),
      agentId: this.agentId(),
      remember: {
        get: () => localStorage.getItem(REMEMBER) ?? undefined,
        set: (v) => (v ? localStorage.setItem(REMEMBER, v) : localStorage.removeItem(REMEMBER)),
      },
    });
    // The idle lock (ISM-0428) runs while signed in.
    effect(
      () => {
        this.stopIdle?.();
        this.stopIdle = undefined;
        const secs = this.info()?.idle_lock_seconds;
        if (this.signedIn() && secs)
          this.stopIdle = watchIdle(secs * 1000, () => void this.idleLock(secs), document);
      },
      { injector: this.injector },
    );
    this.watch(this.client.accounts);
    this.watch(this.client.theme);
    this.client.theme.subscribe((t) => this.applyTheme(t));
    addEventListener('pagehide', () => this.client?.suspend());
    addEventListener('pageshow', (e) => {
      if (e.persisted) void this.client?.wake();
    });
    document.addEventListener('visibilitychange', () => {
      const visible = document.visibilityState === 'visible';
      this.client?.setVisible(visible);
      if (visible) this.selected()?.conv.markRead();
    });
    try {
      const sso = await finishSso();
      if (sso) {
        await this.client.signIn(sso.username, { oauthToken: sso.idToken });
        this.signedIn.set(true);
        return;
      }
    } catch (e) {
      this.ssoError.set(e instanceof Error ? e.message : String(e));
      this.signedIn.set(false);
      return;
    }
    this.signedIn.set(await this.client.restore());
  }

  /** Goes to the identity provider; the page comes back signed in. */
  async signInSso(m: LoginMethod): Promise<void> {
    await startSso(m, new URL('.', document.baseURI).toString());
  }

  async signIn(username: string, password: string): Promise<void> {
    await this.client!.signIn(username, { password });
    this.signedIn.set(true);
  }

  /**
   * Signs out here and, after a single sign-on, at the identity provider too
   * (single logout), which brings the browser back to the sign-in page.
   * idpLogout is false when the server ended the session: the page stays,
   * to say why.
   */
  async signOut(idpLogout = true): Promise<void> {
    this.notice.set('');
    try {
      await this.client!.signOut();
    } finally {
      this.selected.set(undefined);
      this.signedIn.set(false);
    }
    const logout = idpLogout ? ssoLogoutUrl(new URL('.', document.baseURI).toString()) : undefined;
    if (logout) location.assign(logout);
  }

  select(account: AccountSession, conv: Conversation): void {
    this.selected.set({ account, conv });
    conv.markRead();
  }

  async setTheme(t: Theme): Promise<void> {
    this.applyTheme(t);
    await this.client?.setTheme(t);
  }

  /** The address users type is local@domain or just local (the home domain). */
  homeDomain(): string {
    return this.client?.manager.home?.config.domain ?? this.info()?.domain ?? '';
  }

  private applyTheme(t: Theme): void {
    localStorage.setItem(THEME, t);
    // No attribute means follow the system (color-scheme: light dark).
    if (t === 'system') delete document.documentElement.dataset['theme'];
    else document.documentElement.dataset['theme'] = t;
  }

  /** A stable id per browser (SASL2 user-agent id), so the server knows this device. */
  private agentId(): string {
    let id = localStorage.getItem('xc.agent');
    if (!id) localStorage.setItem('xc.agent', (id = crypto.randomUUID()));
    return id;
  }

  /** Subscribes to a store (and the stores inside it) once; changes bump tick. */
  private watch<T>(s: State<T>): void {
    if (this.watched.has(s)) return;
    this.watched.add(s);
    const visit = (v: unknown) => {
      if (Array.isArray(v))
        for (const x of v) {
          if (x instanceof AccountSession) this.watchAccount(x);
          if (x instanceof Conversation) this.watchConversation(x);
        }
    };
    visit(s.value);
    s.subscribe((v) => {
      visit(v);
      this.tick.update((n) => n + 1);
    });
  }

  /** Signs out after the idle period, keeping the encryption keys. */
  private async idleLock(secs: number): Promise<void> {
    this.notice.set('');
    try {
      await this.client!.signOut({ keepKeys: true });
    } finally {
      this.selected.set(undefined);
      this.signedIn.set(false);
    }
    const mins = Math.round(secs / 60);
    this.notice.set(
      `You were signed out after ${mins === 1 ? '1 minute' : mins > 1 ? `${mins} minutes` : `${secs} seconds`} without activity. Sign in again to continue.`,
    );
  }

  private watchAccount(a: AccountSession): void {
    this.watch(a.status);
    this.watch(a.error);
    // The server ended the home session (account removed, token revoked): back to sign-in.
    if (a.home)
      a.error.subscribe((e) => {
        if (!sessionEnded(e) || !this.signedIn()) return;
        void this.signOut(false).then(() =>
          this.notice.set('You were signed out. Sign in again to continue.'),
        );
      });
    this.watch(a.contacts);
    this.watch(a.requests);
    this.watch(a.rooms);
    this.watch(a.conversations);
    this.watch(a.invitations);
    this.watch(a.upload);
    this.watch(a.blocked);
    this.watch(a.directAllowed);
    this.watch(a.avatars);
    this.watch(a.omemoReady);
    const omemo = () => {
      if (!a.omemo) return;
      this.watch(a.omemo.own);
      this.watch(a.omemo.changed);
    };
    omemo();
    a.omemoReady.subscribe(omemo);
  }

  private watchConversation(c: Conversation): void {
    this.watch(c.messages);
    this.watch(c.typing);
    this.watch(c.unread);
    this.watch(c.complete);
    this.watch(c.loading);
    this.watch(c.encrypt);
    this.watch(c.encryptError);
    // A message arriving in the conversation on screen is read while the page is visible.
    c.unread.subscribe((n) => {
      if (n > 0 && this.selected()?.conv === c && document.visibilityState === 'visible')
        c.markRead();
    });
  }
}
