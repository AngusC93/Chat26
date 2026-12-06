import {
  AccountConfig,
  AccountManager,
  Credentials,
  loadSettings,
  ManagerOptions,
  saveSettings,
  SyncedSettings,
  watchSettings,
} from '@xmppd/xmpp';
import { IdbOmemoStore, MemoryOmemoStore, OmemoStore } from './omemo-store';
import { AccountSession } from './session';
import { State } from './store';

export type Theme = 'dark' | 'light' | 'system';

export interface ClientOptions extends ManagerOptions {
  /** Remembers which home account to restore on the next visit (localStorage in browsers). */
  remember?: { get(): string | undefined; set(v: string | undefined): void };
  /** Where each account keeps its OMEMO keys; IndexedDB by default where there is one. */
  omemoStore?: (account: string) => OmemoStore;
}

/**
 * The whole client's state: the home account first, then secondary
 * accounts, each with its own session, plus settings synced through the
 * home account (XEP-0223).
 */
export class ChatClient {
  readonly manager: AccountManager;
  readonly accounts = new State<AccountSession[]>([]);
  readonly theme = new State<Theme>('dark');
  /** False when the home server cannot store settings; they stay on this device. */
  readonly settingsSynced = new State(true);
  private settings: SyncedSettings = { accounts: [] };
  private unwatch?: () => void;

  constructor(private readonly o: ClientOptions) {
    this.manager = new AccountManager(o);
    this.manager.onChange((st) => {
      let s = this.accounts.value.find((a) => a.id === st.config.id);
      if (!s) {
        s = new AccountSession(
          st.config.id,
          st === this.manager.home,
          false,
          o.omemoStore ??
            ((acct) =>
              typeof indexedDB === 'undefined' ? new MemoryOmemoStore() : new IdbOmemoStore(acct)),
        );
        this.accounts.update((l) => (s!.home ? [s!, ...l] : [...l, s!]));
      }
      s.sync(st);
    });
  }

  get home(): AccountSession | undefined {
    return this.accounts.value.find((a) => a.home);
  }

  /** Signs in the home account, then brings back the synced secondary accounts. */
  async signIn(username: string, creds: Credentials): Promise<void> {
    const conn = await this.manager.signInHome(username, creds);
    this.o.remember?.set(username);
    this.unwatch?.();
    this.unwatch = watchSettings(conn, (s) => void this.applySettings(s));
    try {
      const s = await loadSettings(conn);
      if (s) await this.applySettings(s);
    } catch {
      this.settingsSynced.set(false);
    }
  }

  /** Restores the last home account from this device's FAST token, if any. */
  async restore(): Promise<boolean> {
    const user = this.o.remember?.get();
    if (!user) return false;
    const fast = await this.o.secrets.get(`fast:${user}@${this.o.homeDomain}`);
    if (!fast) return false;
    try {
      await this.signIn(user, { fast: JSON.parse(fast) });
      return true;
    } catch {
      return false;
    }
  }

  /** Adds a secondary account and saves it to the synced settings. */
  async addAccount(
    cfg: Omit<AccountConfig, 'id' | 'route'>,
    creds: Credentials,
  ): Promise<AccountSession> {
    const st = await this.manager.add(cfg, creds);
    await this.persist();
    return this.accounts.value.find((a) => a.id === st.config.id)!;
  }

  async removeAccount(id: string): Promise<void> {
    await this.accounts.value
      .find((a) => a.id === id)
      ?.forgetDevice()
      .catch(() => undefined);
    await this.manager.remove(id);
    this.accounts.update((l) => l.filter((a) => a.id !== id));
    await this.persist();
  }

  /**
   * Ends every session and deletes the stored credentials. keepKeys, for the
   * idle lock, leaves the OMEMO identity in place, so the same device comes
   * back after the next sign-in and its history stays readable.
   */
  async signOut(opts: { keepKeys?: boolean } = {}): Promise<void> {
    this.unwatch?.();
    // Secondary accounts first: relayed ones need the home account for their tickets.
    for (const a of [...this.accounts.value].reverse()) {
      if (!opts.keepKeys) await a.forgetDevice().catch(() => undefined);
      await this.manager.remove(a.id);
    }
    this.accounts.set([]);
    this.o.remember?.set(undefined);
  }

  async setTheme(t: Theme): Promise<void> {
    this.theme.set(t);
    await this.persist();
  }

  /**
   * The page is going away: end every stream cleanly. A new page cannot
   * resume these sessions (their state lives in this page's memory), so
   * leaving them parked would only hold messages back from other devices.
   * Secrets stay, so the next visit signs in again with FAST.
   */
  suspend(): void {
    for (const a of this.manager.accounts.values()) a.connection?.close();
  }

  /** The page came back (back/forward cache): reconnect what suspend() closed. */
  async wake(): Promise<void> {
    const home = this.manager.home;
    // The home account first: relayed accounts need it for their tickets.
    const order = [...this.manager.accounts.values()].filter((a) => a !== home);
    if (home) order.unshift(home);
    for (const a of order) {
      if (a.connection?.status === 'online' || a.error === 'needs-password') continue;
      await this.manager.reconnect(a.config.id).catch(() => undefined);
    }
  }

  /** Page visibility drives client state indication on every account. */
  setVisible(visible: boolean): void {
    for (const a of this.accounts.value) a.connection?.setActive(visible);
  }

  private async applySettings(s: SyncedSettings): Promise<void> {
    this.settings = s;
    if (s.theme) this.theme.set(s.theme);
    for (const cfg of s.accounts) {
      if (!this.manager.accounts.has(cfg.id)) await this.manager.restore(cfg);
    }
    // Accounts removed on another device go here too (but keep their secrets).
    for (const a of this.accounts.value) {
      if (!a.home && !s.accounts.some((c) => c.id === a.id)) {
        this.manager.accounts.get(a.id)?.connection?.close();
        this.manager.accounts.delete(a.id);
        this.accounts.update((l) => l.filter((x) => x !== a));
      }
    }
  }

  private async persist(): Promise<void> {
    const home = this.manager.home?.connection;
    this.settings = {
      ...this.settings,
      theme: this.theme.value,
      accounts: [...this.manager.accounts.values()]
        .filter((a) => a !== this.manager.home && a.config.route)
        .map((a) => a.config),
    };
    if (!home) return;
    try {
      await saveSettings(home, this.settings);
      this.settingsSynced.set(true);
    } catch {
      this.settingsSynced.set(false);
    }
  }
}
