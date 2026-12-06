/**
 * Single sign-on: OpenID Connect authorization code flow with PKCE as a
 * public client (no secret). The ID token goes to the XMPP server over SASL
 * OAUTHBEARER, which verifies it; the client only checks state and nonce.
 * Tokens stay in memory. After sign-in the server hands out a FAST token,
 * so later visits never go back to the identity provider.
 */
import type { LoginMethod } from '@xmppd/xmpp';

const KEY = 'xc.sso';

interface Pending {
  issuer: string;
  clientId: string;
  tokenEndpoint: string;
  /** The provider's RP-initiated logout endpoint, if it has one. */
  endSession?: string;
  verifier: string;
  state: string;
  nonce: string;
  redirect: string;
}

function b64url(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function random(n = 32): string {
  return b64url(crypto.getRandomValues(new Uint8Array(n)));
}

async function discover(
  issuer: string,
): Promise<{ authorization_endpoint: string; token_endpoint: string; end_session_endpoint?: string }> {
  const r = await fetch(`${issuer.replace(/\/$/, '')}/.well-known/openid-configuration`);
  if (!r.ok) throw new Error(`sign-in provider unavailable (${r.status})`);
  const d = (await r.json()) as {
    issuer: string;
    authorization_endpoint: string;
    token_endpoint: string;
    end_session_endpoint?: string;
  };
  if (d.issuer !== issuer) throw new Error('sign-in provider: issuer mismatch');
  for (const u of [d.authorization_endpoint, d.token_endpoint])
    if (!u.startsWith('https://')) throw new Error('sign-in provider: endpoints must be https');
  if (d.end_session_endpoint && !d.end_session_endpoint.startsWith('https://'))
    delete d.end_session_endpoint;
  return d;
}

/** Sends the browser to the identity provider. It comes back to redirect. */
export async function startSso(m: LoginMethod, redirect: string): Promise<void> {
  location.assign(await authorizeUrl(m, redirect));
}

/** The provider's authorization URL; the pending sign-in waits in sessionStorage. */
async function authorizeUrl(m: LoginMethod, redirect: string): Promise<string> {
  if (!m.issuer || !m.client_id) throw new Error('sign-in method incomplete');
  const d = await discover(m.issuer);
  const p: Pending = {
    issuer: m.issuer,
    clientId: m.client_id,
    tokenEndpoint: d.token_endpoint,
    endSession: d.end_session_endpoint,
    verifier: random(48),
    state: random(),
    nonce: random(),
    redirect,
  };
  const challenge = b64url(
    new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(p.verifier))),
  );
  sessionStorage.setItem(KEY, JSON.stringify(p));
  const u = new URL(d.authorization_endpoint);
  u.search = new URLSearchParams({
    response_type: 'code',
    client_id: p.clientId,
    redirect_uri: redirect,
    scope: (m.scopes ?? ['openid', 'profile']).join(' '),
    state: p.state,
    nonce: p.nonce,
    code_challenge: challenge,
    code_challenge_method: 'S256',
  }).toString();
  return u.toString();
}

const POPUP_MESSAGE = 'xmppd-sso';

/**
 * Signs in through a popup, for pages that must not navigate away (an
 * embedded widget, a framed client; identity providers refuse to be framed).
 * redirect must be a page of this origin that runs popupCallback(), such as
 * the page embedding the widget.
 */
export async function ssoPopup(m: LoginMethod, redirect: string): Promise<SsoResult> {
  // Opened before any await, so popup blockers see the user's click.
  const w = open('about:blank', 'xmppd-sso', 'popup,width=520,height=680');
  if (!w) throw new Error('The sign-in window was blocked. Allow popups for this site.');
  try {
    w.location.href = await authorizeUrl(m, redirect);
  } catch (e) {
    w.close();
    throw e;
  }
  const url = await new Promise<string>((resolve, reject) => {
    const done = (f: () => void) => {
      removeEventListener('message', onMessage);
      clearInterval(timer);
      f();
    };
    const onMessage = (e: MessageEvent) => {
      if (e.origin !== location.origin || e.source !== w) return;
      const d = e.data as { type?: string; url?: string };
      if (d?.type === POPUP_MESSAGE && typeof d.url === 'string') done(() => resolve(d.url!));
    };
    const timer = setInterval(() => {
      if (w.closed) done(() => reject(new Error('Sign-in was cancelled.')));
    }, 500);
    addEventListener('message', onMessage);
  });
  w.close();
  const r = await finishSso(new URL(url), false);
  if (!r) throw new Error('Sign-in did not complete.');
  return r;
}

/**
 * In a sign-in popup that the provider sent back here: hands the result to
 * the opener (same origin only) and closes. Returns true if this was one.
 */
export function popupCallback(): boolean {
  const u = new URL(location.href);
  if (!(u.searchParams.has('code') || u.searchParams.has('error')) || !u.searchParams.has('state'))
    return false;
  let opener: Window | null = null;
  try {
    opener = window.opener as Window | null;
    if (!opener || opener.location.origin !== location.origin) return false;
  } catch {
    return false; // a cross-origin opener: not ours
  }
  opener.postMessage({ type: POPUP_MESSAGE, url: u.toString() }, location.origin);
  close();
  return true;
}

export interface SsoResult {
  idToken: string;
  /** The preferred_username claim, which the server maps to the account. */
  username: string;
}

function claims(jwt: string): Record<string, unknown> {
  const part = jwt.split('.')[1] ?? '';
  const json = atob(part.replace(/-/g, '+').replace(/_/g, '/'));
  return JSON.parse(decodeURIComponent(escape(json))) as Record<string, unknown>;
}

/**
 * Finishes a sign-in if this page load is the provider's redirect back;
 * otherwise returns undefined. Cleans the code out of the address bar.
 */
export async function finishSso(
  url: URL = new URL(location.href),
  cleanAddressBar = true,
): Promise<SsoResult | undefined> {
  const code = url.searchParams.get('code');
  const state = url.searchParams.get('state');
  const error = url.searchParams.get('error');
  const raw = sessionStorage.getItem(KEY);
  if (!raw || (!code && !error)) return undefined;
  sessionStorage.removeItem(KEY);
  if (cleanAddressBar) history.replaceState(null, '', url.pathname);
  const p = JSON.parse(raw) as Pending;
  if (state !== p.state) throw new Error('sign-in was not started here (state mismatch)');
  if (error) throw new Error(url.searchParams.get('error_description') || error);
  const r = await fetch(p.tokenEndpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code: code!,
      redirect_uri: p.redirect,
      client_id: p.clientId,
      code_verifier: p.verifier,
    }),
  });
  if (!r.ok) throw new Error(`sign-in failed (${r.status})`);
  const t = (await r.json()) as { id_token?: string };
  if (!t.id_token) throw new Error('sign-in provider returned no ID token');
  const c = claims(t.id_token);
  if (c['nonce'] !== p.nonce) throw new Error('sign-in reply does not match (nonce)');
  const username = String(c['preferred_username'] ?? '');
  if (!username) throw new Error('sign-in provider gave no username');
  // For single logout: where to end the provider's session. No token is kept.
  if (p.endSession)
    localStorage.setItem(LOGOUT_KEY, JSON.stringify({ url: p.endSession, clientId: p.clientId }));
  else localStorage.removeItem(LOGOUT_KEY);
  return { idToken: t.id_token, username };
}

const LOGOUT_KEY = 'xc.sso.logout';

/**
 * Single logout (OpenID Connect RP-Initiated Logout, ISM-2067): the URL that
 * ends the user's session at the identity provider and comes back to
 * postLogout (or stays on the provider's page without it), if the last sign-in here was by single sign-on with a provider
 * that offers it. It identifies this client by client_id (no ID token is
 * kept). Reading it forgets it, so it is used once.
 */
export function ssoLogoutUrl(postLogout?: string): string | undefined {
  const raw = localStorage.getItem(LOGOUT_KEY);
  localStorage.removeItem(LOGOUT_KEY);
  if (!raw) return undefined;
  try {
    const { url, clientId } = JSON.parse(raw) as { url: string; clientId: string };
    if (!url.startsWith('https://')) return undefined;
    const u = new URL(url);
    u.searchParams.set('client_id', clientId);
    if (postLogout) u.searchParams.set('post_logout_redirect_uri', postLogout);
    return u.toString();
  } catch {
    return undefined;
  }
}
