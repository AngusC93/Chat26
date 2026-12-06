import { beforeEach, describe, expect, it } from 'vitest';
import { ssoLogoutUrl } from './sso';

// A minimal localStorage for Node.
const store = new Map<string, string>();
(globalThis as { localStorage?: unknown }).localStorage = {
  getItem: (k: string) => store.get(k) ?? null,
  setItem: (k: string, v: string) => void store.set(k, v),
  removeItem: (k: string) => void store.delete(k),
};

describe('ssoLogoutUrl', () => {
  beforeEach(() => store.clear());

  it('is nothing without a single sign-on to end', () => {
    expect(ssoLogoutUrl('https://chat.example/chat/')).toBeUndefined();
  });

  it('ends the provider session by client id, once', () => {
    store.set('xc.sso.logout', JSON.stringify({ url: 'https://id.example/logout?x=1', clientId: 'chat' }));
    const u = new URL(ssoLogoutUrl('https://chat.example/chat/')!);
    expect(u.origin + u.pathname).toBe('https://id.example/logout');
    expect(u.searchParams.get('x')).toBe('1');
    expect(u.searchParams.get('client_id')).toBe('chat');
    expect(u.searchParams.get('post_logout_redirect_uri')).toBe('https://chat.example/chat/');
    expect(ssoLogoutUrl('https://chat.example/chat/')).toBeUndefined();
  });

  it('leaves out the return address when given none, and refuses non-https', () => {
    store.set('xc.sso.logout', JSON.stringify({ url: 'https://id.example/logout', clientId: 'w' }));
    expect(new URL(ssoLogoutUrl()!).searchParams.has('post_logout_redirect_uri')).toBe(false);
    store.set('xc.sso.logout', JSON.stringify({ url: 'http://id.example/logout', clientId: 'w' }));
    expect(ssoLogoutUrl()).toBeUndefined();
  });
});
