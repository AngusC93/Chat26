import { HttpClient, HttpErrorResponse, HttpInterceptorFn, HttpResponse } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable, catchError, map, throwError } from 'rxjs';

// Types for the admin API (api/openapi.yaml).

export type Role = 'viewer' | 'operator' | 'admin';
export type Json = null | boolean | number | string | Json[] | { [k: string]: Json };
export type RuntimeConfig = { [section: string]: Json };

export interface Me { subject: string; name: string; email?: string; role: Role; }
export interface FieldError { path?: string; message: string; }
export interface Problem { status: number; title: string; detail?: string; errors?: FieldError[]; }
export interface ConfigResponse { version: number; config: RuntimeConfig; pending_restart: string[]; }
export interface Change { path: string; old: Json; new: Json; restart: boolean; }
export interface Preview { changes: Change[]; errors: FieldError[]; pending_restart: string[]; }
export interface VersionInfo {
  id: number; author: string; author_name: string; comment: string; based_on: number | null; created_at: string; active: boolean;
}
export interface VersionDetail extends VersionInfo { config: RuntimeConfig; changes: Change[]; }
export interface AuditEntry {
  id: number; at: string; actor: string; actor_name: string; ip?: string; action: string; target: string;
  changes?: Change[]; details?: { [k: string]: Json };
}
export interface Latency { count: number; mean_us: number; p50_us: number; p99_us: number; p999_us: number; max_us: number; }
export interface Sample {
  t: number; sessions: number; stanzas_per_sec: number; logins_per_sec: number; auth_failures_per_sec: number;
  dropped_per_sec: number; ingress: Latency; egress: Latency; goroutines: number; heap_bytes: number; gc_per_sec: number;
  gc_pause_max_us: number; s2s_links: number; db_conns: number; db_conns_in_use: number; config_version: number;
}
export interface Check { name: string; status: 'ok' | 'warn' | 'fail'; detail: string; }
export interface Health { status: 'ok' | 'warn' | 'fail'; checked_at: string; checks: Check[]; }
export interface Certificate { names: string[]; issuer: string; not_after: string; file: string; days_left: number; }
export interface LdapTestResult { ok: boolean; duration_ms: number; error?: string; }
export interface LinkDomain { local: string; remote: string; method: 'certificate' | 'dialback'; }
export interface Link {
  id: string; direction: 'in' | 'out'; local: string; remote: string; domains: LinkDomain[]; established: boolean; bidi: boolean;
  direct_tls: boolean; tls_version: string; cipher: string; cert_valid: boolean; addr: string; since: string; last_active: string;
  stanzas_in: number; stanzas_out: number;
}
export interface Federation {
  policy: {
    enabled: boolean; allow_domains: string[]; deny_domains: string[]; require_valid_certs: string[];
    dialback_fallback: boolean; static_routes: { [domain: string]: string };
  };
  listeners: { s2s: string; s2s_direct_tls: string };
  summary: {
    links_in: number; links_out: number; connect_failures: number; dialback_verified: number; dialback_failures: number;
    tls_failures: { [reason: string]: number };
  };
  links: Link[];
}

/** JSON Schema node, with the server's x- annotations (GET /api/v1/config/schema). */
export interface SchemaNode {
  type?: string | string[];
  title?: string;
  description?: string;
  format?: string;
  enum?: string[];
  pattern?: string;
  minimum?: number;
  properties?: { [k: string]: SchemaNode };
  items?: SchemaNode;
  additionalProperties?: SchemaNode | boolean;
  'x-order'?: string[];
  'x-reload'?: 'restart';
  'x-secret'?: boolean;
  'x-unit'?: string;
}

/** Every request carries the CSRF header; a lost session goes back to sign-in. */
export const apiInterceptor: HttpInterceptorFn = (req, next) => {
  const r = req.clone({ setHeaders: { 'X-Requested-With': 'xmppd-admin' } });
  return next(r).pipe(
    catchError((e: HttpErrorResponse) => {
      if (e.status === 401 && !req.url.endsWith('/api/v1/me')) signIn();
      return throwError(() => e);
    }),
  );
};

export function signIn(): void {
  const back = location.pathname + location.search;
  location.assign('/auth/login?return=' + encodeURIComponent(back));
}

/** The problem details of a failed request, or a generic one. */
export function problemOf(e: unknown): Problem {
  if (e instanceof HttpErrorResponse) {
    const p = e.error as Problem | null;
    if (p && typeof p === 'object' && 'title' in p) return p;
    return { status: e.status, title: e.status === 0 ? 'The server could not be reached' : `Request failed (${e.status})` };
  }
  return { status: 0, title: String(e) };
}

const etagVersion = (r: HttpResponse<ConfigResponse>) => r.body!;

@Injectable({ providedIn: 'root' })
export class Api {
  private readonly http = inject(HttpClient);
  private readonly base = '/api/v1';

  me(): Observable<Me> { return this.http.get<Me>(`${this.base}/me`); }
  config(): Observable<ConfigResponse> { return this.http.get<ConfigResponse>(`${this.base}/config`); }
  schema(): Observable<SchemaNode> { return this.http.get<SchemaNode>(`${this.base}/config/schema`); }
  preview(config: RuntimeConfig): Observable<Preview> {
    return this.http.post<Preview>(`${this.base}/config/preview`, { config });
  }
  saveConfig(config: RuntimeConfig, version: number, comment: string): Observable<ConfigResponse> {
    return this.http
      .put<ConfigResponse>(`${this.base}/config`, { config, comment }, { headers: { 'If-Match': `"${version}"` }, observe: 'response' })
      .pipe(map(etagVersion));
  }
  versions(before?: number): Observable<VersionInfo[]> {
    const params: Record<string, string> = { limit: '50' };
    if (before) params['before'] = String(before);
    return this.http.get<{ versions: VersionInfo[] }>(`${this.base}/config/versions`, { params }).pipe(map((r) => r.versions));
  }
  version(id: number): Observable<VersionDetail> { return this.http.get<VersionDetail>(`${this.base}/config/versions/${id}`); }
  activate(id: number, current: number): Observable<ConfigResponse> {
    return this.http.post<ConfigResponse>(`${this.base}/config/versions/${id}/activate`, null, { headers: { 'If-Match': `"${current}"` } });
  }
  audit(filter: { action?: string; before?: number }): Observable<AuditEntry[]> {
    const params: Record<string, string> = { limit: '50' };
    if (filter.action) params['action'] = filter.action;
    if (filter.before) params['before'] = String(filter.before);
    return this.http.get<{ entries: AuditEntry[] }>(`${this.base}/audit`, { params }).pipe(map((r) => r.entries));
  }
  certificates(): Observable<Certificate[]> {
    return this.http.get<{ certificates: Certificate[] }>(`${this.base}/certificates`).pipe(map((r) => r.certificates));
  }
  reloadCertificates(): Observable<Certificate[]> {
    return this.http.post<{ certificates: Certificate[] }>(`${this.base}/certificates/reload`, null).pipe(map((r) => r.certificates));
  }
  testLdap(ldap?: Json): Observable<LdapTestResult> {
    return this.http.post<LdapTestResult>(`${this.base}/ldap/test`, ldap === undefined ? null : { ldap });
  }
  federation(): Observable<Federation> { return this.http.get<Federation>(`${this.base}/federation`); }
  disconnectLink(id: string): Observable<void> {
    return this.http.post<void>(`${this.base}/federation/links/${encodeURIComponent(id)}/disconnect`, null);
  }
  logout(): Observable<{ logout_url: string }> { return this.http.post<{ logout_url: string }>('/auth/logout', null); }
}
