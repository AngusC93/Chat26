import {
  HttpClient,
  HttpErrorResponse,
  HttpInterceptorFn,
  HttpResponse,
} from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable, catchError, map, throwError } from 'rxjs';

// Types for the admin API (api/openapi.yaml).

export type Role = 'viewer' | 'operator' | 'admin';
export type Json = null | boolean | number | string | Json[] | { [k: string]: Json };
export type RuntimeConfig = { [section: string]: Json };

export interface Me {
  subject: string;
  name: string;
  email?: string;
  role: Role;
}
export interface FieldError {
  path?: string;
  message: string;
}
export interface Problem {
  status: number;
  title: string;
  detail?: string;
  errors?: FieldError[];
}
export interface ConfigResponse {
  version: number;
  config: RuntimeConfig;
  pending_restart: string[];
}
export interface Change {
  path: string;
  old: Json;
  new: Json;
  restart: boolean;
}
export interface Preview {
  changes: Change[];
  errors: FieldError[];
  pending_restart: string[];
}
export interface VersionInfo {
  id: number;
  author: string;
  author_name: string;
  comment: string;
  based_on: number | null;
  created_at: string;
  active: boolean;
}
export interface VersionDetail extends VersionInfo {
  config: RuntimeConfig;
  changes: Change[];
}
export interface AuditEntry {
  id: number;
  at: string;
  actor: string;
  actor_name: string;
  ip?: string;
  /** The Chat26 host that wrote the entry. */
  host?: string;
  action: string;
  target: string;
  changes?: Change[];
  details?: { [k: string]: Json };
}
export interface Latency {
  count: number;
  mean_us: number;
  p50_us: number;
  p99_us: number;
  p999_us: number;
  max_us: number;
}
export interface Sample {
  t: number;
  sessions: number;
  stanzas_per_sec: number;
  logins_per_sec: number;
  auth_failures_per_sec: number;
  dropped_per_sec: number;
  ingress: Latency;
  egress: Latency;
  goroutines: number;
  heap_bytes: number;
  gc_per_sec: number;
  gc_pause_max_us: number;
  s2s_links: number;
  db_conns: number;
  db_conns_in_use: number;
  config_version: number;
}
export interface Check {
  name: string;
  status: 'ok' | 'warn' | 'fail';
  detail: string;
}
export interface Health {
  status: 'ok' | 'warn' | 'fail';
  checked_at: string;
  checks: Check[];
}
/** GET /licence: the installed licence and how it stands (docs/licensing.md). */
export interface LicenceStatus {
  state: 'valid' | 'evaluation' | 'grace' | 'limited';
  id?: string;
  customer?: string;
  expires?: string;
  max_users: number;
  domains?: string[];
  seats: number;
  directory_users: number;
  days_left?: number;
  grace_ends?: string;
  problems?: string[];
  warnings?: string[];
}
export interface Certificate {
  names: string[];
  issuer: string;
  not_after: string;
  file: string;
  days_left: number;
}
export interface LdapTestResult {
  ok: boolean;
  duration_ms: number;
  error?: string;
}
export interface LinkDomain {
  local: string;
  remote: string;
  method: 'certificate' | 'dialback';
}
export interface Link {
  id: string;
  direction: 'in' | 'out';
  local: string;
  remote: string;
  domains: LinkDomain[];
  established: boolean;
  bidi: boolean;
  direct_tls: boolean;
  tls_version: string;
  cipher: string;
  cert_valid: boolean;
  addr: string;
  since: string;
  last_active: string;
  stanzas_in: number;
  stanzas_out: number;
}
export interface Federation {
  policy: {
    enabled: boolean;
    allow_domains: string[];
    deny_domains: string[];
    require_valid_certs: string[];
    dialback_fallback: boolean;
    static_routes: { [domain: string]: string };
  };
  listeners: { s2s: string; s2s_direct_tls: string };
  summary: {
    links_in: number;
    links_out: number;
    connect_failures: number;
    dialback_verified: number;
    dialback_failures: number;
    tls_failures: { [reason: string]: number };
  };
  links: Link[];
}

export interface DirectoryStatus {
  last_sync: string;
  last_full: string;
  duration_ns: number;
  last_error?: string;
  last_error_at: string;
  users: number;
  groups: number;
  shared_groups: number;
  oversized_groups: string[];
  removed_last_sync: number;
  running: boolean;
}
export interface Directory {
  configured: boolean;
  status: DirectoryStatus;
  shared_group_max_size: number;
  sync_interval: string;
  groups: { name: string; dn: string; members: number; shared: boolean; clearance?: string }[];
}
export interface RoomSummary {
  jid: string;
  name: string;
  subject: string;
  occupants: number;
  public: boolean;
  persistent: boolean;
  members_only: boolean;
  has_password: boolean;
  created: string;
}
export interface Rooms {
  enabled: boolean;
  hosts: string[];
  rooms: RoomSummary[];
}
export interface RoomConfig {
  name: string;
  description: string;
  public: boolean;
  persistent: boolean;
  members_only: boolean;
  moderated: boolean;
  whois: 'moderators' | 'anyone';
  max_occupants: number;
  allow_invites: boolean;
  change_subject: boolean;
  allow_pm: 'anyone' | 'participants' | 'moderators' | 'none';
  history_length: number;
}
export interface Occupant {
  nick: string;
  jid: string;
  role: 'moderator' | 'participant' | 'visitor';
  affiliation: string;
  sessions: number;
}
export interface Room {
  jid: string;
  config: RoomConfig;
  subject: string;
  created: string;
  occupants: Occupant[];
  owners: string[];
  members: number;
  banned: number;
  has_password: boolean;
}

/** JSON Schema node, with the server's x- annotations (GET /api/v1/config/schema). */
export interface XmppSession {
  jid: string;
  ip: string;
  transport: 'tcp' | 'websocket' | 'relay';
  available: boolean;
  priority: number;
  state: 'active' | 'inactive' | 'waiting';
  stream_management: boolean;
  resumable: boolean;
  unacked: number;
  carbons: boolean;
  connected_for: string;
  /** Where a relayed session goes (transport relay). */
  relay?: string;
}
export interface Ban {
  id: number;
  kind: 'ip' | 'account';
  target: string;
  reason: string;
  by: string;
  created: string;
  expires?: string;
}
export interface NewBan {
  kind: 'ip' | 'account';
  target: string;
  reason: string;
  duration: string;
}
export interface Report {
  id: number;
  reporter: string;
  reported: string;
  reason: 'spam' | 'abuse' | 'other';
  text?: string;
  messages: string[];
  created: string;
  resolved?: string;
  resolved_by?: string;
}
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

/**
 * When the admin last did something: a key, click, touch or scroll. Opening
 * the page counts. Requests made long after it (timed refreshes on an
 * unattended screen) are marked as background, so they do not keep the
 * session from timing out after 15 idle minutes (ISM-0428).
 */
let lastInput = Date.now();
const ACTIVE_MS = 10_000;
if (typeof window !== 'undefined')
  for (const ev of ['keydown', 'pointerdown', 'wheel', 'touchstart'])
    window.addEventListener(ev, () => (lastInput = Date.now()), { capture: true, passive: true });

/** Whether a request now is the admin's doing rather than the page's own. */
export function userActive(now = Date.now()): boolean {
  return now - lastInput < ACTIVE_MS;
}

/**
 * Every request carries the CSRF header, and background requests say so; a
 * lost session goes back to sign-in.
 */
export const apiInterceptor: HttpInterceptorFn = (req, next) => {
  const headers: Record<string, string> = { 'X-Requested-With': 'xmppd-admin' };
  if (!userActive()) headers['X-Xmppd-Background'] = '1';
  const r = req.clone({ setHeaders: headers });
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
    return {
      status: e.status,
      title: e.status === 0 ? 'The server could not be reached' : `Request failed (${e.status})`,
    };
  }
  return { status: 0, title: String(e) };
}

const etagVersion = (r: HttpResponse<ConfigResponse>) => r.body!;

@Injectable({ providedIn: 'root' })
export class Api {
  private readonly http = inject(HttpClient);
  private readonly base = '/api/v1';

  me(): Observable<Me> {
    return this.http.get<Me>(`${this.base}/me`);
  }
  config(): Observable<ConfigResponse> {
    return this.http.get<ConfigResponse>(`${this.base}/config`);
  }
  schema(): Observable<SchemaNode> {
    return this.http.get<SchemaNode>(`${this.base}/config/schema`);
  }
  preview(config: RuntimeConfig): Observable<Preview> {
    return this.http.post<Preview>(`${this.base}/config/preview`, { config });
  }
  saveConfig(config: RuntimeConfig, version: number, comment: string): Observable<ConfigResponse> {
    return this.http
      .put<ConfigResponse>(
        `${this.base}/config`,
        { config, comment },
        { headers: { 'If-Match': `"${version}"` }, observe: 'response' },
      )
      .pipe(map(etagVersion));
  }
  versions(before?: number): Observable<VersionInfo[]> {
    const params: Record<string, string> = { limit: '50' };
    if (before) params['before'] = String(before);
    return this.http
      .get<{ versions: VersionInfo[] }>(`${this.base}/config/versions`, { params })
      .pipe(map((r) => r.versions));
  }
  version(id: number): Observable<VersionDetail> {
    return this.http.get<VersionDetail>(`${this.base}/config/versions/${id}`);
  }
  activate(id: number, current: number): Observable<ConfigResponse> {
    return this.http.post<ConfigResponse>(`${this.base}/config/versions/${id}/activate`, null, {
      headers: { 'If-Match': `"${current}"` },
    });
  }
  audit(filter: { action?: string; before?: number }): Observable<AuditEntry[]> {
    const params: Record<string, string> = { limit: '50' };
    if (filter.action) params['action'] = filter.action;
    if (filter.before) params['before'] = String(filter.before);
    return this.http
      .get<{ entries: AuditEntry[] }>(`${this.base}/audit`, { params })
      .pipe(map((r) => r.entries));
  }
  licence(): Observable<LicenceStatus> {
    return this.http.get<LicenceStatus>(`${this.base}/licence`);
  }
  certificates(): Observable<Certificate[]> {
    return this.http
      .get<{ certificates: Certificate[] }>(`${this.base}/certificates`)
      .pipe(map((r) => r.certificates));
  }
  reloadCertificates(): Observable<Certificate[]> {
    return this.http
      .post<{ certificates: Certificate[] }>(`${this.base}/certificates/reload`, null)
      .pipe(map((r) => r.certificates));
  }
  testLdap(ldap?: Json): Observable<LdapTestResult> {
    return this.http.post<LdapTestResult>(
      `${this.base}/ldap/test`,
      ldap === undefined ? null : { ldap },
    );
  }
  federation(): Observable<Federation> {
    return this.http.get<Federation>(`${this.base}/federation`);
  }
  disconnectLink(id: string): Observable<void> {
    return this.http.post<void>(
      `${this.base}/federation/links/${encodeURIComponent(id)}/disconnect`,
      null,
    );
  }
  directory(): Observable<Directory> {
    return this.http.get<Directory>(`${this.base}/directory`);
  }
  syncDirectory(full: boolean): Observable<void> {
    return this.http.post<void>(`${this.base}/directory/sync`, { full });
  }
  rooms(): Observable<Rooms> {
    return this.http.get<Rooms>(`${this.base}/rooms`);
  }
  room(jid: string): Observable<Room> {
    return this.http.get<Room>(`${this.base}/rooms/${encodeURIComponent(jid)}`);
  }
  destroyRoom(jid: string, reason: string): Observable<void> {
    return this.http.delete<void>(`${this.base}/rooms/${encodeURIComponent(jid)}`, {
      body: { reason },
    });
  }
  kickOccupant(jid: string, nick: string, reason: string): Observable<void> {
    return this.http.post<void>(
      `${this.base}/rooms/${encodeURIComponent(jid)}/occupants/${encodeURIComponent(nick)}/kick`,
      { reason },
    );
  }
  sessions(): Observable<XmppSession[]> {
    return this.http
      .get<{ sessions: XmppSession[] }>(`${this.base}/sessions`)
      .pipe(map((r) => r.sessions));
  }
  kickSession(jid: string, reason: string): Observable<void> {
    return this.http.delete<void>(`${this.base}/sessions/${encodeURIComponent(jid)}`, {
      body: { reason },
    });
  }
  signOutUser(bare: string, reason: string): Observable<{ sessions_ended: number }> {
    return this.http.post<{ sessions_ended: number }>(
      `${this.base}/users/${encodeURIComponent(bare)}/sign-out`,
      { reason },
    );
  }
  bans(): Observable<Ban[]> {
    return this.http.get<{ bans: Ban[] }>(`${this.base}/bans`).pipe(map((r) => r.bans));
  }
  addBan(b: NewBan): Observable<Ban> {
    return this.http.post<Ban>(`${this.base}/bans`, b);
  }
  removeBan(id: number, reason: string): Observable<void> {
    return this.http.delete<void>(`${this.base}/bans/${id}`, { body: { reason } });
  }
  reports(all: boolean): Observable<Report[]> {
    return this.http
      .get<{ reports: Report[] }>(`${this.base}/reports`, {
        params: { state: all ? 'all' : 'open' },
      })
      .pipe(map((r) => r.reports));
  }
  resolveReport(id: number): Observable<void> {
    return this.http.post<void>(`${this.base}/reports/${id}/resolve`, null);
  }
  broadcast(text: string): Observable<{ recipients: number }> {
    return this.http.post<{ recipients: number }>(`${this.base}/broadcast`, { text });
  }
  logout(): Observable<{ logout_url: string }> {
    return this.http.post<{ logout_url: string }>('/auth/logout', null);
  }
}
