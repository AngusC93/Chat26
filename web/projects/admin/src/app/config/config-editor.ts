import {
  ChangeDetectionStrategy,
  Component,
  HostListener,
  computed,
  inject,
  input,
  signal,
} from '@angular/core';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import { MatButtonModule } from '@angular/material/button';
import { MatDialog } from '@angular/material/dialog';
import { MatSnackBar } from '@angular/material/snack-bar';
import { MatProgressBarModule } from '@angular/material/progress-bar';
import { forkJoin } from 'rxjs';
import {
  Api,
  ConfigResponse,
  FieldError,
  Json,
  LdapTestResult,
  Problem,
  RuntimeConfig,
  SchemaNode,
  problemOf,
} from '../api';
import { Session } from '../session';
import { Field } from './field';
import { ReviewData, ReviewDialog, ReviewResult } from './review-dialog';
import { changedPaths, ordered, setAt } from './schema';

const ICONS: Record<string, string> = {
  server: 'dns',
  tls: 'encrypted',
  limits: 'speed',
  federation: 'hub',
  file_transfer: 'attach_file',
  muc: 'groups',
  ldap: 'badge',
  mam: 'inventory_2',
  stream: 'swap_horiz',
  web: 'language',
  chat_client: 'forum',
  components: 'extension',
  motd: 'campaign',
  retention: 'auto_delete',
  security_labels: 'verified_user',
  external_services: 'call',
};

/** The runtime configuration, edited section by section and saved as a new version. */
@Component({
  selector: 'adm-config-editor',
  imports: [Field, RouterLink, MatButtonModule, MatProgressBarModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="head">
      <h1>Settings</h1>
      @if (active(); as a) {
        <a class="version" routerLink="/config/versions">Version {{ a.version }} · history</a>
      }
    </div>

    @if (problem(); as p) {
      <div class="banner error" role="alert">
        <strong>{{ p.title }}</strong> {{ p.detail }}
      </div>
    }
    @if (!session.isAdmin()) {
      <div class="banner info">
        <span class="material-symbols-outlined" aria-hidden="true">visibility</span>You can view
        settings. Changing them needs the admin role.
      </div>
    }
    @if (active()?.pending_restart?.length) {
      <div class="banner warn">
        <span class="material-symbols-outlined" aria-hidden="true">restart_alt</span>
        <span
          >Saved but not yet in effect until the server restarts:
          <strong>{{ active()!.pending_restart.join(', ') }}</strong></span
        >
      </div>
    }

    @if (schema() && draft(); as d) {
      <div class="layout">
        <nav class="sections" aria-label="Sections">
          @for (k of sections(); track k) {
            <button
              type="button"
              class="section"
              [class.active]="k === current()"
              (click)="select(k)"
              [attr.aria-current]="k === current() ? 'page' : null"
            >
              <span class="material-symbols-outlined" aria-hidden="true">{{ icon(k) }}</span>
              <span class="name">{{ schema()!.properties![k].title }}</span>
              @if (sectionErrors(k)) {
                <span class="badge err" aria-label="has errors">!</span>
              } @else if (sectionChanged(k)) {
                <span class="badge" aria-label="changed"></span>
              }
            </button>
          }
        </nav>

        <section class="ds-card form" [attr.aria-label]="sectionSchema().title">
          <div class="form-head">
            <div>
              <h2>{{ sectionSchema().title }}</h2>
              @if (sectionSchema().description) {
                <p class="ds-card-subtitle">{{ sectionSchema().description }}</p>
              }
            </div>
            @if (current() === 'ldap' && session.isAdmin()) {
              <button mat-stroked-button (click)="testLdap()" [disabled]="testing()">
                <span class="material-symbols-outlined">lan</span> Test connection
              </button>
            }
          </div>
          @if (ldapResult(); as r) {
            <div class="banner" [class.ok]="r.ok" [class.error]="!r.ok" role="status">
              <span class="material-symbols-outlined" aria-hidden="true">{{
                r.ok ? 'check_circle' : 'error'
              }}</span>
              {{
                r.ok
                  ? 'Connected and signed in with the service account in ' + r.duration_ms + ' ms.'
                  : r.error
              }}
            </div>
          }
          @if (current() === 'file_transfer' && fileTransferOff()) {
            <div class="banner warn">
              <span class="material-symbols-outlined" aria-hidden="true">block</span> File transfer
              is off: uploads and downloads are refused and peer-to-peer transfers are blocked.
              While it is off, the server is not IM-compliant.
            </div>
          }
          @for (gen of [generation()]; track gen) {
            <div class="fields">
              @if (sectionKind() === 'object') {
                @for (k of fieldKeys(); track k) {
                  <adm-field
                    [schema]="sectionSchema().properties![k]"
                    [value]="sectionValue()[k] ?? null"
                    [original]="sectionOriginal()[k] ?? null"
                    [path]="current() + '.' + k"
                    [readonly]="!session.isAdmin()"
                    [errors]="errors()"
                    [changedPaths]="changed()"
                    [restartInherited]="sectionSchema()['x-reload'] === 'restart'"
                    (valueChange)="update([current(), k], $event)"
                  />
                }
              } @else {
                <adm-field
                  [schema]="sectionSchema()"
                  [value]="d[current()] ?? null"
                  [original]="active()!.config[current()] ?? null"
                  [path]="current()"
                  [readonly]="!session.isAdmin()"
                  [errors]="errors()"
                  [changedPaths]="changed()"
                  (valueChange)="update([current()], $event)"
                />
              }
            </div>
          }
        </section>
      </div>

      @if (changed().length && session.isAdmin()) {
        <div class="savebar" role="region" aria-label="Unsaved changes">
          <span class="material-symbols-outlined" aria-hidden="true">edit_note</span>
          <span class="count"
            >{{ changed().length }} unsaved
            {{ changed().length === 1 ? 'change' : 'changes' }}</span
          >
          <button mat-button (click)="discard()">Discard</button>
          <button mat-flat-button (click)="review()">Review and save</button>
        </div>
      }
    } @else if (!problem()) {
      <mat-progress-bar mode="indeterminate" />
    }
  `,
  styles: `
    .head {
      display: flex;
      align-items: baseline;
      gap: var(--ds-space-5);
      margin: var(--ds-space-3) 0 var(--ds-space-5);
    }
    h1 {
      font: var(--ds-h1);
      margin: 0;
    }
    .version {
      color: var(--ds-text-2);
      font: var(--mat-sys-body-medium);
    }
    .banner {
      display: flex;
      gap: var(--ds-space-3);
      align-items: center;
      padding: 10px 14px;
      border-radius: 12px;
      margin-bottom: var(--ds-space-4);
      background: color-mix(in srgb, var(--mat-sys-primary) 8%, transparent);
    }
    .banner.warn {
      background: color-mix(in srgb, var(--ds-warning) 16%, transparent);
    }
    .banner.error {
      background: color-mix(in srgb, var(--ds-critical) 12%, transparent);
    }
    .banner.ok {
      background: color-mix(in srgb, var(--ds-good) 12%, transparent);
    }
    .layout {
      display: grid;
      grid-template-columns: 240px 1fr;
      gap: var(--ds-space-5);
      align-items: start;
      padding-bottom: 80px;
    }
    .sections {
      position: sticky;
      top: 72px;
      display: grid;
      gap: 2px;
    }
    .section {
      all: unset;
      box-sizing: border-box;
      display: flex;
      align-items: center;
      gap: var(--ds-space-4);
      padding: 10px 14px;
      border-radius: 28px;
      cursor: pointer;
      color: var(--mat-sys-on-surface-variant);
      font: var(--mat-sys-label-large);
    }
    .section:hover {
      background: color-mix(in srgb, var(--mat-sys-on-surface) 6%, transparent);
    }
    .section:focus-visible {
      outline: 2px solid var(--mat-sys-primary);
    }
    .section.active {
      background: var(--mat-sys-secondary-container);
      color: var(--mat-sys-on-secondary-container);
    }
    .section .name {
      flex: 1;
    }
    .badge {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: var(--mat-sys-primary);
    }
    .badge.err {
      width: 18px;
      height: 18px;
      display: grid;
      place-items: center;
      background: var(--ds-critical);
      color: #fff;
      font: 700 12px var(--ds-font);
    }
    .form {
      padding: var(--ds-space-5) 28px var(--ds-space-4) var(--ds-space-6);
    }
    .form-head {
      display: flex;
      justify-content: space-between;
      gap: var(--ds-space-5);
      align-items: flex-start;
    }
    .form-head h2 {
      font: var(--ds-h2);
      margin: 0 0 var(--ds-space-1);
    }
    .fields {
      max-width: 720px;
      display: grid;
      gap: var(--ds-space-2);
      margin-top: var(--ds-space-3);
    }
    .savebar {
      position: fixed;
      left: 50%;
      bottom: 24px;
      transform: translateX(-50%);
      display: flex;
      align-items: center;
      gap: var(--ds-space-4);
      padding: var(--ds-space-2) var(--ds-space-2) var(--ds-space-2) 20px;
      border-radius: 28px;
      background: var(--mat-sys-inverse-surface);
      color: var(--mat-sys-inverse-on-surface);
      box-shadow: var(--mat-sys-level3);
      z-index: 20;
    }
    .savebar .count {
      font: var(--mat-sys-label-large);
      margin-right: var(--ds-space-3);
    }
    .savebar .mat-mdc-button {
      color: var(--mat-sys-inverse-primary);
    }
    @media (max-width: 900px) {
      .layout {
        grid-template-columns: 1fr;
      }
      .sections {
        position: static;
        grid-template-columns: repeat(auto-fill, minmax(160px, 1fr));
      }
    }
  `,
})
export class ConfigEditor {
  /** ?section=ldap */
  readonly section = input<string>('');

  protected readonly session = inject(Session);
  private readonly api = inject(Api);
  private readonly dialog = inject(MatDialog);
  private readonly snack = inject(MatSnackBar);
  private readonly router = inject(Router);
  private readonly route = inject(ActivatedRoute);

  protected readonly schema = signal<SchemaNode | null>(null);
  protected readonly active = signal<ConfigResponse | null>(null);
  protected readonly draft = signal<RuntimeConfig | null>(null);
  protected readonly errors = signal<FieldError[]>([]);
  protected readonly problem = signal<Problem | null>(null);
  protected readonly generation = signal(0);
  protected readonly testing = signal(false);
  protected readonly ldapResult = signal<LdapTestResult | null>(null);

  protected readonly sections = computed(() => (this.schema() ? ordered(this.schema()!) : []));
  protected readonly current = computed(() =>
    this.sections().includes(this.section()) ? this.section() : (this.sections()[0] ?? ''),
  );
  protected readonly sectionSchema = computed(() => this.schema()!.properties![this.current()]);
  protected readonly sectionKind = computed(() =>
    this.sectionSchema().properties ? 'object' : 'value',
  );
  protected readonly fieldKeys = computed(() => ordered(this.sectionSchema()));
  protected readonly sectionValue = computed(
    () => (this.draft()?.[this.current()] ?? {}) as { [k: string]: Json },
  );
  protected readonly sectionOriginal = computed(
    () => (this.active()?.config[this.current()] ?? {}) as { [k: string]: Json },
  );
  protected readonly changed = computed(() =>
    changedPaths(this.active()?.config ?? null, this.draft()),
  );
  protected readonly fileTransferOff = computed(
    () => (this.draft()?.['file_transfer'] as { enabled?: boolean } | undefined)?.enabled === false,
  );

  constructor() {
    forkJoin([this.api.schema(), this.api.config()]).subscribe({
      next: ([schema, cfg]) => {
        this.schema.set(schema);
        this.reset(cfg);
      },
      error: (e) => this.problem.set(problemOf(e)),
    });
  }

  @HostListener('window:beforeunload', ['$event'])
  protected beforeUnload(e: BeforeUnloadEvent): void {
    if (this.changed().length) e.preventDefault();
  }

  /** For the route's canDeactivate guard. */
  canLeave(): boolean {
    return !this.changed().length || confirm('Discard your unsaved changes?');
  }

  protected icon(k: string): string {
    return ICONS[k] ?? 'settings';
  }

  protected select(k: string): void {
    this.ldapResult.set(null);
    void this.router.navigate([], {
      relativeTo: this.route,
      queryParams: { section: k },
      replaceUrl: true,
    });
  }

  protected sectionChanged(k: string): boolean {
    return this.changed().some((p) => p === k || p.startsWith(k + '.'));
  }

  protected sectionErrors(k: string): boolean {
    return this.errors().some((e) => e.path === k || e.path?.startsWith(k + '.'));
  }

  protected update(path: string[], value: Json): void {
    this.draft.set(setAt(this.draft(), path, value) as RuntimeConfig);
    // A field's error is stale once it is edited.
    const p = path.join('.');
    if (this.errors().some((e) => e.path?.startsWith(p)))
      this.errors.set(this.errors().filter((e) => !e.path?.startsWith(p)));
  }

  protected discard(): void {
    this.reset(this.active()!);
  }

  private reset(cfg: ConfigResponse): void {
    this.active.set(cfg);
    this.draft.set(structuredClone(cfg.config));
    this.errors.set([]);
    this.generation.update((g) => g + 1);
  }

  protected review(): void {
    const data: ReviewData = {
      draft: this.draft()!,
      version: this.active()!.version,
      schema: this.schema()!,
    };
    this.dialog
      .open<ReviewDialog, ReviewData, ReviewResult>(ReviewDialog, {
        data,
        autoFocus: 'dialog',
        maxWidth: '96vw',
      })
      .afterClosed()
      .subscribe((r) => {
        if (!r) return;
        if ('saved' in r) {
          this.reset(r.saved);
          const pending = r.saved.pending_restart.length;
          this.snack
            .open(
              `Saved as version ${r.saved.version} and applied.${pending ? ' Some settings need a restart.' : ''}`,
              'History',
              { duration: 6000 },
            )
            .onAction()
            .subscribe(() => this.router.navigate(['/config/versions']));
        } else if ('errors' in r) {
          this.errors.set(r.errors);
          const first = r.errors.find((e) => e.path)?.path?.split('.')[0];
          if (first && first !== this.current()) this.select(first);
        } else {
          this.snack
            .open(
              'Someone else changed the configuration while you were editing. Reload to see it; your changes are kept until then.',
              'Reload',
            )
            .onAction()
            .subscribe(() => this.api.config().subscribe((cfg) => this.reset(cfg)));
        }
      });
  }

  protected testLdap(): void {
    this.testing.set(true);
    this.ldapResult.set(null);
    this.api.testLdap(this.draft()!['ldap']).subscribe({
      next: (r) => {
        this.ldapResult.set(r);
        this.testing.set(false);
      },
      error: (e) => {
        this.ldapResult.set({ ok: false, duration_ms: 0, error: problemOf(e).title });
        this.testing.set(false);
      },
    });
  }
}
