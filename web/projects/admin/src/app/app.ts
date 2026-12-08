import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import {
  NavigationCancel,
  NavigationEnd,
  NavigationError,
  NavigationStart,
  Router,
  RouterLink,
  RouterLinkActive,
  RouterOutlet,
} from '@angular/router';
import { MatButtonModule } from '@angular/material/button';
import { MatMenuModule } from '@angular/material/menu';
import { MatTooltipModule } from '@angular/material/tooltip';
import { MatProgressBarModule } from '@angular/material/progress-bar';
import { Session } from './session';
import { Stats } from './stats';
import { Licence, licenceNotice } from './licence';
import { StatusBadge } from '@xmppd/design-system';

type Theme = 'system' | 'light' | 'dark';

@Component({
  selector: 'adm-root',
  imports: [
    RouterOutlet,
    RouterLink,
    RouterLinkActive,
    MatButtonModule,
    MatMenuModule,
    MatTooltipModule,
    MatProgressBarModule,
    StatusBadge,
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (session.me(); as me) {
      <div class="layout">
        <nav class="rail" aria-label="Main">
          <a class="brand" routerLink="/" aria-label="Chat26 admin, dashboard">
            <img src="favicon.svg" alt="" width="32" height="32" />
          </a>
          @for (item of nav; track item.path) {
            @if (!item.role || session.can(item.role)) {
              <a
                class="item"
                [routerLink]="item.path"
                routerLinkActive="active"
                [routerLinkActiveOptions]="{ exact: item.exact }"
                [attr.aria-label]="item.label"
              >
                <span class="pill"
                  ><span class="material-symbols-outlined" aria-hidden="true">{{
                    item.icon
                  }}</span></span
                >
                <span class="label">{{ item.label }}</span>
              </a>
            }
          }
        </nav>
        <div class="main">
          <header class="top">
            <div class="title">
              <span class="product">Chat26</span>
              @if (stats.health(); as h) {
                <a routerLink="/" class="health" [matTooltip]="healthSummary()"
                  ><ds-status [status]="h.status"
                /></a>
              }
            </div>
            <button
              mat-icon-button
              [matMenuTriggerFor]="themeMenu"
              aria-label="Theme"
              matTooltip="Theme"
            >
              <span class="material-symbols-outlined">{{
                theme() === 'dark' ? 'dark_mode' : theme() === 'light' ? 'light_mode' : 'contrast'
              }}</span>
            </button>
            <mat-menu #themeMenu="matMenu">
              <button mat-menu-item (click)="setTheme('system')">System</button>
              <button mat-menu-item (click)="setTheme('light')">Light</button>
              <button mat-menu-item (click)="setTheme('dark')">Dark</button>
            </mat-menu>
            <button mat-button class="user" [matMenuTriggerFor]="userMenu">
              <span class="avatar" aria-hidden="true">{{ initials(me.name) }}</span>
              <span class="who"
                ><span class="name">{{ me.name }}</span
                ><span class="role">{{ me.role }}</span></span
              >
            </button>
            <mat-menu #userMenu="matMenu" xPosition="before">
              <div class="menu-head">{{ me.email || me.subject }}</div>
              <button mat-menu-item (click)="session.logout()">
                <span class="material-symbols-outlined">logout</span>&nbsp;Sign out
              </button>
            </mat-menu>
          </header>
          @if (licenceText(); as text) {
            <div class="licence" [class.bad]="licence.status()?.state === 'limited'" role="status">
              <span class="material-symbols-outlined" aria-hidden="true">{{
                licence.status()?.state === 'limited' ? 'block' : 'license'
              }}</span>
              <span
                ><strong>Licence: {{ licence.status()?.state }}.</strong> {{ text }}</span
              >
            </div>
          }
          @if (navigating()) {
            <mat-progress-bar mode="indeterminate" class="nav-progress" />
          }
          <main id="content"><router-outlet /></main>
        </div>
      </div>
    } @else if (session.error()) {
      <div class="ds-card boot-error" role="alert">
        <h2>Unavailable</h2>
        <p>{{ session.error() }}</p>
        <button mat-flat-button (click)="reload()">Try again</button>
      </div>
    } @else {
      <mat-progress-bar mode="indeterminate" aria-label="Loading" />
    }
  `,
  styles: `
    .layout {
      display: grid;
      grid-template-columns: 88px 1fr;
      min-height: 100vh;
    }
    .rail {
      position: sticky;
      top: 0;
      height: 100vh;
      display: flex;
      flex-direction: column;
      align-items: center;
      gap: var(--ds-space-2);
      padding: 0 0 var(--ds-space-3);
      background: var(--ds-page);
      border-right: 1px solid var(--ds-border);
      box-sizing: border-box;
    }
    /* Same height as the header, so the logo lines up with the product name. */
    .brand {
      height: 64px;
      margin-bottom: var(--ds-space-3);
      display: grid;
      place-items: center;
    }
    .item {
      display: flex;
      flex-direction: column;
      align-items: center;
      gap: var(--ds-space-1);
      width: 80px;
      padding: var(--ds-space-1) 0 var(--ds-space-2);
      text-decoration: none;
      color: var(--mat-sys-on-surface-variant);
      font: var(--mat-sys-label-medium);
      border-radius: 12px;
    }
    .pill {
      width: 56px;
      height: 32px;
      border-radius: 16px;
      display: grid;
      place-items: center;
      transition: background 0.15s;
    }
    .item:hover .pill {
      background: color-mix(in srgb, var(--mat-sys-on-surface) 8%, transparent);
    }
    .item.active {
      color: var(--mat-sys-on-surface);
      font-weight: 600;
    }
    .item.active .pill {
      background: var(--mat-sys-secondary-container);
      color: var(--mat-sys-on-secondary-container);
    }
    .item.active .material-symbols-outlined {
      font-variation-settings: 'FILL' 1;
    }
    .main {
      min-width: 0;
      display: flex;
      flex-direction: column;
    }
    .top {
      display: flex;
      align-items: center;
      gap: var(--ds-space-2);
      height: 64px;
      box-sizing: border-box;
      padding: 0 var(--ds-page-pad);
      position: sticky;
      top: 0;
      z-index: 5;
      /* A clear edge for content scrolling underneath. */
      background: color-mix(in srgb, var(--ds-page) 88%, transparent);
      backdrop-filter: blur(8px);
      border-bottom: 1px solid var(--ds-border);
    }
    .title {
      flex: 1;
      display: flex;
      align-items: center;
      gap: var(--ds-space-5);
    }
    .product {
      font: var(--ds-h2);
      letter-spacing: -0.01em;
    }
    .health {
      text-decoration: none;
      color: inherit;
    }
    .user {
      height: 44px;
      border-radius: 22px;
      padding: 0 var(--ds-space-3) 0 6px;
    }
    .avatar {
      width: 32px;
      height: 32px;
      border-radius: 50%;
      display: inline-grid;
      place-items: center;
      margin-right: var(--ds-space-3);
      background: var(--mat-sys-primary-container);
      color: var(--mat-sys-on-primary-container);
      font: var(--mat-sys-label-large);
    }
    .who {
      display: inline-flex;
      flex-direction: column;
      align-items: flex-start;
      line-height: 1.15;
      text-align: left;
    }
    .who .name {
      font: var(--mat-sys-label-large);
      color: var(--ds-text);
    }
    .who .role {
      font: var(--mat-sys-label-small);
      color: var(--ds-text-2);
      text-transform: capitalize;
    }
    .menu-head {
      padding: var(--ds-space-2) var(--ds-space-4) var(--ds-space-3);
      font: var(--mat-sys-body-small);
      color: var(--ds-text-2);
    }
    main {
      padding: var(--ds-space-5) var(--ds-page-pad) var(--ds-space-8);
      max-width: 1360px;
      width: 100%;
      box-sizing: border-box;
    }
    .licence {
      display: flex;
      gap: var(--ds-space-4);
      align-items: flex-start;
      margin: var(--ds-space-5) var(--ds-page-pad) 0;
      padding: var(--ds-space-3) var(--ds-space-4);
      border-radius: 12px;
      background: color-mix(in srgb, var(--ds-warning) 16%, var(--mat-sys-surface));
      border-left: 4px solid var(--ds-warning);
      color: var(--mat-sys-on-surface);
      font: var(--mat-sys-body-medium);
    }
    .licence .material-symbols-outlined {
      color: var(--ds-warning);
    }
    .licence.bad {
      background: color-mix(in srgb, var(--mat-sys-error) 12%, var(--mat-sys-surface));
      border-left-color: var(--mat-sys-error);
    }
    .licence.bad .material-symbols-outlined {
      color: var(--mat-sys-error);
    }
    .nav-progress {
      position: fixed;
      top: 0;
      left: 0;
      right: 0;
      z-index: 10;
    }
    .boot-error {
      max-width: 420px;
      margin: 15vh auto;
    }
    @media (max-width: 720px) {
      .layout {
        grid-template-columns: 1fr;
      }
      .rail {
        position: fixed;
        bottom: 0;
        top: auto;
        height: auto;
        width: 100%;
        flex-direction: row;
        justify-content: flex-start;
        gap: 0;
        z-index: 6;
        border-top: 1px solid var(--ds-border);
        border-right: 0;
        padding: 6px var(--ds-space-1) max(6px, env(safe-area-inset-bottom));
        /* Nine sections don't fit a phone's width: scroll rather than clip labels. */
        overflow-x: auto;
        scrollbar-width: none;
        scroll-snap-type: x proximity;
        background: color-mix(in srgb, var(--ds-page) 94%, transparent);
        backdrop-filter: blur(8px);
      }
      .rail .item {
        flex: none;
        width: 76px;
        scroll-snap-align: start;
      }
      .rail .item span:last-child {
        max-width: 72px;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      .brand {
        display: none;
      }
      main {
        padding-bottom: 96px;
      }
      .who {
        display: none;
      }
    }
  `,
})
export class App {
  protected readonly session = inject(Session);
  protected readonly stats = inject(Stats);
  protected readonly licence = inject(Licence);
  protected readonly licenceText = computed(() => licenceNotice(this.licence.status()));
  protected readonly navigating = signal(false);
  protected readonly theme = signal<Theme>(
    (localStorage.getItem('xmppd-theme') as Theme) || 'system',
  );

  protected readonly nav = [
    { path: '/', label: 'Dashboard', icon: 'monitoring', exact: true, role: null },
    { path: '/federation', label: 'Federation', icon: 'hub', exact: false, role: null },
    { path: '/rooms', label: 'Rooms', icon: 'forum', exact: false, role: null },
    { path: '/sessions', label: 'Sessions', icon: 'devices', exact: false, role: null },
    {
      path: '/moderation',
      label: 'Moderation',
      icon: 'shield_person',
      exact: false,
      role: 'operator' as const,
    },
    { path: '/directory', label: 'Directory', icon: 'group', exact: false, role: null },
    { path: '/config', label: 'Settings', icon: 'tune', exact: true, role: null },
    { path: '/config/versions', label: 'History', icon: 'history', exact: false, role: null },
    { path: '/audit', label: 'Audit', icon: 'policy', exact: false, role: 'operator' as const },
  ];

  constructor() {
    this.applyTheme(this.theme());
    void this.session.load().then(() => {
      if (this.session.me()) {
        this.stats.acquire(); // the header shows overall health on every page
        this.licence.start();
      }
    });
    const router = inject(Router);
    router.events.subscribe((e) => {
      if (e instanceof NavigationStart) this.navigating.set(true);
      else if (
        e instanceof NavigationEnd ||
        e instanceof NavigationCancel ||
        e instanceof NavigationError
      )
        this.navigating.set(false);
      // On a phone the section bar scrolls: keep the current section in view.
      if (e instanceof NavigationEnd)
        requestAnimationFrame(() =>
          document
            .querySelector('.rail .item.active')
            ?.scrollIntoView?.({ block: 'nearest', inline: 'nearest' }),
        );
    });
  }

  protected healthSummary(): string {
    const h = this.stats.health();
    if (!h) return '';
    const bad = h.checks.filter((c) => c.status !== 'ok');
    return bad.length ? bad.map((c) => `${c.name}: ${c.detail}`).join('\n') : 'All checks pass';
  }

  protected initials(name: string): string {
    return (
      name
        .split(/\s+/)
        .filter(Boolean)
        .slice(0, 2)
        .map((w) => w[0]!.toUpperCase())
        .join('') || '?'
    );
  }

  protected setTheme(t: Theme): void {
    this.theme.set(t);
    localStorage.setItem('xmppd-theme', t);
    this.applyTheme(t);
  }

  private applyTheme(t: Theme): void {
    if (t === 'system') document.documentElement.removeAttribute('data-theme');
    else document.documentElement.setAttribute('data-theme', t);
  }

  protected reload(): void {
    location.reload();
  }
}
