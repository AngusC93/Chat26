import { Injectable, computed, inject, signal } from '@angular/core';
import { HttpErrorResponse } from '@angular/common/http';
import { firstValueFrom } from 'rxjs';
import { Api, Me, Role, signIn } from './api';

const rank: Record<Role, number> = { viewer: 1, operator: 2, admin: 3 };

/** The signed-in user. The app renders nothing until this has loaded. */
@Injectable({ providedIn: 'root' })
export class Session {
  private readonly api = inject(Api);
  readonly me = signal<Me | null>(null);
  readonly error = signal<string>('');
  readonly isAdmin = computed(() => this.can('admin'));

  can(role: Role): boolean {
    const me = this.me();
    return !!me && rank[me.role] >= rank[role];
  }

  async load(): Promise<void> {
    try {
      this.me.set(await firstValueFrom(this.api.me()));
    } catch (e) {
      if (e instanceof HttpErrorResponse && e.status === 401) {
        signIn();
        return;
      }
      this.error.set('The admin API could not be reached. Is Chat26 running?');
    }
  }

  async logout(): Promise<void> {
    try {
      const r = await firstValueFrom(this.api.logout());
      location.assign(r.logout_url || '/signed-out');
    } catch {
      location.assign('/');
    }
  }
}
