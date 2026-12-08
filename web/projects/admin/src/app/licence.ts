import { Injectable, inject, signal } from '@angular/core';
import { Api, LicenceStatus } from './api';

/** The licence status, for the banner and the dashboard. Refreshed every ten minutes. */
@Injectable({ providedIn: 'root' })
export class Licence {
  private readonly api = inject(Api);
  readonly status = signal<LicenceStatus | null>(null);
  private timer?: ReturnType<typeof setInterval>;

  start(): void {
    if (this.timer) return;
    this.refresh();
    this.timer = setInterval(() => this.refresh(), 10 * 60 * 1000);
  }

  refresh(): void {
    this.api.licence().subscribe({ next: (s) => this.status.set(s), error: () => {} });
  }
}

/** The banner text for a licence that needs attention, or '' for none. */
export function licenceNotice(s: LicenceStatus | null): string {
  if (!s) return '';
  const lines = [...(s.problems ?? []), ...(s.warnings ?? [])];
  const expired = s.days_left === undefined && !!s.expires;
  if (s.state === 'limited')
    lines.push(
      expired
        ? 'New sign-ins are being refused; sessions already open continue.'
        : 'Sign-ins the licence does not cover are being refused.',
    );
  else if (s.state === 'grace' && s.grace_ends)
    lines.push(
      `Until ${new Date(s.grace_ends).toLocaleDateString('en-AU', { day: 'numeric', month: 'long', year: 'numeric' })} nothing is refused; after that, sign-ins it does not cover are.`,
    );
  return lines.join(' ');
}
