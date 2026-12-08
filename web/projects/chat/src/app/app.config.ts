import { ApplicationConfig, provideBrowserGlobalErrorListeners } from '@angular/core';
import { MAT_FORM_FIELD_DEFAULT_OPTIONS } from '@angular/material/form-field';
import { provideChat } from '@xmppd/chat';

export const appConfig: ApplicationConfig = {
  providers: [
    provideBrowserGlobalErrorListeners(),
    // The server this page came from is the home server. Served over plain
    // http only by `ng serve` in development (see proxy.dev.json): then the
    // dev server's proxy carries everything to Chat26.
    provideChat({
      homeHost: location.host,
      ...(location.protocol === 'http:' && { homeOrigin: location.origin }),
    }),
    {
      provide: MAT_FORM_FIELD_DEFAULT_OPTIONS,
      useValue: { appearance: 'outline', subscriptSizing: 'dynamic' },
    },
  ],
};
