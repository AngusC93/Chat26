/**
 * Isolated mode: the element on the host page and the widget inside the
 * iframe talk over postMessage. Each side accepts messages only from the
 * other's window, at the other's origin.
 */
export type Theme = 'dark' | 'light' | 'system';

const BRIDGE = 'xmppd-widget';

export type Command = 'open' | 'theme' | 'signIn' | 'signOut';

type CommandMessage = { type: typeof BRIDGE; command: Command; arg?: string };
type EventMessage = { type: typeof BRIDGE; event: string; detail?: unknown };

/** Host page side: commands into the frame, its events re-dispatched on the element. */
export class FrameHost {
  frame?: HTMLIFrameElement;

  constructor(
    private readonly element: HTMLElement,
    private readonly origin: string,
  ) {
    addEventListener('message', this.onMessage);
  }

  dispose(): void {
    removeEventListener('message', this.onMessage);
  }

  command(command: Command, arg?: string): void {
    this.frame?.contentWindow?.postMessage(
      { type: BRIDGE, command, arg } satisfies CommandMessage,
      this.origin,
    );
  }

  private readonly onMessage = (e: MessageEvent) => {
    if (e.source !== this.frame?.contentWindow || e.origin !== this.origin) return;
    const d = e.data as EventMessage;
    if (d?.type !== BRIDGE || typeof d.event !== 'string') return;
    this.element.dispatchEvent(
      new CustomEvent(d.event, { detail: d.detail, bubbles: true, composed: true }),
    );
  };
}

/** The iframe's URL: what to show, and the origin of the page embedding it. */
export function frameUrl(host: string, opts: { with?: string; theme: Theme }): string {
  const u = new URL(`https://${host}/chat/widget`);
  if (opts.with) u.searchParams.set('with', opts.with);
  u.searchParams.set('theme', opts.theme);
  u.searchParams.set('origin', location.origin);
  return u.toString();
}

/** Iframe side: the settings in our URL, and the parent page we report to. */
export interface FrameGuest {
  with?: string;
  theme?: Theme;
  /** The origin of the page embedding us; undefined when not framed. */
  parentOrigin?: string;
  stop(): void;
}

export function frameGuest(onCommand: (c: Command, arg?: string) => void): FrameGuest {
  const q = new URL(location.href).searchParams;
  const t = q.get('theme');
  const guest: FrameGuest = {
    with: q.get('with') ?? undefined,
    theme: t === 'light' || t === 'dark' || t === 'system' ? t : undefined,
    stop: () => undefined,
  };
  const origin = q.get('origin');
  if (!origin || window.parent === window) return guest;
  const h = (e: MessageEvent) => {
    if (e.source !== window.parent || e.origin !== origin) return;
    const d = e.data as CommandMessage;
    if (d?.type === BRIDGE) onCommand(d.command, d.arg);
  };
  addEventListener('message', h);
  guest.parentOrigin = origin;
  guest.stop = () => removeEventListener('message', h);
  return guest;
}

/** Reports an event to the parent page; the browser delivers it only at that origin. */
export function postToParent(origin: string, event: string, detail?: unknown): void {
  window.parent.postMessage({ type: BRIDGE, event, detail } satisfies EventMessage, origin);
}
