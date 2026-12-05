/** <xmpp-chat-widget>: see README.md. */
export type Theme = 'dark' | 'light' | 'system';

export interface XmppChatWidgetEventMap {
  signedin: CustomEvent<{ jid: string }>;
  signedout: CustomEvent<undefined>;
  unread: CustomEvent<{ count: number }>;
  message: CustomEvent<{
    from: string;
    body: string;
    outgoing: boolean;
    encrypted: boolean;
    time: string;
  }>;
}

export declare class XmppChatWidget extends HTMLElement {
  /** Web host (host[:port]) of the XMPP server; defaults to where the script came from. */
  server?: string;
  /** The contact or room to chat with. */
  with?: string;
  theme: Theme;
  /** Run in an iframe served by the XMPP server, out of the host page's reach. */
  isolated: boolean;
  /** A page of this origin for the sign-in popup to return to; defaults to the current page. */
  ssoRedirect?: string;
  open(jid: string): void;
  signIn(): Promise<void>;
  signOut(): Promise<void>;
  addEventListener<K extends keyof XmppChatWidgetEventMap>(
    type: K,
    listener: (this: XmppChatWidget, ev: XmppChatWidgetEventMap[K]) => unknown,
    options?: boolean | AddEventListenerOptions,
  ): void;
  addEventListener(
    type: string,
    listener: EventListenerOrEventListenerObject,
    options?: boolean | AddEventListenerOptions,
  ): void;
}

declare global {
  interface HTMLElementTagNameMap {
    'xmpp-chat-widget': XmppChatWidget;
  }
}
