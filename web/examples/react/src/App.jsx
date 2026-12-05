import { useEffect, useRef, useState } from 'react';
// Registers <xmpp-chat-widget>.
import '@xmppd/chat-widget';

const SERVER = 'localhost:5443';

/** A React host app: the widget is a custom element, events come through a ref. */
export function App() {
  const ref = useRef(null);
  const [peer, setPeer] = useState('bob@localhost');
  const [theme, setTheme] = useState('dark');
  const [unread, setUnread] = useState(0);
  const [user, setUser] = useState(null);
  const [last, setLast] = useState(null);

  useEffect(() => {
    const w = ref.current;
    const on = {
      signedin: (e) => setUser(e.detail.jid),
      signedout: () => setUser(null),
      unread: (e) => setUnread(e.detail.count),
      message: (e) => setLast(e.detail),
    };
    for (const [k, f] of Object.entries(on)) w.addEventListener(k, f);
    return () => {
      for (const [k, f] of Object.entries(on)) w.removeEventListener(k, f);
    };
  }, []);

  return (
    <main
      style={{
        display: 'grid',
        gridTemplateColumns: '1fr 380px',
        gap: 24,
        padding: 24,
        font: '15px system-ui',
      }}
    >
      <section>
        <h1>React host</h1>
        <p>
          Signed in as: <strong data-testid="user">{user ?? 'nobody'}</strong>
        </p>
        <p>
          Unread: <strong data-testid="unread">{unread}</strong>
        </p>
        <p>
          Last message: <span data-testid="last">{last ? `${last.from}: ${last.body}` : '–'}</span>
        </p>
        <p>
          <button onClick={() => setPeer('bob@localhost')}>bob</button>{' '}
          <button onClick={() => setPeer('alice@localhost')}>alice</button>{' '}
          <button onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}>
            theme: {theme}
          </button>
        </p>
      </section>
      <xmpp-chat-widget
        ref={ref}
        server={SERVER}
        with={peer}
        theme={theme}
        style={{ height: 520 }}
      />
    </main>
  );
}
