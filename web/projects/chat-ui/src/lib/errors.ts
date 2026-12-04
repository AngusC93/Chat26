/** A sentence for the user from a connection or protocol error. */
export function describeError(e: unknown): string {
  const msg = e instanceof Error ? e.message : String(e);
  if (/not-authorized|credentials-expired/.test(msg)) return 'Wrong username or password.';
  if (/account-disabled/.test(msg)) return 'This account is disabled.';
  if (/temporary-auth-failure|policy-violation/.test(msg))
    return 'Too many attempts. Wait a moment and try again.';
  if (/needs-password/.test(msg)) return 'Enter the password to use this account on this device.';
  if (/relay/.test(msg) && /forbidden|not-allowed|not allowed/.test(msg))
    return 'The server cannot be reached directly, and this server’s relay does not allow it.';
  if (/no route|relay|ECONNREFUSED|WebSocket|timed out|closed/.test(msg))
    return 'Cannot reach the server. It needs WebSocket with a trusted certificate, or this server’s relay.';
  return msg;
}
