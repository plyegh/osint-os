// One-time bootstrap: the shell opens /auth#<code>. We drop the code from the URL/history at
// once, exchange it for an HttpOnly session cookie and continue to the app. The long-lived
// token never reaches this page (see tools/osint_os/studio/SECURITY.md).
import '../../docs/design/tokens.css';
import './auth.css';

const code = window.location.hash.slice(1);
window.history.replaceState(null, '', '/auth');
const msg = document.getElementById('msg');

async function exchange() {
  if (!/^[A-Za-z0-9_-]{16,200}$/.test(code)) {
    msg.textContent = 'Session expired — restart OSINT Studio.';
    return;
  }
  try {
    const r = await fetch('/auth/exchange', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code }),
    });
    if (r.status === 204) {
      window.location.replace('/');
      return;
    }
  } catch {
    /* fall through */
  }
  msg.textContent = 'Could not start the session — restart OSINT Studio.';
}
exchange();
