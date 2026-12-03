// Password-protect a static page with in-browser AES-GCM decryption.
// The published file holds only ciphertext; the page content can't be read without the password.
//
//   PAGE_PASSWORD='…' node tools/lockpage.mjs lock   trip_2026/index.plain.html trip_2026/index.html
//   PAGE_PASSWORD='…' node tools/lockpage.mjs unlock trip_2026/index.html       trip_2026/index.plain.html
//
// To edit a locked page: unlock → edit the .plain.html → lock. *.plain.html is git-ignored; never commit it.
import { readFileSync, writeFileSync } from 'node:fs';
import { webcrypto as crypto } from 'node:crypto';

const ITER = 600000;
const [mode, src, out] = process.argv.slice(2);
const pw = process.env.PAGE_PASSWORD;
if (!['lock', 'unlock'].includes(mode) || !src || !out || !pw) {
  console.error('usage: PAGE_PASSWORD=… node tools/lockpage.mjs lock|unlock <in> <out>');
  process.exit(1);
}
const b64 = (u8) => Buffer.from(u8).toString('base64');
const unb64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));

async function key(salt, iter) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

if (mode === 'lock') {
  const html = readFileSync(src, 'utf8');
  const title = (html.match(/<title>([^<]*)<\/title>/) || [, 'Private page'])[1];
  // Reuse the existing salt so browsers that chose "Remember on this device" stay unlocked after updates.
  let salt = crypto.getRandomValues(new Uint8Array(16));
  try {
    const prev = readFileSync(out, 'utf8').match(/<script id="payload" type="application\/json">([^<]*)<\/script>/);
    if (prev) { const p = JSON.parse(prev[1]); if (p.n === ITER && p.s) salt = unb64(p.s); }
  } catch {}
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await key(salt, ITER), new TextEncoder().encode(html)));
  const payload = JSON.stringify({ s: b64(salt), i: b64(iv), c: b64(ct), n: ITER });
  writeFileSync(out, shell(title, payload));
  console.log(`locked ${src} -> ${out}`);
} else {
  const m = readFileSync(src, 'utf8').match(/<script id="payload" type="application\/json">([^<]*)<\/script>/);
  if (!m) { console.error('no payload found'); process.exit(1); }
  const p = JSON.parse(m[1]);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(p.i) }, await key(unb64(p.s), p.n), unb64(p.c)).catch(() => null);
  if (!pt) { console.error('wrong password'); process.exit(1); }
  writeFileSync(out, Buffer.from(pt));
  console.log(`unlocked ${src} -> ${out}`);
}

function shell(title, payload) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex, nofollow"><script src="/analytics.js"></script><title>${title}</title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#fff;color:#0e1b2c;font:16px/1.5 Inter,system-ui,-apple-system,sans-serif;padding:16px}
form{width:min(360px,100%);border:1px solid #dfe5ee;border-radius:14px;padding:24px}
h1{font-size:24px;margin:0 0 4px;letter-spacing:-.02em}
p{color:#5a6678;margin:0 0 18px;font-size:15px}
input[type=password]{width:100%;font-size:16px;font-family:inherit;padding:11px 12px;border:1px solid #b9c4d3;border-radius:10px}
.row{display:flex;align-items:center;gap:8px;margin:12px 0 16px;font-size:15px}
.row input{width:18px;height:18px}
button{width:100%;font-weight:600;font-size:16px;font-family:inherit;padding:12px;border:0;border-radius:10px;background:#2f6fdc;color:#fff;cursor:pointer}
button:disabled{opacity:.6}
.err{color:#d62b2b;font-size:14px;margin-top:10px;min-height:1.2em}
</style></head><body>
<form id="f" autocomplete="on">
  <h1>${title}</h1>
  <p>This page is private. Enter the password to view it.</p>
  <input type="text" name="username" value="ozzbird" autocomplete="username" hidden>
  <input type="password" id="pw" autocomplete="current-password" placeholder="Password" required autofocus>
  <label class="row"><input type="checkbox" id="rem" checked> Remember on this device</label>
  <button id="go">Unlock</button>
  <div class="err" id="err" role="alert"></div>
</form>
<script id="payload" type="application/json">${payload}</script>
<script>
{
const P = JSON.parse(document.getElementById('payload').textContent);
const u = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const b = a => btoa(String.fromCharCode(...new Uint8Array(a)));
const KEY = 'lock:' + location.pathname;
async function show(k){
  const pt = await crypto.subtle.decrypt({name:'AES-GCM', iv:u(P.i)}, k, u(P.c));
  const html = new TextDecoder().decode(pt);
  document.open(); document.write(html); document.close();
}
async function derive(pw){
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2', salt:u(P.s), iterations:P.n, hash:'SHA-256'}, base, {name:'AES-GCM', length:256}, true, ['decrypt']);
}
(async () => {
  try {
    const saved = JSON.parse(localStorage.getItem(KEY) || 'null');
    if (saved && saved.s === P.s) {
      const k = await crypto.subtle.importKey('raw', u(saved.k), 'AES-GCM', false, ['decrypt']);
      return await show(k);
    }
  } catch (e) { try { localStorage.removeItem(KEY) } catch (_) {} }
})();
document.getElementById('f').addEventListener('submit', async e => {
  e.preventDefault();
  const go = document.getElementById('go'), err = document.getElementById('err');
  go.disabled = true; go.textContent = 'Unlocking…'; err.textContent = '';
  try {
    const k = await derive(document.getElementById('pw').value);
    if (document.getElementById('rem').checked) {
      const raw = await crypto.subtle.exportKey('raw', k);
      try { localStorage.setItem(KEY, JSON.stringify({s:P.s, k:b(raw)})) } catch (_) {}
    }
    await show(k);
  } catch (x) {
    err.textContent = 'That password is not right. Try again.';
    go.disabled = false; go.textContent = 'Unlock';
  }
});
}
</script>
</body></html>
`;
}
