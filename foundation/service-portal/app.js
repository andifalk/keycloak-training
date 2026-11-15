const http = require('http');
const crypto = require('crypto');
const { URL, URLSearchParams } = require('url');

const cfg = {
  port: Number(process.env.PORT || 3001),
  sessionSecret: process.env.SESSION_SECRET || 'training-only-change-me',
  clientId: process.env.OIDC_CLIENT_ID || 'service-portal',
  clientSecret: process.env.OIDC_CLIENT_SECRET || 'service-portal-secret',
  publicIssuer: process.env.OIDC_PUBLIC_ISSUER || 'http://localhost:8080/realms/foundation-training',
  internalIssuer: process.env.OIDC_INTERNAL_ISSUER || 'http://keycloak:8080/realms/foundation-training',
  redirectUri: process.env.OIDC_REDIRECT_URI || 'http://localhost:3001/callback',
  postLogoutRedirectUri: process.env.OIDC_POST_LOGOUT_REDIRECT_URI || 'http://localhost:3001/'
};

const sessions = new Map();
const random = n => crypto.randomBytes(n).toString('base64url');
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function parseCookies(req) {
  return Object.fromEntries((req.headers.cookie || '').split(';').filter(Boolean).map(v => {
    const i = v.indexOf('='); return [v.slice(0, i).trim(), decodeURIComponent(v.slice(i + 1))];
  }));
}
function sign(v) { return crypto.createHmac('sha256', cfg.sessionSecret).update(v).digest('base64url'); }
function getSession(req, res) {
  const raw = parseCookies(req).sid; let id;
  if (raw) {
    const [v, s] = raw.split('.');
    if (s && s.length === sign(v).length && crypto.timingSafeEqual(Buffer.from(sign(v)), Buffer.from(s))) id = v;
  }
  if (!id || !sessions.has(id)) {
    id = random(24); sessions.set(id, {});
    res.setHeader('Set-Cookie', `sid=${id}.${sign(id)}; HttpOnly; SameSite=Lax; Path=/`);
  }
  return sessions.get(id);
}
function redirect(res, location) { res.writeHead(302, { Location: location }); res.end(); }
function page(res, title, body, status = 200) {
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Security-Policy': "default-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'"
  });
  res.end(`<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title><style>
  body{font-family:system-ui;margin:0;background:#f4f7fb;color:#17324d}header{background:#0b5c6b;color:white;padding:18px 7%}main{max-width:980px;margin:28px auto;padding:0 20px}.card{background:white;border-radius:14px;padding:22px;margin:16px 0;box-shadow:0 4px 18px #17365d18}.btn{display:inline-block;background:#087e8b;color:white;padding:10px 16px;border-radius:8px;text-decoration:none;margin:4px}.btn.warn{background:#b54736}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:16px}.tag{display:inline-block;background:#dff2f4;padding:5px 9px;border-radius:20px;margin:3px}pre{overflow:auto;background:#102a35;color:#d8f3f5;padding:14px;border-radius:10px}table{border-collapse:collapse;width:100%}td{padding:8px;border-bottom:1px solid #ddd}.ok{color:#18794e}.no{color:#b42318}
  </style></head><body><header><b>ACME Service Portal</b> · OIDC Training Demo</header><main>${body}</main></body></html>`);
}
function decodeJwt(token) { return JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8')); }
async function exchange(code, verifier) {
  const body = new URLSearchParams({ grant_type:'authorization_code', client_id:cfg.clientId, client_secret:cfg.clientSecret, code, redirect_uri:cfg.redirectUri, code_verifier:verifier });
  const r = await fetch(`${cfg.internalIssuer}/protocol/openid-connect/token`, { method:'POST', headers:{'content-type':'application/x-www-form-urlencoded'}, body });
  if (!r.ok) throw new Error(`Token endpoint: ${r.status} ${await r.text()}`);
  return r.json();
}
let keyCache = { at:0, keys:[] };
async function keys() {
  if (Date.now() - keyCache.at < 300000 && keyCache.keys.length) return keyCache.keys;
  const r = await fetch(`${cfg.internalIssuer}/protocol/openid-connect/certs`);
  if (!r.ok) throw new Error(`JWKS endpoint: ${r.status}`);
  const j = await r.json(); keyCache = { at:Date.now(), keys:j.keys }; return j.keys;
}
async function verifyIdToken(token, nonce) {
  const [h,p,s] = token.split('.');
  const header = JSON.parse(Buffer.from(h, 'base64url'));
  const jwk = (await keys()).find(k => k.kid === header.kid);
  if (!jwk) throw new Error('Signaturschlüssel nicht gefunden');
  const valid = crypto.verify('RSA-SHA256', Buffer.from(`${h}.${p}`), crypto.createPublicKey({key:jwk, format:'jwk'}), Buffer.from(s, 'base64url'));
  if (!valid) throw new Error('JWT-Signatur ungültig');
  const claims = JSON.parse(Buffer.from(p, 'base64url'));
  const now = Math.floor(Date.now()/1000);
  if (claims.iss !== cfg.publicIssuer) throw new Error(`Issuer ungültig: ${claims.iss}`);
  if (!(claims.aud === cfg.clientId || (Array.isArray(claims.aud) && claims.aud.includes(cfg.clientId)))) throw new Error('Audience ungültig');
  if (claims.exp <= now) throw new Error('Token abgelaufen');
  if (claims.nonce !== nonce) throw new Error('Nonce ungültig');
  return claims;
}
function roles(claims) { return claims?.resource_access?.[cfg.clientId]?.roles || []; }
function requireLogin(s, res) { if (!s.user) { redirect(res, '/login'); return false; } return true; }

const server = http.createServer(async (req, res) => {
  const s = getSession(req, res); const url = new URL(req.url, `http://${req.headers.host}`);
  try {
    if (url.pathname === '/health') { res.writeHead(200, {'content-type':'application/json'}); return res.end(JSON.stringify({status:'UP'})); }
    if (url.pathname === '/login') {
      s.state = random(24); s.nonce = random(24); s.verifier = random(48);
      const challenge = crypto.createHash('sha256').update(s.verifier).digest('base64url');
      const q = new URLSearchParams({ client_id:cfg.clientId, response_type:'code', scope:'openid profile email', redirect_uri:cfg.redirectUri, state:s.state, nonce:s.nonce, code_challenge:challenge, code_challenge_method:'S256' });
      return redirect(res, `${cfg.publicIssuer}/protocol/openid-connect/auth?${q}`);
    }
    if (url.pathname === '/callback') {
      if (url.searchParams.get('error')) throw new Error(`${url.searchParams.get('error')}: ${url.searchParams.get('error_description') || ''}`);
      if (!url.searchParams.get('state') || url.searchParams.get('state') !== s.state) throw new Error('State-Prüfung fehlgeschlagen');
      const tokens = await exchange(url.searchParams.get('code'), s.verifier);
      const id = await verifyIdToken(tokens.id_token, s.nonce);
      s.user = { id, access:decodeJwt(tokens.access_token), tokens };
      delete s.state; delete s.nonce; delete s.verifier;
      return redirect(res, '/');
    }
    if (url.pathname === '/logout') {
      const idToken = s.user?.tokens?.id_token;
      for (const [key, value] of sessions) if (value === s) sessions.delete(key);
      const q = new URLSearchParams({ client_id:cfg.clientId, post_logout_redirect_uri:cfg.postLogoutRedirectUri });
      if (idToken) q.set('id_token_hint', idToken);
      return redirect(res, `${cfg.publicIssuer}/protocol/openid-connect/logout?${q}`);
    }
    if (url.pathname === '/tokens') {
      if (!requireLogin(s, res)) return;
      return page(res, 'Tokens', `<div class="card"><h1>Token Viewer</h1><p>Die Anwendung validiert Signatur, Issuer, Audience, Ablauf und Nonce des ID Tokens.</p><h2>ID Token</h2><pre>${esc(JSON.stringify(s.user.id,null,2))}</pre><h2>Access Token</h2><pre>${esc(JSON.stringify(s.user.access,null,2))}</pre><a class="btn" href="/">Zurück</a></div>`);
    }
    if (url.pathname === '/ticket/create') {
      if (!requireLogin(s, res)) return;
      const ok = roles(s.user.access).includes('service-agent');
      return page(res, 'Ticket', `<div class="card"><h1>${ok?'Ticket erstellt':'Zugriff verweigert'}</h1><p class="${ok?'ok':'no'}">${ok?'Die Rolle service-agent ist vorhanden.':'Für diese Funktion ist service-agent erforderlich.'}</p><a class="btn" href="/">Zurück</a></div>`, ok?200:403);
    }
    if (url.pathname === '/ticket/escalate') {
      if (!requireLogin(s, res)) return;
      const ok = roles(s.user.access).includes('service-manager');
      return page(res, 'Eskalation', `<div class="card"><h1>${ok?'Ticket eskaliert':'Zugriff verweigert'}</h1><p class="${ok?'ok':'no'}">${ok?'Die Rolle service-manager ist vorhanden.':'Nur Service Manager dürfen eskalieren.'}</p><a class="btn" href="/">Zurück</a></div>`, ok?200:403);
    }
    if (url.pathname === '/') {
      if (!s.user) return page(res, 'Service Portal', `<div class="card"><h1>Service Portal</h1><p>Serverseitige OIDC-Demo für SSO, Tokenanalyse und rollenbasierte Service-Desk-Funktionen.</p><a class="btn" href="/login">Mit Keycloak anmelden</a></div><div class="card"><b>Testkonten</b><p>marc.schulz / Password123! · service-agent</p><p>julia.becker / Password123! · service-agent + service-manager</p><p>alex.meyer / Password123! · keine Service-Rolle</p></div>`);
      const r = roles(s.user.access);
      return page(res, 'Service Portal', `<div class="card"><h1>Willkommen, ${esc(s.user.id.name || s.user.id.preferred_username)}</h1><table><tr><td>Benutzer</td><td>${esc(s.user.id.preferred_username)}</td></tr><tr><td>E-Mail</td><td>${esc(s.user.id.email)}</td></tr><tr><td>Subject</td><td>${esc(s.user.id.sub)}</td></tr></table><h2>Client-Rollen</h2><p>${r.map(x=>`<span class="tag">${esc(x)}</span>`).join('') || 'Keine'}</p><a class="btn" href="/tokens">Tokens anzeigen</a><a class="btn" href="/ticket/create">Ticket erstellen</a><a class="btn" href="/ticket/escalate">Ticket eskalieren</a><a class="btn warn" href="/logout">Abmelden</a></div><div class="grid"><div class="card"><h3>Ticketbearbeitung</h3><p class="${r.includes('service-agent')?'ok':'no'}">${r.includes('service-agent')?'Erlaubt':'service-agent fehlt'}</p></div><div class="card"><h3>Eskalation</h3><p class="${r.includes('service-manager')?'ok':'no'}">${r.includes('service-manager')?'Erlaubt':'Nur für Service Manager'}</p></div></div>`);
    }
    return page(res, 'Nicht gefunden', '<div class="card"><h1>404</h1></div>', 404);
  } catch (e) {
    console.error(e);
    return page(res, 'OIDC-Fehler', `<div class="card"><h1>OIDC-Fehler</h1><pre>${esc(e.stack || e.message)}</pre><a class="btn" href="/">Startseite</a></div>`, 500);
  }
});
server.listen(cfg.port, '0.0.0.0', () => console.log(`Service Portal listening on ${cfg.port}`));
