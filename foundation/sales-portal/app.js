const http = require('http');
const crypto = require('crypto');
const { URL, URLSearchParams } = require('url');

const cfg = {
  port: Number(process.env.PORT || 3000),
  sessionSecret: process.env.SESSION_SECRET || 'training-only-change-me',
  clientId: process.env.OIDC_CLIENT_ID || 'sales-portal',
  clientSecret: process.env.OIDC_CLIENT_SECRET || 'sales-portal-secret',
  publicIssuer: process.env.OIDC_PUBLIC_ISSUER || 'http://localhost:8080/realms/foundation-training',
  internalIssuer: process.env.OIDC_INTERNAL_ISSUER || 'http://keycloak:8080/realms/foundation-training',
  redirectUri: process.env.OIDC_REDIRECT_URI || 'http://localhost:3000/callback',
  postLogoutRedirectUri: process.env.OIDC_POST_LOGOUT_REDIRECT_URI || 'http://localhost:3000/'
};
const sessions = new Map();
const b64url = b => Buffer.from(b).toString('base64url');
const random = n => b64url(crypto.randomBytes(n));
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function parseCookies(req){return Object.fromEntries((req.headers.cookie||'').split(';').filter(Boolean).map(v=>{const i=v.indexOf('=');return [v.slice(0,i).trim(),decodeURIComponent(v.slice(i+1))]}));}
function sign(v){return crypto.createHmac('sha256',cfg.sessionSecret).update(v).digest('base64url')}
function session(req,res){
  const raw=parseCookies(req).sid; let id;
  if(raw){const [v,s]=raw.split('.'); if(s&&crypto.timingSafeEqual(Buffer.from(sign(v)),Buffer.from(s))) id=v;}
  if(!id || !sessions.has(id)){id=random(24); sessions.set(id,{}); res.setHeader('Set-Cookie',`sid=${id}.${sign(id)}; HttpOnly; SameSite=Lax; Path=/`);}
  return sessions.get(id);
}
function redirect(res,loc){res.writeHead(302,{Location:loc});res.end()}
function html(res,title,body,status=200){res.writeHead(status,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','Content-Security-Policy':"default-src 'self'; style-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'"});res.end(`<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title><style>body{font-family:system-ui;margin:0;background:#f4f7fb;color:#18324a}header{background:#17365d;color:white;padding:18px 7%}main{max-width:980px;margin:28px auto;padding:0 20px}.card{background:white;border-radius:14px;padding:22px;margin:16px 0;box-shadow:0 4px 18px #17365d18}.btn{display:inline-block;background:#2374ab;color:white;padding:10px 16px;border-radius:8px;text-decoration:none;margin:4px}.btn.warn{background:#b54736}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:16px}.tag{display:inline-block;background:#e6f2f8;padding:5px 9px;border-radius:20px;margin:3px}pre{overflow:auto;background:#0f2030;color:#d9edf7;padding:14px;border-radius:10px}table{border-collapse:collapse;width:100%}td{padding:8px;border-bottom:1px solid #ddd}.ok{color:#18794e}.no{color:#b42318}</style></head><body><header><b>ACME Sales Portal</b> · OIDC Training Demo</header><main>${body}</main></body></html>`)}
function decodeJwt(t){const p=t.split('.')[1];return JSON.parse(Buffer.from(p,'base64url').toString('utf8'))}
async function tokenExchange(code,verifier){
  const body=new URLSearchParams({grant_type:'authorization_code',client_id:cfg.clientId,client_secret:cfg.clientSecret,code,redirect_uri:cfg.redirectUri,code_verifier:verifier});
  const r=await fetch(`${cfg.internalIssuer}/protocol/openid-connect/token`,{method:'POST',headers:{'content-type':'application/x-www-form-urlencoded'},body});
  if(!r.ok) throw new Error(`Token endpoint: ${r.status} ${await r.text()}`); return r.json();
}
let jwksCache={at:0,keys:[]};
async function jwks(){if(Date.now()-jwksCache.at<300000&&jwksCache.keys.length)return jwksCache.keys;const r=await fetch(`${cfg.internalIssuer}/protocol/openid-connect/certs`);if(!r.ok)throw new Error(`JWKS: ${r.status}`);const j=await r.json();jwksCache={at:Date.now(),keys:j.keys};return j.keys}
async function verifyJwt(token,expectedNonce){
  const [h,p,s]=token.split('.'); if(!s)throw new Error('Ungültiges JWT'); const header=JSON.parse(Buffer.from(h,'base64url'));
  const key=(await jwks()).find(k=>k.kid===header.kid); if(!key)throw new Error('Signaturschlüssel nicht gefunden');
  const ok=crypto.verify('RSA-SHA256',Buffer.from(`${h}.${p}`),crypto.createPublicKey({key,format:'jwk'}),Buffer.from(s,'base64url')); if(!ok)throw new Error('JWT-Signatur ungültig');
  const claims=JSON.parse(Buffer.from(p,'base64url')); const now=Math.floor(Date.now()/1000);
  if(claims.iss!==cfg.publicIssuer)throw new Error(`Issuer ungültig: ${claims.iss}`);
  if(!(claims.aud===cfg.clientId || (Array.isArray(claims.aud)&&claims.aud.includes(cfg.clientId))))throw new Error('Audience ungültig');
  if(claims.exp<=now)throw new Error('Token abgelaufen'); if(expectedNonce&&claims.nonce!==expectedNonce)throw new Error('Nonce ungültig'); return claims;
}
function roles(claims){return claims?.resource_access?.[cfg.clientId]?.roles||[]}
function requireLogin(s,res){if(!s.user){redirect(res,'/login');return false}return true}
const server=http.createServer(async(req,res)=>{const s=session(req,res);const u=new URL(req.url,`http://${req.headers.host}`);try{
  if(u.pathname==='/health'){res.writeHead(200,{'content-type':'application/json'});return res.end(JSON.stringify({status:'UP'}));}
  if(u.pathname==='/login'){
    s.state=random(24);s.nonce=random(24);s.verifier=random(48);const challenge=crypto.createHash('sha256').update(s.verifier).digest('base64url');
    const q=new URLSearchParams({client_id:cfg.clientId,response_type:'code',scope:'openid profile email',redirect_uri:cfg.redirectUri,state:s.state,nonce:s.nonce,code_challenge:challenge,code_challenge_method:'S256'});
    return redirect(res,`${cfg.publicIssuer}/protocol/openid-connect/auth?${q}`);
  }
  if(u.pathname==='/callback'){
    if(u.searchParams.get('error'))throw new Error(`${u.searchParams.get('error')}: ${u.searchParams.get('error_description')||''}`);
    if(!u.searchParams.get('state')||u.searchParams.get('state')!==s.state)throw new Error('State-Prüfung fehlgeschlagen');
    const tok=await tokenExchange(u.searchParams.get('code'),s.verifier);const id=await verifyJwt(tok.id_token,s.nonce);const access=decodeJwt(tok.access_token);
    s.user={id,access,tokens:tok};delete s.state;delete s.nonce;delete s.verifier;return redirect(res,'/');
  }
  if(u.pathname==='/logout'){
    const id=s.user?.tokens?.id_token; for(const [k,v] of sessions)if(v===s)sessions.delete(k);
    const q=new URLSearchParams({client_id:cfg.clientId,post_logout_redirect_uri:cfg.postLogoutRedirectUri});if(id)q.set('id_token_hint',id);return redirect(res,`${cfg.publicIssuer}/protocol/openid-connect/logout?${q}`);
  }
  if(u.pathname==='/tokens'){
    if(!requireLogin(s,res))return;const a=s.user.access,i=s.user.id;return html(res,'Tokens',`<div class="card"><h1>Token Viewer</h1><p>Für das Training werden nur decodierte Claims angezeigt. Die App validiert die ID-Token-Signatur, Issuer, Audience, Ablauf und Nonce.</p><h2>ID Token</h2><pre>${esc(JSON.stringify(i,null,2))}</pre><h2>Access Token</h2><pre>${esc(JSON.stringify(a,null,2))}</pre><a class="btn" href="/">Zurück</a></div>`);
  }
  if(u.pathname==='/approve'){
    if(!requireLogin(s,res))return;const ok=roles(s.user.access).includes('sales-manager');return html(res,'Freigabe',`<div class="card"><h1>${ok?'Auftrag freigegeben':'Zugriff verweigert'}</h1><p class="${ok?'ok':'no'}">${ok?'Die Rolle sales-manager ist vorhanden.':'Für diese Funktion ist die Client-Rolle sales-manager erforderlich.'}</p><a class="btn" href="/">Zurück</a></div>`,ok?200:403);
  }
  if(u.pathname==='/'){
    if(!s.user)return html(res,'Sales Portal',`<div class="card"><h1>Sales Portal</h1><p>Funktionierende serverseitige OIDC-Demo mit Authorization Code Flow, PKCE, State und Nonce.</p><a class="btn" href="/login">Mit Keycloak anmelden</a></div><div class="card"><b>Testkonten</b><p>alex.meyer / Password123! · sales-user</p><p>sandra.keller / Password123! · sales-user + sales-manager</p></div>`);
    const r=roles(s.user.access);return html(res,'Sales Portal',`<div class="card"><h1>Willkommen, ${esc(s.user.id.name||s.user.id.preferred_username)}</h1><table><tr><td>Benutzer</td><td>${esc(s.user.id.preferred_username)}</td></tr><tr><td>E-Mail</td><td>${esc(s.user.id.email)}</td></tr><tr><td>Subject</td><td>${esc(s.user.id.sub)}</td></tr></table><h2>Client-Rollen</h2><p>${r.map(x=>`<span class="tag">${esc(x)}</span>`).join('')||'Keine'}</p><a class="btn" href="/tokens">Tokens anzeigen</a><a class="btn" href="/approve">Auftrag freigeben</a><a class="btn warn" href="/logout">Abmelden</a></div><div class="grid"><div class="card"><h3>Aufträge anzeigen</h3><p class="${r.includes('sales-user')?'ok':'no'}">${r.includes('sales-user')?'Erlaubt':'Rolle sales-user fehlt'}</p></div><div class="card"><h3>Aufträge freigeben</h3><p class="${r.includes('sales-manager')?'ok':'no'}">${r.includes('sales-manager')?'Erlaubt':'Nur für Sales Manager'}</p></div></div>`);
  }
  html(res,'Nicht gefunden','<div class="card"><h1>404</h1></div>',404);
}catch(e){console.error(e);html(res,'OIDC-Fehler',`<div class="card"><h1>OIDC-Fehler</h1><pre>${esc(e.stack||e.message)}</pre><a class="btn" href="/">Startseite</a></div>`,500)}});
server.listen(cfg.port,'0.0.0.0',()=>console.log(`Sales Portal listening on ${cfg.port}`));
