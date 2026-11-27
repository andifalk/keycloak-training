'use strict';
const { readFileSync } = require('node:fs');
const { X509Certificate } = require('node:crypto');
const express = require('express');
const session = require('express-session');
const passport = require('passport');
const { Strategy } = require('@node-saml/passport-saml');
const helmet = require('helmet');

const app = express();
const port = Number(process.env.PORT || 8080);
const base = (process.env.SP_BASE_URL || 'http://localhost:8083').replace(/\/$/, '');
const issuer = process.env.SP_ENTITY_ID || `${base}/saml/metadata`;
const acs = `${base}/saml/acs`;
const idpEntry = process.env.IDP_SSO_URL;
const idpCertPath = process.env.IDP_CERT;
const secret = process.env.SESSION_SECRET;
if (!idpEntry || !idpCertPath || !secret || secret.length < 32) {
  console.error('Required: IDP_SSO_URL, IDP_CERT (path to PEM certificate), SESSION_SECRET (>=32 chars)');
  process.exit(1);
}
let idpCert;
try {
  idpCert = readFileSync(idpCertPath, 'utf8').trim();
  new X509Certificate(idpCert);
} catch (err) {
  console.error(`Cannot load IDP_CERT from "${idpCertPath}" as a PEM certificate: ${err.message}`);
  process.exit(1);
}

app.set('trust proxy', process.env.TRUST_PROXY === 'true' ? 1 : false);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.urlencoded({ extended: false, limit: '1mb' }));
app.use(session({ secret, resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.COOKIE_SECURE === 'true' } }));
app.use(passport.initialize());
app.use(passport.session());

passport.serializeUser((user, done) => done(null, user));
passport.deserializeUser((user, done) => done(null, user));
const saml = new Strategy({
  callbackUrl: acs,
  entryPoint: idpEntry,
  issuer,
  idpCert,
  signatureAlgorithm: 'sha256',
  digestAlgorithm: 'sha256',
  wantAssertionsSigned: true,
  validateInResponseTo: 'always',
  disableRequestedAuthnContext: true
}, (profile, done) => done(null, profile));
passport.use('saml', saml);

const escapeHtml = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const page = (title, body) => `<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${escapeHtml(title)}</title><style>body{font:16px system-ui,sans-serif;max-width:850px;margin:3rem auto;padding:0 1rem;color:#1e293b}header{border-bottom:2px solid #0f766e;margin-bottom:2rem}a,button{color:#0f766e}button{padding:.65rem 1rem;cursor:pointer}pre{background:#f1f5f9;padding:1rem;overflow:auto;border-radius:8px}code{word-break:break-all}</style></head><body><header><h1>Employee Portal · SAML 2.0</h1><p>Keycloak Application Onboarding Lab</p></header>${body}</body></html>`;
const requireLogin = (req, res, next) => req.isAuthenticated() ? next() : res.redirect('/');
app.get('/health', (req, res) => res.json({ status: 'ok' }));
app.get('/', (req, res) => res.send(page('Employee Portal', req.isAuthenticated() ? '<p>Angemeldet.</p><p><a href="/profile">SAML-Profil ansehen</a> · <a href="/logout">Lokal abmelden</a></p>' : '<p>Diese Anwendung verwendet SAML 2.0 statt OIDC.</p><p><a href="/login">Mit Keycloak anmelden</a></p>')));
app.get('/login', passport.authenticate('saml', { failureRedirect: '/error' }));
app.post('/saml/acs', passport.authenticate('saml', { failureRedirect: '/error' }), (req, res) => res.redirect('/profile'));
app.get('/profile', requireLogin, (req, res) => res.send(page('SAML-Profil', `<h2>Angemeldeter Benutzer</h2><p><strong>NameID:</strong> ${escapeHtml(req.user.nameID)}</p><p><strong>SessionIndex:</strong> ${escapeHtml(req.user.sessionIndex)}</p><h3>SAML-Attribute (Profil)</h3><pre>${escapeHtml(JSON.stringify(req.user, null, 2))}</pre><p><a href="/logout">Lokal abmelden</a></p>`)));
app.get('/logout', (req, res, next) => req.logout(err => err ? next(err) : req.session.destroy(() => res.redirect('/'))));
app.get('/error', (req, res) => res.status(401).send(page('SAML Fehler', '<p>SAML-Anmeldung fehlgeschlagen. Prüfe Keycloak-Client, Zertifikat, ACS und Server-Logs.</p><a href="/">Zurück</a>')));
app.get('/saml/metadata', (req, res) => {
  const xml = `<?xml version="1.0" encoding="UTF-8"?><EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${escapeHtml(issuer)}"><SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified</NameIDFormat><AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${escapeHtml(acs)}" index="0" isDefault="true"/></SPSSODescriptor></EntityDescriptor>`;
  res.type('application/samlmetadata+xml').send(xml);
});
app.listen(port, '0.0.0.0', () => console.log(`Employee Portal on :${port}, SP entityID=${issuer}`));
