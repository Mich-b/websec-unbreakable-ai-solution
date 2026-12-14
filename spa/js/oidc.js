// Minimal OpenID Connect client for a public SPA: authorization code flow + PKCE (S256), no library.
// Tokens are kept in memory only (never localStorage) to limit the impact of XSS; after a reload the
// user clicks "Inloggen" and Keycloak's SSO session signs them in again without a password prompt.

import { CONFIG } from './config.js';

let tokens = null;   // { access_token, refresh_token, id_token, expires_at, claims }
let discovery = null;

const b64url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)))
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

// Cryptographically secure randomness (never Math.random) for state, nonce and code_verifier.
const randomString = (n = 32) => b64url(crypto.getRandomValues(new Uint8Array(n)));

async function getDiscovery() {
  if (!discovery) {
    const res = await fetch(`${CONFIG.issuer}/.well-known/openid-configuration`);
    if (!res.ok) throw new Error('Identity provider niet bereikbaar');
    discovery = await res.json();
    if (discovery.issuer !== CONFIG.issuer) throw new Error('Onverwachte issuer in discovery document');
  }
  return discovery;
}

function decodeJwtPayload(jwt) {
  const part = jwt.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
  const json = decodeURIComponent([...atob(part)].map((c) => '%' + c.charCodeAt(0).toString(16).padStart(2, '0')).join(''));
  return JSON.parse(json);
}

async function redirectTo(endpointKey, extra = {}) {
  const d = await getDiscovery();
  const verifier = randomString(48);
  const challenge = b64url(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)));
  const state = randomString();
  const nonce = randomString();
  // sessionStorage: same-origin, per tab, gone when the tab closes; only needed across the redirect.
  sessionStorage.setItem('oidc', JSON.stringify({ verifier, state, nonce }));

  const base = endpointKey === 'registration'
    ? d.authorization_endpoint.replace(/\/auth$/, '/registrations')
    : d.authorization_endpoint;
  const url = new URL(base);
  url.search = new URLSearchParams({
    response_type: 'code',
    client_id: CONFIG.clientId,
    redirect_uri: CONFIG.redirectUri,
    scope: 'openid',
    state,
    nonce,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    ...extra,
  }).toString();
  window.location.assign(url.toString());
}

export const login = () => redirectTo('authorization');
export const register = () => redirectTo('registration');

/** Handles the redirect back from Keycloak (?code=...&state=...&iss=...). Returns true if logged in. */
export async function handleCallback() {
  const params = new URLSearchParams(window.location.search);
  if (!params.has('code') && !params.has('error')) return false;
  const saved = JSON.parse(sessionStorage.getItem('oidc') || 'null');
  sessionStorage.removeItem('oidc');
  // Remove code/state from the address bar and history.
  window.history.replaceState({}, document.title, CONFIG.redirectUri);

  if (params.has('error')) throw new Error(`Login mislukt: ${params.get('error')}`);
  if (!saved || params.get('state') !== saved.state) throw new Error('Ongeldige state (mogelijke CSRF)');
  if (params.has('iss') && params.get('iss') !== CONFIG.issuer) throw new Error('Onverwachte issuer (mix-up)');

  const d = await getDiscovery();
  const res = await fetch(d.token_endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code: params.get('code'),
      redirect_uri: CONFIG.redirectUri,
      client_id: CONFIG.clientId,
      code_verifier: saved.verifier,
    }),
  });
  if (!res.ok) throw new Error('Token-uitwisseling mislukt');
  storeTokens(await res.json(), saved.nonce);
  return true;
}

function storeTokens(t, expectedNonce) {
  const claims = decodeJwtPayload(t.id_token);
  // The ID token came straight from the token endpoint over TLS; still check what binds it to this login.
  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (claims.iss !== CONFIG.issuer) throw new Error('ID token: verkeerde issuer');
  if (!aud.includes(CONFIG.clientId)) throw new Error('ID token: verkeerde audience');
  if (expectedNonce && claims.nonce !== expectedNonce) throw new Error('ID token: nonce klopt niet (replay?)');
  if (claims.exp * 1000 < Date.now()) throw new Error('ID token: verlopen');
  tokens = {
    access_token: t.access_token,
    refresh_token: t.refresh_token,
    id_token: t.id_token,
    expires_at: Date.now() + (t.expires_in - 15) * 1000,
    claims,
  };
}

async function refresh() {
  if (!tokens?.refresh_token) throw new Error('Sessie verlopen, log opnieuw in');
  const d = await getDiscovery();
  const res = await fetch(d.token_endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: CONFIG.clientId }),
  });
  if (!res.ok) { tokens = null; throw new Error('Sessie verlopen, log opnieuw in'); }
  const t = await res.json();
  storeTokens(t, null);
}

export async function accessToken() {
  if (!tokens) throw new Error('Niet ingelogd');
  if (Date.now() > tokens.expires_at) await refresh();
  return tokens.access_token;
}

export const isLoggedIn = () => tokens !== null;
export const username = () => tokens?.claims?.preferred_username ?? '';

// RP-initiated logout without id_token_hint: the ID token (with personal claims) would otherwise end up in the URL,
// and so in the browser history and in logs. The price is one confirmation page at Keycloak, which also stops a
// forged cross-site logout.
export async function logout() {
  const d = await getDiscovery();
  tokens = null;
  const url = new URL(d.end_session_endpoint);
  url.search = new URLSearchParams({
    client_id: CONFIG.clientId,
    post_logout_redirect_uri: CONFIG.redirectUri,
  }).toString();
  window.location.assign(url.toString());
}
