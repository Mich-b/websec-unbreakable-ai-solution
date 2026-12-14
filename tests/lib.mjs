// Small dependency-free HTTP/OIDC helpers for the end-to-end tests.
// *.localhost is pinned to 127.0.0.1 and TLS is verified against the local CA (certs/ca.crt).
import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const ISSUER = 'https://auth.localhost/realms/unbreakable';
export const APP = 'https://app.localhost';
export const CLIENT_ID = 'unbreakable-spa';
export const REDIRECT = 'https://app.localhost/';

const CA = fs.readFileSync(path.join(ROOT, 'certs', 'ca.crt'));

export function readEnv() {
  const env = {};
  for (const line of fs.readFileSync(path.join(ROOT, '.env'), 'utf8').split(/\r?\n/)) {
    const m = line.match(/^([A-Z_]+)=(.*)$/);
    if (m) env[m[1]] = m[2];
  }
  return env;
}

// The WAF rate-limits every client IP (LIMIT_REQ_RATE 20r/s): keep the test client below that.
let nextSlot = 0;
const pace = async () => {
  const now = Date.now();
  const at = Math.max(now, nextSlot);
  nextSlot = at + 60;
  if (at > now) await new Promise((r) => setTimeout(r, at - now));
};

/** Minimal fetch over node:https with a per-client cookie jar. */
export async function request(url, { method = 'GET', headers = {}, body, jar } = {}) {
  await pace();
  const u = new URL(url);
  // Browser-like default headers (a real browser always sends these; the WAF scores their absence).
  const h = { 'User-Agent': 'Mozilla/5.0 (unbreakable-e2e)', Accept: 'text/html,application/json;q=0.9,*/*;q=0.8', ...headers };
  if (jar && jar.size) h.Cookie = [...jar].map(([k, v]) => `${k}=${v}`).join('; ');
  if (body !== undefined && h['Content-Length'] === undefined) h['Content-Length'] = Buffer.byteLength(body);
  return new Promise((resolve, reject) => {
    const req = https.request({
      host: '127.0.0.1', port: u.port || 443, servername: u.hostname, ca: CA,
      path: u.pathname + u.search, method, headers: { Host: u.host, ...h },
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        if (jar) {
          for (const c of res.headers['set-cookie'] || []) {
            const [kv] = c.split(';');
            const i = kv.indexOf('=');
            jar.set(kv.slice(0, i).trim(), kv.slice(i + 1));
          }
        }
        const text = Buffer.concat(chunks).toString('utf8');
        resolve({ status: res.statusCode, headers: res.headers, text, json: () => JSON.parse(text) });
      });
    });
    req.on('error', reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

let lastLoginPost = 0;
const loginPace = async () => {
  const wait = lastLoginPost + 1200 - Date.now(); // BunkerWeb counts per whole second
  lastLoginPost = Date.now() + Math.max(0, wait);
  if (wait > 0) await new Promise((r) => setTimeout(r, wait));
};

const b64url = (buf) => Buffer.from(buf).toString('base64url');

/** Full browser-like login: authorization code flow + PKCE against Keycloak's login form. */
export async function login(username, password, { verifierOverride, clientId = CLIENT_ID, redirect = REDIRECT } = {}) {
  const jar = new Map();
  const verifier = b64url(crypto.randomBytes(48));
  const challenge = b64url(crypto.createHash('sha256').update(verifier).digest());
  const state = b64url(crypto.randomBytes(16));
  const nonce = b64url(crypto.randomBytes(16));
  const auth = new URL(`${ISSUER}/protocol/openid-connect/auth`);
  auth.search = new URLSearchParams({
    response_type: 'code', client_id: clientId, redirect_uri: redirect, scope: 'openid',
    state, nonce, code_challenge: challenge, code_challenge_method: 'S256',
  });
  const page = await request(auth.toString(), { jar });
  if (page.status !== 200) throw new Error(`login page ${page.status}`);
  const action = page.text.match(/<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"/)?.[1]?.replace(/&amp;/g, '&');
  if (!action) throw new Error('login form not found');
  // The WAF allows 2 login POSTs per second per client IP (brute-force control, LIMIT_REQ_RATE_2): behave like a user.
  await loginPace();
  const post = await request(action, {
    method: 'POST', jar,
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ username, password, credentialId: '' }).toString(),
  });
  if (post.status !== 302) throw new Error(`login POST returned ${post.status}`);
  const cb = new URL(post.headers.location);
  if (cb.searchParams.get('state') !== state) throw new Error('state mismatch');
  // The browser now loads the callback URL (code, state, iss) through the WAF: it must not be blocked.
  const landing = redirect === REDIRECT ? await request(cb.toString()) : { status: 200 };
  if (landing.status !== 200) throw new Error(`OIDC callback ${cb.origin}${cb.pathname} returned ${landing.status} (WAF?)`);
  const tok = await request(`${ISSUER}/protocol/openid-connect/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code', code: cb.searchParams.get('code'), redirect_uri: redirect,
      client_id: clientId, code_verifier: verifierOverride ?? verifier,
    }).toString(),
  });
  return { status: tok.status, tokens: tok.status === 200 ? tok.json() : null, error: tok.text, nonce };
}

export function api(token, p, { method = 'GET', body } = {}) {
  return request(`${APP}/api${p}`, {
    method,
    headers: {
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
}

/** Runs SQL as the database superuser - i.e. what a server administrator can see and do. */
export function adminSql(sql, db = 'unbreakable') {
  return execFileSync('docker', ['compose', 'exec', '-T', 'postgres', 'psql', '-U', 'postgres', '-d', db, '-At', '-F', '|', '-c', sql],
    { cwd: ROOT, encoding: 'utf8' }).trim();
}

/** Runs `docker compose ...` in the project (e.g. to stop the PDP in a fail-closed test). */
export function compose(...args) {
  return execFileSync('docker', ['compose', ...args], { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
}

export function adminDump() {
  return execFileSync('docker', ['compose', 'exec', '-T', 'postgres', 'pg_dump', '-U', 'postgres', '--data-only', 'unbreakable'],
    { cwd: ROOT, encoding: 'utf8' });
}
