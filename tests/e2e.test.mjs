// End-to-end security tests against the running stack (through the WAF, like a browser).
// Run: node --test tests/   (after ./start.ps1 or ./start.sh)
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import crypto from 'node:crypto';
import * as otp from '../spa/js/otp37.js';
import { readEnv, login, api, request, adminSql, adminDump, compose, ISSUER, CLIENT_ID } from './lib.mjs';

const env = readEnv();
const ALPHABET = otp.ALPHABET;
const randomKey = (n = 40) => Array.from(crypto.randomBytes(n), (b) => ALPHABET[b % 37]).join(''); // test only
const OTP_KEY = randomKey();
const MAC_KEY = crypto.randomBytes(32).toString('hex');
const PLAINTEXT = `Geheime bron ${crypto.randomInt(1000, 9999)} om 9u`;
const LINE = crypto.randomInt(2, 50); // line 1 is used by the orphan-row test

let alice; let bob; let carol; let messageId; let sentBody;

before(async () => {
  const [a, b, c] = await Promise.all([
    login('alice', env.DEMO_PASSWORD_ALICE), login('bob', env.DEMO_PASSWORD_BOB), login('carol', env.DEMO_PASSWORD_CAROL),
  ]);
  for (const r of [a, b, c]) assert.equal(r.status, 200, `login failed: ${r.error}`);
  alice = a.tokens; bob = b.tokens; carol = c.tokens;
  for (const t of [alice, bob, carol]) assert.equal((await api(t.access_token, '/me')).status, 200);
});

// ------------------------------------------------------------------ A4: identity
test('A4 login uses code flow + PKCE: a wrong code_verifier is rejected by Keycloak', async () => {
  const r = await login('alice', env.DEMO_PASSWORD_ALICE, { verifierOverride: 'x'.repeat(60) });
  assert.equal(r.status, 400);
  assert.match(r.error, /invalid_grant/);
});

test('A4 password grant (direct access) is disabled for the SPA client and for the built-in admin-cli client', async () => {
  for (const client of [CLIENT_ID, 'admin-cli']) {
    const r = await request(`${ISSUER}/protocol/openid-connect/token`, {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'password', client_id: client, username: 'alice', password: env.DEMO_PASSWORD_ALICE }).toString(),
    });
    assert.ok(r.status === 400 || r.status === 401, `${client}: status ${r.status}`);
    assert.match(r.text, /unauthorized_client|invalid_client/, client);
  }
});

test('A4 a valid token from another client of the same realm (account-console) is refused by the API (aud/azp)', async () => {
  const r = await login('alice', env.DEMO_PASSWORD_ALICE,
    { clientId: 'account-console', redirect: `${ISSUER}/account/` });
  assert.equal(r.status, 200, r.error);
  const claims = JSON.parse(Buffer.from(r.tokens.access_token.split('.')[1], 'base64url'));
  assert.equal(claims.azp, 'account-console');           // genuinely signed by our Keycloak, for alice ...
  assert.equal((await api(r.tokens.access_token, '/messages')).status, 401); // ... but not meant for this API
});

test('A4 the API rejects requests without, with a forged, or with the wrong kind of token', async () => {
  assert.equal((await api(null, '/messages')).status, 401);
  assert.equal((await request('https://app.localhost/api/messages', { headers: { 'X-User': 'bob' } })).status, 401, 'X-User header is no longer trusted');
  const [h, p] = bob.access_token.split('.');
  const forgedPayload = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(p, 'base64url')), sub: 'someone-else' })).toString('base64url');
  assert.equal((await api(`${h}.${forgedPayload}.${bob.access_token.split('.')[2]}`, '/messages')).status, 401, 'tampered payload');
  const none = `${Buffer.from('{"alg":"none","typ":"JWT"}').toString('base64url')}.${p}.`;
  assert.equal((await api(none, '/messages')).status, 401, 'alg=none');
  assert.equal((await api(bob.id_token, '/messages')).status, 401, 'ID token is not an access token');
});

test('A4 the identity provider stores security events (successful and failed logins)', async () => {
  const bad = await login('carol', 'definitely-not-the-password', {}).catch((e) => e);
  assert.ok(bad instanceof Error, 'login with a wrong password must not succeed');
  const count = (type) => Number(adminSql(
    `select count(*) from event_entity e join realm r on r.id = e.realm_id where r.name = 'unbreakable' and e.type = '${type}'`, 'keycloak'));
  assert.ok(count('LOGIN') >= 3, 'LOGIN events are stored');
  assert.ok(count('LOGIN_ERROR') >= 1, 'LOGIN_ERROR events are stored');
});

test('A4 the API takes the user from the token (sub), not from the request', async () => {
  const me = (await api(bob.access_token, '/me')).json();
  const claims = JSON.parse(Buffer.from(bob.access_token.split('.')[1], 'base64url'));
  assert.equal(me.sub, claims.sub);
  assert.equal(me.username, 'bob');
});

// ------------------------------------------------------------------ A3: crypto
test('A3 alice sends bob a message: only ciphertext, line number and MAC go over the wire', async () => {
  const ciphertext = otp.encrypt(PLAINTEXT, OTP_KEY);
  const mac = await otp.sign(MAC_KEY, { lineNumber: LINE, sender: 'alice', recipient: 'bob', ciphertext });
  sentBody = { recipient: 'bob', lineNumber: LINE, ciphertext, mac };
  const wire = JSON.stringify(sentBody);
  assert.ok(!wire.includes(otp.normalizePlaintext(PLAINTEXT)) && !wire.includes(OTP_KEY) && !wire.includes(MAC_KEY));
  const r = await api(alice.access_token, '/messages', { method: 'POST', body: sentBody });
  assert.equal(r.status, 201, r.text);
  messageId = r.json().id;
});

test('A3 the database (as seen by the administrator) holds only ciphertext - no plaintext, no key', () => {
  const row = adminSql(`select line_number, ciphertext, mac from messages where id = '${messageId}'`);
  assert.equal(row, `${LINE}|${sentBody.ciphertext}|${sentBody.mac}`);
  const dump = adminDump();
  for (const secret of [otp.normalizePlaintext(PLAINTEXT), PLAINTEXT, OTP_KEY, MAC_KEY]) {
    assert.ok(!dump.includes(secret), 'secret material found in database dump');
  }
});

test('A3 the recipient decrypts with the right key and the MAC verifies', async () => {
  const m = (await api(bob.access_token, `/messages/${messageId}`)).json();
  assert.equal(await otp.verify(MAC_KEY, m, m.mac), true);
  assert.equal(otp.decrypt(m.ciphertext, OTP_KEY), otp.normalizePlaintext(PLAINTEXT).replace(/_/g, ' '));
});

test('A3 without the codebook the ciphertext cannot be read (wrong key -> wrong text)', async () => {
  const m = (await api(bob.access_token, `/messages/${messageId}`)).json();
  assert.notEqual(otp.decrypt(m.ciphertext, randomKey()), otp.normalizePlaintext(PLAINTEXT).replace(/_/g, ' '));
});

// ------------------------------------------------------------------ A4: authorization via the PDP
test('A4 only the recipient can read: bob yes, carol and the sender alice no', async () => {
  assert.equal((await api(bob.access_token, `/messages/${messageId}`)).status, 200);
  assert.equal((await api(carol.access_token, `/messages/${messageId}`)).status, 404);
  assert.equal((await api(alice.access_token, `/messages/${messageId}`)).status, 404);
});

test('A4 inbox, search and export only contain what the PDP allows', async () => {
  const ids = async (t, p) => (await api(t, p)).json().map((m) => m.id);
  assert.ok((await ids(bob.access_token, '/messages')).includes(messageId));
  assert.ok(!(await ids(carol.access_token, '/messages')).includes(messageId));
  assert.ok(!(await ids(alice.access_token, '/messages')).includes(messageId));
  assert.ok((await ids(bob.access_token, '/messages/search?from=alice')).includes(messageId));
  assert.ok(!(await ids(carol.access_token, '/messages/search?from=alice')).includes(messageId));
  const exp = async (t) => (await api(t, '/messages/export')).json().messages.map((m) => m.id);
  assert.ok((await exp(bob.access_token)).includes(messageId));
  assert.ok(!(await exp(carol.access_token)).includes(messageId));
  const sent = (await api(alice.access_token, '/messages/sent')).json();
  assert.ok(sent.some((m) => m.id === messageId) && !('ciphertext' in sent[0]));
});

test('A3 a ciphertext changed in the database is detected by the recipient (MAC)', async () => {
  const flipped = (sentBody.ciphertext[0] === 'A' ? 'B' : 'A') + sentBody.ciphertext.slice(1);
  adminSql(`update messages set ciphertext = '${flipped}' where id = '${messageId}'`);
  const m = (await api(bob.access_token, `/messages/${messageId}`)).json();
  assert.equal(m.ciphertext, flipped);
  assert.equal(await otp.verify(MAC_KEY, m, m.mac), false);
  adminSql(`update messages set ciphertext = '${sentBody.ciphertext}' where id = '${messageId}'`);
});

test('A3 moving a ciphertext to another sender is detected (MAC covers the sender)', async () => {
  const carolSub = adminSql("select sub from users where username = 'carol'");
  const aliceSub = adminSql("select sub from users where username = 'alice'");
  adminSql(`update messages set sender_sub = '${carolSub}' where id = '${messageId}'`);
  const m = (await api(bob.access_token, `/messages/${messageId}`)).json();
  assert.equal(m.sender, 'carol');
  assert.equal(await otp.verify(MAC_KEY, m, m.mac), false);
  adminSql(`update messages set sender_sub = '${aliceSub}' where id = '${messageId}'`);
});

test('A4 only the sender can delete: bob and carol are refused, alice succeeds', async () => {
  assert.equal((await api(bob.access_token, `/messages/${messageId}`, { method: 'DELETE' })).status, 404);
  assert.equal((await api(carol.access_token, `/messages/${messageId}`, { method: 'DELETE' })).status, 404);
  assert.equal(adminSql(`select count(*) from messages where id = '${messageId}'`), '1');
  assert.equal((await api(alice.access_token, `/messages/${messageId}`, { method: 'DELETE' })).status, 204);
  assert.equal((await api(bob.access_token, `/messages/${messageId}`)).status, 404);
  assert.equal(adminSql(`select count(*) from messages where id = '${messageId}'`), '0');
});

test('A4 a database row without PDP relationship is invisible (decision comes from the PDP, not the DB)', async () => {
  const bobSub = adminSql("select sub from users where username = 'bob'");
  const aliceSub = adminSql("select sub from users where username = 'alice'");
  const id = crypto.randomUUID();
  adminSql(`insert into messages (id, sender_sub, recipient_sub, line_number, ciphertext, mac) values ('${id}', '${aliceSub}', '${bobSub}', 1, 'ABC', '${'0'.repeat(64)}')`);
  try {
    assert.equal((await api(bob.access_token, `/messages/${id}`)).status, 404);
    assert.ok(!(await api(bob.access_token, '/messages')).json().some((m) => m.id === id));
  } finally {
    adminSql(`delete from messages where id = '${id}'`);
  }
});

test('A4 when the PDP is unreachable the API fails closed (5xx) and never falls back to the database', async () => {
  const r = await api(alice.access_token, '/messages', {
    method: 'POST', body: { recipient: 'bob', lineNumber: crypto.randomInt(1000, 99999), ciphertext: 'ABC', mac: '0'.repeat(64) },
  });
  assert.equal(r.status, 201);
  const id = r.json().id;
  compose('stop', 'openfga');
  try {
    for (const [who, p, method] of [[bob, `/messages/${id}`, 'GET'], [bob, '/messages', 'GET'],
      [bob, '/messages/export', 'GET'], [alice, `/messages/${id}`, 'DELETE']]) {
      const status = (await api(who.access_token, p, { method })).status;
      assert.ok(status >= 500, `${method} ${p} returned ${status} while the PDP was down`);
    }
    assert.equal(adminSql(`select count(*) from messages where id = '${id}'`), '1');
  } finally {
    compose('up', '-d', '--wait', 'openfga');
  }
  assert.equal((await api(bob.access_token, `/messages/${id}`)).status, 200); // back to normal
});

test('A3 a codebook line cannot be used twice in the same conversation (no two-time pad), also not in reply', async () => {
  const line = LINE + 50;
  const msg = async (from, to, text) => {
    const ciphertext = otp.encrypt(text, OTP_KEY);
    const mac = await otp.sign(MAC_KEY, { lineNumber: line, sender: from, recipient: to, ciphertext });
    return { recipient: to, lineNumber: line, ciphertext, mac };
  };
  const first = await api(alice.access_token, '/messages', { method: 'POST', body: await msg('alice', 'bob', 'EERSTE') });
  assert.equal(first.status, 201);
  try {
    assert.equal((await api(alice.access_token, '/messages', { method: 'POST', body: await msg('alice', 'bob', 'TWEEDE') })).status, 409);
    assert.equal((await api(bob.access_token, '/messages', { method: 'POST', body: await msg('bob', 'alice', 'ANTWOORD') })).status, 409);
  } finally {
    assert.equal((await api(alice.access_token, `/messages/${first.json().id}`, { method: 'DELETE' })).status, 204);
  }
  // Deleting the message does not free the line: the register is insert-only.
  assert.equal((await api(alice.access_token, '/messages', { method: 'POST', body: await msg('alice', 'bob', 'DERDE') })).status, 409);
});

test('A3/A4 server-side input validation rejects malformed messages', async () => {
  const bad = [
    { ...sentBody, ciphertext: 'hallo bob' },
    { ...sentBody, mac: 'zz' },
    { ...sentBody, lineNumber: 0 },
    { ...sentBody, recipient: 'x' },            // too short (an SQLi-shaped value is already stopped by the WAF: see waf-demo)
    { ...sentBody, lineNumber: 100001 },
  ];
  for (const b of bad) assert.equal((await api(alice.access_token, '/messages', { method: 'POST', body: b })).status, 400);
});

// ------------------------------------------------------------------ A2: exposure
const tcpOpen = (port) => new Promise((resolve) => {
  const s = net.connect({ host: '127.0.0.1', port, timeout: 1500 }, () => { s.destroy(); resolve(true); });
  s.on('error', () => resolve(false));
  s.on('timeout', () => { s.destroy(); resolve(false); });
});

test('A2 only the WAF is reachable: app (8080), Keycloak, OpenFGA and PostgreSQL ports are closed', async () => {
  assert.equal(await tcpOpen(443), true);
  for (const port of [8080, 8081, 9000, 3000, 5432]) assert.equal(await tcpOpen(port), false, `port ${port} is open`);
});

test('A2 the Keycloak admin console is not exposed through the WAF', async () => {
  const r = await request('https://auth.localhost/admin/master/console/');
  assert.equal(r.status, 403);
});

test('A2 security headers are present on the SPA', async () => {
  const r = await request('https://app.localhost/');
  assert.match(r.headers['content-security-policy'], /script-src 'self'/);
  assert.match(r.headers['strict-transport-security'] || '', /max-age/);
  assert.equal(r.headers['x-content-type-options'], 'nosniff');
});
