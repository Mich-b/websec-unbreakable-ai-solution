// Opdracht 4 evidence: the authorization decisions as a readable request/response transcript (like curl -i),
// written to reports/a4-transcript.txt. Tokens are never written: only "Bearer <token of X>".
// alice sends carol a message; carol may read it, bob and the sender alice may not; only alice may delete it.
// Run after ./start.sh:  node tests/a4-transcript.mjs
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import * as otp from '../spa/js/otp37.js';
import { ROOT, readEnv, login, api, adminSql } from './lib.mjs';

const env = readEnv();
const [alice, bob, carol] = await Promise.all([
  login('alice', env.DEMO_PASSWORD_ALICE), login('bob', env.DEMO_PASSWORD_BOB), login('carol', env.DEMO_PASSWORD_CAROL),
]).then((r) => r.map((x) => x.tokens.access_token));
const who = new Map([[alice, 'alice'], [bob, 'bob'], [carol, 'carol']]);
for (const t of [alice, bob, carol]) assert.equal((await api(t, '/me')).status, 200);

// a free odd line of the alice-carol codebook (alice starts the conversation)
const used = new Set(adminSql(`select line_number from used_lines where (pair_lo, pair_hi) in (
    select least(a.sub, c.sub), greatest(a.sub, c.sub) from users a, users c where a.username = 'alice' and c.username = 'carol')`)
  .split('\n').filter(Boolean).map(Number));
const line = Array.from({ length: 25 }, (_, i) => 2 * i + 1).find((l) => !used.has(l));
assert.ok(line, 'no free line left: reset with docker compose down -v');

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_';
const otpKey = Array.from({ length: 40 }, () => ALPHABET[crypto.randomInt(ALPHABET.length)]).join('');
const macKey = crypto.randomBytes(32).toString('hex');
const ciphertext = otp.encrypt('VERGADERING VERPLAATST NAAR DONDERDAG', otpKey);
const mac = await otp.sign(macKey, { lineNumber: line, sender: 'alice', recipient: 'carol', ciphertext });

const out = [];
const short = (v) => (typeof v === 'string' && v.length > 24 ? `${v.slice(0, 12)}…` : v);
async function step(title, token, p, opts, expected) {
  const r = await api(token, p, opts);
  let body = '';
  if (r.text) {
    try {
      const j = r.json();
      const pick = (m) => ({ id: m.id, sender: m.sender, recipient: m.recipient, lineNumber: m.lineNumber, ciphertext: short(m.ciphertext), mac: short(m.mac) });
      body = JSON.stringify(Array.isArray(j) ? j.map(pick) : (j.ciphertext ? pick(j) : j));
    } catch { body = r.text.slice(0, 160); }
  }
  out.push(`# ${title}`, `> ${opts?.method ?? 'GET'} /api${p}`, `> Authorization: ${token ? `Bearer <access token van ${who.get(token)}>` : '(geen)'}`,
    `< ${r.status}${r.status === expected ? '' : `   !!! verwacht ${expected}`}`, ...(body ? [`< ${body}`] : []), '');
  assert.equal(r.status, expected, title);
  return r;
}

const sent = await step('alice verstuurt een bericht aan carol (enkel ciphertext, lijn en MAC)', alice, '/messages',
  { method: 'POST', body: { recipient: 'carol', lineNumber: line, ciphertext, mac } }, 201);
const id = sent.json().id;
await step('carol (ontvanger) leest het bericht: PDP Check(carol, can_read, message:id) = true', carol, `/messages/${id}`, {}, 200);
await step('bob leest het bericht: PDP zegt nee, de API antwoordt 404 (geen bevestiging dat het bestaat)', bob, `/messages/${id}`, {}, 404);
await step('alice (afzender) leest het bericht: ook nee, enkel de ontvanger mag lezen', alice, `/messages/${id}`, {}, 404);
const inbox = await step("bob's inbox: PDP ListObjects(bob, can_read, type message) bevat dit bericht niet", bob, '/messages', {}, 200);
assert.ok(!inbox.json().some((m) => m.id === id));
await step('zonder token', null, `/messages/${id}`, {}, 401);
await step('carol probeert het bericht te wissen: enkel de afzender mag dat', carol, `/messages/${id}`, { method: 'DELETE' }, 404);
await step('bob probeert het bericht te wissen', bob, `/messages/${id}`, { method: 'DELETE' }, 404);
await step('alice (afzender) wist het bericht', alice, `/messages/${id}`, { method: 'DELETE' }, 204);
await step('carol leest het gewiste bericht', carol, `/messages/${id}`, {}, 404);
await step('alice gebruikt dezelfde codeboeklijn opnieuw: geweigerd (geen two-time pad), ook na het wissen', alice, '/messages',
  { method: 'POST', body: { recipient: 'carol', lineNumber: line, ciphertext, mac } }, 409);

fs.mkdirSync(path.join(ROOT, 'reports'), { recursive: true });
fs.writeFileSync(path.join(ROOT, 'reports', 'a4-transcript.txt'),
  `Opdracht 4: beslissingen van de PDP, als verzoek/antwoord (${new Date().toISOString()})\n\n${out.join('\n')}`);
console.log(out.join('\n'));
