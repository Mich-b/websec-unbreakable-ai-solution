// Browser smoke test (Playwright, headless Chromium) through the WAF, exactly as a user would do it:
// Keycloak login (code flow + PKCE in oidc.js), compose + encrypt in the browser, the real POST body,
// the database row the administrator sees, bob decrypts, and a tampered row is detected by the MAC.
// Evidence for the report goes to reports/browser/. Any console error (including CSP violations) fails the test.
// Run after ./start.sh:  npm i --no-save playwright@1.65.2 && npx playwright install chromium && node tests/browser-smoke.mjs
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { chromium } from 'playwright';
import { ROOT, readEnv, adminSql } from './lib.mjs';

const env = readEnv();
const OUT = path.join(ROOT, 'reports', 'browser');
fs.mkdirSync(OUT, { recursive: true });
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_';
const otpKey = Array.from({ length: 40 }, () => ALPHABET[crypto.randomInt(ALPHABET.length)]).join('');
const macKey = crypto.randomBytes(32).toString('hex');
const line = 1000 + crypto.randomInt(0, 9000);
const PLAINTEXT = 'Afspraak morgen om negen uur';

// The local CA is not in Chromium's trust store on the CI runner: certificate errors are ignored for this
// test only (the node e2e tests do verify TLS against certs/ca.crt). *.localhost is a secure context anyway.
const browser = await chromium.launch({ args: ['--host-resolver-rules=MAP *.localhost 127.0.0.1'] });
const errors = [];

async function session(user, password) {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 860 }, locale: 'nl-BE' });
  const page = await ctx.newPage();
  page.on('console', (m) => { if (m.type() === 'error') errors.push(`${user}: ${m.text()}`); });
  page.on('pageerror', (e) => errors.push(`${user}: ${e}`));
  await page.goto('https://app.localhost/');
  await page.click('#btn-login');
  await page.waitForURL(/auth\.localhost/);
  await page.fill('#username', user);
  await page.fill('#password', password);
  await page.click('#kc-login');
  await page.waitForSelector('#view-app:not([hidden])', { timeout: 30000 });
  return page;
}

try {
  // 1. alice logs in and sends an encrypted message to bob
  const alice = await session('alice', env.DEMO_PASSWORD_ALICE);
  await alice.click('[data-tab=compose]');
  await alice.fill('#form-compose [name=recipient]', 'bob');
  await alice.fill('#form-compose [name=line]', String(line));
  await alice.fill('#form-compose [name=otpKey]', otpKey);
  await alice.fill('#form-compose [name=macKey]', macKey);
  await alice.fill('#form-compose [name=message]', PLAINTEXT);
  const [req, res] = await Promise.all([
    alice.waitForRequest((r) => r.url().endsWith('/api/messages') && r.method() === 'POST'),
    alice.waitForResponse((r) => r.url().endsWith('/api/messages') && r.request().method() === 'POST'),
    alice.click('#form-compose button[type=submit]'),
  ]);
  assert.equal(res.status(), 201, 'message accepted');
  const body = JSON.parse(req.postData());
  fs.writeFileSync(path.join(OUT, '1-request-body.json'), JSON.stringify(body, null, 2));
  assert.deepEqual(Object.keys(body).sort(), ['ciphertext', 'lineNumber', 'mac', 'recipient']);
  const wire = JSON.stringify(body).toUpperCase();
  for (const word of ['AFSPRAAK', 'MORGEN', 'NEGEN']) assert.ok(!wire.includes(word), `plaintext "${word}" on the wire`);
  assert.ok(!wire.includes(otpKey) && !wire.toLowerCase().includes(macKey), 'no key on the wire');
  await alice.screenshot({ path: path.join(OUT, '1-alice-compose.png'), fullPage: true });

  // 2. what the server administrator sees in PostgreSQL
  const row = adminSql(`select line_number, ciphertext, mac, created_at from messages where line_number = ${line}`);
  fs.writeFileSync(path.join(OUT, '2-database-row.txt'), `line_number|ciphertext|mac|created_at\n${row}\n`);
  assert.ok(!row.toUpperCase().includes('AFSPRAAK') && !row.includes(otpKey) && !row.includes(macKey));

  // 3. bob reads it with the right keys (MAC verified first)
  const bob = await session('bob', env.DEMO_PASSWORD_BOB);
  const openFirst = async () => {
    await bob.click('#btn-refresh');
    await bob.locator('#inbox-rows tr', { hasText: String(line) }).getByRole('button', { name: 'Lezen' }).click();
    await bob.fill('#form-read [name=otpKey]', otpKey);
    await bob.fill('#form-read [name=macKey]', macKey);
    await bob.click('#btn-decrypt');
  };
  await openFirst();
  await bob.waitForFunction(() => document.querySelector('#read-plain')?.textContent.includes('AFSPRAAK'));
  assert.match(await bob.textContent('#read-plain'), /AFSPRAAK MORGEN OM NEGEN UUR/);
  assert.match(await bob.textContent('#read-status'), /MAC geldig/);
  await bob.screenshot({ path: path.join(OUT, '3-bob-reads.png'), fullPage: true });
  await bob.click('#form-read button[value=close]');

  // 4. the administrator changes one character of the ciphertext: bob's browser detects it
  adminSql(`update messages set ciphertext = case when left(ciphertext,1) = 'A' then 'B' else 'A' end || substr(ciphertext, 2) where line_number = ${line}`);
  await openFirst();
  await bob.waitForFunction(() => /MAC ongeldig/.test(document.querySelector('#read-status')?.textContent ?? ''));
  assert.ok(await bob.locator('#read-plain').isHidden(), 'tampered message is not decrypted/shown');
  await bob.screenshot({ path: path.join(OUT, '4-bob-tampered.png'), fullPage: true });

  assert.deepEqual(errors, [], `browser console errors (CSP?):\n${errors.join('\n')}`);
  console.log(`browser smoke test OK (line ${line}); evidence in reports/browser/`);
} finally {
  await browser.close();
}
