// Browser smoke test (Playwright, headless Chromium) through the WAF, exactly as a user would do it:
// Keycloak login (code flow + PKCE in oidc.js), compose + encrypt in the browser, the real POST body,
// the database row the administrator sees, carol decrypts, and a tampered row is detected by the MAC.
// Evidence for the report goes to reports/browser/. Any console error (including CSP violations) fails the test.
// Run after ./start.sh:  npm ci --prefix tests, then npx --prefix tests playwright install chromium, then node tests/browser-smoke.mjs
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
  const alice = await session('alice', env.DEMO_PASSWORD_ALICE);
  const carol = await session('carol', env.DEMO_PASSWORD_CAROL);
  // Follow the codebook protocol: alice starts the conversation, so she uses an odd line of the 50-line codebook.
  // Lines are never released (insert-only register), so pick one this pair has not used yet.
  const used = new Set(adminSql(`select line_number from used_lines where (pair_lo, pair_hi) in (
      select least(a.sub, c.sub), greatest(a.sub, c.sub) from users a, users c where a.username = 'alice' and c.username = 'carol')`)
    .split('\n').filter(Boolean).map(Number));
  const free = Array.from({ length: 25 }, (_, i) => 2 * i + 1).filter((l) => !used.has(l));
  assert.ok(free.length, 'all odd lines of the alice-carol codebook are used: reset with docker compose down -v');
  const line = free[0];

  // 1. alice sends an encrypted message to carol

  await alice.click('[data-tab=compose]');
  await alice.fill('#form-compose [name=recipient]', 'carol');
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

  // 2. what the server administrator sees in PostgreSQL. Select the row by its id (from the 201 response), not by
  //    its ciphertext: step 4 changes the ciphertext and step 5 must still find the same row.
  const { id } = await res.json();
  assert.match(id, /^[0-9a-f-]{36}$/, 'the API returns the new message id');
  const where = `id = '${id}'`;
  const row = adminSql(`select * from messages where ${where}`);
  const cols = adminSql(`select string_agg(column_name, '|' order by ordinal_position) from information_schema.columns where table_name = 'messages'`);
  const who = adminSql(`select s.username || ' -> ' || r.username from messages m join users s on s.sub = m.sender_sub join users r on r.sub = m.recipient_sub where m.${where}`);
  fs.writeFileSync(path.join(OUT, '2-database-row.txt'),
    `-- select * from messages (as the database superuser)\n${cols}\n${row}\n\n-- what the administrator can still resolve (metadata)\n${who}\n`);
  assert.ok(!row.toUpperCase().includes('AFSPRAAK') && !row.includes(otpKey) && !row.includes(macKey));

  // 3. carol reads it with the right keys (MAC verified first)
    const openFirst = async () => {
    await carol.click('#btn-refresh');
    // the row whose line-number cell is exactly this line (the inner locator of `has` is relative to the row)
    const lineCell = carol.locator('td', { hasText: new RegExp(`^\\s*${line}\\s*$`) });
    await carol.locator('#inbox-rows tr').filter({ has: lineCell }).getByRole('button', { name: 'Lezen' }).click();
    await carol.fill('#form-read [name=otpKey]', otpKey);
    await carol.fill('#form-read [name=macKey]', macKey);
    await carol.click('#btn-decrypt');
  };
  await openFirst();
  await carol.waitForFunction(() => document.querySelector('#read-plain')?.textContent.includes('AFSPRAAK'));
  assert.match(await carol.textContent('#read-plain'), /AFSPRAAK MORGEN OM NEGEN UUR/);
  assert.match(await carol.textContent('#read-status'), /MAC geldig/);
  await carol.screenshot({ path: path.join(OUT, '3-carol-reads.png'), fullPage: true });
  await carol.click('#form-read button[value=close]');

  // 4. the administrator changes one character of the ciphertext: carol's browser detects it
  adminSql(`update messages set ciphertext = case when left(ciphertext,1) = 'A' then 'B' else 'A' end || substr(ciphertext, 2) where ${where}`);
  await openFirst();
  await carol.waitForFunction(() => /MAC ongeldig/.test(document.querySelector('#read-status')?.textContent ?? ''));
  assert.ok(await carol.locator('#read-plain').isHidden(), 'tampered message is not decrypted/shown');
  await carol.screenshot({ path: path.join(OUT, '4-carol-tampered.png'), fullPage: true });
  await carol.click('#form-read button[value=close]');

  // 5. the administrator re-addresses the row to bob (the PDP still lets carol fetch it): carol's browser refuses
  //    to decrypt a message that is not addressed to her, before it even checks the MAC.
  adminSql(`update messages set recipient_sub = (select sub from users where username = 'bob') where ${where}`);
  await openFirst();
  await carol.waitForFunction(() => /niet aan jou gericht/.test(document.querySelector('#read-status')?.textContent ?? ''));
  assert.ok(await carol.locator('#read-plain').isHidden(), 'a message for someone else is not decrypted/shown');
  await carol.screenshot({ path: path.join(OUT, '5-carol-not-addressed.png'), fullPage: true });

  assert.deepEqual(errors, [], `browser console errors (CSP?):\n${errors.join('\n')}`);
  console.log(`browser smoke test OK (line ${line}); evidence in reports/browser/`);
} finally {
  await browser.close();
}
