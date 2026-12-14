// Unit tests for the client-side crypto. Run: node --test spa/tests
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as otp from '../js/otp37.js';

const KEY = 'Q7M2_ZK0XW9B4TA1C_LP8RHYDNE3VF5GJ6OUSI_K'; // 40 symbols, test only  gitleaks:allow
const MACKEY = 'a'.repeat(64);
const ctx = { lineNumber: 7, sender: 'alice', recipient: 'bob' };

test('ciphertext is padded to the full key length so the message length is hidden', () => {
  const short = otp.encrypt('Hi', KEY);
  const long = otp.encrypt('Hallo Bob cafe om 9u', KEY);
  assert.equal(short.length, 40);
  assert.equal(long.length, 40);
  assert.match(short, /^[A-Z0-9_]+$/);
});

test('refuses unsupported characters instead of silently dropping them', () => {
  assert.throws(() => otp.encrypt('Hallo, Bob!', KEY), /Niet-ondersteunde tekens/);
});

test('encrypt/decrypt round trip', () => {
  const msg = 'Ontmoeting om 9u bij de brug';
  const c = otp.encrypt(msg, KEY);
  assert.notEqual(c, otp.normalizePlaintext(msg));
  assert.equal(otp.decrypt(c, KEY), msg.toUpperCase());
});

test('accents are stripped, lower case is upper-cased', () => {
  assert.equal(otp.normalizePlaintext('Café élan'), 'CAFE_ELAN');
});

test('message longer than key is refused', () => {
  assert.throws(() => otp.encrypt('A'.repeat(41), KEY), /langer dan de sleutel/);
});

test('mod 37 arithmetic: known vector', () => {
  // A(0)+B(1)=B ; _(36)+B(1)=A (wraps) ; 9(35)+C(2)=A (35+2=37 -> 0)
  assert.equal(otp.encrypt('A', 'B'), 'B');
  assert.equal(otp.encrypt(' ', 'B'), 'A');
  assert.equal(otp.encrypt('9', 'C'), 'A');
  assert.equal(otp.decrypt('A', 'C'), '9');
});

test('wrong key gives different plaintext (no way to recognise the right one without the codebook)', () => {
  const c = otp.encrypt('GEHEIM', KEY);
  const other = 'Z'.repeat(40);
  assert.notEqual(otp.decrypt(c, other), 'GEHEIM');
});

test('HMAC: valid tag verifies', async () => {
  const ciphertext = otp.encrypt('TEST', KEY);
  const mac = await otp.sign(MACKEY, { ...ctx, ciphertext });
  assert.match(mac, /^[0-9a-f]{64}$/);
  assert.equal(await otp.verify(MACKEY, { ...ctx, ciphertext }, mac), true);
});

test('HMAC: tampered ciphertext, sender, line or key is detected', async () => {
  const ciphertext = otp.encrypt('TEST', KEY);
  const mac = await otp.sign(MACKEY, { ...ctx, ciphertext });
  const flipped = (ciphertext[0] === 'A' ? 'B' : 'A') + ciphertext.slice(1);
  assert.equal(await otp.verify(MACKEY, { ...ctx, ciphertext: flipped }, mac), false);
  assert.equal(await otp.verify(MACKEY, { ...ctx, sender: 'mallory', ciphertext }, mac), false);
  assert.equal(await otp.verify(MACKEY, { ...ctx, lineNumber: 8, ciphertext }, mac), false);
  assert.equal(await otp.verify('b'.repeat(64), { ...ctx, ciphertext }, mac), false);
  assert.equal(await otp.verify(MACKEY, { ...ctx, ciphertext }, 'nothex'), false);
});

test('MAC key must be at least 256 bits of hex', () => {
  assert.throws(() => otp.parseMacKey('abcd'), /256 bits/);
  assert.throws(() => otp.parseMacKey('zz'.repeat(32)), /hexadecimaal/);
});
