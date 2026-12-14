// Client-side cryptography for Unbreakable (assignment 3).
//
// * Confidentiality: one-time pad over a 37-symbol alphabet (A-Z, 0-9, '_' for space), c = (m + k) mod 37.
//   The key is one line of a pre-shared codebook that is exchanged out-of-band and used only once.
// * Integrity/authenticity: HMAC-SHA256 with a *separate* pre-shared key (never the OTP key) over the
//   ciphertext plus its context (line number, sender, recipient), computed and verified with Web Crypto.
//
// Plaintext and keys never leave the browser: only ciphertext, line number and MAC are sent to the API.
// This module has no DOM dependencies so it also runs under Node (unit tests, e2e tests).

export const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_';
export const MAC_CONTEXT = 'UNBREAKABLE-MAC-v1';
const MOD = ALPHABET.length; // 37

const indexOf = (ch) => {
  const i = ALPHABET.indexOf(ch);
  if (i < 0) throw new Error(`Teken buiten het alfabet: "${ch}"`);
  return i;
};

/**
 * Normalises user text to the 37-symbol alphabet: accents are stripped (é -> E), lower case becomes
 * upper case, a space becomes '_'. Any other character is refused (rather than silently dropped),
 * so the user knows exactly what will be encrypted.
 */
export function normalizePlaintext(text) {
  const s = String(text)
    .normalize('NFD').replace(/[̀-ͯ]/g, '')
    .toUpperCase()
    .replace(/ /g, '_');
  const unsupported = [...new Set([...s].filter((c) => !ALPHABET.includes(c)))];
  if (unsupported.length > 0) {
    throw new Error(`Niet-ondersteunde tekens: ${unsupported.join(' ')} (enkel A-Z, 0-9 en spatie)`);
  }
  return s;
}

/** Validates a codebook key line (the 40 key characters, without the line number). */
export function parseOtpKey(keyText) {
  const k = String(keyText).trim().toUpperCase();
  if (k.length === 0) throw new Error('Sleutel ontbreekt');
  for (const c of k) indexOf(c);
  return k;
}

/**
 * Encrypts with the one-time pad. The message is padded with '_' up to the full key length so the
 * ciphertext does not reveal the message length (all messages from one codebook have equal length).
 */
export function encrypt(plaintext, keyText) {
  const key = parseOtpKey(keyText);
  const m = normalizePlaintext(plaintext);
  if (m.length === 0) throw new Error('Bericht is leeg');
  if (m.length > key.length) throw new Error(`Bericht (${m.length}) is langer dan de sleutel (${key.length})`);
  const padded = m.padEnd(key.length, '_');
  let out = '';
  for (let i = 0; i < padded.length; i++) {
    out += ALPHABET[(indexOf(padded[i]) + indexOf(key[i])) % MOD];
  }
  return out;
}

/** Decrypts; returns the readable text (trailing padding removed, '_' shown as a space). */
export function decrypt(ciphertext, keyText) {
  const key = parseOtpKey(keyText);
  const c = String(ciphertext);
  if (c.length > key.length) throw new Error('Ciphertext is langer dan de sleutel');
  let out = '';
  for (let i = 0; i < c.length; i++) {
    out += ALPHABET[(indexOf(c[i]) - indexOf(key[i]) + MOD) % MOD];
  }
  return out.replace(/_+$/, '').replace(/_/g, ' ');
}

/**
 * The exact bytes covered by the MAC. Binding line number, sender and recipient to the ciphertext means
 * that a server administrator cannot move a ciphertext to another conversation, change the claimed
 * sender, or change the line number without the recipient noticing.
 */
export function macInput({ lineNumber, sender, recipient, ciphertext }) {
  return `${MAC_CONTEXT}|${Number(lineNumber)}|${String(sender).toLowerCase()}|${String(recipient).toLowerCase()}|${ciphertext}`;
}

/** Parses the MAC key (hex, at least 256 bits). */
export function parseMacKey(hex) {
  const h = String(hex).trim().toLowerCase();
  if (!/^[0-9a-f]+$/.test(h) || h.length % 2 !== 0) throw new Error('HMAC-sleutel moet hexadecimaal zijn');
  if (h.length < 64) throw new Error('HMAC-sleutel moet minstens 256 bits (64 hex-tekens) zijn');
  const bytes = new Uint8Array(h.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(h.substr(i * 2, 2), 16);
  return bytes;
}

const subtle = () => {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new Error('Web Crypto is niet beschikbaar (enkel via HTTPS of localhost)');
  return s;
};

async function importMacKey(hex, usage) {
  // Non-extractable: the key material cannot be read back out of the CryptoKey object.
  return subtle().importKey('raw', parseMacKey(hex), { name: 'HMAC', hash: 'SHA-256' }, false, [usage]);
}

const toHex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const fromHex = (hex) => {
  if (!/^[0-9a-f]{64}$/.test(hex)) return null;
  return Uint8Array.from(hex.match(/../g), (b) => parseInt(b, 16));
};

/** Computes the HMAC-SHA256 tag (hex) over macInput(fields). */
export async function sign(macKeyHex, fields) {
  const key = await importMacKey(macKeyHex, 'sign');
  const tag = await subtle().sign('HMAC', key, new TextEncoder().encode(macInput(fields)));
  return toHex(tag);
}

/**
 * Verifies the tag with crypto.subtle.verify (constant-time comparison inside Web Crypto) instead of
 * comparing strings ourselves, which could leak timing information.
 */
export async function verify(macKeyHex, fields, macHex) {
  const tag = fromHex(String(macHex));
  if (!tag) return false;
  const key = await importMacKey(macKeyHex, 'verify');
  return subtle().verify('HMAC', key, tag, new TextEncoder().encode(macInput(fields)));
}
