// UI glue. All rendering uses textContent (never innerHTML) so data from the server cannot inject markup.
import { CONFIG } from './config.js';
import * as oidc from './oidc.js';
import * as otp from './otp37.js';

const $ = (sel) => document.querySelector(sel);

function showAlert(msg, kind = 'error') {
  const a = $('#alert');
  a.textContent = msg;
  a.className = `alert ${kind}`;
  a.hidden = false;
  if (kind !== 'error') setTimeout(() => { a.hidden = true; }, 4000);
}

async function api(path, { method = 'GET', body } = {}) {
  const res = await fetch(`${CONFIG.apiBase}${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${await oidc.accessToken()}`,
      ...(body ? { 'Content-Type': 'application/json' } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (res.status === 204) return null;
  if (!res.ok) {
    let detail = `${res.status}`;
    try { const p = await res.json(); detail = p.detail || p.title || detail; } catch { /* not JSON */ }
    throw new Error(`Serverfout: ${detail}`);
  }
  const type = res.headers.get('Content-Type') || '';
  return type.includes('json') ? res.json() : res.blob();
}

// ---------- One-time-pad hygiene: never reuse a codebook line ----------
// Only line numbers are stored (no keys, no text), per user.
const usedKey = () => `used-lines:${oidc.username()}`;
const usedLines = () => new Set(JSON.parse(localStorage.getItem(usedKey()) || '[]'));
const markUsed = (line) => localStorage.setItem(usedKey(), JSON.stringify([...usedLines(), Number(line)]));
const seenKey = () => `seen-lines:${oidc.username()}`;

function noteReceivedLine(msg) {
  // Warn when the same sender uses a line twice: key reuse, or a replayed/duplicated message.
  const seen = JSON.parse(localStorage.getItem(seenKey()) || '{}');
  const k = `${msg.sender}:${msg.lineNumber}`;
  const prev = seen[k];
  if (!prev) { seen[k] = msg.id; localStorage.setItem(seenKey(), JSON.stringify(seen)); return false; }
  return prev !== msg.id;
}

// ---------- Rendering ----------
const fmt = (d) => new Date(d).toLocaleString('nl-BE');

function cell(tr, text, cls) {
  const td = document.createElement('td');
  td.textContent = text;
  if (cls) td.className = cls;
  tr.appendChild(td);
  return td;
}

function renderMessages(tbody, rows) {
  tbody.replaceChildren();
  for (const m of rows) {
    const tr = document.createElement('tr');
    cell(tr, m.sender);
    cell(tr, fmt(m.createdAt));
    cell(tr, String(m.lineNumber));
    cell(tr, m.ciphertext, 'mono');
    const td = cell(tr, '');
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'ghost';
    b.textContent = 'Lezen';
    b.addEventListener('click', () => openRead(m));
    td.appendChild(b);
    tbody.appendChild(tr);
  }
}

async function loadInbox() {
  const rows = await api('/messages');
  renderMessages($('#inbox-rows'), rows);
  $('#inbox-empty').hidden = rows.length > 0;
}

async function loadSent() {
  const rows = await api('/messages/sent');
  const tbody = $('#sent-rows');
  tbody.replaceChildren();
  for (const m of rows) {
    const tr = document.createElement('tr');
    cell(tr, m.recipient);
    cell(tr, fmt(m.createdAt));
    cell(tr, String(m.lineNumber));
    const td = cell(tr, '');
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'danger';
    b.textContent = 'Verwijderen';
    b.addEventListener('click', async () => {
      if (!window.confirm('Dit bericht definitief verwijderen?')) return;
      try { await api(`/messages/${m.id}`, { method: 'DELETE' }); showAlert('Verwijderd', 'ok'); await loadSent(); }
      catch (e) { showAlert(e.message); }
    });
    td.appendChild(b);
    tbody.appendChild(tr);
  }
  $('#sent-empty').hidden = rows.length > 0;
}

// ---------- Read: verify the MAC first, only then decrypt ----------
let current = null;
function openRead(m) {
  current = m;
  $('#read-from').textContent = m.sender;
  $('#read-line').textContent = String(m.lineNumber);
  $('#read-line2').textContent = String(m.lineNumber);
  $('#read-cipher').textContent = m.ciphertext;
  $('#read-status').hidden = true;
  $('#read-plain').hidden = true;
  $('#form-read').reset();
  $('#dlg-read').showModal();
}

async function decryptCurrent() {
  const f = $('#form-read');
  const status = $('#read-status');
  const plain = $('#read-plain');
  plain.hidden = true;
  try {
    // The MAC covers the recipient the server returns: also check that this message is really addressed to me,
    // so a server cannot hand me a (valid) message from another conversation.
    if (current.recipient !== oidc.username()) throw new Error('Dit bericht is niet aan jou gericht. Niet ontsleuteld.');
    const fields = { lineNumber: current.lineNumber, sender: current.sender, recipient: current.recipient, ciphertext: current.ciphertext };
    const ok = await otp.verify(f.macKey.value, fields, current.mac);
    status.hidden = false;
    if (!ok) {
      status.className = 'status bad';
      status.textContent = 'MAC ongeldig: het bericht, de afzender of het lijnnummer werd gewijzigd, of de HMAC-sleutel is fout. Niet ontsleuteld.';
      return;
    }
    const replay = noteReceivedLine(current);
    status.className = replay ? 'status warn' : 'status good';
    status.textContent = replay
      ? 'MAC geldig, maar deze afzender gebruikte deze lijn al eerder: mogelijk hergebruik van de sleutel of een herhaald bericht.'
      : 'MAC geldig: het bericht is niet gewijzigd.';
    plain.textContent = otp.decrypt(current.ciphertext, f.otpKey.value);
    plain.hidden = false;
  } catch (e) {
    status.hidden = false;
    status.className = 'status bad';
    status.textContent = e.message;
  } finally {
    f.otpKey.value = '';
    f.macKey.value = '';
  }
}

// ---------- Compose ----------
async function send(ev) {
  ev.preventDefault();
  const f = ev.target;
  try {
    const recipient = f.recipient.value.trim().toLowerCase();
    const lineNumber = Number(f.line.value);
    if (usedLines().has(lineNumber)) throw new Error(`Lijn ${lineNumber} heb je al gebruikt. Een one-time pad mag maar één keer.`);
    const ciphertext = otp.encrypt(f.message.value, f.otpKey.value);
    const mac = await otp.sign(f.macKey.value, { lineNumber, sender: oidc.username(), recipient, ciphertext });
    const body = { recipient, lineNumber, ciphertext, mac };
    await api('/messages', { method: 'POST', body });
    markUsed(lineNumber);
    $('#compose-wire-body').textContent = JSON.stringify(body, null, 2);
    $('#compose-wire').hidden = false;
    f.reset();
    showAlert('Verstuurd. Enkel ciphertext, lijnnummer en MAC gingen naar de server.', 'ok');
  } catch (e) {
    showAlert(e.message);
  } finally {
    f.otpKey.value = '';
    f.macKey.value = '';
  }
}

function updateCount() {
  const t = $('#form-compose').message.value;
  try { $('#compose-count').textContent = `(${otp.normalizePlaintext(t).length}/40)`; }
  catch { $('#compose-count').textContent = '(ongeldige tekens)'; }
}

// ---------- Search & export ----------
async function search(ev) {
  ev.preventDefault();
  const f = ev.target;
  const q = new URLSearchParams();
  if (f.from.value.trim()) q.set('from', f.from.value.trim());
  if (f.since.value) q.set('since', new Date(`${f.since.value}T00:00:00`).toISOString());
  if (f.until.value) q.set('until', new Date(`${f.until.value}T23:59:59`).toISOString());
  try { renderMessages($('#search-rows'), await api(`/messages/search?${q}`)); }
  catch (e) { showAlert(e.message); }
}

async function exportAll() {
  try {
    const blob = await api('/messages/export');
    const data = blob instanceof Blob ? blob : new Blob([JSON.stringify(blob, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(data);
    a.download = 'unbreakable-export.json';
    a.click();
    URL.revokeObjectURL(a.href);
  } catch (e) { showAlert(e.message); }
}

// ---------- Tabs & boot ----------
function selectTab(name) {
  document.querySelectorAll('[role=tab]').forEach((b) => b.setAttribute('aria-selected', String(b.dataset.tab === name)));
  document.querySelectorAll('.tab').forEach((t) => { t.hidden = t.id !== `tab-${name}`; });
  const loaders = { inbox: loadInbox, sent: loadSent };
  if (loaders[name]) loaders[name]().catch((e) => showAlert(e.message));
}

async function boot() {
  $('#btn-login').addEventListener('click', () => oidc.login());
  $('#btn-register').addEventListener('click', () => oidc.register());
  $('#btn-logout').addEventListener('click', () => oidc.logout());
  try {
    await oidc.handleCallback();
  } catch (e) {
    showAlert(e.message);
  }
  if (!oidc.isLoggedIn()) return;

  $('#view-welcome').hidden = true;
  $('#view-app').hidden = false;
  $('#who').hidden = false;
  $('#who-name').textContent = oidc.username();

  document.querySelectorAll('[role=tab]').forEach((b) => b.addEventListener('click', () => selectTab(b.dataset.tab)));
  $('#btn-refresh').addEventListener('click', () => loadInbox().catch((e) => showAlert(e.message)));
  $('#form-compose').addEventListener('submit', send);
  $('#form-compose').message.addEventListener('input', updateCount);
  $('#form-search').addEventListener('submit', search);
  $('#btn-export').addEventListener('click', exportAll);
  $('#btn-decrypt').addEventListener('click', decryptCurrent);

  try {
    await api('/me'); // registers this user in the directory so others can send to them
    await loadInbox();
  } catch (e) { showAlert(e.message); }
}

boot();
