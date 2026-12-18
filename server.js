// Webhook Ledger: a Stripe webhook inspector.
// Verifies signatures, records every delivery, and flags duplicates and
// out-of-order events so a billing ledger never double-processes.
const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 3000;
const SECRET = process.env.STRIPE_WEBHOOK_SECRET || '';
const TOLERANCE_SEC = 300;
const DATA_FILE = path.join(__dirname, 'data', 'ledger.json');

// ---------- storage (JSON file, atomic writes) ----------
function load() {
  try { return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); }
  catch { return { deliveries: [], processed: {}, lastSeen: {} }; }
}
let db = load();
function save() {
  fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
  const tmp = DATA_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db));
  fs.renameSync(tmp, DATA_FILE);
}

// ---------- Stripe signature verification ----------
// Header format: t=<timestamp>,v1=<hex hmac>[,v1=...]
function verifySignature(rawBody, header, secret) {
  if (!header) return { ok: false, reason: 'missing Stripe-Signature header' };
  const sigs = [];
  let t = null;
  for (const kv of header.split(',')) {
    const [k, v] = kv.split('=');
    if (k === 't') t = Number(v);
    if (k === 'v1') sigs.push(v);
  }
  if (!t || !sigs.length) return { ok: false, reason: 'malformed signature header' };
  if (Math.abs(Date.now() / 1000 - t) > TOLERANCE_SEC) return { ok: false, reason: 'timestamp outside tolerance (possible replay)' };
  const expected = crypto.createHmac('sha256', secret).update(`${t}.${rawBody}`).digest('hex');
  const match = sigs.some(s => s.length === expected.length &&
    crypto.timingSafeEqual(Buffer.from(s), Buffer.from(expected)));
  return match ? { ok: true } : { ok: false, reason: 'signature mismatch' };
}

// ---------- core: classify and record a delivery ----------
function objectKey(event) {
  const o = event.data && event.data.object;
  if (!o) return null;
  return o.subscription || o.id || null; // group invoice events under their subscription
}

function ingest(event, source) {
  const receivedAt = Date.now();
  let status = 'processed';
  let note = '';

  if (db.processed[event.id]) {
    status = 'duplicate';
    note = `already processed at ${new Date(db.processed[event.id]).toISOString()}; skipped`;
  } else {
    const key = objectKey(event);
    const last = key && db.lastSeen[key];
    if (last && event.created < last.created) {
      status = 'out_of_order';
      note = `created before ${last.type} (${last.id}) already applied to ${key}; state not rolled back`;
    } else if (key) {
      db.lastSeen[key] = { id: event.id, type: event.type, created: event.created };
    }
    db.processed[event.id] = receivedAt; // idempotency key
  }

  const row = {
    id: event.id, type: event.type, created: event.created,
    receivedAt, status, note, source, object: objectKey(event), payload: event,
  };
  db.deliveries.unshift(row);
  db.deliveries = db.deliveries.slice(0, 500);
  save();
  return row;
}

// ---------- sample lifecycle (demo without a Stripe account) ----------
function sampleEvents() {
  const now = Math.floor(Date.now() / 1000);
  const sub = 'sub_' + crypto.randomBytes(6).toString('hex');
  const cus = 'cus_' + crypto.randomBytes(6).toString('hex');
  const ev = (n, type, created, object) => ({
    id: `evt_${crypto.randomBytes(8).toString('hex')}`, object: 'event', type, created,
    livemode: false, data: { object }, _n: n,
  });
  const created = ev(1, 'customer.subscription.created', now - 300, { id: sub, object: 'subscription', customer: cus, status: 'active', plan: { id: 'pro_monthly', amount: 4900, currency: 'usd' } });
  const paid = ev(2, 'invoice.paid', now - 240, { id: 'in_' + crypto.randomBytes(6).toString('hex'), object: 'invoice', subscription: sub, customer: cus, amount_paid: 4900 });
  const failed = ev(3, 'invoice.payment_failed', now - 120, { id: 'in_' + crypto.randomBytes(6).toString('hex'), object: 'invoice', subscription: sub, customer: cus, attempt_count: 1 });
  const updated = ev(4, 'customer.subscription.updated', now - 60, { id: sub, object: 'subscription', customer: cus, status: 'past_due' });
  // Delivery order: normal, normal, a retry (duplicate), the newest, then a late older event.
  return [created, paid, { ...paid }, updated, failed];
}

// ---------- app ----------
const app = express();

app.post('/webhooks/stripe', express.raw({ type: '*/*', limit: '1mb' }), (req, res) => {
  const raw = req.body.toString('utf8');
  if (SECRET) {
    const v = verifySignature(raw, req.get('Stripe-Signature'), SECRET);
    if (!v.ok) return res.status(400).json({ error: v.reason });
  }
  let event;
  try { event = JSON.parse(raw); } catch { return res.status(400).json({ error: 'invalid JSON' }); }
  if (!event.id || !event.type) return res.status(400).json({ error: 'not a Stripe event' });
  const row = ingest(event, SECRET ? 'stripe (verified)' : 'unsigned (demo mode)');
  // Always 200 for duplicates: Stripe must stop retrying an event we already have.
  res.json({ received: true, status: row.status });
});

app.use(express.json());

app.get('/api/events', (req, res) => {
  const { status, type } = req.query;
  let rows = db.deliveries;
  if (status) rows = rows.filter(r => r.status === status);
  if (type) rows = rows.filter(r => r.type === type);
  const counts = db.deliveries.reduce((a, r) => (a[r.status] = (a[r.status] || 0) + 1, a),
    { processed: 0, duplicate: 0, out_of_order: 0 });
  res.json({ counts, total: db.deliveries.length, types: [...new Set(db.deliveries.map(r => r.type))], rows, verified: !!SECRET });
});

app.post('/api/sample', (req, res) => {
  const rows = sampleEvents().map(e => { delete e._n; return ingest(e, 'sample replay'); });
  res.json({ sent: rows.length });
});

app.post('/api/reset', (req, res) => {
  db = { deliveries: [], processed: {}, lastSeen: {} }; save();
  res.json({ ok: true });
});

app.use(express.static(path.join(__dirname, 'public')));

if (require.main === module) {
  app.listen(PORT, '0.0.0.0', () => console.log(`Webhook Ledger on :${PORT} (${SECRET ? 'signature verification ON' : 'demo mode: unsigned events accepted'})`));
}
module.exports = { verifySignature, ingest, app };
