# Webhook Ledger

A Stripe webhook inspector that shows how to keep a billing ledger correct when webhooks arrive late, twice or out of order.

## Run

Click **Run** on Replit, or locally: `npm install && npm start`, then open http://localhost:3000.
Click **Send sample events** to replay a subscription lifecycle without a Stripe account.

To receive real events, add `STRIPE_WEBHOOK_SECRET` in Replit Secrets and point a Stripe webhook endpoint (test mode) at `https://<your-app>/webhooks/stripe`.

## How it works

**Signature verification.** With a secret set, every request is checked against the `Stripe-Signature` header: HMAC-SHA256 over `timestamp.rawBody`, compared in constant time, with a 5-minute timestamp tolerance to reject replays. The raw body is read before JSON parsing, because re-serialised JSON would not match the signature.

**Idempotency.** Each event id is recorded the first time it is processed. A repeat delivery (Stripe retries any delivery that did not get a 2xx in time) is marked `duplicate`, answered with 200 so Stripe stops retrying, and never applied a second time.

**Ordering.** Stripe does not guarantee delivery order. Events are grouped by the object they affect (a subscription, with invoices grouped under their subscription). If an event was created before the last one already applied to that object, it is flagged `out_of_order` and does not roll state back. For example, a late `invoice.payment_failed` cannot overwrite a newer `customer.subscription.updated`.

**Storage.** Deliveries are written to `data/ledger.json` with atomic writes (temp file, then rename), keeping the latest 500.

## Stack

Node.js, Express, plain HTML/CSS/JS dashboard. One runtime dependency.
