# Neydhal Clothing — Razorpay Payment Gateway Setup Guide

This guide walks through configuring **Razorpay** for customer checkout (`place-order.html`), server-side signature verification, automatic webhook confirmation, Supabase tracking columns, and Cloudflare cache rules.

---

## 1. How Razorpay Checkout Works in Your Store

Your storefront and backend follow a server-authoritative payment flow:

1. **Order Creation & Stock Reservation (`POST /api/store/payments/razorpay/create-order`)**
   - When the customer clicks **Pay Now with Razorpay** on `/place-order.html`, the server validates stock, calculates product totals + state delivery charges directly from the catalog (never trusting client-submitted prices), reserves stock, creates a Razorpay Order (`order_...`) using your server credentials, and saves the order in Supabase.
2. **Customer Checkout Modal (`checkout.razorpay.com/v1/checkout.js`)**
   - The browser opens Razorpay Checkout supporting UPI / QR, Cards, NetBanking, and Wallets.
   - If the customer closes or cancels the modal without paying, `/api/store/payments/razorpay/cancel-pending` checks Razorpay's order status and restores reserved inventory so they can retry safely.
3. **Server Signature & Capture Verification (`POST /api/store/payments/razorpay/verify`)**
   - After payment succeeds, the browser sends `razorpay_order_id`, `razorpay_payment_id`, and `razorpay_signature` to the server.
   - The server verifies the HMAC-SHA256 signature using `RAZORPAY_KEY_SECRET` (timing-safe comparison), checks payment capture status with the Razorpay REST API, and marks the order **Paid** while notifying the Admin Console in real time.
4. **Signed Webhook Fallback (`POST /api/webhooks/razorpay`)**
   - Even if a customer closes their browser immediately after paying via UPI app, Razorpay's webhook (`payment.captured` / `order.paid`) updates the order to **Paid** after verifying `X-Razorpay-Signature` against the raw request body using `RAZORPAY_WEBHOOK_SECRET`.

---

## 2. Step 1: Create / Verify Your Razorpay Account

1. Sign up or log in at [dashboard.razorpay.com](https://dashboard.razorpay.com).
2. Complete **KYC Verification** (PAN, bank account for settlements, business/store website details pointing to `https://www.neydhalclothing.in`).
   - You can use **Test Mode** immediately while KYC is pending.
   - **Live Mode** keys become active once KYC is approved.

---

## 3. Step 2: Generate API Keys (`Key ID` & `Key Secret`)

1. In the Razorpay Dashboard top bar, ensure the toggle is set to **Test Mode** (for staging/testing) or **Live Mode** (for production).
2. Go to **Account & Settings** → **Website and App Settings** → **API Keys**.
3. Click **Generate Key** (or **Regenerate Key** if replacing old keys).
4. Copy both values immediately and store them safely:
   - **Key ID**: starts with `rzp_test_...` (Test) or `rzp_live_...` (Live)
   - **Key Secret**: shown once upon generation

> **Important Security Rule:** Never place `RAZORPAY_KEY_SECRET` in frontend HTML, client JS, `VITE_*` variables, or database `store_settings`. It must stay strictly in server environment variables.

---

## 4. Step 3: Configure Your Razorpay Webhook

Razorpay maintains separate webhooks for **Test Mode** and **Live Mode**. Configure the webhook in whichever mode you are using (and again when switching to Live Mode):

1. Open your **Admin Console → Settings → Razorpay Gateway** and click **Copy URL** next to the webhook endpoint, or use:
   ```text
   https://www.neydhalclothing.in/api/webhooks/razorpay
   ```
2. In Razorpay Dashboard, go to **Account & Settings** → **Website and App Settings** → **Webhooks**.
3. Click **+ Add New Webhook**.
4. Enter:
   - **Webhook URL:** `https://www.neydhalclothing.in/api/webhooks/razorpay`
   - **Secret:** Generate a strong random passphrase (at least 24 characters) and save it as `RAZORPAY_WEBHOOK_SECRET`.
   - **Alert Email:** Your store admin email.
5. Under **Active Events**, select:
   - `payment.captured`
   - `order.paid`
   - `payment.failed`
   - `refund.processed`
6. Click **Create Webhook**.

---

## 5. Step 4: Set Environment Variables (Vercel & Local `.env`)

### Vercel Production / Preview
1. Open **Vercel Dashboard → Your Project → Settings → Environment Variables**.
2. Add these 3 variables:

| Variable Name | Example / Description | Required |
| :--- | :--- | :--- |
| `RAZORPAY_KEY_ID` | `rzp_test_...` or `rzp_live_...` | Yes |
| `RAZORPAY_KEY_SECRET` | Secret from Razorpay API Keys screen | Yes |
| `RAZORPAY_WEBHOOK_SECRET` | Secret entered when creating the Razorpay webhook | Strongly Recommended |

3. Apply to **Production** (and **Preview** with `rzp_test_...` keys if desired) and **Redeploy** the project so the serverless functions load the new values.

### Local Development (`.env`)
Copy `.env.example` to `.env` and fill in your Test Mode credentials:
```env
RAZORPAY_KEY_ID=rzp_test_xxxxxxxxxxxxxx
RAZORPAY_KEY_SECRET=xxxxxxxxxxxxxxxxxxxxxxxx
RAZORPAY_WEBHOOK_SECRET=your_webhook_secret_here
```

---

## 6. Step 5: Update Supabase Database Schema

Run the updated schema migration in **Supabase Dashboard → SQL Editor** so `orders` includes dedicated indexed columns for Razorpay IDs:

```sql
alter table public.orders add column if not exists refund_details jsonb null;
alter table public.orders add column if not exists refunded_at timestamptz null;
alter table public.orders add column if not exists razorpay_order_id text not null default '';
alter table public.orders add column if not exists razorpay_payment_id text not null default '';

create index if not exists idx_orders_razorpay_order_id
  on public.orders (razorpay_order_id) where razorpay_order_id <> '';
```

*(Note: This is already included in `supabase/schema.sql` and inside **Admin Console → Settings → Supabase → Copy SQL Schema**.)*

---

## 7. Step 6: Verify Cloudflare Cache Bypass Rules

If your custom domain uses Cloudflare CDN (see `docs/CLOUDFLARE_R2_CDN_GUIDE.md`), confirm **Rule 1 (`Bypass Admin and Dynamic Writes`)** under **Caching → Cache Rules** bypasses all payment & webhook endpoints:

- `URI Path` `starts with` `/api/store/payments`
- `URI Path` `starts with` `/api/webhooks/`

Never cache payment endpoints or webhook endpoints—Cloudflare caching or modifying these requests can break signature verification or leak stale responses.

---

## 8. Step 7: Test in Razorpay Test Mode

1. Open **Admin Console → Settings → Razorpay Gateway** and click **Refresh Gateway Status**.
   - Verify the badge shows **Test Mode Active**, **API Key ID** displays your masked `rzp_test_...` key, and **Webhook Secret** shows **Configured**.
2. Add an item to your bag on the storefront and go to `/place-order.html`.
3. Fill in shipping details and click **Pay Now with Razorpay**.
4. Inside the Razorpay Test Mode modal, test:
   - **Test UPI:** enter `success@razorpay` to simulate a successful payment (or `failure@razorpay` for failure).
   - **Dismissal check:** close the modal before paying on a test item and confirm the item stock returns cleanly and you can retry checkout.
5. After completing a test payment:
   - Verify `/place-order.html` displays the **Payment Confirmed & Order Placed** screen with Order Number and `pay_...` Payment ID.
   - Verify `/my-orders.html` shows the order as **Paid** with its Razorpay Payment ID.
   - Verify **Admin Console → Orders** shows the order under **Paid** with `RZP Order` and `Payment ID / Ref`.

---

## 9. Switching from Test Mode to Live Mode

When ready to accept real customer payments:

1. Switch the Razorpay Dashboard toggle to **Live Mode**.
2. Generate a **Live Mode** `Key ID` (`rzp_live_...`) and `Key Secret`.
3. Create a **Live Mode Webhook** pointing to `https://www.neydhalclothing.in/api/webhooks/razorpay` with events `payment.captured`, `order.paid`, `payment.failed`, `refund.processed`, and note the Live Webhook Secret.
4. Update `RAZORPAY_KEY_ID`, `RAZORPAY_KEY_SECRET`, and `RAZORPAY_WEBHOOK_SECRET` in **Vercel → Environment Variables** (Production) and **Redeploy**.
5. Confirm **Admin Console → Settings → Razorpay Gateway** shows **Live Gateway Ready** and **Live Mode**, then run one small real ₹1/item verification order (which you can refund afterwards from Razorpay Dashboard).
