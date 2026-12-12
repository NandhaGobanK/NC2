# Neydhal Clothing — TrackCourier.io Live Tracking Setup Guide

This guide explains how live shipment tracking works with **TrackCourier.io** across your storefront (`/my-orders.html`) and Admin Console (`/admin.html`), along with step-by-step setup instructions for **TrackCourier.io**, **Supabase**, **Vercel**, and **Cloudflare**.

---

## 1. Architecture & Essentials Overview

The integration keeps API secrets strictly server-side and caches tracking checkpoints in Supabase to avoid unnecessary API lookups:

1. **Server Proxy & Ownership Verification (`POST /api/store/orders/track`)**
   - When a customer clicks **Live Track** on a dispatched order in `/my-orders.html`, the frontend calls `/api/store/orders/track` with `{ orderNumber, customerPhone }`.
   - The backend verifies ownership (matching 10-digit mobile number on the order, signed-in customer session, or authenticated Admin/Staff session) before querying `https://api.trackcourier.io/v1/track`.
   - Results are cached in `orders.dispatch_details.liveTracking` for **5 minutes** (unless **Refresh Live Track** or an Admin manual refresh is triggered) to conserve your TrackCourier.io API quota.
2. **Signed Webhook Updates (`POST /api/webhooks/trackcourier`)**
   - Whenever TrackCourier.io detects a courier scan update (`in_transit`, `out_for_delivery`, `delivered`, `exception`, etc.), it pushes a Payload **v2** webhook to your server.
   - The server verifies the `X-Trackcourier-Signature` header (`sha256=<hex>`) against the raw request body using `TRACKCOURIER_WEBHOOK_SECRET`, matches dispatched orders by AWB number, updates `orders.dispatch_details.liveTracking`, appends an entry to `activity_log`, and broadcasts live updates via SSE to any open Admin/Staff console.
3. **Admin & Staff Console Tools (`/admin.html`)**
   - **Settings → TrackCourier Live Tracking**: Displays live connection status for `TRACKCOURIER_API_KEY` and `TRACKCOURIER_WEBHOOK_SECRET`, plus a one-click copy button for your webhook URL.
   - **Settings → Delivery Partners & Couriers**: Optional **TrackCourier.io Courier Slug** field with auto-suggestions fetched from `GET /api/admin/trackcourier/couriers` (if blank, the server auto-detects slugs for common Indian carriers like Blue Dart, DTDC, Delhivery, India Post, Xpressbees, Ecom Express, Ekart, Shadowfax, Trackon, ST Courier, The Professional Couriers, etc.).
   - **Order Dispatch Modal & Order Cards**: Supports per-order slug overrides and an instant **Live Track** / **Refresh Track** button (`POST /api/admin/orders/:id/track`) directly on dispatched order cards.

---

## 2. TrackCourier.io Setup

1. **Create Account & Generate API Key**
   - Sign in to your [TrackCourier.io Dashboard](https://trackcourier.io).
   - Open **API Keys** / **Developer Settings** and copy your API key (`X-API-Key`).
   - Save this value for your server environment variable `TRACKCOURIER_API_KEY`.
2. **Check Courier Slugs**
   - TrackCourier.io identifies carriers using lowercase URL slugs (for example: `bluedart`, `dtdc`, `delhivery`, `india-post`, `xpressbees`, `ecom-express`, `ekart`, `shadowfax`, `trackon`, `the-professional-couriers`, `st-courier`).
   - Once `TRACKCOURIER_API_KEY` is active, **Admin Console → Settings → Delivery Partners & Couriers** automatically loads autocomplete suggestions directly from TrackCourier's `/v1/couriers` directory.
3. **Configure Webhook Endpoint**
   - In TrackCourier.io Dashboard, go to **Webhooks** → **Add Endpoint** (or **Configure Webhook**).
   - Enter your production Webhook URL (also copyable from **Admin Console → Settings → TrackCourier Live Tracking**):
     ```text
     https://www.neydhalclothing.in/api/webhooks/trackcourier
     ```
   - Select **Payload Version: v2** (required so `data.status`, `data.most_recent_status`, `data.checkpoints[]`, and route cities are normalized accurately).
   - Copy or generate the **Signing Secret** shown for the webhook and save it as `TRACKCOURIER_WEBHOOK_SECRET`.
   - Click **Send Test Webhook** in TrackCourier.io: the server verifies the signature and safely acknowledges `X-Webhook-Mode: test` (`synthetic-test-*`) requests with `200 OK` without modifying any real customer order.

> **Security Note:** Never expose `TRACKCOURIER_API_KEY` or `TRACKCOURIER_WEBHOOK_SECRET` in client code, HTML files, or `VITE_*` variables.

---

## 3. Supabase Setup

Run the following SQL migration in **Supabase Dashboard → SQL Editor → New Query** so your `couriers` table stores courier slugs and your `orders` table indexes AWB numbers inside `dispatch_details` for fast webhook matching:

```sql
-- 1. Add TrackCourier.io courier slug column to Delivery Partners
alter table public.couriers
  add column if not exists courier_slug text not null default '';

-- 2. Add expression index on AWB number inside dispatch_details JSONB for fast webhook lookups
create index if not exists idx_orders_dispatch_awb
  on public.orders ((dispatch_details->>'awbNumber'))
  where dispatch_details is not null;
```

### How Data Is Stored in Supabase
- **`public.couriers.courier_slug`**: Stores each partner's TrackCourier slug (optional; auto-guessed from courier name/tracking URL when omitted).
- **`public.orders.dispatch_details`** (`jsonb`): Stores `courierSlug` and `liveTracking` alongside `courierName`, `awbNumber`, `trackingLink`, and `customerCarePhone`. Because `liveTracking` lives inside `dispatch_details` JSONB, no breaking order-table migrations are needed to persist full checkpoint history.
- **RLS & Access Control**: Customer browsers never query or write `dispatch_details` directly via Supabase anon keys. All tracking fetches and webhook updates go exclusively through Express routes backed by `SUPABASE_SERVICE_ROLE_KEY`.

*(These statements are also included in `/supabase/schema.sql`.)*

---

## 4. Vercel Setup

1. Open **Vercel Dashboard → Your Project → Settings → Environment Variables**.
2. Add the two server-side environment variables:

| Variable Name | Description | Environments |
| :--- | :--- | :--- |
| `TRACKCOURIER_API_KEY` | Your TrackCourier.io REST API Key (`X-API-Key`) | Production, Preview |
| `TRACKCOURIER_WEBHOOK_SECRET` | Webhook HMAC-SHA256 signing secret from TrackCourier.io | Production, Preview |

3. Click **Save**, then trigger a **Redeploy** from **Deployments** so the Vercel Node serverless runtime loads the new environment variables.
4. For local development, copy `.env.example` to `.env` and set both keys:
   ```env
   TRACKCOURIER_API_KEY=your_trackcourier_api_key
   TRACKCOURIER_WEBHOOK_SECRET=your_trackcourier_webhook_secret
   ```

---

## 5. Cloudflare Setup

If your custom domain (`https://www.neydhalclothing.in`) is proxied through Cloudflare CDN (see `docs/CLOUDFLARE_R2_CDN_GUIDE.md`), check these three settings in your **Cloudflare Dashboard**:

1. **Update Cache Bypass Rule (`Caching → Cache Rules`)**
   - Edit **Rule 1 (`Bypass Admin and Dynamic Writes`)** so live customer tracking requests are never cached at the edge (your backend already handles 5-minute caching in Supabase).
   - Ensure the rule matches **all** of these paths (`OR`):
     - `URI Path` `starts with` `/api/admin`
     - `URI Path` `starts with` `/api/webhooks/` *(covers `/api/webhooks/trackcourier`)*
     - `URI Path` `starts with` `/api/store/orders/track` *(new — ensures fresh live tracking & ownership checks)*
   - Cache eligibility: **Bypass cache**.
2. **Allow TrackCourier.io Webhook Traffic (`Security → WAF / Bots`)**
   - Server-to-server `POST /api/webhooks/trackcourier` requests arrive without browser cookies and carry custom headers (`X-Trackcourier-Signature`, `X-Webhook-Event`, `X-Webhook-Mode`).
   - If you have aggressive **Bot Fight Mode** or **Managed Challenges** enabled on `/api/*`, add a **WAF Custom Rule** (`Security → WAF → Custom rules`):
     - Expression: `(http.request.uri.path eq "/api/webhooks/trackcourier")`
     - Action: **Skip** (Managed Challenges / Super Bot Fight Mode, while keeping DDoS protection active). Your server already rejects unauthenticated payloads via cryptographic HMAC-SHA256 verification.
3. **Preserve Raw Request Body & Headers**
   - Do not enable Cloudflare Email Obfuscation or body-rewriting Workers on `/api/webhooks/trackcourier`, as altering even one byte of the JSON body invalidates `X-Trackcourier-Signature`.

---

## 6. Verification Checklist

1. **Admin Status Check**: Open **Admin Console → Settings → TrackCourier Live Tracking** and click **Refresh Tracking Status**. Confirm the badge says **Live Tracking + Webhook Ready**, **API Key Status** shows **Connected**, and **Webhook Secret** shows **Configured**.
2. **Courier Slug Check**: Open **Admin Console → Settings → Delivery Partners & Couriers**, edit an existing partner (e.g., Blue Dart or DTDC), verify autocomplete slugs appear in **TrackCourier.io Courier Slug**, and save.
3. **Webhook Signature Check**: Click **Send Test Webhook** inside TrackCourier.io Dashboard and verify it receives `200 OK` (`{ ok: true, testMode: true }`).
4. **Live Shipment Check**:
   - Mark a test order as **Dispatched** with a valid courier + AWB number in Admin Console.
   - Click **Live Track** on the order card in Admin Console and confirm status + checkpoints populate.
   - Open `/my-orders.html`, locate the same order, click **Live Track**, and verify the customer checkpoint timeline renders smoothly.
