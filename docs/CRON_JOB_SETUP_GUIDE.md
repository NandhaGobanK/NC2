# Neydhal Clothing — External Cron Setup Guide (`cron-job.org`)
## Automated ST Courier Shipment Tracking Refresh (Every 30–45 Minutes, $0/month)

Vercel's Hobby plan only allows cron jobs that run once per day. To refresh active ST Courier shipments every **30–45 minutes** for free, use **[cron-job.org](https://cron-job.org)** to call your `/api/cron/refresh-tracking` endpoint externally.

---

## 1. How It Works

1. Your backend exposes `GET /api/cron/refresh-tracking` (in `server.ts`, routed through `api/index.ts` on Vercel).
2. The endpoint checks the `Authorization: Bearer <CRON_SECRET>` header using timing-safe comparison against your `CRON_SECRET` environment variable.
3. When authenticated, it scans all orders with `order_status = 'Dispatched'` that have an active (non-delivered) ST Courier AWB, fetches fresh tracking updates, persists them to Supabase, and returns a summary JSON payload.

---

## 2. Step 1: Configure `CRON_SECRET` in Vercel

1. Generate a strong random secret (at least 32 characters). You can run one of the following locally, or use any password generator:
   ```bash
   openssl rand -hex 32
   ```
   *(Or in Node.js: `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`)*.
2. Open your **Vercel Dashboard → Project → Settings → Environment Variables**.
3. Add a new variable:
   * **Key:** `CRON_SECRET`
   * **Value:** Paste the generated secret (do **not** add quotes around it).
   * **Environments:** Check **Production** (and **Preview** if you want to test on preview deployments).
4. Click **Save**.
5. **Redeploy** your latest deployment in **Vercel → Deployments → `...` → Redeploy** so the serverless function picks up the new `CRON_SECRET`.

> **Local development:** If you also test locally, add `CRON_SECRET=your_generated_secret` to your `.env` file.

---

## 3. Step 2: Set Up the Free Job on `cron-job.org`

1. Go to **[https://cron-job.org](https://cron-job.org)** and create a free account (or log in).
2. From the dashboard, click **CREATE CRONJOB**.

### Common Settings
* **Title:** `Neydhal ST Courier Tracking Refresh`
* **URL:**
  ```text
  https://your-production-domain.com/api/cron/refresh-tracking
  ```
  *(Replace `your-production-domain.com` with your live custom domain or your production `.vercel.app` domain. Make sure it uses `https://` and has no trailing slash.)*
* **Execution schedule:**
  * Select **Every 30 minutes** *(recommended)*, **or**
  * Choose **Custom** and enter `*/45 * * * *` (minutes: `0,45` or every 45 minutes) depending on your preference.
* **Enabled:** Make sure the toggle is **ON**.

### Advanced Settings (Required for Authentication)
Click the **ADVANCED** tab in the cron job form:
1. **Request method:** Select **`GET`** (the endpoint only accepts `GET` requests).
2. **Headers:** Click **+ ADD** to add a custom HTTP header:
   * **Key:** `Authorization`
   * **Value:** `Bearer YOUR_CRON_SECRET`
     *(Make sure there is a single space between `Bearer` and your secret—example: `Bearer 9f8a7b6c...`)*
3. **Request timeout:** Leave at default (or set to `30` seconds so batch AWB refreshes have enough time to complete).

### Notifications (Optional)
* Under **Notify me when**, check **Execution fails** so `cron-job.org` emails you if the endpoint ever returns a non-`2xx` status code (for example, `401` or `500`).

4. Click **CREATE** to save the job.

---

## 4. Step 3: Test & Verify

### Option A: Test inside `cron-job.org`
1. Open your newly created job in `cron-job.org`.
2. Click **TEST RUN** (at the top right of the job details / edit page).
3. Verify the execution history shows:
   * **Status:** `200 OK`
   * **Response body:**
     ```json
     {
       "ok": true,
       "refreshedCount": 2,
       "updatedAwbs": ["1234567890", "0987654321"]
     }
     ```
     *(If there are currently no active dispatched ST Courier shipments, `refreshedCount` will be `0` and `updatedAwbs` will be `[]`, which is normal.)*

### Option B: Test via `curl`
Run this command from your terminal (replace the domain and secret):
```bash
curl -i \
  -H "Authorization: Bearer YOUR_CRON_SECRET" \
  https://your-production-domain.com/api/cron/refresh-tracking
```

---

## 5. Cloudflare CDN Note (If Using Cloudflare Proxy)

If your domain runs behind Cloudflare (see `docs/CLOUDFLARE_R2_CDN_GUIDE.md`):
* `/api/cron/refresh-tracking` responds with `Cache-Control: no-store`.
* Ensure your Cloudflare Cache Rules **do not** force-cache `/api/*` routes. If you followed `docs/CLOUDFLARE_R2_CDN_GUIDE.md`, only specific public catalog read endpoints are cached, and `/api/cron/*` automatically passes through to Vercel uncached.
* If Cloudflare **Bot Fight Mode** ever blocks `cron-job.org` requests (`403 Forbidden`), either point the `cron-job.org` URL to your direct `https://your-project.vercel.app/api/cron/refresh-tracking` domain or add a Cloudflare WAF Skip rule for `URI Path equals /api/cron/refresh-tracking`.

---

## 6. Troubleshooting

| HTTP Status | Likely Cause | How to Fix |
| :--- | :--- | :--- |
| **`401 Unauthorized`** | Missing/mismatched `CRON_SECRET`, missing `Bearer ` prefix, or Vercel was not redeployed after setting `CRON_SECRET`. | Confirm `CRON_SECRET` is saved in Vercel **Production** env vars without quotes, redeploy Vercel, and verify the `Authorization` header in `cron-job.org` is `Bearer <exact-secret>`. |
| **`404 Not Found`** | Wrong URL path or missing `/api/(.*)` rewrite. | Verify the URL ends with `/api/cron/refresh-tracking` and `vercel.json` contains the `/api/(.*)` rewrite to `/api/index`. |
| **`405 Method Not Allowed`** | Request method in `cron-job.org` was set to `POST`. | Change the Request method under **ADVANCED** in `cron-job.org` to **`GET`**. |
| **`500 Internal Server Error`** | Database connection issue or upstream ST Courier failure. | Check **Vercel → Project → Logs** for `[ST Courier Cron] Refresh failed:` details. |
| **`504` / Timeout** | Too many active AWBs taking longer than Vercel/cron timeout. | Vercel Hobby functions have a 10s default (up to 60s max) execution limit, and each AWB waits 600ms between requests. Keep `cron-job.org` timeout at `30s` and check Vercel Logs if active dispatched shipments exceed ~15–20 simultaneously. |
