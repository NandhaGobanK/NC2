# Neydhal Clothing — Step-by-Step Migration Guide
## Architecture: Vercel + Supabase + Cloudflare (R2 Storage & CDN Caching)

This guide walks you through every step—no prior Cloudflare or DNS experience needed—to stop Supabase free-tier egress spikes and protect your store from crashing during high traffic while staying on **$0/month free tiers**.

---

## 1. How This Architecture Works

Right now, when visitors browse your store, **Vercel + Supabase** serve product pages, catalog data, and **Base64-encoded images stored inside PostgreSQL**—which burns through Supabase's 5 GB/month egress very quickly.

After this setup:

```text
Customer Browsing / Downloading Images (95%+ of traffic)
  └──► Cloudflare CDN Edge (Unlimited cached bandwidth, $0)
         └──► Cloudflare R2 Bucket (Product/category photos + catalog snapshot, $0 egress)

Customer Checkout & Admin Console (<5% of traffic)
  └──► Cloudflare CDN (Bypass Cache)
         └──► Vercel Serverless (api/index.ts)
                └──► Supabase PostgreSQL (Orders, stock updates, admin auth)
```

### What each service handles
| Service | Role | Free Tier Limit |
| :--- | :--- | :--- |
| **Cloudflare CDN** | Caches your storefront pages, CSS/JS, and R2 media globally | **Unlimited** cached bandwidth |
| **Cloudflare R2** | Stores product & category images (instead of Base64 in Supabase) | **10 GB** storage, **10M** reads/mo, **$0 egress** |
| **Vercel** | Hosts your HTML, serverless API (`/api/*`), and checkout/admin endpoints | **100 GB/mo** uncached bandwidth (mostly bypassed via Cloudflare) |
| **Supabase** | Stores orders, inventory counts, settings, notices, and admin accounts | **500 MB** DB, **5 GB/mo** egress (drops ~90–95% after image offload) |

---

## Phase 1: Connect Your Custom Domain to Cloudflare (DNS + CDN)

> **Before you start:** Make sure your custom domain is already added and showing **Valid Configuration** inside **Vercel → Project → Settings → Domains**. Keep it listed in Vercel—do **not** delete it from Vercel.

### Step 1.1: Create a Free Cloudflare Account & Add Your Domain
1. Go to [dash.cloudflare.com](https://dash.cloudflare.com) and sign up for a **Free** account.
2. Click **Add a site** (or **Onboard a domain**), enter your root domain (example: `neydhalclothing.com`, without `https://` or `www`), and click **Continue**.
3. Choose the **Free ($0)** plan at the bottom and click **Continue**.

### Step 1.2: Verify Your Vercel DNS Records in Cloudflare
Cloudflare will scan your existing DNS records. Make sure the records pointing to Vercel match what Vercel gave you:
* **Root domain (`@`):** Type `A`, Name `@`, Content `76.76.21.21` *(or the exact IP Vercel displays for your project)*
* **`www` subdomain:** Type `CNAME`, Name `www`, Target `cname.vercel-dns.com` *(or the exact Vercel CNAME shown in Vercel Domains)*

> **Important:** Initially, leave the cloud icon **Grey (DNS Only)** while switching nameservers if your domain is new, OR turn it **Orange (Proxied)** right away **only if Vercel already shows a valid SSL certificate** for your domain.

### Step 1.3: Update Nameservers at Your Domain Registrar
1. Cloudflare will display **2 Cloudflare Nameservers** (they look like `arya.ns.cloudflare.com` and `bob.ns.cloudflare.com`).
2. Open the website where you bought your domain (GoDaddy, Namecheap, Hostinger, BigRock, etc.).
3. Go to **DNS / Nameservers** settings, switch from "Default Nameservers" to **Custom Nameservers**, and paste the 2 Cloudflare nameservers.
4. Save changes. Wait 5–30 minutes (occasionally up to a few hours) until Cloudflare emails you or shows **Active** on your domain overview.

### Step 1.4: Configure SSL/TLS Mode (CRITICAL — Prevents Redirect Loops)
1. In your Cloudflare Dashboard, open your domain → **SSL/TLS → Overview**.
2. Set encryption mode to **`Full (Strict)`**.
   * **Never select `Flexible`!** Vercel forces HTTPS; `Flexible` causes an infinite `ERR_TOO_MANY_REDIRECTS` error.
3. Go to **SSL/TLS → Edge Certificates** and verify **Always Use HTTPS** is **ON**.

### Step 1.5: Enable Cloudflare Proxy (Orange Cloud)
1. Go to **DNS → Records** in Cloudflare.
2. Click **Edit** on your `@` and `www` records and turn **Proxy status ON (Orange Cloud)**.
3. Verify in a browser that `https://yourdomain.com` still loads normally and **Vercel → Domains** still shows **Valid**.

---

## Phase 2: Set Up Cloudflare Cache Rules (Protect Admin & Orders)

By default, Cloudflare caches images/CSS/JS, **not** HTML or `/api/*` JSON. We want Cloudflare to cache public catalog data and static pages aggressively—while **never** caching your Admin Console or customer orders.

Go to **Cloudflare Dashboard → Your Domain → Caching → Cache Rules → Create rule** and create these rules in **exact priority order**:

### Rule 1 (Top Priority): Never Cache Admin, Auth, Orders, or Real-Time Streams
* **Rule name:** `Bypass Admin and Dynamic Writes`
* **When incoming requests match:** Choose **Custom filter expression** and match **OR** across:
  * `URI Path` `starts with` `/admin`
  * `URI Path` `starts with` `/api/admin`
  * `URI Path` `starts with` `/api/store/payments`
  * `URI Path` `starts with` `/api/webhooks/`
  * `URI Path` `equals` `/api/store/orders`
  * `URI Path` `equals` `/api/store/events`
* **Then:**
  * Cache eligibility: **Bypass cache**
* Click **Deploy**.

### Rule 2: Cache Public Storefront Catalog & APIs at the Edge
* **Rule name:** `Cache Storefront Catalog API`
* **When incoming requests match:** Match **OR** across:
  * `URI Path` `equals` `/api/store/bootstrap`
  * `URI Path` `starts with` `/api/store/products`
  * `URI Path` `equals` `/api/store/version`
  * `URI Path` `equals` `/sitemap.xml`
  * `URI Path` `equals` `/robots.txt`
* **Then:**
  * Cache eligibility: **Eligible for cache**
  * Edge TTL: **Use cache-control header if present**, otherwise bypass *(or set Ignore cache-control / Override origin to e.g. `1 hour` once R2/webhook cache purge is connected)*
* Click **Deploy**.

### Rule 3: Cache Public Storefront HTML Pages & Static Assets
* **Rule name:** `Cache Public Storefront Pages`
* **When incoming requests match:** Match **OR** across:
  * `URI Path` `equals` `/`
  * `URI Path` `equals` `/index.html`
  * `URI Path` `equals` `/category.html`
  * `URI Path` `equals` `/products.html`
  * `URI Path` `equals` `/product.html`
  * `URI Path` `equals` `/place-order.html`
  * `URI Path` `equals` `/my-orders.html`
* **Then:**
  * Cache eligibility: **Eligible for cache**
  * Edge TTL: **Use cache-control header if present** (your `vercel.json` sets short edge TTLs, which we can safely increase once catalog reads use cached JSON/R2).
* Click **Deploy**.

*(Note: `place-order.html` itself is safe to cache because the page HTML is generic—when a customer clicks **Pay Now with Razorpay**, checkout requests go to `/api/store/payments/razorpay/*` and `/api/webhooks/razorpay`, which Rule 1 always bypasses.)*

---

## Phase 3: Set Up Cloudflare R2 (Free Image & Catalog Storage)

### Step 3.1: Activate Cloudflare R2
1. In the left sidebar of the main Cloudflare Dashboard (outside a specific domain), click **R2 Object Storage**.
2. Click **Purchase R2 Plan** / **Enable R2**.
   * Cloudflare asks for a payment method to verify your account, **but bills $0/month** within the generous free tier (10 GB storage, 1M writes/month, 10M reads/month, **$0 egress**).

### Step 3.2: Create Your Bucket
1. Click **Create bucket**.
2. **Bucket name:** `neydhal-media` (lowercase, no spaces).
3. **Location:** Automatic (or choose **APAC** if most customers are in India).
4. **Default Storage Class:** Standard.
5. Click **Create bucket**.

### Step 3.3: Connect a Custom Domain to Your R2 Bucket
Connecting a subdomain gives your images full **Cloudflare CDN caching** so repeat views don't even count toward R2's 10M read quota!
1. Open the `neydhal-media` bucket → **Settings** tab.
2. Scroll to **Custom Domains** → click **Connect Domain**.
3. Enter `media.yourdomain.com` (using your real domain) and click **Continue → Connect Domain**.
4. Wait 1–2 minutes until Status turns **Active** (Cloudflare creates the DNS record and SSL automatically).
5. Your public image base URL will be:
   `https://media.yourdomain.com`

### Step 3.4: Configure CORS Policy on the Bucket
1. In the `neydhal-media` bucket → **Settings** tab → scroll to **CORS Policy** → click **Edit CORS policy**.
2. Paste the following (replace `yourdomain.com` with your real domain; keep `http://localhost:3000` if testing locally):
```json
[
  {
    "AllowedOrigins": [
      "https://yourdomain.com",
      "https://www.yourdomain.com",
      "http://localhost:3000"
    ],
    "AllowedMethods": [
      "GET",
      "HEAD"
    ],
    "AllowedHeaders": [
      "*"
    ],
    "MaxAgeSeconds": 86400
  }
]
```
3. Click **Save**.

### Step 3.5: Create an R2 API Token (for Uploading from Admin)
1. Go back to **R2 Object Storage → Overview** → click **Manage R2 API Tokens** (right side).
2. Click **Create API token**.
3. **Token name:** `neydhal-vercel-uploader`
4. **Permissions:** **Object Read & Write**
5. **Specify bucket(s):** Apply to specific bucket → select `neydhal-media`
6. **TTL:** Forever
7. Click **Create API Token**.
8. **Copy and save all values immediately** (the Secret Access Key is shown only once!):
   * **Account ID** (from R2 Overview or the S3 endpoint URL `https://<ACCOUNT_ID>.r2.cloudflarestorage.com`)
   * **Access Key ID**
   * **Secret Access Key**

---

## Phase 4: Add Environment Variables to Vercel

1. Go to **Vercel Dashboard → Your Project → Settings → Environment Variables**.
2. Add these 5 variables (alongside your existing `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `SESSION_SECRET`, `VAPID_*` keys):

| Variable Name | Value Example |
| :--- | :--- |
| `R2_ACCOUNT_ID` | Your Cloudflare Account ID |
| `R2_ACCESS_KEY_ID` | Your R2 Token Access Key ID |
| `R2_SECRET_ACCESS_KEY` | Your R2 Token Secret Access Key |
| `R2_BUCKET_NAME` | `neydhal-media` |
| `R2_PUBLIC_BASE_URL` | `https://media.yourdomain.com` |

3. *(Optional, for automatic CDN cache purging when Admin edits products)*: You can also create a Cloudflare Zone Cache Purge token later and add `CLOUDFLARE_ZONE_ID` + `CLOUDFLARE_API_TOKEN`.
4. Select **Production**, **Preview**, and **Development** environments and click **Save**.

---

## Phase 5: Application Updates (Next Step in Code)

Once you have completed **Phases 1–4** and added the `R2_*` environment variables in Vercel, let me know and I will implement these updates in your codebase:

1. **R2 Image Upload Endpoint (`/api/admin/upload-image`):**
   * When you upload a photo in `admin.html`, the backend uploads the compressed WebP file to Cloudflare R2 (`products/<id>.webp` / `categories/<id>.webp`) with `Cache-Control: public, max-age=31536000, immutable` and saves only the short `https://media.yourdomain.com/...` URL in Supabase.
2. **One-Time Migration Script for Existing Products & Orders:**
   * Moves any existing `data:image/...` Base64 images already inside your Supabase `products` and `categories` tables up into R2, and removes embedded Base64 blobs from `orders.items`.
3. **Static / Edge-Cached Public Catalog Snapshot:**
   * Writes a lightweight `catalog.json` to R2 (or long-cached CDN endpoint) every time Admin saves products, categories, notices, or settings—so 100% of storefront visitors load catalog data from Cloudflare without hitting Supabase.
4. **Admin Sync Optimization:**
   * Increases background polling intervals and switches to incremental syncs instead of full reloads.
5. **Supabase 7-Day Pause Prevention:**
   * Remember: Supabase Free Tier pauses if there are **0 database queries for 7 consecutive days**. Once live, either opening Admin / receiving an order every few days keeps it active, or you can set up a free cron ping (e.g., [cron-job.org](https://cron-job.org) every 3 days) to a lightweight keepalive endpoint.

---

## Phase 6: Final Verification Checklist

After deploying the updated code with your Cloudflare setup live:
1. Open your browser DevTools → **Network** tab on `https://yourdomain.com`.
2. Click any product image and check its **Response Headers**:
   * URL starts with `https://media.yourdomain.com/...`
   * `cf-cache-status` shows **`HIT`** on the second load (meaning Cloudflare CDN served it for free).
3. Check a storefront page load & `/api/store/bootstrap` response header for `cf-cache-status: HIT` or `REVALIDATED`.
4. Open `https://yourdomain.com/admin.html` → verify `cf-cache-status: BYPASS` or `DYNAMIC`, sign in, place a test order, and confirm:
   * Order confirmation screen ("Thank You") displays cleanly.
   * Mobile / PWA Web Push notification arrives.
5. Check **Supabase Dashboard → Reports / Usage → Egress** over the next 24–48 hours—usage should drop dramatically.
