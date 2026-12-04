import express from 'express';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import dotenv from 'dotenv';
import { createClient, type SupabaseClient } from '@supabase/supabase-js';

dotenv.config();

const __dirname =
  typeof import.meta !== 'undefined' && import.meta.url
    ? path.dirname(fileURLToPath(import.meta.url))
    : process.cwd();
const isProduction = process.env.NODE_ENV === 'production';
const isVercel = Boolean(process.env.VERCEL);
const PORT = Number(process.env.PORT) || 3000;

const DATA_DIR = path.resolve(__dirname, '.data');
const AUTH_STORE_FILE = path.resolve(DATA_DIR, 'admin-auth.json');
const SCHEMA_SQL_FILE = path.resolve(__dirname, 'supabase', 'schema.sql');
const SESSION_SECRET_FILE = path.resolve(DATA_DIR, 'session-secret');
const SESSION_COOKIE_NAME = 'nc_admin_session';
const SESSION_TTL_SECONDS = 60 * 60 * 12; // 12 hours

function resolveSessionSigningSecret(): string {
  const envSecret = process.env.SESSION_SECRET && process.env.SESSION_SECRET.trim();
  if (envSecret) return envSecret;
  if (isVercel) {
    console.warn(
      '[Auth] SESSION_SECRET environment variable is not set on Vercel; using an ephemeral per-instance secret. Set SESSION_SECRET in Vercel Project Settings for persistent admin logins.'
    );
    return crypto.randomBytes(32).toString('hex');
  }
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    if (fs.existsSync(SESSION_SECRET_FILE)) {
      const existing = fs.readFileSync(SESSION_SECRET_FILE, 'utf8').trim();
      if (existing.length >= 32) return existing;
    }
    const generated = crypto.randomBytes(32).toString('hex');
    const tmp = `${SESSION_SECRET_FILE}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, generated, { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmp, SESSION_SECRET_FILE);
    return generated;
  } catch {
    return crypto.randomBytes(32).toString('hex');
  }
}

const SESSION_SIGNING_SECRET = resolveSessionSigningSecret();

function stripWrappingQuotes(raw: string): string {
  const trimmed = raw.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

const SUPABASE_URL = stripWrappingQuotes(process.env.SUPABASE_URL || '').replace(/\/+$/, '');
const SUPABASE_SERVICE_ROLE_KEY = stripWrappingQuotes(
  process.env.SUPABASE_SERVICE_ROLE_KEY || ''
);

let supabaseAdmin: SupabaseClient | null = null;
let supabaseInitIssue = '';

function hasNonAsciiHeaderChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x21 || code > 0x7e) {
      return true;
    }
  }
  return false;
}

function detectWrongSupabaseKey(key: string): string {
  if (!key) return '';
  if (key.includes('\u2022') || /^[•*]+$/.test(key)) {
    return 'SUPABASE_SERVICE_ROLE_KEY appears to be masked with placeholder bullets ("•"). Replace it with your unmasked secret service_role key from Supabase Project Settings -> API Keys.';
  }
  if (hasNonAsciiHeaderChars(key)) {
    return 'SUPABASE_SERVICE_ROLE_KEY contains invalid or non-ASCII characters. Replace it with your exact secret service_role key from Supabase Project Settings -> API Keys.';
  }
  if (key.startsWith('sb_publishable_')) {
    return 'SUPABASE_SERVICE_ROLE_KEY is set to a Supabase publishable (anon) key. Replace it with your secret service_role key from Supabase Project Settings -> API Keys.';
  }
  const parts = key.split('.');
  if (parts.length === 3) {
    try {
      const payloadJson = Buffer.from(parts[1], 'base64url').toString('utf8');
      const payload = JSON.parse(payloadJson) as { role?: string };
      if (payload.role && payload.role !== 'service_role') {
        return `SUPABASE_SERVICE_ROLE_KEY has role "${payload.role}" instead of "service_role". Replace it with the service_role secret key from Supabase Project Settings -> API Keys.`;
      }
    } catch {
      // ignore non-JWT key formats
    }
  }
  return '';
}

if (SUPABASE_URL || SUPABASE_SERVICE_ROLE_KEY) {
  if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) {
    supabaseInitIssue = 'Both SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY must be set.';
  } else if (SUPABASE_URL.includes('\u2022') || hasNonAsciiHeaderChars(SUPABASE_URL)) {
    supabaseInitIssue =
      'SUPABASE_URL contains masked or invalid characters. Set it to your Project API URL (https://<project-ref>.supabase.co).';
  } else {
    const keyIssue = detectWrongSupabaseKey(SUPABASE_SERVICE_ROLE_KEY);
    if (keyIssue) {
      supabaseInitIssue = keyIssue;
    } else {
      try {
        const parsed = new URL(SUPABASE_URL);
        if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
          supabaseInitIssue = 'SUPABASE_URL must start with https://';
        } else if (parsed.hostname === 'supabase.com' && parsed.pathname.includes('/dashboard/')) {
          supabaseInitIssue =
            'SUPABASE_URL appears to be your Supabase Dashboard URL. Use the Project API URL (https://<project-ref>.supabase.co) from Project Settings -> Data API.';
        } else {
          const isOpaqueSecretKey = SUPABASE_SERVICE_ROLE_KEY.startsWith('sb_secret_');
          const customServerFetch: typeof fetch | undefined = isOpaqueSecretKey
            ? (input, init) => {
                const headers = new Headers(init?.headers);
                headers.set('apikey', SUPABASE_SERVICE_ROLE_KEY);
                const authVal = headers.get('Authorization') || headers.get('authorization');
                if (authVal === `Bearer ${SUPABASE_SERVICE_ROLE_KEY}`) {
                  headers.delete('Authorization');
                  headers.delete('authorization');
                }
                return fetch(input, { ...init, headers });
              }
            : undefined;

          supabaseAdmin = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
            auth: {
              persistSession: false,
              autoRefreshToken: false,
              detectSessionInUrl: false,
            },
            ...(customServerFetch ? { global: { fetch: customServerFetch } } : {}),
          });
        }
      } catch {
        supabaseInitIssue = 'SUPABASE_URL is not a valid URL (expected https://<project-ref>.supabase.co).';
      }
    }
  }
}

if (supabaseInitIssue) {
  console.warn(`[Supabase config] ${supabaseInitIssue}`);
}

function isSupabaseEnabled(): boolean {
  return Boolean(supabaseAdmin);
}

interface SupabaseDiagnostic {
  code: string;
  rawMessage: string;
  schemaMissing: boolean;
  friendlyMessage: string;
}

function getSupabaseDiagnostic(err: unknown): SupabaseDiagnostic {
  let code = '';
  let rawMessage = '';
  if (err && typeof err === 'object') {
    const e = err as Record<string, unknown>;
    const cause =
      e.cause && typeof e.cause === 'object' ? (e.cause as Record<string, unknown>) : null;
    code = String(e.code || cause?.code || '');
    rawMessage = String(e.message || cause?.message || e.statusText || e.details || '');
    if (!rawMessage) {
      try {
        rawMessage = JSON.stringify(err);
      } catch {
        rawMessage = 'Supabase request failed';
      }
    }
  } else {
    rawMessage = String(err || 'Unknown Supabase error');
  }

  const lower = rawMessage.toLowerCase();
  const schemaMissing =
    code === 'PGRST205' ||
    code === '42P01' ||
    lower.includes('schema cache') ||
    (lower.includes('relation') && lower.includes('does not exist'));

  let friendlyMessage = rawMessage;
  if (schemaMissing) {
    friendlyMessage =
      'Supabase database tables not found yet. Run supabase/schema.sql in your Supabase SQL Editor.';
  } else if (lower.includes('permission denied')) {
    friendlyMessage =
      'Supabase permission denied on table. Re-run the updated supabase/schema.sql (to apply GRANT permissions) and confirm SUPABASE_SERVICE_ROLE_KEY is your secret service_role key.';
  } else if (
    lower.includes('invalid api key') ||
    lower.includes('jwt') ||
    lower.includes('apikey') ||
    code === '401' ||
    code === '403'
  ) {
    friendlyMessage =
      'Supabase rejected the key. Verify SUPABASE_SERVICE_ROLE_KEY (use service_role secret key, not anon key).';
  } else if (lower.includes('fetch failed') || code === 'ENOTFOUND' || code === 'ECONNREFUSED') {
    friendlyMessage = 'Could not reach SUPABASE_URL. Check that the Project URL is correct.';
  }

  return { code, rawMessage, schemaMissing, friendlyMessage };
}

interface AdminUserRecord {
  id: string;
  username: string;
  passwordHash: string;
  salt: string;
  createdAt: string;
  updatedAt: string;
}

interface ResetPasscodeRecord {
  hash: string;
  salt: string;
  updatedAt: string;
}

interface AdminAuthStore {
  admins: AdminUserRecord[];
  resetPasscode: ResetPasscodeRecord | null;
  source?: 'supabase' | 'local';
  supabaseSchemaMissing?: boolean;
  supabaseWarning?: string;
}

interface RateLimitBucket {
  count: number;
  resetAt: number;
}

const authRateLimits = new Map<string, RateLimitBucket>();

const AUTH_STORE_CACHE_TTL_MS = 45000;
let authStoreCache: { expiresAt: number; store: AdminAuthStore } | null = null;
let authStoreFetchInFlight: Promise<AdminAuthStore> | null = null;

function invalidateAuthStoreCache(): void {
  authStoreCache = null;
}

function ensureDataDir(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function readLocalAuthStore(): AdminAuthStore {
  try {
    if (!fs.existsSync(AUTH_STORE_FILE)) {
      return { admins: [], resetPasscode: null, source: 'local' };
    }
    const raw = fs.readFileSync(AUTH_STORE_FILE, 'utf8');
    const parsed = JSON.parse(raw) as Partial<AdminAuthStore>;
    return {
      admins: Array.isArray(parsed.admins) ? parsed.admins : [],
      resetPasscode: parsed.resetPasscode || null,
      source: 'local',
    };
  } catch {
    return { admins: [], resetPasscode: null, source: 'local' };
  }
}

function writeLocalAuthStore(store: AdminAuthStore): void {
  ensureDataDir();
  const tempFile = `${AUTH_STORE_FILE}.${process.pid}.tmp`;
  const payload = {
    admins: store.admins,
    resetPasscode: store.resetPasscode,
  };
  fs.writeFileSync(tempFile, JSON.stringify(payload, null, 2), { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tempFile, AUTH_STORE_FILE);
  invalidateAuthStoreCache();
}

async function readAuthStore(options?: { forceRefresh?: boolean }): Promise<AdminAuthStore> {
  if (!supabaseAdmin) {
    const local = readLocalAuthStore();
    if (supabaseInitIssue) {
      local.supabaseWarning = supabaseInitIssue;
    }
    return local;
  }

  const forceRefresh = Boolean(options?.forceRefresh);
  const now = Date.now();
  if (!forceRefresh && authStoreCache && authStoreCache.expiresAt > now) {
    return authStoreCache.store;
  }

  if (!forceRefresh && authStoreFetchInFlight) {
    return authStoreFetchInFlight;
  }

  const run = (async (): Promise<AdminAuthStore> => {
    try {
      const [usersRes, settingsRes] = await Promise.all([
        supabaseAdmin
          .from('admin_users')
          .select('id, username, password_hash, salt, created_at, updated_at')
          .order('created_at', { ascending: true }),
        supabaseAdmin
          .from('store_settings')
          .select('reset_passcode_hash, reset_passcode_salt, reset_passcode_updated_at')
          .eq('id', 'default')
          .maybeSingle(),
      ]);

      if (usersRes.error) throw usersRes.error;
      if (settingsRes.error) throw settingsRes.error;

      const admins: AdminUserRecord[] = (usersRes.data || []).map((row) => ({
        id: String(row.id),
        username: String(row.username),
        passwordHash: String(row.password_hash),
        salt: String(row.salt),
        createdAt: String(row.created_at || new Date().toISOString()),
        updatedAt: String(row.updated_at || new Date().toISOString()),
      }));

      const s = settingsRes.data;
      const resetPasscode: ResetPasscodeRecord | null =
        s && s.reset_passcode_hash && s.reset_passcode_salt
          ? {
              hash: String(s.reset_passcode_hash),
              salt: String(s.reset_passcode_salt),
              updatedAt: String(s.reset_passcode_updated_at || new Date().toISOString()),
            }
          : null;

      const store: AdminAuthStore = { admins, resetPasscode, source: 'supabase' };
      authStoreCache = {
        expiresAt: Date.now() + AUTH_STORE_CACHE_TTL_MS,
        store,
      };
      return store;
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.warn(`[Admin Auth] Supabase fallback to local store: ${diag.friendlyMessage}`);
      const local = readLocalAuthStore();
      local.supabaseSchemaMissing = diag.schemaMissing;
      local.supabaseWarning = diag.friendlyMessage;
      return local;
    } finally {
      authStoreFetchInFlight = null;
    }
  })();

  if (!forceRefresh) {
    authStoreFetchInFlight = run;
  }
  return run;
}

function hashSecret(secret: string, salt?: string): { hash: string; salt: string } {
  const actualSalt = salt || crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(secret, actualSalt, 64).toString('hex');
  return { hash: derived, salt: actualSalt };
}

function verifySecret(secret: string, expectedHash: string, salt: string): boolean {
  if (!secret || !expectedHash || !salt) return false;
  try {
    const derivedBuf = crypto.scryptSync(secret, salt, 64);
    const expectedBuf = Buffer.from(expectedHash, 'hex');
    if (derivedBuf.length !== expectedBuf.length) return false;
    return crypto.timingSafeEqual(derivedBuf, expectedBuf);
  } catch {
    return false;
  }
}

function verifyEnvPasscode(candidate: string, envPasscode: string): boolean {
  if (!candidate || !envPasscode) return false;
  const a = crypto.createHash('sha256').update(candidate).digest();
  const b = crypto.createHash('sha256').update(envPasscode).digest();
  return crypto.timingSafeEqual(a, b);
}

function getConfiguredEnvPasscode(): string {
  const raw = (process.env.ADMIN_RESET_PASSCODE || '').trim();
  if (!raw || raw === 'MY_ADMIN_RESET_PASSCODE') return '';
  return raw;
}

function signSessionToken(username: string): string {
  const payload = {
    username,
    exp: Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS,
  };
  const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SIGNING_SECRET)
    .update(payloadB64)
    .digest('base64url');
  return `${payloadB64}.${sig}`;
}

function verifySessionToken(token: string | undefined): { username: string } | null {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payloadB64, sigB64] = parts;
  if (!payloadB64 || !sigB64) return null;
  try {
    const expectedSig = crypto
      .createHmac('sha256', SESSION_SIGNING_SECRET)
      .update(payloadB64)
      .digest('base64url');
    const actualBuf = Buffer.from(sigB64, 'utf8');
    const expectedBuf = Buffer.from(expectedSig, 'utf8');
    if (actualBuf.length !== expectedBuf.length) return null;
    if (!crypto.timingSafeEqual(actualBuf, expectedBuf)) return null;

    const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as {
      username?: string;
      exp?: number;
    };
    if (!payload.username || !payload.exp || payload.exp < Math.floor(Date.now() / 1000)) {
      return null;
    }
    return { username: payload.username };
  } catch {
    return null;
  }
}

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const cookies: Record<string, string> = {};
  if (!cookieHeader) return cookies;
  cookieHeader.split(';').forEach((part) => {
    const idx = part.indexOf('=');
    if (idx === -1) return;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) {
      try {
        cookies[key] = decodeURIComponent(val);
      } catch {
        cookies[key] = val;
      }
    }
  });
  return cookies;
}

async function getAuthenticatedAdmin(req: express.Request): Promise<AdminUserRecord | null> {
  const cookies = parseCookies(req.headers.cookie);
  const authHeader = req.get('authorization');
  const bearerToken =
    authHeader && authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : undefined;
  const token = cookies[SESSION_COOKIE_NAME] || bearerToken;
  const verified = verifySessionToken(token);
  if (!verified) return null;

  const store = await readAuthStore();
  const match = store.admins.find(
    (a) => a.username.toLowerCase() === verified.username.toLowerCase()
  );
  return match || null;
}

function isHttpsRequest(req: express.Request): boolean {
  const proto = req.get('x-forwarded-proto');
  if (proto) {
    return proto.split(',')[0].trim().toLowerCase() === 'https';
  }
  return req.secure;
}

function setSessionCookie(req: express.Request, res: express.Response, username: string): void {
  const token = signSessionToken(username);
  const attrs = isHttpsRequest(req)
    ? 'HttpOnly; Secure; SameSite=None; Partitioned'
    : 'HttpOnly; SameSite=Lax';
  res.setHeader(
    'Set-Cookie',
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; Max-Age=${SESSION_TTL_SECONDS}; ${attrs}`
  );
}

function clearSessionCookie(req: express.Request, res: express.Response): void {
  const attrs = isHttpsRequest(req)
    ? 'HttpOnly; Secure; SameSite=None; Partitioned'
    : 'HttpOnly; SameSite=Lax';
  res.setHeader(
    'Set-Cookie',
    `${SESSION_COOKIE_NAME}=; Path=/; Max-Age=0; ${attrs}`
  );
}

function isSameOriginStateChange(req: express.Request): boolean {
  const origin = req.get('origin');
  const host = req.get('x-forwarded-host') || req.get('host');
  if (origin && host) {
    try {
      const originHost = new URL(origin).host;
      if (originHost !== host) return false;
    } catch {
      return false;
    }
  }
  return req.get('x-requested-with') === 'XMLHttpRequest';
}

function checkRateLimit(key: string, maxAttempts = 12, windowMs = 15 * 60 * 1000): boolean {
  const now = Date.now();
  const bucket = authRateLimits.get(key);
  if (!bucket || bucket.resetAt <= now) {
    authRateLimits.set(key, { count: 1, resetAt: now + windowMs });
    return true;
  }
  if (bucket.count >= maxAttempts) {
    return false;
  }
  bucket.count += 1;
  return true;
}

function normalizeUsername(raw: unknown): string {
  return typeof raw === 'string' ? raw.trim() : '';
}

const DEFAULT_CATEGORIES = {
  saree: ['Kanjivaram Silks', 'Banarasi Silks', 'Organza & Festive', 'Paithani Heritage'],
  blouse: [
    'Bridal & Maggam',
    'Banarasi Brocade',
    'Chikankari & Threadwork',
    'Tussar & Mirror Work',
    'Velvet & Partywear',
  ],
};

const VALID_OPTIONS = ['S', 'M', 'L', 'XL', 'XXL', 'Standard'];

function slugifyId(prefix: string, name: string): string {
  const slug = String(name || '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
  return `${prefix}-${slug || crypto.randomBytes(3).toString('hex')}`;
}

function normalizeServerProduct(raw: Record<string, unknown>) {
  const rawCat = String(raw.category || '').toLowerCase();
  const category = rawCat === 'saree' ? 'saree' : 'blouse';
  const defaultSub = category === 'saree' ? DEFAULT_CATEGORIES.saree[0] : DEFAULT_CATEGORIES.blouse[0];
  const subcategory = String(raw.subcategory || '').trim() || defaultSub;
  const id =
    String(raw.id || '').trim() ||
    `${category}-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`;
  const sku =
    String(raw.sku || '').trim().toUpperCase() ||
    `NC-${category === 'saree' ? 'SAR' : 'BLS'}-${crypto.randomInt(100, 999)}`;

  let sizes: string[] = [];
  if (category === 'saree') {
    sizes = ['Standard'];
  } else if (Array.isArray(raw.sizes)) {
    sizes = Array.from(
      new Set(
        raw.sizes
          .map((s) => String(s).trim().toUpperCase())
          .filter((s) => VALID_OPTIONS.includes(s) && s !== 'STANDARD')
      )
    );
    if (sizes.length === 0) sizes = ['S', 'M', 'L', 'XL'];
  } else {
    sizes = ['S', 'M', 'L', 'XL'];
  }

  const rawSizeStock =
    raw.size_stock && typeof raw.size_stock === 'object' && !Array.isArray(raw.size_stock)
      ? (raw.size_stock as Record<string, unknown>)
      : {};
  const size_stock: Record<string, number> = {};
  sizes.forEach((sz) => {
    const val = Number(rawSizeStock[sz]);
    size_stock[sz] = Number.isFinite(val) && val >= 0 ? Math.floor(val) : 0;
  });
  if (
    Object.values(size_stock).every((v) => v === 0) &&
    Number(raw.stock_quantity) > 0 &&
    !raw.size_stock
  ) {
    size_stock[sizes[0]] = Math.floor(Number(raw.stock_quantity));
  }

  const size_prices: Record<string, number> = {};
  if (category === 'blouse' && raw.size_prices && typeof raw.size_prices === 'object') {
    const rawSizePrices = raw.size_prices as Record<string, unknown>;
    sizes.forEach((sz) => {
      const val = Number(rawSizePrices[sz]);
      if (Number.isFinite(val) && val > 0) {
        size_prices[sz] = Math.round(val);
      }
    });
  }

  const stock_quantity = sizes.reduce((sum, sz) => sum + (size_stock[sz] || 0), 0);
  const price = Math.max(0, Math.round(Number(raw.price) || 0));
  const rawDisc =
    raw.discount_price !== undefined && raw.discount_price !== null && raw.discount_price !== ''
      ? Math.round(Number(raw.discount_price))
      : null;
  const discount_price =
    rawDisc !== null && Number.isFinite(rawDisc) && rawDisc > 0 && rawDisc < price ? rawDisc : null;
  const rawPct = Number(raw.discount_percent);
  let discount_percent = Number.isFinite(rawPct) && rawPct > 0 && rawPct < 100 ? Math.round(rawPct) : 0;
  if (discount_price && price > 0 && discount_percent === 0) {
    discount_percent = Math.round(((price - discount_price) / price) * 100);
  }

  return {
    id,
    sku,
    category,
    subcategory,
    title: String(raw.title || (category === 'saree' ? 'Untitled Handloom Saree' : 'Untitled Saree Blouse')).trim(),
    fabric: String(raw.fabric || 'Pure Handloom Silk').trim(),
    description: String(raw.description || '').trim(),
    price,
    discount_price,
    discount_percent,
    stock_quantity,
    sizes,
    size_stock,
    size_prices,
    image_url: String(raw.image_url || '').trim(),
    out_of_stock: Boolean(raw.out_of_stock) || stock_quantity <= 0,
  };
}

function mapOrderRowToClient(row: Record<string, unknown>) {
  const activityLog = Array.isArray(row.activity_log) ? row.activity_log : [];
  const hasPaidStockLog = activityLog.some((entry) => {
    if (!entry || typeof entry !== 'object') return false;
    const rec = entry as Record<string, unknown>;
    const action = String(rec.action || '');
    const details = String(rec.details || '');
    return action === 'Order Marked as Paid' || details.includes('Stock reduced (');
  });
  const paidAt = row.paid_at ? String(row.paid_at) : null;
  const stockDeducted = Boolean(paidAt) || hasPaidStockLog;

  return {
    id: String(row.id),
    orderNumber: String(row.order_number || ''),
    createdAt: String(row.created_at || new Date().toISOString()),
    customerName: String(row.customer_name || ''),
    customerPhone: String(row.customer_phone || ''),
    customerPhoneWa: String(row.customer_phone_wa || ''),
    doorNumber: String(row.door_number || ''),
    streetName: String(row.street_name || ''),
    townVillage: String(row.town_village || ''),
    cityName: String(row.city_name || ''),
    deliveryState: String(row.delivery_state || ''),
    pincode: String(row.pincode || ''),
    deliveryNotes: String(row.delivery_notes || ''),
    deliveryAddress: String(row.delivery_address || ''),
    items: Array.isArray(row.items) ? row.items : [],
    totalUnits: Number(row.total_units) || 0,
    itemsSubtotal: Number(row.items_subtotal) || 0,
    deliveryCharge: Number(row.delivery_charge) || 0,
    subtotal: Number(row.subtotal) || 0,
    totalSavings: Number(row.total_savings) || 0,
    orderStatus: String(row.order_status || 'New'),
    paymentStatus: String(row.payment_status || 'Pending'),
    paymentMode: String(row.payment_mode || ''),
    paymentUtr: String(row.payment_utr || ''),
    paymentSendCount: Number(row.payment_send_count) || 0,
    paymentRequestCount: Number(row.payment_send_count) || 0,
    lastPaymentRequestedAt: row.last_payment_requested_at ? String(row.last_payment_requested_at) : null,
    paidAt,
    stockDeducted,
    stockDeductedAt: paidAt,
    dispatchDetails: row.dispatch_details || null,
    dispatchedAt: row.dispatched_at ? String(row.dispatched_at) : null,
    cancellationReason: String(row.cancellation_reason || ''),
    cancelledAt: row.cancelled_at ? String(row.cancelled_at) : null,
    refundDetails: row.refund_details || null,
    refundedAt: row.refunded_at ? String(row.refunded_at) : null,
    activityLog,
    paymentToken: String(row.payment_token || ''),
  };
}

function mapCourierRowToClient(row: Record<string, unknown>) {
  const link = String(row.tracking_url_template || '');
  return {
    id: String(row.id),
    name: String(row.name || ''),
    trackingLink: link,
    trackingUrlTemplate: link,
    address: String(row.address || ''),
    customerCarePhone: String(row.customer_care_phone || ''),
    createdAt: String(row.created_at || ''),
    updatedAt: String(row.updated_at || ''),
  };
}

function computeProductUnitPrice(
  product: ReturnType<typeof normalizeServerProduct>,
  size: string
): { unitPrice: number; originalUnitPrice: number } {
  const customPrice =
    product.category === 'blouse' && product.size_prices && Number(product.size_prices[size]) > 0
      ? Math.round(Number(product.size_prices[size]))
      : 0;
  const originalUnitPrice = customPrice > 0 ? customPrice : product.price;
  const pct =
    product.discount_percent > 0 && product.discount_percent < 100
      ? product.discount_percent
      : product.discount_price && product.price > 0 && product.discount_price < product.price
        ? Math.round(((product.price - product.discount_price) / product.price) * 100)
        : 0;

  let unitPrice = originalUnitPrice;
  if (originalUnitPrice > 0) {
    if (customPrice > 0 && customPrice !== product.price) {
      if (pct > 0) {
        unitPrice = Math.max(1, Math.round(originalUnitPrice * (1 - pct / 100)));
      }
    } else if (product.discount_price && product.discount_price > 0 && product.discount_price < originalUnitPrice) {
      unitPrice = product.discount_price;
    } else if (pct > 0) {
      unitPrice = Math.max(1, Math.round(originalUnitPrice * (1 - pct / 100)));
    }
  }
  return { unitPrice, originalUnitPrice };
}

interface StoreSocialLinks {
  facebook: string;
  instagram: string;
  youtube: string;
  gmail: string;
  whatsapp: string;
}

const SOCIAL_LINKS_FILE = path.resolve(DATA_DIR, 'social-links.json');

function sanitizeSocialUrl(raw: unknown): string {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return '';
  const candidate = /^[a-zA-Z][a-zA-Z\d+\-.]*:/.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return '';
    return parsed.toString();
  } catch {
    return '';
  }
}

function sanitizeGmailAddress(raw: unknown): string {
  const cleaned = String(raw || '')
    .trim()
    .replace(/^mailto:/i, '')
    .replace(/[\s<>'"]/g, '');
  if (!cleaned) return '';
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleaned) ? cleaned.slice(0, 160) : '';
}

function sanitizeSocialLinks(raw: unknown, fallbackWhatsapp = ''): StoreSocialLinks {
  const obj = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {};
  const waDigits = String(obj.whatsapp ?? '').replace(/[^\d]/g, '');
  const fallbackWaDigits = String(fallbackWhatsapp || '').replace(/[^\d]/g, '');
  return {
    facebook: sanitizeSocialUrl(obj.facebook),
    instagram: sanitizeSocialUrl(obj.instagram),
    youtube: sanitizeSocialUrl(obj.youtube),
    gmail: sanitizeGmailAddress(obj.gmail),
    whatsapp: waDigits || fallbackWaDigits,
  };
}

function readSocialLinksFallbackFile(): Partial<StoreSocialLinks> {
  try {
    if (!fs.existsSync(SOCIAL_LINKS_FILE)) return {};
    const parsed = JSON.parse(fs.readFileSync(SOCIAL_LINKS_FILE, 'utf8'));
    return parsed && typeof parsed === 'object' ? (parsed as Partial<StoreSocialLinks>) : {};
  } catch {
    return {};
  }
}

function writeSocialLinksFallbackFile(social: StoreSocialLinks): void {
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    const tmp = `${SOCIAL_LINKS_FILE}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(social, null, 2), 'utf8');
    fs.renameSync(tmp, SOCIAL_LINKS_FILE);
  } catch {
    // ignore read-only fs errors (e.g. serverless)
  }
}

const VISIBILITY_FILE = path.resolve(DATA_DIR, 'visibility.json');

interface StoreVisibilityState {
  hiddenCategories: string[];
  hiddenProducts: string[];
}

function sanitizeVisibilityList(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  raw.forEach((item) => {
    const clean = String(item || '').trim();
    if (clean && !seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
  });
  return out;
}

function readVisibilityFallbackFile(): Partial<StoreVisibilityState> {
  try {
    if (!fs.existsSync(VISIBILITY_FILE)) return {};
    const parsed = JSON.parse(fs.readFileSync(VISIBILITY_FILE, 'utf8'));
    return parsed && typeof parsed === 'object' ? (parsed as Partial<StoreVisibilityState>) : {};
  } catch {
    return {};
  }
}

function writeVisibilityFallbackFile(vis: StoreVisibilityState): void {
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    const tmp = `${VISIBILITY_FILE}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(vis, null, 2), 'utf8');
    fs.renameSync(tmp, VISIBILITY_FILE);
  } catch {
    // ignore read-only fs errors
  }
}

function extractVisibilityFromSettingsRow(row: Record<string, unknown> | null | undefined): StoreVisibilityState {
  const stateMap =
    row && row.delivery_state_prices && typeof row.delivery_state_prices === 'object'
      ? (row.delivery_state_prices as Record<string, unknown>)
      : {};
  const embedded =
    stateMap.__visibility && typeof stateMap.__visibility === 'object'
      ? (stateMap.__visibility as Record<string, unknown>)
      : null;
  if (embedded) {
    return {
      hiddenCategories: sanitizeVisibilityList(embedded.hiddenCategories),
      hiddenProducts: sanitizeVisibilityList(embedded.hiddenProducts),
    };
  }
  const fileVal = readVisibilityFallbackFile();
  return {
    hiddenCategories: sanitizeVisibilityList(fileVal.hiddenCategories),
    hiddenProducts: sanitizeVisibilityList(fileVal.hiddenProducts),
  };
}

function extractCleanStatePrices(raw: unknown): Record<string, number> {
  const out: Record<string, number> = {};
  if (!raw || typeof raw !== 'object') return out;
  Object.entries(raw as Record<string, unknown>).forEach(([key, val]) => {
    if (
      key === '__socialLinks' ||
      key === '__visibility' ||
      key === '__paymentAlias' ||
      key === '__paymentTokens'
    ) {
      return;
    }
    const num = Number(val);
    if (Number.isFinite(num) && num >= 0) {
      out[key] = Math.round(num);
    }
  });
  return out;
}

const DEFAULT_PAYMENT_LINK_ALIAS = 'pay/neydhalclothing.in';
const PAYMENT_LINKS_FILE = path.resolve(DATA_DIR, 'payment-links.json');
const PAYMENT_TOKEN_ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';
const RESERVED_ALIAS_ROOTS = new Set([
  'api',
  'admin',
  'assets',
  'src',
  'public',
  'supabase',
  'dist',
  'node_modules',
  '@vite',
  '@fs',
  'favicon.ico',
]);

interface LocalPaymentOrderSnapshot {
  orderId: string;
  orderNumber: string;
  amount: number;
  payeeName: string;
  upiId: string;
  paymentStatus: string;
  orderStatus: string;
  updatedAt: string;
}

interface PaymentLinksRegistryFile {
  alias: string;
  tokens: Record<string, string>;
  localOrders: Record<string, LocalPaymentOrderSnapshot>;
}

function sanitizePaymentLinkAlias(
  raw: unknown
): { ok: true; alias: string } | { ok: false; error: string } {
  const input = String(raw ?? '').trim();
  if (!input) {
    return { ok: true, alias: DEFAULT_PAYMENT_LINK_ALIAS };
  }
  let cleaned = input
    .replace(/^https?:\/\/[^/]+/i, '')
    .replace(/^https?:/i, '')
    .replace(/\\/g, '/')
    .split(/[?#]/)[0]
    .replace(/\/+/g, '/')
    .replace(/^\/+|\/+$/g, '');

  if (!cleaned) {
    return { ok: true, alias: DEFAULT_PAYMENT_LINK_ALIAS };
  }
  if (cleaned.length > 80) {
    return { ok: false, error: 'Payment URL alias must be 80 characters or fewer.' };
  }
  const segments = cleaned.split('/').filter(Boolean);
  if (segments.length === 0 || segments.length > 4) {
    return { ok: false, error: 'Payment URL alias may have 1 to 4 path segments.' };
  }
  for (const seg of segments) {
    if (seg === '.' || seg === '..' || seg.includes('..') || !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,60}$/.test(seg)) {
      return {
        ok: false,
        error: 'Alias segments may only use letters, numbers, dots, hyphens, or underscores.',
      };
    }
  }
  const firstSeg = segments[0].toLowerCase();
  const lastSeg = segments[segments.length - 1].toLowerCase();
  if (RESERVED_ALIAS_ROOTS.has(firstSeg) || firstSeg.endsWith('.html') || lastSeg.endsWith('.html')) {
    return {
      ok: false,
      error: 'Payment alias cannot collide with reserved app paths or .html pages.',
    };
  }
  return { ok: true, alias: segments.join('/') };
}

function readPaymentLinksRegistryFile(): PaymentLinksRegistryFile {
  try {
    if (!fs.existsSync(PAYMENT_LINKS_FILE)) {
      return { alias: DEFAULT_PAYMENT_LINK_ALIAS, tokens: {}, localOrders: {} };
    }
    const parsed = JSON.parse(fs.readFileSync(PAYMENT_LINKS_FILE, 'utf8')) as Partial<PaymentLinksRegistryFile>;
    const aliasCheck = sanitizePaymentLinkAlias(parsed?.alias);
    const tokens: Record<string, string> = {};
    if (parsed?.tokens && typeof parsed.tokens === 'object') {
      Object.entries(parsed.tokens).forEach(([orderId, tok]) => {
        const cleanTok = String(tok || '').trim().toUpperCase();
        if (orderId && /^[A-Z0-9]{4,24}$/.test(cleanTok)) {
          tokens[orderId] = cleanTok;
        }
      });
    }
    const localOrders: Record<string, LocalPaymentOrderSnapshot> = {};
    if (parsed?.localOrders && typeof parsed.localOrders === 'object') {
      Object.entries(parsed.localOrders).forEach(([tok, snap]) => {
        const cleanTok = String(tok || '').trim().toUpperCase();
        if (cleanTok && snap && typeof snap === 'object') {
          localOrders[cleanTok] = {
            orderId: String(snap.orderId || ''),
            orderNumber: String(snap.orderNumber || ''),
            amount: Math.max(0, Math.round(Number(snap.amount) || 0)),
            payeeName: String(snap.payeeName || 'Neydhal Clothing'),
            upiId: String(snap.upiId || 'neydhalclothing@upi'),
            paymentStatus: String(snap.paymentStatus || 'Pending'),
            orderStatus: String(snap.orderStatus || 'New'),
            updatedAt: String(snap.updatedAt || ''),
          };
        }
      });
    }
    return {
      alias: aliasCheck.ok ? aliasCheck.alias : DEFAULT_PAYMENT_LINK_ALIAS,
      tokens,
      localOrders,
    };
  } catch {
    return { alias: DEFAULT_PAYMENT_LINK_ALIAS, tokens: {}, localOrders: {} };
  }
}

function writePaymentLinksRegistryFile(registry: PaymentLinksRegistryFile): void {
  try {
    ensureDataDir();
    const tmp = `${PAYMENT_LINKS_FILE}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(registry, null, 2), 'utf8');
    fs.renameSync(tmp, PAYMENT_LINKS_FILE);
  } catch {
    // ignore read-only fs errors
  }
}

function generateShortPaymentToken(usedTokens: Set<string>): string {
  for (let attempt = 0; attempt < 24; attempt += 1) {
    const bytes = crypto.randomBytes(8);
    let token = '';
    for (let i = 0; i < 8; i += 1) {
      token += PAYMENT_TOKEN_ALPHABET[bytes[i] % PAYMENT_TOKEN_ALPHABET.length];
    }
    if (!usedTokens.has(token)) {
      usedTokens.add(token);
      return token;
    }
  }
  return crypto.randomBytes(5).toString('hex').toUpperCase();
}

function extractPaymentAliasFromSettingsRow(row: Record<string, unknown> | null | undefined): string {
  const stateMap =
    row && row.delivery_state_prices && typeof row.delivery_state_prices === 'object'
      ? (row.delivery_state_prices as Record<string, unknown>)
      : {};
  if (typeof stateMap.__paymentAlias === 'string' && stateMap.__paymentAlias.trim()) {
    const res = sanitizePaymentLinkAlias(stateMap.__paymentAlias);
    if (res.ok) return res.alias;
  }
  return readPaymentLinksRegistryFile().alias || DEFAULT_PAYMENT_LINK_ALIAS;
}

function extractPaymentTokensFromSettingsRow(row: Record<string, unknown> | null | undefined): Record<string, string> {
  const fileReg = readPaymentLinksRegistryFile();
  const out: Record<string, string> = { ...fileReg.tokens };
  const stateMap =
    row && row.delivery_state_prices && typeof row.delivery_state_prices === 'object'
      ? (row.delivery_state_prices as Record<string, unknown>)
      : {};
  const embedded =
    stateMap.__paymentTokens && typeof stateMap.__paymentTokens === 'object'
      ? (stateMap.__paymentTokens as Record<string, unknown>)
      : null;
  if (embedded) {
    Object.entries(embedded).forEach(([orderId, tok]) => {
      const cleanTok = String(tok || '').trim().toUpperCase();
      if (orderId && /^[A-Z0-9]{4,24}$/.test(cleanTok)) {
        out[orderId] = cleanTok;
      }
    });
  }
  return out;
}

function escapeHtmlServer(raw: unknown): string {
  return String(raw ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function extractSocialLinksFromSettingsRow(row: Record<string, unknown>): StoreSocialLinks {
  const waFallback = String(row.whatsapp_number || '919876543210').replace(/[^\d]/g, '') || '919876543210';
  const colVal = row.social_links && typeof row.social_links === 'object' ? (row.social_links as Record<string, unknown>) : null;
  const stateMap =
    row.delivery_state_prices && typeof row.delivery_state_prices === 'object'
      ? (row.delivery_state_prices as Record<string, unknown>)
      : {};
  const embeddedVal =
    stateMap.__socialLinks && typeof stateMap.__socialLinks === 'object'
      ? (stateMap.__socialLinks as Record<string, unknown>)
      : null;

  const hasColValues =
    colVal &&
    ['facebook', 'instagram', 'youtube', 'gmail', 'whatsapp'].some((k) => String(colVal[k] || '').trim() !== '');
  const hasEmbeddedValues =
    embeddedVal &&
    ['facebook', 'instagram', 'youtube', 'gmail', 'whatsapp'].some((k) => String(embeddedVal[k] || '').trim() !== '');

  if (hasColValues) return sanitizeSocialLinks(colVal, waFallback);
  if (hasEmbeddedValues) return sanitizeSocialLinks(embeddedVal, waFallback);
  const fileVal = readSocialLinksFallbackFile();
  return sanitizeSocialLinks(fileVal, waFallback);
}

async function fetchStoreSettingsRow(client: SupabaseClient) {
  const { data, error } = await client
    .from('store_settings')
    .select('*')
    .eq('id', 'default')
    .maybeSingle();
  if (error) throw error;
  if (data) return data;

  const fallback = {
    id: 'default',
    whatsapp_number: '919876543210',
    payee_name: 'Neydhal Clothing',
    upi_id: 'neydhalclothing@upi',
    upi_details: '',
    delivery_default_price: 0,
    delivery_state_prices: {},
    order_deletion_locked: true,
  };
  await client.from('store_settings').upsert(fallback, { onConflict: 'id' });
  return fallback;
}

async function fetchCategoriesAndImages(client: SupabaseClient) {
  const { data, error } = await client
    .from('categories')
    .select('*')
    .order('sort_order', { ascending: true })
    .order('name', { ascending: true });
  if (error) throw error;

  const categories: { saree: string[]; blouse: string[] } = { saree: [], blouse: [] };
  const categoryImages: Record<string, string> = {};

  (data || []).forEach((row) => {
    const type = row.type === 'saree' ? 'saree' : 'blouse';
    const name = String(row.name || '').trim();
    if (!name) return;
    if (!categories[type].includes(name)) {
      categories[type].push(name);
    }
    if (row.image_url) {
      categoryImages[`${type}::${name}`] = String(row.image_url);
    }
  });

  if (categories.saree.length === 0) categories.saree = [...DEFAULT_CATEGORIES.saree];
  if (categories.blouse.length === 0) categories.blouse = [...DEFAULT_CATEGORIES.blouse];

  return { categories, categoryImages };
}

export function createApiApp(): express.Express {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '5mb' }));

  // CSRF / Origin check for state-changing API requests
  app.use('/api/admin', (req, res, next) => {
    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
      if (!isSameOriginStateChange(req)) {
        res.status(403).json({ error: 'Invalid request origin or missing request header.' });
        return;
      }
    }
    next();
  });

  let storeVersion = 1;
  let adminVersion = 1;
  const BOOTSTRAP_CACHE_TTL_MS = 25000;
  const ORDER_LOOKUP_CACHE_TTL_MS = 45000;

  interface StoreBootstrapData {
    supabaseConfigured: true;
    version: number;
    products: Array<ReturnType<typeof normalizeServerProduct> & { hidden?: boolean }>;
    categories: { saree: string[]; blouse: string[] };
    categoryImages: Record<string, string>;
    hiddenCategories: string[];
    notices: string[];
    settings: {
      whatsappNumber: string;
      payeeName: string;
      upiId: string;
      upiDetails: string;
      paymentLinkAlias: string;
      socialLinks: StoreSocialLinks;
      hiddenCategories: string[];
      deliveryCharges: {
        defaultPrice: number;
        statePrices: Record<string, unknown>;
      };
    };
  }

  interface AdminBootstrapData extends Omit<StoreBootstrapData, 'settings'> {
    orders: Array<ReturnType<typeof mapOrderRowToClient>>;
    couriers: Array<ReturnType<typeof mapCourierRowToClient>>;
    notifications: Array<{
      id: string;
      orderId: string | null;
      category: string;
      severity: string;
      badge: string;
      title: string;
      message: string;
      read: boolean;
      createdAt: string;
    }>;
    settings: StoreBootstrapData['settings'] & {
      orderDeletionLocked: boolean;
    };
  }

  interface StoreBootstrapCacheEntry {
    version: number;
    expiresAt: number;
    cachedAt: number;
    payloadJson: string;
    etag: string;
    data: StoreBootstrapData;
  }
  interface AdminBootstrapCacheEntry {
    version: number;
    expiresAt: number;
    cachedAt: number;
    payloadJson: string;
    etag: string;
    data: AdminBootstrapData;
  }
  interface StoreDbFp {
    pCount: number;
    pMs: number;
    sMs: number;
    nCount: number;
  }
  interface AdminDbFp {
    oCount: number;
    oMs: number;
    pCount: number;
    pMs: number;
    sMs: number;
  }

  let storeBootstrapCache: StoreBootstrapCacheEntry | null = null;
  let adminBootstrapCache: AdminBootstrapCacheEntry | null = null;
  let rawSettingsCache: { row: Record<string, unknown>; cachedAt: number } | null = null;

  let storeFetchInFlight: Promise<StoreBootstrapCacheEntry> | null = null;
  let adminFetchInFlight: Promise<AdminBootstrapCacheEntry> | null = null;

  let lastStoreDbFp: StoreDbFp | null = null;
  let lastAdminDbFp: AdminDbFp | null = null;
  let storeFpNeedsReseed = false;
  let adminFpNeedsReseed = false;
  let lastStoreProbeAt = 0;
  let lastAdminProbeAt = 0;
  let storeProbeInFlight: Promise<void> | null = null;
  let adminProbeInFlight: Promise<void> | null = null;

  const storeSseClients = new Set<express.Response>();
  const adminSseClients = new Set<express.Response>();

  function toTsMs(val: unknown): number {
    if (!val) return 0;
    const ms = new Date(String(val)).getTime();
    return Number.isFinite(ms) ? ms : 0;
  }

  function maxUpdatedMsFromRows(rows: Array<Record<string, unknown>> | null | undefined): number {
    if (!Array.isArray(rows) || rows.length === 0) return 0;
    let maxMs = 0;
    for (const r of rows) {
      const ms = toTsMs(r?.updated_at) || toTsMs(r?.created_at);
      if (ms > maxMs) maxMs = ms;
    }
    return maxMs;
  }

  function storeFpEqual(a: StoreDbFp, b: StoreDbFp): boolean {
    return a.pCount === b.pCount && a.pMs === b.pMs && a.sMs === b.sMs && a.nCount === b.nCount;
  }

  function adminFpEqual(a: AdminDbFp, b: AdminDbFp): boolean {
    return (
      a.oCount === b.oCount &&
      a.oMs === b.oMs &&
      a.pCount === b.pCount &&
      a.pMs === b.pMs &&
      a.sMs === b.sMs
    );
  }

  function rebuildStoreCacheFromData(data: StoreBootstrapData): void {
    const nextData: StoreBootstrapData = { ...data, version: storeVersion };
    const payloadJson = JSON.stringify(nextData);
    const now = Date.now();
    storeBootstrapCache = {
      version: storeVersion,
      expiresAt: now + BOOTSTRAP_CACHE_TTL_MS,
      cachedAt: now,
      payloadJson,
      etag: `W/"store-${storeVersion}"`,
      data: nextData,
    };
  }

  function rebuildAdminCacheFromData(data: AdminBootstrapData): void {
    const nextData: AdminBootstrapData = { ...data, version: adminVersion };
    const payloadJson = JSON.stringify(nextData);
    const now = Date.now();
    adminBootstrapCache = {
      version: adminVersion,
      expiresAt: now + BOOTSTRAP_CACHE_TTL_MS,
      cachedAt: now,
      payloadJson,
      etag: `W/"admin-${adminVersion}"`,
      data: nextData,
    };
  }

  function broadcastSse(clients: Set<express.Response>, payload: Record<string, unknown>): void {
    if (clients.size === 0) return;
    const frame = `data: ${JSON.stringify(payload)}\n\n`;
    for (const clientRes of Array.from(clients)) {
      try {
        if (clientRes.writableEnded || clientRes.destroyed) {
          clients.delete(clientRes);
          continue;
        }
        clientRes.write(frame);
      } catch {
        clients.delete(clientRes);
      }
    }
  }

  function notifyStoreDataChanged(
    eventType = 'catalog-updated',
    extraPayload?: Record<string, unknown>,
    options?: { keepCaches?: boolean; reseedFp?: boolean }
  ): void {
    storeVersion += 1;
    adminVersion += 1;
    if (!options?.keepCaches) {
      storeBootstrapCache = null;
      adminBootstrapCache = null;
      rawSettingsCache = null;
    }
    if (options?.reseedFp !== false) {
      storeFpNeedsReseed = true;
      adminFpNeedsReseed = true;
    }
    const ssePayload = { type: eventType, storeVersion, adminVersion, ...(extraPayload || {}) };
    broadcastSse(storeSseClients, ssePayload);
    broadcastSse(adminSseClients, ssePayload);
  }

  function notifyAdminDataChanged(
    eventType = 'orders-updated',
    extraPayload?: Record<string, unknown>,
    options?: { keepCaches?: boolean; reseedFp?: boolean }
  ): void {
    adminVersion += 1;
    if (!options?.keepCaches) {
      adminBootstrapCache = null;
    }
    if (options?.reseedFp !== false) {
      adminFpNeedsReseed = true;
    }
    broadcastSse(adminSseClients, { type: eventType, storeVersion, adminVersion, ...(extraPayload || {}) });
  }

  function applyProductWriteThrough(
    action: 'upsert' | 'delete',
    productOrId: ReturnType<typeof normalizeServerProduct> | string,
    updatedAtMs?: number
  ): void {
    storeVersion += 1;
    adminVersion += 1;

    const patchList = (list: Array<ReturnType<typeof normalizeServerProduct>>) => {
      if (action === 'delete') {
        const targetId = String(productOrId);
        return list.filter((p) => p.id !== targetId);
      }
      const prod = productOrId as ReturnType<typeof normalizeServerProduct>;
      const idx = list.findIndex((p) => p.id === prod.id);
      if (idx >= 0) {
        const next = list.slice();
        next[idx] = prod;
        return next;
      }
      return [prod, ...list];
    };

    if (storeBootstrapCache) {
      const nextProducts = patchList(storeBootstrapCache.data.products);
      rebuildStoreCacheFromData({
        ...storeBootstrapCache.data,
        products: nextProducts,
      });
    }
    if (adminBootstrapCache) {
      const nextProducts = patchList(adminBootstrapCache.data.products);
      rebuildAdminCacheFromData({
        ...adminBootstrapCache.data,
        products: nextProducts,
      });
    }

    if (action === 'upsert' && updatedAtMs && lastStoreDbFp) {
      const existsInStore = storeBootstrapCache
        ? storeBootstrapCache.data.products.length
        : lastStoreDbFp.pCount;
      lastStoreDbFp = {
        ...lastStoreDbFp,
        pCount: existsInStore,
        pMs: Math.max(lastStoreDbFp.pMs, updatedAtMs),
      };
    } else {
      storeFpNeedsReseed = true;
    }

    if (action === 'upsert' && updatedAtMs && lastAdminDbFp) {
      const existsInAdmin = adminBootstrapCache
        ? adminBootstrapCache.data.products.length
        : lastAdminDbFp.pCount;
      lastAdminDbFp = {
        ...lastAdminDbFp,
        pCount: existsInAdmin,
        pMs: Math.max(lastAdminDbFp.pMs, updatedAtMs),
      };
    } else {
      adminFpNeedsReseed = true;
    }

    const ssePayload: Record<string, unknown> =
      action === 'upsert'
        ? {
            type: 'product-updated',
            storeVersion,
            adminVersion,
            product: productOrId,
          }
        : {
            type: 'product-deleted',
            storeVersion,
            adminVersion,
            productId: String(productOrId),
          };
    broadcastSse(storeSseClients, ssePayload);
    broadcastSse(adminSseClients, ssePayload);
  }

  async function fetchAndBuildStoreBootstrap(forceFresh = false): Promise<StoreBootstrapCacheEntry> {
    if (!supabaseAdmin) {
      throw new Error('Supabase not configured');
    }
    const now = Date.now();
    if (
      !forceFresh &&
      storeBootstrapCache &&
      storeBootstrapCache.version === storeVersion &&
      storeBootstrapCache.expiresAt > now
    ) {
      return storeBootstrapCache;
    }
    if (!forceFresh && storeFetchInFlight) {
      return storeFetchInFlight;
    }

    const run = (async () => {
      const [productsRes, catData, noticesRes, settingsRow] = await Promise.all([
        supabaseAdmin.from('products').select('*').order('created_at', { ascending: false }),
        fetchCategoriesAndImages(supabaseAdmin),
        supabaseAdmin
          .from('notices')
          .select('id, message, sort_order, is_active')
          .eq('is_active', true)
          .order('sort_order', { ascending: true }),
        fetchStoreSettingsRow(supabaseAdmin),
      ]);

      if (productsRes.error) throw productsRes.error;
      if (noticesRes.error) throw noticesRes.error;

      rawSettingsCache = { row: settingsRow as Record<string, unknown>, cachedAt: Date.now() };
      const visibility = extractVisibilityFromSettingsRow(settingsRow as Record<string, unknown>);
      const hiddenProdSet = new Set(visibility.hiddenProducts);
      const prodRows = (productsRes.data || []) as Array<Record<string, unknown>>;
      const products = prodRows.map((row) => {
        const norm = normalizeServerProduct(row);
        return {
          ...norm,
          hidden: hiddenProdSet.has(norm.id),
        };
      });
      const notices = (noticesRes.data || [])
        .map((n) => String(n.message || '').trim())
        .filter(Boolean);

      lastStoreDbFp = {
        pCount: prodRows.length,
        pMs: maxUpdatedMsFromRows(prodRows),
        sMs: toTsMs((settingsRow as Record<string, unknown>)?.updated_at),
        nCount: (noticesRes.data || []).length,
      };
      storeFpNeedsReseed = false;

      const paymentLinkAlias = extractPaymentAliasFromSettingsRow(settingsRow as Record<string, unknown>);
      const dataObj: StoreBootstrapData = {
        supabaseConfigured: true,
        version: storeVersion,
        products,
        categories: catData.categories,
        categoryImages: catData.categoryImages,
        hiddenCategories: visibility.hiddenCategories,
        notices,
        settings: {
          whatsappNumber: String(settingsRow.whatsapp_number || '919876543210'),
          payeeName: String(settingsRow.payee_name || 'Neydhal Clothing'),
          upiId: String(settingsRow.upi_id || 'neydhalclothing@upi'),
          upiDetails: String(settingsRow.upi_details || ''),
          paymentLinkAlias,
          socialLinks: extractSocialLinksFromSettingsRow(settingsRow as Record<string, unknown>),
          hiddenCategories: visibility.hiddenCategories,
          deliveryCharges: {
            defaultPrice: Math.max(0, Number(settingsRow.delivery_default_price) || 0),
            statePrices: extractCleanStatePrices(settingsRow.delivery_state_prices),
          },
        },
      };

      rebuildStoreCacheFromData(dataObj);
      return storeBootstrapCache!;
    })().finally(() => {
      storeFetchInFlight = null;
    });

    storeFetchInFlight = run;
    return run;
  }

  async function fetchAndBuildAdminBootstrap(forceFresh = false): Promise<AdminBootstrapCacheEntry> {
    if (!supabaseAdmin) {
      throw new Error('Supabase not configured');
    }
    const now = Date.now();
    if (
      !forceFresh &&
      adminBootstrapCache &&
      adminBootstrapCache.version === adminVersion &&
      adminBootstrapCache.expiresAt > now
    ) {
      return adminBootstrapCache;
    }
    if (!forceFresh && adminFetchInFlight) {
      return adminFetchInFlight;
    }

    const run = (async () => {
      const [productsRes, catData, noticesRes, ordersRes, couriersRes, notifsRes, settingsRow] =
        await Promise.all([
          supabaseAdmin.from('products').select('*').order('created_at', { ascending: false }),
          fetchCategoriesAndImages(supabaseAdmin),
          supabaseAdmin.from('notices').select('*').order('sort_order', { ascending: true }),
          supabaseAdmin.from('orders').select('*').order('created_at', { ascending: false }),
          supabaseAdmin.from('couriers').select('*').order('name', { ascending: true }),
          supabaseAdmin
            .from('admin_notifications')
            .select('*')
            .order('created_at', { ascending: false })
            .limit(80),
          fetchStoreSettingsRow(supabaseAdmin),
        ]);

      if (productsRes.error) throw productsRes.error;
      if (noticesRes.error) throw noticesRes.error;
      if (ordersRes.error) throw ordersRes.error;
      if (couriersRes.error) throw couriersRes.error;
      if (notifsRes.error) throw notifsRes.error;

      rawSettingsCache = { row: settingsRow as Record<string, unknown>, cachedAt: Date.now() };
      const visibility = extractVisibilityFromSettingsRow(settingsRow as Record<string, unknown>);
      const hiddenProdSet = new Set(visibility.hiddenProducts);
      const prodRows = (productsRes.data || []) as Array<Record<string, unknown>>;
      const orderRows = (ordersRes.data || []) as Array<Record<string, unknown>>;

      lastAdminDbFp = {
        oCount: orderRows.length,
        oMs: maxUpdatedMsFromRows(orderRows),
        pCount: prodRows.length,
        pMs: maxUpdatedMsFromRows(prodRows),
        sMs: toTsMs((settingsRow as Record<string, unknown>)?.updated_at),
      };
      adminFpNeedsReseed = false;

      const paymentLinkAlias = extractPaymentAliasFromSettingsRow(settingsRow as Record<string, unknown>);
      const tokenMap = extractPaymentTokensFromSettingsRow(settingsRow as Record<string, unknown>);
      const usedTokenSet = new Set(Object.values(tokenMap).map((t) => t.toUpperCase()));
      let tokensBackfilled = false;
      const mappedOrders = orderRows.map((o) => {
        const ord = mapOrderRowToClient(o);
        let tok = tokenMap[ord.id];
        if (!tok) {
          tok = generateShortPaymentToken(usedTokenSet);
          tokenMap[ord.id] = tok;
          tokensBackfilled = true;
        }
        return {
          ...ord,
          paymentToken: tok,
        };
      });

      if (tokensBackfilled) {
        try {
          const fileReg = readPaymentLinksRegistryFile();
          writePaymentLinksRegistryFile({
            ...fileReg,
            alias: paymentLinkAlias,
            tokens: { ...fileReg.tokens, ...tokenMap },
          });
          const existingMap =
            settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
              ? (settingsRow.delivery_state_prices as Record<string, unknown>)
              : {};
          await supabaseAdmin
            .from('store_settings')
            .update({
              delivery_state_prices: {
                ...existingMap,
                __paymentAlias: paymentLinkAlias,
                __paymentTokens: tokenMap,
              },
            })
            .eq('id', 'default');
        } catch {
          // ignore non-fatal token backfill persistence error
        }
      }

      const dataObj: AdminBootstrapData = {
        supabaseConfigured: true,
        version: adminVersion,
        products: prodRows.map((row) => {
          const norm = normalizeServerProduct(row);
          return {
            ...norm,
            hidden: hiddenProdSet.has(norm.id),
          };
        }),
        categories: catData.categories,
        categoryImages: catData.categoryImages,
        hiddenCategories: visibility.hiddenCategories,
        notices: (noticesRes.data || [])
          .filter((n) => n.is_active !== false)
          .map((n) => String(n.message || '').trim())
          .filter(Boolean),
        orders: mappedOrders,
        couriers: (couriersRes.data || []).map((c) =>
          mapCourierRowToClient(c as Record<string, unknown>)
        ),
        notifications: (notifsRes.data || []).map((n) => ({
          id: String(n.id),
          orderId: n.order_id ? String(n.order_id) : null,
          category: String(n.category || 'order'),
          severity: String(n.severity || 'primary'),
          badge: String(n.badge || 'Notification'),
          title: String(n.title || ''),
          message: String(n.message || ''),
          read: Boolean(n.is_read),
          createdAt: String(n.created_at || ''),
        })),
        settings: {
          whatsappNumber: String(settingsRow.whatsapp_number || '919876543210'),
          payeeName: String(settingsRow.payee_name || 'Neydhal Clothing'),
          upiId: String(settingsRow.upi_id || 'neydhalclothing@upi'),
          upiDetails: String(settingsRow.upi_details || ''),
          paymentLinkAlias,
          socialLinks: extractSocialLinksFromSettingsRow(settingsRow as Record<string, unknown>),
          hiddenCategories: visibility.hiddenCategories,
          orderDeletionLocked: settingsRow.order_deletion_locked !== false,
          deliveryCharges: {
            defaultPrice: Math.max(0, Number(settingsRow.delivery_default_price) || 0),
            statePrices: extractCleanStatePrices(settingsRow.delivery_state_prices),
          },
        },
      };

      rebuildAdminCacheFromData(dataObj);
      return adminBootstrapCache!;
    })().finally(() => {
      adminFetchInFlight = null;
    });

    adminFetchInFlight = run;
    return run;
  }

  async function probeStoreDbForChanges(): Promise<void> {
    if (!supabaseAdmin) return;
    const now = Date.now();
    if (now - lastStoreProbeAt < 3500) return;
    if (storeProbeInFlight) return storeProbeInFlight;

    storeProbeInFlight = (async () => {
      lastStoreProbeAt = Date.now();
      try {
        const [pRes, sRes, nRes] = await Promise.all([
          supabaseAdmin
            .from('products')
            .select('updated_at', { count: 'exact' })
            .order('updated_at', { ascending: false })
            .limit(1),
          supabaseAdmin
            .from('store_settings')
            .select('updated_at')
            .eq('id', 'default')
            .maybeSingle(),
          supabaseAdmin
            .from('notices')
            .select('id', { count: 'exact', head: true })
            .eq('is_active', true),
        ]);
        if (pRes.error || sRes.error || nRes.error) return;
        const nextFp = {
          pCount: pRes.count ?? 0,
          pMs: toTsMs((pRes.data?.[0] as Record<string, unknown> | undefined)?.updated_at),
          sMs: toTsMs((sRes.data as Record<string, unknown> | null)?.updated_at),
          nCount: nRes.count ?? 0,
        };
        if (storeFpNeedsReseed || !lastStoreDbFp) {
          lastStoreDbFp = nextFp;
          storeFpNeedsReseed = false;
          return;
        }
        if (!storeFpEqual(lastStoreDbFp, nextFp)) {
          lastStoreDbFp = nextFp;
          notifyStoreDataChanged('catalog-updated', undefined, { keepCaches: false, reseedFp: false });
        }
      } catch {
        // ignore transient probe errors
      }
    })().finally(() => {
      storeProbeInFlight = null;
    });

    return storeProbeInFlight;
  }

  async function probeAdminDbForChanges(): Promise<void> {
    if (!supabaseAdmin) return;
    const now = Date.now();
    if (now - lastAdminProbeAt < 2800) return;
    if (adminProbeInFlight) return adminProbeInFlight;

    adminProbeInFlight = (async () => {
      lastAdminProbeAt = Date.now();
      try {
        const [oRes, pRes, sRes] = await Promise.all([
          supabaseAdmin
            .from('orders')
            .select('updated_at', { count: 'exact' })
            .order('updated_at', { ascending: false })
            .limit(1),
          supabaseAdmin
            .from('products')
            .select('updated_at', { count: 'exact' })
            .order('updated_at', { ascending: false })
            .limit(1),
          supabaseAdmin
            .from('store_settings')
            .select('updated_at')
            .eq('id', 'default')
            .maybeSingle(),
        ]);
        if (oRes.error || pRes.error || sRes.error) return;
        const nextFp = {
          oCount: oRes.count ?? 0,
          oMs: toTsMs((oRes.data?.[0] as Record<string, unknown> | undefined)?.updated_at),
          pCount: pRes.count ?? 0,
          pMs: toTsMs((pRes.data?.[0] as Record<string, unknown> | undefined)?.updated_at),
          sMs: toTsMs((sRes.data as Record<string, unknown> | null)?.updated_at),
        };
        if (adminFpNeedsReseed || !lastAdminDbFp) {
          lastAdminDbFp = nextFp;
          adminFpNeedsReseed = false;
          return;
        }
        if (!adminFpEqual(lastAdminDbFp, nextFp)) {
          const catalogChanged =
            lastAdminDbFp.pCount !== nextFp.pCount ||
            lastAdminDbFp.pMs !== nextFp.pMs ||
            lastAdminDbFp.sMs !== nextFp.sMs;
          lastAdminDbFp = nextFp;
          if (catalogChanged) {
            notifyStoreDataChanged('catalog-updated', undefined, { keepCaches: false, reseedFp: false });
          } else {
            notifyAdminDataChanged('orders-updated', undefined, { keepCaches: false, reseedFp: false });
          }
        }
      } catch {
        // ignore transient probe errors
      }
    })().finally(() => {
      adminProbeInFlight = null;
    });

    return adminProbeInFlight;
  }

  // Non-blocking warm-up so first storefront & checkout hits avoid cold Supabase queries
  if (supabaseAdmin) {
    setTimeout(() => {
      fetchAndBuildStoreBootstrap().catch(() => {});
      readAuthStore().catch(() => {});
    }, 50);
  }

  function sendCachedJsonWithEtag(
    req: express.Request,
    res: express.Response,
    etag: string,
    payloadJson: string
  ): void {
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('ETag', etag);
    const ifNoneMatch = req.get('if-none-match');
    if (ifNoneMatch && ifNoneMatch === etag) {
      res.status(304).end();
      return;
    }
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.send(payloadJson);
  }

  // =========================================================================
  // PUBLIC STOREFRONT API ROUTES
  // =========================================================================
  app.get('/api/store/version', async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    if (req.query.probe === '1' && supabaseAdmin) {
      await probeStoreDbForChanges();
    }
    res.json({
      version: storeVersion,
      supabaseConfigured: isSupabaseEnabled(),
    });
  });

  app.get('/api/store/events', (req, res) => {
    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();
    res.write(`data: ${JSON.stringify({ type: 'connected', storeVersion })}\n\n`);
    storeSseClients.add(res);
    const heartbeat = setInterval(() => {
      try {
        if (!res.writableEnded && !res.destroyed) res.write(': ping\n\n');
      } catch {
        clearInterval(heartbeat);
        storeSseClients.delete(res);
      }
    }, 25000);
    req.on('close', () => {
      clearInterval(heartbeat);
      storeSseClients.delete(res);
    });
  });

  app.get('/api/store/bootstrap', async (req, res) => {
    if (!supabaseAdmin) {
      res.json({
        supabaseConfigured: false,
        version: storeVersion,
        ...(supabaseInitIssue ? { supabaseWarning: supabaseInitIssue } : {}),
      });
      return;
    }

    try {
      const forceFresh = req.query.fresh === '1';
      const entry = await fetchAndBuildStoreBootstrap(forceFresh);
      sendCachedJsonWithEtag(req, res, entry.etag, entry.payloadJson);
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.warn(`[Storefront Bootstrap] Falling back to local catalog: ${diag.friendlyMessage}`);
      res.json({
        supabaseConfigured: false,
        supabaseSchemaMissing: diag.schemaMissing,
        supabaseWarning: diag.friendlyMessage,
      });
    }
  });

  app.post('/api/store/orders', async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.', fallbackLocal: true });
      return;
    }

    try {
      const body = req.body || {};
      const customerName = String(body.customerName || '').trim();
      const customerPhone = String(body.customerPhone || '').trim();
      const digits = customerPhone.replace(/\D/g, '');
      const doorNumber = String(body.doorNumber || '').trim();
      const streetName = String(body.streetName || '').trim();
      const townVillage = String(body.townVillage || '').trim();
      const cityName = String(body.cityName || '').trim();
      const deliveryState = String(body.deliveryState || '').trim();
      const pincode = String(body.pincode || '').replace(/\D/g, '').slice(0, 6);
      const deliveryNotes = String(body.deliveryNotes || '').trim();
      const rawItems = Array.isArray(body.items) ? body.items : [];

      if (
        !customerName ||
        digits.length < 10 ||
        !doorNumber ||
        !streetName ||
        !townVillage ||
        !cityName ||
        !deliveryState ||
        pincode.length !== 6 ||
        rawItems.length === 0
      ) {
        res.status(400).json({ error: 'Please provide complete customer, delivery address, and item details.' });
        return;
      }

      const now = Date.now();
      const warmProducts =
        storeBootstrapCache && now - storeBootstrapCache.cachedAt < ORDER_LOOKUP_CACHE_TTL_MS
          ? storeBootstrapCache.data.products
          : adminBootstrapCache && now - adminBootstrapCache.cachedAt < ORDER_LOOKUP_CACHE_TTL_MS
            ? adminBootstrapCache.data.products
            : null;
      const warmSettings =
        rawSettingsCache && now - rawSettingsCache.cachedAt < ORDER_LOOKUP_CACHE_TTL_MS
          ? rawSettingsCache.row
          : null;

      const [productsRes, fetchedSettings, existingOrdersRes] = await Promise.all([
        warmProducts ? Promise.resolve(null) : supabaseAdmin.from('products').select('*'),
        warmSettings ? Promise.resolve(warmSettings) : fetchStoreSettingsRow(supabaseAdmin),
        supabaseAdmin
          .from('orders')
          .select('order_number')
          .order('created_at', { ascending: false })
          .limit(20),
      ]);
      if (productsRes && productsRes.error) throw productsRes.error;
      if (existingOrdersRes.error) throw existingOrdersRes.error;

      const settingsRow = fetchedSettings as Record<string, unknown>;
      if (!warmSettings) {
        rawSettingsCache = { row: settingsRow, cachedAt: Date.now() };
      }

      const productList = warmProducts
        ? warmProducts
        : (productsRes?.data || []).map((row) => normalizeServerProduct(row as Record<string, unknown>));

      const productMap = new Map<string, ReturnType<typeof normalizeServerProduct>>();
      productList.forEach((p) => {
        productMap.set(p.id, p);
      });

      const validatedItems: Array<Record<string, unknown>> = [];
      let itemsSubtotal = 0;
      let totalUnits = 0;
      let totalSavings = 0;

      for (const rawIt of rawItems) {
        const prodId = String(rawIt?.id || rawIt?.productId || '').trim();
        const prod = productMap.get(prodId);
        const qty = Math.max(1, Math.min(99, Math.floor(Number(rawIt?.quantity) || 1)));
        const reqSize = String(rawIt?.size || (prod?.category === 'saree' ? 'Standard' : 'M')).trim();

        if (!prod) {
          res.status(400).json({ error: `Product "${String(rawIt?.title || prodId)}" is no longer available.` });
          return;
        }
        const sizeKey = prod.category === 'saree' ? 'Standard' : reqSize;
        const { unitPrice, originalUnitPrice } = computeProductUnitPrice(prod, sizeKey);
        const lineTotal = unitPrice * qty;
        const lineSavings = Math.max(0, (originalUnitPrice - unitPrice) * qty);

        itemsSubtotal += lineTotal;
        totalUnits += qty;
        totalSavings += lineSavings;

        validatedItems.push({
          id: prod.id,
          sku: prod.sku,
          title: prod.title,
          category: prod.category,
          subcategory: prod.subcategory,
          size: sizeKey,
          quantity: qty,
          unitPrice,
          originalUnitPrice,
          lineTotal,
          image_url: prod.image_url,
        });
      }

      const statePrices =
        settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
          ? (settingsRow.delivery_state_prices as Record<string, unknown>)
          : {};
      const stateRate = Number(statePrices[deliveryState]);
      const defaultRate = Math.max(0, Number(settingsRow.delivery_default_price) || 0);
      const deliveryCharge = Number.isFinite(stateRate) && stateRate >= 0 ? Math.round(stateRate) : defaultRate;
      const totalPayable = itemsSubtotal + deliveryCharge;

      let maxNum = 1000;
      const trackOrderNumber = (numStr: unknown) => {
        const match = String(numStr || '').match(/(\d+)$/);
        if (match) {
          const parsed = parseInt(match[1], 10);
          if (Number.isFinite(parsed) && parsed > maxNum) maxNum = parsed;
        }
      };
      (existingOrdersRes.data || []).forEach((row) => trackOrderNumber(row.order_number));
      if (adminBootstrapCache) {
        adminBootstrapCache.data.orders.forEach((o) => trackOrderNumber(o.orderNumber));
      }

      const customerPhoneWa = digits.length === 10 ? `91${digits}` : digits;
      const formattedAddress = `Door/Flat: ${doorNumber}, ${streetName}, ${townVillage}, ${cityName}, ${deliveryState} - ${pincode}`;
      const fullAddress = deliveryNotes ? `${formattedAddress} | Notes: ${deliveryNotes}` : formattedAddress;
      const nowIso = new Date().toISOString();
      const orderId = `ord-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
      const notifId = `notif-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`;

      let attemptNum = maxNum + 1;
      let insertedOrder: Record<string, unknown> | null = null;
      let orderNumber = `NC-ORD-${attemptNum}`;
      let notifRowClient: AdminBootstrapData['notifications'][number] | null = null;

      for (let attempt = 0; attempt < 3; attempt += 1) {
        orderNumber = `NC-ORD-${attemptNum}`;
        const activityLog = [
          {
            id: `log-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
            timestamp: nowIso,
            action: 'Order Placed',
            details: `Placed by ${customerName} (${totalUnits} pcs · Items ₹${itemsSubtotal.toLocaleString('en-IN')} + Delivery ${deliveryCharge > 0 ? `₹${deliveryCharge.toLocaleString('en-IN')}` : 'Free'} · Total ₹${totalPayable.toLocaleString('en-IN')}, ${formattedAddress})`,
          },
        ];

        const rowToInsert = {
          id: orderId,
          order_number: orderNumber,
          customer_name: customerName,
          customer_phone: customerPhone,
          customer_phone_wa: customerPhoneWa,
          door_number: doorNumber,
          street_name: streetName,
          town_village: townVillage,
          city_name: cityName,
          delivery_state: deliveryState,
          pincode,
          delivery_notes: deliveryNotes,
          delivery_address: fullAddress,
          items: validatedItems,
          total_units: totalUnits,
          items_subtotal: itemsSubtotal,
          delivery_charge: deliveryCharge,
          subtotal: totalPayable,
          total_savings: totalSavings,
          order_status: 'New',
          payment_status: 'Pending',
          activity_log: activityLog,
          created_at: nowIso,
        };

        const notifRow = {
          id: notifId,
          order_id: orderId,
          category: 'order',
          severity: 'primary',
          badge: 'New Order',
          title: `New Order ${orderNumber} · ${customerName}`,
          message: `${totalUnits} item${totalUnits === 1 ? '' : 's'} · ₹${totalPayable.toLocaleString('en-IN')} (${deliveryState})`,
          is_read: false,
          created_at: nowIso,
        };

        const [orderInsertRes, notifInsertRes] = await Promise.all([
          supabaseAdmin.from('orders').insert([rowToInsert]).select().single(),
          supabaseAdmin.from('admin_notifications').upsert([notifRow], { onConflict: 'id' }),
        ]);

        if (!orderInsertRes.error && orderInsertRes.data) {
          insertedOrder = orderInsertRes.data as Record<string, unknown>;
          if (!notifInsertRes.error) {
            notifRowClient = {
              id: notifRow.id,
              orderId,
              category: notifRow.category,
              severity: notifRow.severity,
              badge: notifRow.badge,
              title: notifRow.title,
              message: notifRow.message,
              read: false,
              createdAt: nowIso,
            };
          }
          break;
        }

        const errCode = (orderInsertRes.error as { code?: string } | null)?.code;
        if (errCode === '23505' && attempt < 2) {
          attemptNum += 1;
          continue;
        }
        throw orderInsertRes.error;
      }

      if (!insertedOrder) {
        throw new Error('Could not assign a unique order number.');
      }

      const rawClientOrder = mapOrderRowToClient(insertedOrder);
      let assignedToken = '';
      try {
        const sRow = (await fetchStoreSettingsRow(supabaseAdmin)) as Record<string, unknown>;
        const tokenMap = extractPaymentTokensFromSettingsRow(sRow);
        const usedSet = new Set(Object.values(tokenMap).map((t) => t.toUpperCase()));
        assignedToken = generateShortPaymentToken(usedSet);
        tokenMap[rawClientOrder.id] = assignedToken;
        const activeAlias = extractPaymentAliasFromSettingsRow(sRow);
        const fileReg = readPaymentLinksRegistryFile();
        writePaymentLinksRegistryFile({
          ...fileReg,
          alias: activeAlias,
          tokens: { ...fileReg.tokens, [rawClientOrder.id]: assignedToken },
        });
        const existingMap =
          sRow.delivery_state_prices && typeof sRow.delivery_state_prices === 'object'
            ? (sRow.delivery_state_prices as Record<string, unknown>)
            : {};
        await supabaseAdmin
          .from('store_settings')
          .update({
            delivery_state_prices: {
              ...existingMap,
              __paymentAlias: activeAlias,
              __paymentTokens: tokenMap,
            },
          })
          .eq('id', 'default');
      } catch {
        const fileReg = readPaymentLinksRegistryFile();
        const usedSet = new Set(Object.values(fileReg.tokens).map((t) => t.toUpperCase()));
        assignedToken = generateShortPaymentToken(usedSet);
        writePaymentLinksRegistryFile({
          ...fileReg,
          tokens: { ...fileReg.tokens, [rawClientOrder.id]: assignedToken },
        });
      }
      const clientOrder = { ...rawClientOrder, paymentToken: assignedToken };
      adminVersion += 1;

      if (adminBootstrapCache) {
        const nextOrders = [
          clientOrder,
          ...adminBootstrapCache.data.orders.filter((o) => o.id !== clientOrder.id),
        ];
        const nextNotifs = notifRowClient
          ? [
              notifRowClient,
              ...adminBootstrapCache.data.notifications.filter((n) => n.id !== notifRowClient!.id),
            ].slice(0, 80)
          : adminBootstrapCache.data.notifications;
        rebuildAdminCacheFromData({
          ...adminBootstrapCache.data,
          orders: nextOrders,
          notifications: nextNotifs,
        });
      }

      const updatedMs = toTsMs(insertedOrder.updated_at) || toTsMs(insertedOrder.created_at);
      if (lastAdminDbFp && updatedMs) {
        lastAdminDbFp = {
          ...lastAdminDbFp,
          oCount: adminBootstrapCache ? adminBootstrapCache.data.orders.length : lastAdminDbFp.oCount + 1,
          oMs: Math.max(lastAdminDbFp.oMs, updatedMs),
        };
      } else {
        adminFpNeedsReseed = true;
      }

      broadcastSse(adminSseClients, {
        type: 'orders-updated',
        storeVersion,
        adminVersion,
        order: clientOrder,
        ...(notifRowClient ? { notification: notifRowClient } : {}),
      });

      res.status(201).json({
        ok: true,
        order: clientOrder,
        adminVersion,
      });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Order creation failed: ${diag.rawMessage}`);
      res.status(500).json({ error: diag.friendlyMessage || 'Could not place order. Please try again.' });
    }
  });

  // =========================================================================
  // ADMIN AUTH ROUTES
  // =========================================================================
  app.get('/api/admin/auth/status', async (req, res) => {
    try {
      const store = await readAuthStore();
      const envPasscode = getConfiguredEnvPasscode();
      const admin = await getAuthenticatedAdmin(req);
      res.json({
        needsSetup: store.admins.length === 0,
        authenticated: Boolean(admin),
        username: admin ? admin.username : null,
        hasResetPasscode: Boolean(envPasscode || store.resetPasscode),
        envPasscodeActive: Boolean(envPasscode),
        supabaseConfigured: isSupabaseEnabled() && store.source === 'supabase',
        supabaseSchemaMissing: Boolean(store.supabaseSchemaMissing),
        ...(store.supabaseWarning ? { supabaseWarning: store.supabaseWarning } : {}),
      });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Auth status check failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not verify admin session status.' });
    }
  });

  app.post('/api/admin/auth/setup', async (req, res) => {
    try {
      const store = await readAuthStore();
      if (store.admins.length > 0) {
        res.status(409).json({ error: 'Admin access is already configured. Please sign in.' });
        return;
      }

      const username = normalizeUsername(req.body?.username);
      const password = typeof req.body?.password === 'string' ? req.body.password : '';
      const resetPasscode =
        typeof req.body?.resetPasscode === 'string' ? req.body.resetPasscode.trim() : '';

      if (username.length < 3 || username.length > 40 || !/^[a-zA-Z0-9._-]+$/.test(username)) {
        res.status(400).json({
          error: 'Username must be 3–40 characters using letters, numbers, dots, underscores, or hyphens.',
        });
        return;
      }
      if (password.length < 6 || password.length > 128) {
        res.status(400).json({ error: 'Password must be at least 6 characters.' });
        return;
      }
      if (resetPasscode.length < 4 || resetPasscode.length > 64) {
        res.status(400).json({ error: 'Password reset passcode must be 4–64 characters.' });
        return;
      }

      const now = new Date().toISOString();
      const pwHashed = hashSecret(password);
      const passcodeHashed = hashSecret(resetPasscode);
      const newId = `adm-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;

      if (supabaseAdmin && store.source === 'supabase') {
        const { error: userErr } = await supabaseAdmin.from('admin_users').insert([
          {
            id: newId,
            username,
            password_hash: pwHashed.hash,
            salt: pwHashed.salt,
            created_at: now,
            updated_at: now,
          },
        ]);
        if (userErr) throw userErr;

        await fetchStoreSettingsRow(supabaseAdmin);
        const { error: setErr } = await supabaseAdmin
          .from('store_settings')
          .update({
            reset_passcode_hash: passcodeHashed.hash,
            reset_passcode_salt: passcodeHashed.salt,
            reset_passcode_updated_at: now,
          })
          .eq('id', 'default');
        if (setErr) throw setErr;
        invalidateAuthStoreCache();
      } else {
        const nextStore: AdminAuthStore = {
          admins: [
            {
              id: newId,
              username,
              passwordHash: pwHashed.hash,
              salt: pwHashed.salt,
              createdAt: now,
              updatedAt: now,
            },
          ],
          resetPasscode: {
            hash: passcodeHashed.hash,
            salt: passcodeHashed.salt,
            updatedAt: now,
          },
        };
        writeLocalAuthStore(nextStore);
      }

      setSessionCookie(req, res, username);
      res.status(201).json({ ok: true, username });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Admin setup failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not complete admin setup.' });
    }
  });

  app.post('/api/admin/auth/login', async (req, res) => {
    try {
      const clientIp = req.ip || 'unknown';
      if (!checkRateLimit(`login:${clientIp}`)) {
        res.status(429).json({ error: 'Too many login attempts. Please wait a few minutes and try again.' });
        return;
      }

      const store = await readAuthStore();
      if (store.admins.length === 0) {
        res.status(400).json({ error: 'No admin account configured yet. Complete first-time setup.' });
        return;
      }

      const username = normalizeUsername(req.body?.username);
      const password = typeof req.body?.password === 'string' ? req.body.password : '';
      const admin = store.admins.find((a) => a.username.toLowerCase() === username.toLowerCase());

      if (!admin || !verifySecret(password, admin.passwordHash, admin.salt)) {
        res.status(401).json({ error: 'Invalid admin username or password.' });
        return;
      }

      setSessionCookie(req, res, admin.username);
      res.json({ ok: true, username: admin.username });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Admin login failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Sign-in failed. Please try again.' });
    }
  });

  app.post('/api/admin/auth/logout', (req, res) => {
    clearSessionCookie(req, res);
    res.json({ ok: true });
  });

  app.post('/api/admin/auth/reset-password', async (req, res) => {
    try {
      const clientIp = req.ip || 'unknown';
      if (!checkRateLimit(`reset:${clientIp}`)) {
        res.status(429).json({ error: 'Too many reset attempts. Please wait a few minutes and try again.' });
        return;
      }

      const store = await readAuthStore();
      if (store.admins.length === 0) {
        res.status(400).json({ error: 'No admin account configured yet.' });
        return;
      }

      const username = normalizeUsername(req.body?.username);
      const resetPasscode =
        typeof req.body?.resetPasscode === 'string' ? req.body.resetPasscode.trim() : '';
      const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';

      if (!username || !resetPasscode) {
        res.status(400).json({ error: 'Please enter admin username and reset passcode.' });
        return;
      }
      if (newPassword.length < 6 || newPassword.length > 128) {
        res.status(400).json({ error: 'New password must be at least 6 characters.' });
        return;
      }

      const envPasscode = getConfiguredEnvPasscode();
      const passcodeValid = envPasscode
        ? verifyEnvPasscode(resetPasscode, envPasscode)
        : Boolean(
            store.resetPasscode &&
              verifySecret(resetPasscode, store.resetPasscode.hash, store.resetPasscode.salt)
          );

      if (!passcodeValid) {
        res.status(403).json({ error: 'Invalid password reset passcode.' });
        return;
      }

      const idx = store.admins.findIndex((a) => a.username.toLowerCase() === username.toLowerCase());
      if (idx === -1) {
        res.status(404).json({ error: 'Admin username not found.' });
        return;
      }

      const nextPw = hashSecret(newPassword);
      const now = new Date().toISOString();

      if (supabaseAdmin && store.source === 'supabase') {
        const { error } = await supabaseAdmin
          .from('admin_users')
          .update({
            password_hash: nextPw.hash,
            salt: nextPw.salt,
            updated_at: now,
          })
          .eq('id', store.admins[idx].id);
        if (error) throw error;
        invalidateAuthStoreCache();
      } else {
        store.admins[idx] = {
          ...store.admins[idx],
          passwordHash: nextPw.hash,
          salt: nextPw.salt,
          updatedAt: now,
        };
        writeLocalAuthStore(store);
      }

      res.json({ ok: true, username: store.admins[idx].username });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Reset password failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not reset admin password.' });
    }
  });

  // Require valid admin session for all remaining /api/admin endpoints
  async function requireAdmin(
    req: express.Request,
    res: express.Response,
    next: express.NextFunction
  ): Promise<void> {
    try {
      const admin = await getAuthenticatedAdmin(req);
      if (!admin) {
        res.status(401).json({ error: 'Admin sign-in required.' });
        return;
      }
      (req as express.Request & { adminUser?: AdminUserRecord }).adminUser = admin;
      next();
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Admin auth middleware error: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Authentication verification failed.' });
    }
  }

  app.get('/api/admin/accounts', requireAdmin, async (req, res) => {
    try {
      const adminUser = (req as express.Request & { adminUser?: AdminUserRecord }).adminUser!;
      const store = await readAuthStore();
      const envPasscode = getConfiguredEnvPasscode();
      res.json({
        currentUsername: adminUser.username,
        admins: store.admins.map((a) => ({
          id: a.id,
          username: a.username,
          createdAt: a.createdAt,
          updatedAt: a.updatedAt,
        })),
        hasResetPasscode: Boolean(envPasscode || store.resetPasscode),
        resetPasscodeUpdatedAt: store.resetPasscode ? store.resetPasscode.updatedAt : null,
        envPasscodeActive: Boolean(envPasscode),
      });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Fetch admin accounts failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not load admin accounts.' });
    }
  });

  app.post('/api/admin/accounts', requireAdmin, async (req, res) => {
    try {
      const username = normalizeUsername(req.body?.username);
      const password = typeof req.body?.password === 'string' ? req.body.password : '';

      if (username.length < 3 || username.length > 40 || !/^[a-zA-Z0-9._-]+$/.test(username)) {
        res.status(400).json({
          error: 'Username must be 3–40 characters using letters, numbers, dots, underscores, or hyphens.',
        });
        return;
      }
      if (password.length < 6 || password.length > 128) {
        res.status(400).json({ error: 'Password must be at least 6 characters.' });
        return;
      }

      const store = await readAuthStore();
      if (store.admins.some((a) => a.username.toLowerCase() === username.toLowerCase())) {
        res.status(409).json({ error: `Admin username "${username}" already exists.` });
        return;
      }

      const now = new Date().toISOString();
      const pwHashed = hashSecret(password);
      const created: AdminUserRecord = {
        id: `adm-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
        username,
        passwordHash: pwHashed.hash,
        salt: pwHashed.salt,
        createdAt: now,
        updatedAt: now,
      };

      if (supabaseAdmin && store.source === 'supabase') {
        const { error } = await supabaseAdmin.from('admin_users').insert([
          {
            id: created.id,
            username: created.username,
            password_hash: created.passwordHash,
            salt: created.salt,
            created_at: created.createdAt,
            updated_at: created.updatedAt,
          },
        ]);
        if (error) throw error;
        invalidateAuthStoreCache();
      } else {
        store.admins.push(created);
        writeLocalAuthStore(store);
      }

      res.status(201).json({
        ok: true,
        admin: {
          id: created.id,
          username: created.username,
          createdAt: created.createdAt,
          updatedAt: created.updatedAt,
        },
      });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Create admin account failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not create admin account.' });
    }
  });

  app.delete('/api/admin/accounts/:id', requireAdmin, async (req, res) => {
    try {
      const adminUser = (req as express.Request & { adminUser?: AdminUserRecord }).adminUser!;
      const targetId = String(req.params.id || '');
      const store = await readAuthStore({ forceRefresh: true });
      if (store.admins.length <= 1) {
        res.status(400).json({ error: 'At least one admin account must remain.' });
        return;
      }
      const target = store.admins.find((a) => a.id === targetId);
      if (!target) {
        res.status(404).json({ error: 'Admin account not found.' });
        return;
      }
      if (target.id === adminUser.id) {
        res.status(400).json({ error: 'You cannot remove the currently signed-in admin account.' });
        return;
      }

      if (supabaseAdmin && store.source === 'supabase') {
        const { error } = await supabaseAdmin.from('admin_users').delete().eq('id', targetId);
        if (error) throw error;
        invalidateAuthStoreCache();
      } else {
        store.admins = store.admins.filter((a) => a.id !== targetId);
        writeLocalAuthStore(store);
      }

      res.json({ ok: true, removedUsername: target.username });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Delete admin account failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not remove admin account.' });
    }
  });

  app.put('/api/admin/reset-passcode', requireAdmin, async (req, res) => {
    try {
      const resetPasscode =
        typeof req.body?.resetPasscode === 'string' ? req.body.resetPasscode.trim() : '';
      if (resetPasscode.length < 4 || resetPasscode.length > 64) {
        res.status(400).json({ error: 'Password reset passcode must be 4–64 characters.' });
        return;
      }
      const now = new Date().toISOString();
      const hashed = hashSecret(resetPasscode);
      const store = await readAuthStore({ forceRefresh: true });

      if (supabaseAdmin && store.source === 'supabase') {
        await fetchStoreSettingsRow(supabaseAdmin);
        const { error } = await supabaseAdmin
          .from('store_settings')
          .update({
            reset_passcode_hash: hashed.hash,
            reset_passcode_salt: hashed.salt,
            reset_passcode_updated_at: now,
          })
          .eq('id', 'default');
        if (error) throw error;
        invalidateAuthStoreCache();
      } else {
        store.resetPasscode = {
          hash: hashed.hash,
          salt: hashed.salt,
          updatedAt: now,
        };
        writeLocalAuthStore(store);
      }
      res.json({ ok: true, resetPasscodeUpdatedAt: now });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Update reset passcode failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not update reset passcode.' });
    }
  });

  // =========================================================================
  // PROTECTED ADMIN STORE & SUPABASE MANAGEMENT ROUTES
  // =========================================================================
  app.get('/api/admin/supabase/schema.sql', requireAdmin, (_req, res) => {
    const candidates = [SCHEMA_SQL_FILE, path.resolve(process.cwd(), 'supabase', 'schema.sql')];
    const resolvedSchema = candidates.find((candidate) => fs.existsSync(candidate));
    if (!resolvedSchema) {
      res.status(404).send('-- schema.sql not found');
      return;
    }
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.send(fs.readFileSync(resolvedSchema, 'utf8'));
  });

  app.get('/api/admin/version', requireAdmin, async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    if (req.query.probe === '1' && supabaseAdmin) {
      await probeAdminDbForChanges();
    }
    res.json({
      version: adminVersion,
      storeVersion,
      supabaseConfigured: isSupabaseEnabled(),
    });
  });

  app.get('/api/admin/events', requireAdmin, (req, res) => {
    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();
    res.write(`data: ${JSON.stringify({ type: 'connected', adminVersion, storeVersion })}\n\n`);
    adminSseClients.add(res);
    const heartbeat = setInterval(() => {
      try {
        if (!res.writableEnded && !res.destroyed) res.write(': ping\n\n');
      } catch {
        clearInterval(heartbeat);
        adminSseClients.delete(res);
      }
    }, 25000);
    req.on('close', () => {
      clearInterval(heartbeat);
      adminSseClients.delete(res);
    });
  });

  app.get('/api/admin/bootstrap', requireAdmin, async (req, res) => {
    if (!supabaseAdmin) {
      res.json({
        supabaseConfigured: false,
        version: adminVersion,
        ...(supabaseInitIssue ? { supabaseWarning: supabaseInitIssue } : {}),
      });
      return;
    }

    try {
      const forceFresh = req.query.fresh === '1';
      const entry = await fetchAndBuildAdminBootstrap(forceFresh);
      sendCachedJsonWithEtag(req, res, entry.etag, entry.payloadJson);
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.warn(`[Admin Bootstrap] Falling back to local store: ${diag.friendlyMessage}`);
      res.json({
        supabaseConfigured: false,
        supabaseSchemaMissing: diag.schemaMissing,
        supabaseWarning: diag.friendlyMessage,
      });
    }
  });

  // Products CRUD
  app.post('/api/admin/products', requireAdmin, async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const normalized = normalizeServerProduct((req.body || {}) as Record<string, unknown>);
      const [, productInsertRes] = await Promise.all([
        supabaseAdmin.from('categories').upsert(
          {
            id: slugifyId(`cat-${normalized.category}`, normalized.subcategory),
            type: normalized.category,
            name: normalized.subcategory,
          },
          { onConflict: 'type,name', ignoreDuplicates: true }
        ),
        supabaseAdmin.from('products').insert([normalized]).select().single(),
      ]);
      if (productInsertRes.error) throw productInsertRes.error;
      const savedProduct = normalizeServerProduct(productInsertRes.data as Record<string, unknown>);
      const updatedMs =
        toTsMs((productInsertRes.data as Record<string, unknown>).updated_at) ||
        toTsMs((productInsertRes.data as Record<string, unknown>).created_at);
      applyProductWriteThrough('upsert', savedProduct, updatedMs);
      res.status(201).json({ ok: true, product: savedProduct, storeVersion, adminVersion });
    } catch (err) {
      console.error('Create product failed:', err);
      res.status(500).json({ error: 'Could not create product in Supabase.' });
    }
  });

  app.patch('/api/admin/products/:id', requireAdmin, async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const productId = String(req.params.id || '').trim();
      const body = (req.body || {}) as Record<string, unknown>;
      const hasFullFields =
        typeof body.title === 'string' &&
        typeof body.sku === 'string' &&
        typeof body.category === 'string' &&
        typeof body.subcategory === 'string' &&
        body.price !== undefined;

      const cachedExisting =
        adminBootstrapCache?.data.products.find((p) => p.id === productId) ||
        storeBootstrapCache?.data.products.find((p) => p.id === productId) ||
        null;

      let baseRecord: Record<string, unknown>;
      if (hasFullFields) {
        baseRecord = { ...(cachedExisting || {}), ...body, id: productId };
      } else if (cachedExisting) {
        baseRecord = { ...cachedExisting, ...body, id: productId };
      } else {
        const { data: existing, error: fetchErr } = await supabaseAdmin
          .from('products')
          .select('*')
          .eq('id', productId)
          .maybeSingle();
        if (fetchErr) throw fetchErr;
        if (!existing) {
          res.status(404).json({ error: 'Product not found.' });
          return;
        }
        baseRecord = { ...(existing as Record<string, unknown>), ...body, id: productId };
      }

      const merged = normalizeServerProduct(baseRecord);

      const { data, error } = await supabaseAdmin
        .from('products')
        .update({
          sku: merged.sku,
          category: merged.category,
          subcategory: merged.subcategory,
          title: merged.title,
          fabric: merged.fabric,
          description: merged.description,
          price: merged.price,
          discount_price: merged.discount_price,
          discount_percent: merged.discount_percent,
          stock_quantity: merged.stock_quantity,
          sizes: merged.sizes,
          size_stock: merged.size_stock,
          size_prices: merged.size_prices,
          image_url: merged.image_url,
          out_of_stock: merged.out_of_stock,
        })
        .eq('id', productId)
        .select()
        .maybeSingle();
      if (error) throw error;
      if (!data) {
        res.status(404).json({ error: 'Product not found.' });
        return;
      }

      const savedBase = normalizeServerProduct(data as Record<string, unknown>);
      let isProductHidden = Boolean((cachedExisting as { hidden?: boolean } | null)?.hidden);
      if (body.hidden !== undefined) {
        isProductHidden = Boolean(body.hidden);
        const currentSettings = (await fetchStoreSettingsRow(supabaseAdmin)) as Record<string, unknown>;
        const vis = extractVisibilityFromSettingsRow(currentSettings);
        const nextHiddenProds = isProductHidden
          ? sanitizeVisibilityList([...vis.hiddenProducts, productId])
          : vis.hiddenProducts.filter((id) => id !== productId);
        const nextVis: StoreVisibilityState = {
          hiddenCategories: vis.hiddenCategories,
          hiddenProducts: nextHiddenProds,
        };
        writeVisibilityFallbackFile(nextVis);
        const existingMap =
          currentSettings.delivery_state_prices && typeof currentSettings.delivery_state_prices === 'object'
            ? (currentSettings.delivery_state_prices as Record<string, unknown>)
            : {};
        await supabaseAdmin
          .from('store_settings')
          .update({
            delivery_state_prices: {
              ...existingMap,
              __visibility: nextVis,
            },
          })
          .eq('id', 'default');
      } else {
        const currentSettings = (await fetchStoreSettingsRow(supabaseAdmin)) as Record<string, unknown>;
        const vis = extractVisibilityFromSettingsRow(currentSettings);
        isProductHidden = vis.hiddenProducts.includes(productId);
      }

      const savedProduct = { ...savedBase, hidden: isProductHidden };
      const updatedMs =
        toTsMs((data as Record<string, unknown>).updated_at) ||
        toTsMs((data as Record<string, unknown>).created_at);
      applyProductWriteThrough('upsert', savedProduct, updatedMs);
      res.json({ ok: true, product: savedProduct, storeVersion, adminVersion });
    } catch (err) {
      console.error('Update product failed:', err);
      res.status(500).json({ error: 'Could not update product in Supabase.' });
    }
  });

  app.delete('/api/admin/products/:id', requireAdmin, async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const productId = String(req.params.id || '').trim();
      const { error } = await supabaseAdmin.from('products').delete().eq('id', productId);
      if (error) throw error;
      try {
        const currentSettings = (await fetchStoreSettingsRow(supabaseAdmin)) as Record<string, unknown>;
        const vis = extractVisibilityFromSettingsRow(currentSettings);
        if (vis.hiddenProducts.includes(productId)) {
          const nextVis: StoreVisibilityState = {
            hiddenCategories: vis.hiddenCategories,
            hiddenProducts: vis.hiddenProducts.filter((id) => id !== productId),
          };
          writeVisibilityFallbackFile(nextVis);
          const existingMap =
            currentSettings.delivery_state_prices && typeof currentSettings.delivery_state_prices === 'object'
              ? (currentSettings.delivery_state_prices as Record<string, unknown>)
              : {};
          await supabaseAdmin
            .from('store_settings')
            .update({ delivery_state_prices: { ...existingMap, __visibility: nextVis } })
            .eq('id', 'default');
        }
      } catch (_) {}
      applyProductWriteThrough('delete', productId);
      res.json({ ok: true, storeVersion, adminVersion });
    } catch (err) {
      console.error('Delete product failed:', err);
      res.status(500).json({ error: 'Could not delete product from Supabase.' });
    }
  });

  app.post('/api/admin/products/restore-defaults', requireAdmin, async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const rawProducts = Array.isArray(req.body?.products) ? req.body.products : [];
      const normalized = rawProducts.map((p: Record<string, unknown>) => normalizeServerProduct(p));
      if (normalized.length > 0) {
        const { error } = await supabaseAdmin.from('products').upsert(normalized, { onConflict: 'id' });
        if (error) throw error;
      }
      notifyStoreDataChanged('catalog-updated');
      res.json({ ok: true, count: normalized.length, storeVersion, adminVersion });
    } catch (err) {
      console.error('Restore defaults failed:', err);
      res.status(500).json({ error: 'Could not restore default products in Supabase.' });
    }
  });

  // Categories CRUD
  app.post('/api/admin/categories', requireAdmin, async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const type = req.body?.type === 'saree' ? 'saree' : 'blouse';
      const name = String(req.body?.name || '').trim();
      const imageUrl = String(req.body?.imageUrl || '').trim();
      if (!name) {
        res.status(400).json({ error: 'Category name is required.' });
        return;
      }
      const { error } = await supabaseAdmin.from('categories').upsert(
        {
          id: slugifyId(`cat-${type}`, name),
          type,
          name,
          image_url: imageUrl,
        },
        { onConflict: 'type,name' }
      );
      if (error) throw error;
      notifyStoreDataChanged('catalog-updated');
      res.status(201).json({ ok: true, storeVersion, adminVersion });
    } catch (err) {
      console.error('Create category failed:', err);
      res.status(500).json({ error: 'Could not save category in Supabase.' });
    }
  });

  app.patch('/api/admin/categories', requireAdmin, async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const type = req.body?.type === 'saree' ? 'saree' : 'blouse';
      const oldName = String(req.body?.oldName || '').trim();
      const newName = String(req.body?.newName || '').trim();
      if (!oldName || !newName) {
        res.status(400).json({ error: 'Both oldName and newName are required.' });
        return;
      }

      const { error: catErr } = await supabaseAdmin
        .from('categories')
        .update({ name: newName })
        .eq('type', type)
        .eq('name', oldName);
      if (catErr) throw catErr;

      const { error: prodErr } = await supabaseAdmin
        .from('products')
        .update({ subcategory: newName })
        .eq('category', type)
        .eq('subcategory', oldName);
      if (prodErr) throw prodErr;

      try {
        const currentSettings = (await fetchStoreSettingsRow(supabaseAdmin)) as Record<string, unknown>;
        const vis = extractVisibilityFromSettingsRow(currentSettings);
        const oldKey = `${type}::${oldName}`;
        const newKey = `${type}::${newName}`;
        if (vis.hiddenCategories.includes(oldKey)) {
          const nextVis: StoreVisibilityState = {
            hiddenCategories: sanitizeVisibilityList(
              vis.hiddenCategories.map((k) => (k === oldKey ? newKey : k))
            ),
            hiddenProducts: vis.hiddenProducts,
          };
          writeVisibilityFallbackFile(nextVis);
          const existingMap =
            currentSettings.delivery_state_prices && typeof currentSettings.delivery_state_prices === 'object'
              ? (currentSettings.delivery_state_prices as Record<string, unknown>)
              : {};
          await supabaseAdmin
            .from('store_settings')
            .update({ delivery_state_prices: { ...existingMap, __visibility: nextVis } })
            .eq('id', 'default');
        }
      } catch (_) {}

      notifyStoreDataChanged('catalog-updated');
      res.json({ ok: true, storeVersion, adminVersion });
    } catch (err) {
      console.error('Rename category failed:', err);
      res.status(500).json({ error: 'Could not rename category in Supabase.' });
    }
  });

  app.delete('/api/admin/categories', requireAdmin, async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const type = req.body?.type === 'saree' ? 'saree' : 'blouse';
      const name = String(req.body?.name || '').trim();
      const fallbackName = String(req.body?.fallbackName || '').trim();
      if (!name) {
        res.status(400).json({ error: 'Category name is required.' });
        return;
      }

      if (fallbackName && fallbackName !== name) {
        await supabaseAdmin
          .from('products')
          .update({ subcategory: fallbackName })
          .eq('category', type)
          .eq('subcategory', name);
      }

      const { error } = await supabaseAdmin
        .from('categories')
        .delete()
        .eq('type', type)
        .eq('name', name);
      if (error) throw error;

      try {
        const currentSettings = (await fetchStoreSettingsRow(supabaseAdmin)) as Record<string, unknown>;
        const vis = extractVisibilityFromSettingsRow(currentSettings);
        const catKey = `${type}::${name}`;
        if (vis.hiddenCategories.includes(catKey)) {
          const nextVis: StoreVisibilityState = {
            hiddenCategories: vis.hiddenCategories.filter((k) => k !== catKey),
            hiddenProducts: vis.hiddenProducts,
          };
          writeVisibilityFallbackFile(nextVis);
          const existingMap =
            currentSettings.delivery_state_prices && typeof currentSettings.delivery_state_prices === 'object'
              ? (currentSettings.delivery_state_prices as Record<string, unknown>)
              : {};
          await supabaseAdmin
            .from('store_settings')
            .update({ delivery_state_prices: { ...existingMap, __visibility: nextVis } })
            .eq('id', 'default');
        }
      } catch (_) {}

      notifyStoreDataChanged('catalog-updated');
      res.json({ ok: true, storeVersion, adminVersion });
    } catch (err) {
      console.error('Delete category failed:', err);
      res.status(500).json({ error: 'Could not delete category from Supabase.' });
    }
  });

  app.put('/api/admin/categories/visibility', requireAdmin, async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const type = req.body?.type === 'saree' ? 'saree' : 'blouse';
      const name = String(req.body?.name || '').trim();
      const hidden = Boolean(req.body?.hidden);
      if (!name) {
        res.status(400).json({ error: 'Category name is required.' });
        return;
      }
      const catKey = `${type}::${name}`;
      const currentSettings = (await fetchStoreSettingsRow(supabaseAdmin)) as Record<string, unknown>;
      const vis = extractVisibilityFromSettingsRow(currentSettings);
      const nextHiddenCats = hidden
        ? sanitizeVisibilityList([...vis.hiddenCategories, catKey])
        : vis.hiddenCategories.filter((k) => k !== catKey);
      const nextVis: StoreVisibilityState = {
        hiddenCategories: nextHiddenCats,
        hiddenProducts: vis.hiddenProducts,
      };
      writeVisibilityFallbackFile(nextVis);
      const existingMap =
        currentSettings.delivery_state_prices && typeof currentSettings.delivery_state_prices === 'object'
          ? (currentSettings.delivery_state_prices as Record<string, unknown>)
          : {};
      const { error } = await supabaseAdmin
        .from('store_settings')
        .update({ delivery_state_prices: { ...existingMap, __visibility: nextVis } })
        .eq('id', 'default');
      if (error) throw error;

      notifyStoreDataChanged('catalog-updated');
      res.json({ ok: true, hiddenCategories: nextVis.hiddenCategories, storeVersion, adminVersion });
    } catch (err) {
      console.error('Update category visibility failed:', err);
      res.status(500).json({ error: 'Could not update category visibility in Supabase.' });
    }
  });

  app.put('/api/admin/categories/image', requireAdmin, async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const type = req.body?.type === 'saree' ? 'saree' : 'blouse';
      const name = String(req.body?.name || '').trim();
      const imageUrl = String(req.body?.imageUrl || '').trim();
      if (!name) {
        res.status(400).json({ error: 'Category name is required.' });
        return;
      }

      const { error } = await supabaseAdmin.from('categories').upsert(
        {
          id: slugifyId(`cat-${type}`, name),
          type,
          name,
          image_url: imageUrl,
        },
        { onConflict: 'type,name' }
      );
      if (error) throw error;
      notifyStoreDataChanged('catalog-updated');
      res.json({ ok: true, storeVersion, adminVersion });
    } catch (err) {
      console.error('Update category image failed:', err);
      res.status(500).json({ error: 'Could not save category image in Supabase.' });
    }
  });

  // Notices
  app.put('/api/admin/notices', requireAdmin, async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const list = Array.isArray(req.body?.notices)
        ? req.body.notices.map((n: unknown) => String(n || '').trim()).filter(Boolean)
        : [];
      const { error: delErr } = await supabaseAdmin.from('notices').delete().neq('id', '');
      if (delErr) throw delErr;

      if (list.length > 0) {
        const rows = list.map((msg: string, idx: number) => ({
          id: `notice-${idx + 1}-${crypto.randomBytes(2).toString('hex')}`,
          message: msg,
          sort_order: idx + 1,
          is_active: true,
        }));
        const { error: insErr } = await supabaseAdmin.from('notices').insert(rows);
        if (insErr) throw insErr;
      }
      notifyStoreDataChanged('catalog-updated');
      res.json({ ok: true, notices: list, storeVersion, adminVersion });
    } catch (err) {
      console.error('Update notices failed:', err);
      res.status(500).json({ error: 'Could not save notices in Supabase.' });
    }
  });

  // Orders Management
  app.patch('/api/admin/orders/:id', requireAdmin, async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const orderId = String(req.params.id || '').trim();
      const cachedOrder = adminBootstrapCache?.data.orders.find((o) => o.id === orderId) || null;
      const patch = req.body || {};

      let existingPaidAt: unknown = cachedOrder?.paidAt ?? null;
      if (patch.paidAt !== undefined && !cachedOrder) {
        const { data: existing, error: fetchErr } = await supabaseAdmin
          .from('orders')
          .select('id, paid_at')
          .eq('id', orderId)
          .maybeSingle();
        if (fetchErr) throw fetchErr;
        if (!existing) {
          res.status(404).json({ error: 'Order not found.' });
          return;
        }
        existingPaidAt = (existing as Record<string, unknown>).paid_at;
      }

      const dbUpdate: Record<string, unknown> = {};
      if (patch.orderStatus !== undefined) dbUpdate.order_status = String(patch.orderStatus);
      if (patch.paymentStatus !== undefined) dbUpdate.payment_status = String(patch.paymentStatus);
      if (patch.paymentMode !== undefined) dbUpdate.payment_mode = String(patch.paymentMode || '');
      if (patch.paymentUtr !== undefined) dbUpdate.payment_utr = String(patch.paymentUtr || '');
      if (patch.paymentRequestCount !== undefined || patch.paymentSendCount !== undefined) {
        const cnt = patch.paymentRequestCount !== undefined ? patch.paymentRequestCount : patch.paymentSendCount;
        dbUpdate.payment_send_count = Math.max(0, Number(cnt) || 0);
      }
      if (patch.lastPaymentRequestedAt !== undefined) {
        dbUpdate.last_payment_requested_at = patch.lastPaymentRequestedAt || null;
      }
      if (patch.paidAt !== undefined) {
        dbUpdate.paid_at = existingPaidAt || patch.paidAt || null;
      }
      if (patch.dispatchDetails !== undefined) dbUpdate.dispatch_details = patch.dispatchDetails || null;
      if (patch.dispatchedAt !== undefined) dbUpdate.dispatched_at = patch.dispatchedAt || null;
      if (patch.cancellationReason !== undefined) {
        dbUpdate.cancellation_reason = String(patch.cancellationReason || '');
      }
      if (patch.cancelledAt !== undefined) dbUpdate.cancelled_at = patch.cancelledAt || null;
      if (patch.refundDetails !== undefined) dbUpdate.refund_details = patch.refundDetails || null;
      if (patch.refundedAt !== undefined) dbUpdate.refunded_at = patch.refundedAt || null;
      if (Array.isArray(patch.activityLog)) {
        let seenPaidAction = false;
        dbUpdate.activity_log = patch.activityLog.filter((entry: unknown) => {
          if (!entry || typeof entry !== 'object') return true;
          const action = String((entry as Record<string, unknown>).action || '');
          if (action === 'Order Marked as Paid') {
            if (seenPaidAction) return false;
            seenPaidAction = true;
          }
          return true;
        });
      }

      if (Object.keys(dbUpdate).length === 0) {
        res.json({ ok: true, order: cachedOrder, adminVersion });
        return;
      }

      const { data: updated, error: updErr } = await supabaseAdmin
        .from('orders')
        .update(dbUpdate)
        .eq('id', orderId)
        .select()
        .maybeSingle();
      if (updErr) throw updErr;
      if (!updated) {
        res.status(404).json({ error: 'Order not found.' });
        return;
      }

      const mappedOrder = mapOrderRowToClient(updated as Record<string, unknown>);
      const existingToken =
        cachedOrder?.paymentToken ||
        extractPaymentTokensFromSettingsRow(rawSettingsCache?.row || null)[mappedOrder.id] ||
        readPaymentLinksRegistryFile().tokens[mappedOrder.id] ||
        '';
      const clientOrder = { ...mappedOrder, paymentToken: existingToken };
      adminVersion += 1;
      if (adminBootstrapCache) {
        const nextOrders = adminBootstrapCache.data.orders.map((o) =>
          o.id === clientOrder.id ? clientOrder : o
        );
        rebuildAdminCacheFromData({ ...adminBootstrapCache.data, orders: nextOrders });
      }
      const updatedMs = toTsMs((updated as Record<string, unknown>).updated_at);
      if (lastAdminDbFp && updatedMs) {
        lastAdminDbFp = {
          ...lastAdminDbFp,
          oMs: Math.max(lastAdminDbFp.oMs, updatedMs),
        };
      } else {
        adminFpNeedsReseed = true;
      }

      broadcastSse(adminSseClients, {
        type: 'orders-updated',
        storeVersion,
        adminVersion,
        order: clientOrder,
      });
      res.json({ ok: true, order: clientOrder, adminVersion });
    } catch (err) {
      console.error('Update order failed:', err);
      res.status(500).json({ error: 'Could not update order in Supabase.' });
    }
  });

  app.delete('/api/admin/orders/:id', requireAdmin, async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const settingsRow =
        rawSettingsCache && Date.now() - rawSettingsCache.cachedAt < ORDER_LOOKUP_CACHE_TTL_MS
          ? rawSettingsCache.row
          : await fetchStoreSettingsRow(supabaseAdmin);
      if (settingsRow.order_deletion_locked !== false) {
        res.status(403).json({ error: 'Order deletion is currently locked in Settings.' });
        return;
      }
      const orderId = String(req.params.id || '').trim();
      const { error } = await supabaseAdmin.from('orders').delete().eq('id', orderId);
      if (error) throw error;
      notifyAdminDataChanged('orders-updated');
      res.json({ ok: true, adminVersion });
    } catch (err) {
      console.error('Delete order failed:', err);
      res.status(500).json({ error: 'Could not delete order from Supabase.' });
    }
  });

  // Couriers CRUD
  app.post('/api/admin/couriers', requireAdmin, async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const id =
        String(req.body?.id || '').trim() ||
        `cour-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`;
      const name = String(req.body?.name || '').trim();
      if (!name) {
        res.status(400).json({ error: 'Courier partner name is required.' });
        return;
      }
      const row = {
        id,
        name,
        tracking_url_template: String(req.body?.trackingLink || req.body?.trackingUrlTemplate || '').trim(),
        address: String(req.body?.address || '').trim(),
        customer_care_phone: String(req.body?.customerCarePhone || '').trim(),
      };
      const { data, error } = await supabaseAdmin
        .from('couriers')
        .upsert(row, { onConflict: 'id' })
        .select()
        .single();
      if (error) throw error;
      notifyAdminDataChanged('orders-updated');
      res.status(201).json({
        ok: true,
        courier: mapCourierRowToClient(data as Record<string, unknown>),
        adminVersion,
      });
    } catch (err) {
      console.error('Save courier failed:', err);
      res.status(500).json({ error: 'Could not save courier in Supabase.' });
    }
  });

  app.delete('/api/admin/couriers/:id', requireAdmin, async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const id = String(req.params.id || '').trim();
      const { error } = await supabaseAdmin.from('couriers').delete().eq('id', id);
      if (error) throw error;
      notifyAdminDataChanged('orders-updated');
      res.json({ ok: true, adminVersion });
    } catch (err) {
      console.error('Delete courier failed:', err);
      res.status(500).json({ error: 'Could not delete courier from Supabase.' });
    }
  });

  // Store Settings
  app.put('/api/admin/settings', requireAdmin, async (req, res) => {
    const body = req.body || {};
    let validatedAlias: string | undefined;
    if (body.paymentLinkAlias !== undefined) {
      const aliasCheck = sanitizePaymentLinkAlias(body.paymentLinkAlias);
      if (!aliasCheck.ok) {
        res.status(400).json({ error: aliasCheck.error });
        return;
      }
      validatedAlias = aliasCheck.alias;
      const fileReg = readPaymentLinksRegistryFile();
      writePaymentLinksRegistryFile({ ...fileReg, alias: validatedAlias });
    }

    if (!supabaseAdmin) {
      res.json({
        ok: true,
        localOnly: true,
        ...(validatedAlias !== undefined ? { paymentLinkAlias: validatedAlias } : {}),
        storeVersion,
        adminVersion,
      });
      return;
    }
    try {
      const currentSettings = (await fetchStoreSettingsRow(supabaseAdmin)) as Record<string, unknown>;
      const dbUpdate: Record<string, unknown> = {};
      let nextSocialLinks: StoreSocialLinks | null = null;

      if (body.whatsappNumber !== undefined) {
        dbUpdate.whatsapp_number = String(body.whatsappNumber || '').replace(/[^\d]/g, '') || '919876543210';
      }
      if (body.payeeName !== undefined) dbUpdate.payee_name = String(body.payeeName || '').trim();
      if (body.upiId !== undefined) dbUpdate.upi_id = String(body.upiId || '').trim();
      if (body.upiDetails !== undefined) dbUpdate.upi_details = String(body.upiDetails || '').trim();
      if (body.orderDeletionLocked !== undefined) {
        dbUpdate.order_deletion_locked = Boolean(body.orderDeletionLocked);
      }
      if (body.socialLinks && typeof body.socialLinks === 'object') {
        const currentWa = String(
          dbUpdate.whatsapp_number || currentSettings.whatsapp_number || '919876543210'
        );
        nextSocialLinks = sanitizeSocialLinks(body.socialLinks, currentWa);
        if (nextSocialLinks.whatsapp) {
          dbUpdate.whatsapp_number = nextSocialLinks.whatsapp;
        }
        dbUpdate.social_links = nextSocialLinks;
        writeSocialLinksFallbackFile(nextSocialLinks);
      } else if (body.whatsappNumber !== undefined) {
        const existingSocial = extractSocialLinksFromSettingsRow(currentSettings);
        nextSocialLinks = {
          ...existingSocial,
          whatsapp: String(dbUpdate.whatsapp_number || existingSocial.whatsapp),
        };
        dbUpdate.social_links = nextSocialLinks;
        writeSocialLinksFallbackFile(nextSocialLinks);
      }

      const existingMap =
        currentSettings.delivery_state_prices && typeof currentSettings.delivery_state_prices === 'object'
          ? (currentSettings.delivery_state_prices as Record<string, unknown>)
          : {};

      if (body.deliveryCharges && typeof body.deliveryCharges === 'object') {
        if (body.deliveryCharges.defaultPrice !== undefined) {
          dbUpdate.delivery_default_price = Math.max(
            0,
            Math.round(Number(body.deliveryCharges.defaultPrice) || 0)
          );
        }
        if (
          body.deliveryCharges.statePrices &&
          typeof body.deliveryCharges.statePrices === 'object'
        ) {
          const cleanMap = extractCleanStatePrices(body.deliveryCharges.statePrices);
          const nextMap: Record<string, unknown> = { ...cleanMap };
          if (nextSocialLinks) {
            nextMap.__socialLinks = nextSocialLinks;
          } else if (existingMap.__socialLinks) {
            nextMap.__socialLinks = existingMap.__socialLinks;
          }
          if (existingMap.__visibility) {
            nextMap.__visibility = existingMap.__visibility;
          }
          if (validatedAlias !== undefined) {
            nextMap.__paymentAlias = validatedAlias;
          } else if (existingMap.__paymentAlias) {
            nextMap.__paymentAlias = existingMap.__paymentAlias;
          }
          if (existingMap.__paymentTokens) {
            nextMap.__paymentTokens = existingMap.__paymentTokens;
          }
          dbUpdate.delivery_state_prices = nextMap;
        }
      }

      if (validatedAlias !== undefined && !dbUpdate.delivery_state_prices) {
        dbUpdate.delivery_state_prices = {
          ...existingMap,
          __paymentAlias: validatedAlias,
        };
      }

      if (Object.keys(dbUpdate).length === 0) {
        res.json({ ok: true, storeVersion, adminVersion });
        return;
      }

      let { error } = await supabaseAdmin
        .from('store_settings')
        .update(dbUpdate)
        .eq('id', 'default');

      if (error && /social_links/i.test(String(error.message || ''))) {
        const fallbackUpdate = { ...dbUpdate };
        delete fallbackUpdate.social_links;
        if (nextSocialLinks && !fallbackUpdate.delivery_state_prices) {
          const cleanExisting = extractCleanStatePrices(currentSettings.delivery_state_prices);
          fallbackUpdate.delivery_state_prices = {
            ...cleanExisting,
            __socialLinks: nextSocialLinks,
            ...(existingMap.__visibility ? { __visibility: existingMap.__visibility } : {}),
            ...(validatedAlias !== undefined
              ? { __paymentAlias: validatedAlias }
              : existingMap.__paymentAlias
                ? { __paymentAlias: existingMap.__paymentAlias }
                : {}),
            ...(existingMap.__paymentTokens ? { __paymentTokens: existingMap.__paymentTokens } : {}),
          };
        }
        if (Object.keys(fallbackUpdate).length > 0) {
          const retry = await supabaseAdmin
            .from('store_settings')
            .update(fallbackUpdate)
            .eq('id', 'default');
          error = retry.error;
        } else {
          error = null;
        }
      }

      if (error) throw error;

      notifyStoreDataChanged('catalog-updated');
      res.json({
        ok: true,
        ...(validatedAlias !== undefined ? { paymentLinkAlias: validatedAlias } : {}),
        storeVersion,
        adminVersion,
      });
    } catch (err) {
      console.error('Update store settings failed:', err);
      res.status(500).json({ error: 'Could not update store settings in Supabase.' });
    }
  });

  // Sync Local/Fallback Payment Links & Alias (works in both Supabase & Local-Only modes)
  app.post('/api/admin/payment-links/sync', requireAdmin, (req, res) => {
    const body = req.body || {};
    const fileReg = readPaymentLinksRegistryFile();
    let nextAlias = fileReg.alias || DEFAULT_PAYMENT_LINK_ALIAS;
    if (body.paymentLinkAlias !== undefined) {
      const check = sanitizePaymentLinkAlias(body.paymentLinkAlias);
      if (!check.ok) {
        res.status(400).json({ error: check.error });
        return;
      }
      nextAlias = check.alias;
    }
    const nextTokens = { ...fileReg.tokens };
    const nextLocalOrders = { ...fileReg.localOrders };
    const incomingOrders = Array.isArray(body.orders) ? body.orders : [];
    const payeeFallback = String(body.payeeName || '').trim() || 'Neydhal Clothing';
    const upiFallback = String(body.upiId || '').trim() || 'neydhalclothing@upi';

    incomingOrders.forEach((raw: unknown) => {
      if (!raw || typeof raw !== 'object') return;
      const o = raw as Record<string, unknown>;
      const tok = String(o.paymentToken || '').trim().toUpperCase();
      const orderId = String(o.id || '').trim();
      if (!tok || !/^[A-Z0-9]{4,24}$/.test(tok)) return;
      if (orderId) nextTokens[orderId] = tok;
      nextLocalOrders[tok] = {
        orderId,
        orderNumber: String(o.orderNumber || ''),
        amount: Math.max(0, Math.round(Number(o.subtotal) || 0)),
        payeeName: String(o.payeeName || payeeFallback),
        upiId: String(o.upiId || upiFallback),
        paymentStatus: String(o.paymentStatus || 'Pending'),
        orderStatus: String(o.orderStatus || 'New'),
        updatedAt: new Date().toISOString(),
      };
    });

    writePaymentLinksRegistryFile({
      alias: nextAlias,
      tokens: nextTokens,
      localOrders: nextLocalOrders,
    });
    res.json({ ok: true, paymentLinkAlias: nextAlias });
  });

  // Notifications
  app.patch('/api/admin/notifications/read-all', requireAdmin, async (_req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const { error } = await supabaseAdmin
        .from('admin_notifications')
        .update({ is_read: true })
        .eq('is_read', false);
      if (error) throw error;
      notifyAdminDataChanged('orders-updated');
      res.json({ ok: true, adminVersion });
    } catch (err) {
      console.error('Mark notifications read failed:', err);
      res.status(500).json({ error: 'Could not update notifications.' });
    }
  });

  app.delete('/api/admin/notifications', requireAdmin, async (_req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const { error } = await supabaseAdmin.from('admin_notifications').delete().neq('id', '');
      if (error) throw error;
      notifyAdminDataChanged('orders-updated');
      res.json({ ok: true, adminVersion });
    } catch (err) {
      console.error('Clear notifications failed:', err);
      res.status(500).json({ error: 'Could not clear notifications.' });
    }
  });

  // One-Time Local Data -> Supabase Push Helper
  app.post('/api/admin/migrate-local', requireAdmin, async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }

    try {
      const body = req.body || {};
      let importedCategories = 0;
      let importedProducts = 0;
      let importedOrders = 0;
      let importedCouriers = 0;

      // 1. Categories + Images
      const cats = body.categories || {};
      const catImages = (body.categoryImages && typeof body.categoryImages === 'object' ? body.categoryImages : {}) as Record<string, string>;
      const catRows: Array<Record<string, unknown>> = [];
      (['saree', 'blouse'] as const).forEach((type) => {
        const names = Array.isArray(cats[type]) ? cats[type] : [];
        names.forEach((name: unknown, idx: number) => {
          const clean = String(name || '').trim();
          if (!clean) return;
          catRows.push({
            id: slugifyId(`cat-${type}`, clean),
            type,
            name: clean,
            image_url: String(catImages[`${type}::${clean}`] || ''),
            sort_order: idx + 1,
          });
        });
      });
      if (catRows.length > 0) {
        const { error } = await supabaseAdmin.from('categories').upsert(catRows, { onConflict: 'type,name' });
        if (error) throw error;
        importedCategories = catRows.length;
      }

      // 2. Products
      if (Array.isArray(body.products) && body.products.length > 0) {
        const prodRows = body.products.map((p: Record<string, unknown>) => normalizeServerProduct(p));
        const { error } = await supabaseAdmin.from('products').upsert(prodRows, { onConflict: 'id' });
        if (error) throw error;
        importedProducts = prodRows.length;
      }

      // 3. Notices
      if (Array.isArray(body.notices) && body.notices.length > 0) {
        const cleanNotices = body.notices.map((n: unknown) => String(n || '').trim()).filter(Boolean);
        if (cleanNotices.length > 0) {
          await supabaseAdmin.from('notices').delete().neq('id', '');
          const noticeRows = cleanNotices.map((msg: string, idx: number) => ({
            id: `notice-${idx + 1}-${crypto.randomBytes(2).toString('hex')}`,
            message: msg,
            sort_order: idx + 1,
            is_active: true,
          }));
          const { error } = await supabaseAdmin.from('notices').insert(noticeRows);
          if (error) throw error;
        }
      }

      // 4. Orders
      if (Array.isArray(body.orders) && body.orders.length > 0) {
        const orderRows = body.orders.map((o: Record<string, unknown>) => ({
          id: String(o.id || `ord-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`),
          order_number: String(o.orderNumber || `NC-ORD-${crypto.randomInt(1001, 9999)}`),
          customer_name: String(o.customerName || 'Customer'),
          customer_phone: String(o.customerPhone || ''),
          customer_phone_wa: String(o.customerPhoneWa || ''),
          door_number: String(o.doorNumber || ''),
          street_name: String(o.streetName || ''),
          town_village: String(o.townVillage || ''),
          city_name: String(o.cityName || ''),
          delivery_state: String(o.deliveryState || ''),
          pincode: String(o.pincode || ''),
          delivery_notes: String(o.deliveryNotes || ''),
          delivery_address: String(o.deliveryAddress || ''),
          items: Array.isArray(o.items) ? o.items : [],
          total_units: Number(o.totalUnits) || 0,
          items_subtotal: Number(o.itemsSubtotal) || 0,
          delivery_charge: Number(o.deliveryCharge) || 0,
          subtotal: Number(o.subtotal) || 0,
          total_savings: Number(o.totalSavings) || 0,
          order_status: String(o.orderStatus || 'New'),
          payment_status: String(o.paymentStatus || 'Pending'),
          payment_mode: String(o.paymentMode || ''),
          payment_utr: String(o.paymentUtr || ''),
          payment_send_count: Number(o.paymentRequestCount ?? o.paymentSendCount) || 0,
          last_payment_requested_at: o.lastPaymentRequestedAt || null,
          paid_at: o.paidAt || null,
          dispatch_details: o.dispatchDetails || null,
          dispatched_at: o.dispatchedAt || null,
          cancellation_reason: String(o.cancellationReason || ''),
          cancelled_at: o.cancelledAt || null,
          refund_details: o.refundDetails || null,
          refunded_at: o.refundedAt || null,
          activity_log: Array.isArray(o.activityLog) ? o.activityLog : [],
          created_at: o.createdAt || new Date().toISOString(),
        }));
        const { error } = await supabaseAdmin.from('orders').upsert(orderRows, { onConflict: 'id' });
        if (error) throw error;
        importedOrders = orderRows.length;
      }

      // 5. Couriers
      if (Array.isArray(body.couriers) && body.couriers.length > 0) {
        const courierRows = body.couriers.map((c: Record<string, unknown>) => ({
          id: String(c.id || `cour-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`),
          name: String(c.name || 'Courier'),
          tracking_url_template: String(c.trackingLink || c.trackingUrlTemplate || ''),
          address: String(c.address || ''),
          customer_care_phone: String(c.customerCarePhone || ''),
        }));
        const { error } = await supabaseAdmin.from('couriers').upsert(courierRows, { onConflict: 'id' });
        if (error) throw error;
        importedCouriers = courierRows.length;
      }

      // 6. Store Settings
      if (body.settings && typeof body.settings === 'object') {
        const s = body.settings as Record<string, unknown>;
        const existingRow = (await fetchStoreSettingsRow(supabaseAdmin)) as Record<string, unknown>;
        const delivery = (s.deliveryCharges && typeof s.deliveryCharges === 'object' ? s.deliveryCharges : {}) as Record<string, unknown>;
        const waNum = String(s.whatsappNumber || '919876543210').replace(/[^\d]/g, '') || '919876543210';
        const socialLinks = sanitizeSocialLinks(s.socialLinks, waNum);
        writeSocialLinksFallbackFile(socialLinks);
        const cleanStatePrices = extractCleanStatePrices(delivery.statePrices);
        const existingMap =
          existingRow.delivery_state_prices && typeof existingRow.delivery_state_prices === 'object'
            ? (existingRow.delivery_state_prices as Record<string, unknown>)
            : {};
        const aliasCheck = sanitizePaymentLinkAlias(s.paymentLinkAlias);
        const paymentAlias = aliasCheck.ok ? aliasCheck.alias : extractPaymentAliasFromSettingsRow(existingRow);
        const preservedStateMap: Record<string, unknown> = {
          ...cleanStatePrices,
          ...(existingMap.__visibility ? { __visibility: existingMap.__visibility } : {}),
          ...(existingMap.__paymentTokens ? { __paymentTokens: existingMap.__paymentTokens } : {}),
          __paymentAlias: paymentAlias,
        };
        const updatePayload: Record<string, unknown> = {
          whatsapp_number: socialLinks.whatsapp || waNum,
          payee_name: String(s.payeeName || 'Neydhal Clothing'),
          upi_id: String(s.upiId || 'neydhalclothing@upi'),
          upi_details: String(s.upiDetails || ''),
          delivery_default_price: Math.max(0, Math.round(Number(delivery.defaultPrice) || 0)),
          delivery_state_prices: preservedStateMap,
          social_links: socialLinks,
          order_deletion_locked: s.orderDeletionLocked !== false,
        };
        let { error } = await supabaseAdmin
          .from('store_settings')
          .update(updatePayload)
          .eq('id', 'default');
        if (error && /social_links/i.test(String(error.message || ''))) {
          delete updatePayload.social_links;
          updatePayload.delivery_state_prices = { ...preservedStateMap, __socialLinks: socialLinks };
          const retry = await supabaseAdmin
            .from('store_settings')
            .update(updatePayload)
            .eq('id', 'default');
          error = retry.error;
        }
        if (error) throw error;
      }

      notifyStoreDataChanged('catalog-updated');
      res.json({
        ok: true,
        imported: {
          categories: importedCategories,
          products: importedProducts,
          orders: importedOrders,
          couriers: importedCouriers,
        },
      });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Local-to-Supabase migration failed: ${diag.rawMessage}`);
      res.status(500).json({ error: diag.friendlyMessage || 'Could not push local data into Supabase.' });
    }
  });

  // =========================================================================
  // SHORT BRANDED PAYMENT LINK RESOLVER (Direct UPI Launch + Auto-Close)
  // =========================================================================
  app.get('*', async (req, res, next) => {
    const cleanPath = String(req.path || '')
      .replace(/\/+/g, '/')
      .replace(/^\/+|\/+$/g, '');
    if (!cleanPath) return next();

    const lowerPath = cleanPath.toLowerCase();
    const firstSeg = lowerPath.split('/')[0] || '';
    if (
      RESERVED_ALIAS_ROOTS.has(firstSeg) ||
      lowerPath.endsWith('.html') ||
      lowerPath.endsWith('.js') ||
      lowerPath.endsWith('.css') ||
      lowerPath.endsWith('.png') ||
      lowerPath.endsWith('.jpg') ||
      lowerPath.endsWith('.jpeg') ||
      lowerPath.endsWith('.webp') ||
      lowerPath.endsWith('.svg') ||
      lowerPath.startsWith('.well-known')
    ) {
      return next();
    }

    const fileReg = readPaymentLinksRegistryFile();
    let settingsRow: Record<string, unknown> | null = rawSettingsCache?.row || null;
    if (supabaseAdmin && !settingsRow) {
      try {
        settingsRow = (await fetchStoreSettingsRow(supabaseAdmin)) as Record<string, unknown>;
        rawSettingsCache = { row: settingsRow, cachedAt: Date.now() };
      } catch {
        settingsRow = null;
      }
    }

    const activeAlias = settingsRow
      ? extractPaymentAliasFromSettingsRow(settingsRow)
      : fileReg.alias || DEFAULT_PAYMENT_LINK_ALIAS;

    let token = '';
    const candidates = [activeAlias.toLowerCase(), DEFAULT_PAYMENT_LINK_ALIAS.toLowerCase(), 'pay'];
    for (const prefix of candidates) {
      if (!prefix) continue;
      if (lowerPath.startsWith(`${prefix}/`)) {
        const remainder = cleanPath.slice(prefix.length + 1);
        if (remainder && !remainder.includes('/') && /^[A-Za-z0-9]{4,24}$/.test(remainder)) {
          token = remainder.toUpperCase();
          break;
        }
      }
    }

    if (!token) return next();

    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');
    res.setHeader('X-Robots-Tag', 'noindex, nofollow');

    try {
      let freshSettings = settingsRow;
      if (supabaseAdmin) {
        try {
          freshSettings = (await fetchStoreSettingsRow(supabaseAdmin)) as Record<string, unknown>;
          rawSettingsCache = { row: freshSettings, cachedAt: Date.now() };
        } catch {
          freshSettings = settingsRow;
        }
      }

      const tokenMap = freshSettings
        ? extractPaymentTokensFromSettingsRow(freshSettings)
        : fileReg.tokens;

      let matchedOrderId = '';
      for (const [ordId, tok] of Object.entries(tokenMap)) {
        if (String(tok || '').toUpperCase() === token) {
          matchedOrderId = ordId;
          break;
        }
      }

      let orderData: {
        orderNumber: string;
        amount: number;
        paymentStatus: string;
        orderStatus: string;
        payeeName: string;
        upiId: string;
      } | null = null;

      if (supabaseAdmin && matchedOrderId) {
        const { data: orderRow, error: orderErr } = await supabaseAdmin
          .from('orders')
          .select('id, order_number, subtotal, payment_status, order_status')
          .eq('id', matchedOrderId)
          .maybeSingle();
        if (!orderErr && orderRow) {
          const r = orderRow as Record<string, unknown>;
          orderData = {
            orderNumber: String(r.order_number || 'NC-ORD'),
            amount: Math.max(0, Math.round(Number(r.subtotal) || 0)),
            paymentStatus: String(r.payment_status || 'Pending'),
            orderStatus: String(r.order_status || 'New'),
            payeeName: String(freshSettings?.payee_name || '').trim() || 'Neydhal Clothing',
            upiId: String(freshSettings?.upi_id || '').trim() || 'neydhalclothing@upi',
          };
        }
      }

      if (!orderData && fileReg.localOrders[token]) {
        const snap = fileReg.localOrders[token];
        orderData = {
          orderNumber: snap.orderNumber || 'NC-ORD',
          amount: Math.max(0, Math.round(Number(snap.amount) || 0)),
          paymentStatus: snap.paymentStatus || 'Pending',
          orderStatus: snap.orderStatus || 'New',
          payeeName: snap.payeeName || String(freshSettings?.payee_name || '').trim() || 'Neydhal Clothing',
          upiId: snap.upiId || String(freshSettings?.upi_id || '').trim() || 'neydhalclothing@upi',
        };
      }

      const renderPaymentHandoffHtml = (opts: {
        statusCode?: number;
        pageTitle: string;
        badgeLabel: string;
        badgeTone: 'plum' | 'emerald' | 'rose' | 'stone';
        heading: string;
        message: string;
        orderNumber?: string;
        amount?: number;
        payeeName?: string;
        upiDeepLink?: string;
      }) => {
        const badgeStyles =
          opts.badgeTone === 'emerald'
            ? 'background:#ECFDF5;color:#065F46;border:1px solid #A7F3D0;'
            : opts.badgeTone === 'rose'
              ? 'background:#FFF1F2;color:#9F1239;border:1px solid #FECDD3;'
              : opts.badgeTone === 'stone'
                ? 'background:#F5F5F4;color:#44403C;border:1px solid #D6D3D1;'
                : 'background:#F3E8FF;color:#431067;border:1px solid #D8B4FE;';
        const safeUpiJson = opts.upiDeepLink ? JSON.stringify(opts.upiDeepLink).replace(/</g, '\\u003c') : '';
        const formattedAmt = opts.amount ? `₹${opts.amount.toLocaleString('en-IN')}` : '';

        return res
          .status(opts.statusCode || 200)
          .setHeader('Content-Type', 'text/html; charset=utf-8')
          .send(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="robots" content="noindex, nofollow" />
  <title>${escapeHtmlServer(opts.pageTitle)} — Neydhal Clothing</title>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Playfair+Display:wght@600;700&family=Plus+Jakarta+Sans:wght@400;500;600;700&display=swap" rel="stylesheet" />
  <style>
    * { box-sizing: border-box; }
    body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px; background: #FAF8F5; color: #1C1917; font-family: 'Plus Jakarta Sans', system-ui, -apple-system, sans-serif; }
    .card { width: 100%; max-width: 440px; background: #FFFFFF; border: 1px solid #E8E2DA; border-radius: 16px; overflow: hidden; box-shadow: 0 10px 28px -12px rgba(67,16,103,0.16); }
    .hdr { background: #431067; color: #FFFFFF; padding: 18px 22px; display: flex; align-items: center; gap: 12px; }
    .hdr img { width: 38px; height: 38px; border-radius: 999px; background: #FFFFFF; padding: 2px; object-fit: contain; flex-shrink: 0; }
    .hdr-title { font-family: 'Playfair Display', Georgia, serif; font-size: 19px; font-weight: 600; margin: 0; }
    .hdr-sub { font-size: 11px; color: #E9D5FF; margin: 2px 0 0; letter-spacing: 0.04em; text-transform: uppercase; }
    .body { padding: 24px 22px; text-align: center; }
    .badge { display: inline-block; padding: 4px 10px; border-radius: 6px; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; ${badgeStyles} }
    h1 { font-family: 'Playfair Display', Georgia, serif; font-size: 24px; line-height: 1.25; margin: 14px 0 8px; color: #1C1917; }
    .desc { font-size: 14px; line-height: 1.55; color: #57534E; margin: 0 0 18px; }
    .summary { background: #FAF8F5; border: 1px solid #E8E2DA; border-radius: 12px; padding: 14px 16px; margin-bottom: 18px; text-align: left; }
    .row { display: flex; justify-content: space-between; align-items: baseline; gap: 12px; font-size: 13px; padding: 4px 0; }
    .lbl { color: #78716C; font-weight: 500; }
    .val { color: #1C1917; font-weight: 600; font-variant-numeric: tabular-nums; }
    .amt { font-size: 20px; font-weight: 700; color: #431067; font-variant-numeric: tabular-nums; }
    .btn { display: inline-flex; width: 100%; align-items: center; justify-content: center; gap: 8px; padding: 13px 18px; border-radius: 10px; font-size: 14px; font-weight: 600; text-decoration: none; background: #431067; color: #FFFFFF; transition: background 0.15s ease; }
    .btn:hover { background: #2F094B; }
    .btn-secondary { display: inline-block; margin-top: 12px; font-size: 13px; font-weight: 600; color: #431067; text-decoration: underline; text-underline-offset: 3px; }
    .note { margin-top: 14px; font-size: 12px; color: #78716C; line-height: 1.5; }
  </style>
</head>
<body>
  <main class="card">
    <header class="hdr">
      <img src="/assets/aistudio/Polished_Gold_Celtic_Knot_Emblem__1__f63ff82e.png" alt="Neydhal Clothing" />
      <div>
        <p class="hdr-title">Neydhal Clothing</p>
        <p class="hdr-sub">Order Payment Link</p>
      </div>
    </header>
    <section class="body">
      <span class="badge">${escapeHtmlServer(opts.badgeLabel)}</span>
      <h1>${escapeHtmlServer(opts.heading)}</h1>
      <p class="desc">${escapeHtmlServer(opts.message)}</p>
      ${
        opts.orderNumber
          ? `<div class="summary">
              <div class="row"><span class="lbl">Order Number</span><span class="val">${escapeHtmlServer(opts.orderNumber)}</span></div>
              ${opts.payeeName ? `<div class="row"><span class="lbl">Payee Name</span><span class="val">${escapeHtmlServer(opts.payeeName)}</span></div>` : ''}
              ${formattedAmt ? `<div class="row" style="border-top:1px solid #E8E2DA;margin-top:6px;padding-top:8px;"><span class="lbl">Amount Payable</span><span class="amt">${escapeHtmlServer(formattedAmt)}</span></div>` : ''}
            </div>`
          : ''
      }
      ${
        opts.upiDeepLink
          ? `<a id="upi-launch-btn" class="btn" href="${escapeHtmlServer(opts.upiDeepLink)}">Open UPI App Now</a>
             <p class="note">You are being redirected to your installed UPI app (GPay, PhonePe, Paytm, BHIM). If it didn&rsquo;t open automatically, tap the button above on your mobile phone.</p>
             <a class="btn-secondary" href="/">Back to Neydhal Clothing Store</a>`
          : `<a class="btn" href="/">Visit Neydhal Clothing Store</a>`
      }
    </section>
  </main>
  ${
    opts.upiDeepLink
      ? `<script>
          (function () {
            var target = ${safeUpiJson};
            function launch() {
              try { window.location.href = target; } catch (_) {}
            }
            if (document.readyState === 'loading') {
              document.addEventListener('DOMContentLoaded', function () { setTimeout(launch, 40); });
            } else {
              setTimeout(launch, 40);
            }
          })();
        </script>`
      : ''
  }
</body>
</html>`);
      };

      if (!orderData) {
        renderPaymentHandoffHtml({
          statusCode: 404,
          pageTitle: 'Payment Link Not Found',
          badgeLabel: 'Link Unavailable',
          badgeTone: 'stone',
          heading: 'Payment Link Not Found',
          message:
            'This short payment link could not be found or is no longer valid. Please contact Neydhal Clothing on WhatsApp if you need a fresh link.',
        });
        return;
      }

      const isPaid =
        orderData.paymentStatus === 'Paid' || orderData.orderStatus === 'Paid';
      const isCancelledOrRefunded =
        orderData.orderStatus === 'Cancelled' ||
        orderData.orderStatus === 'Refunded' ||
        orderData.paymentStatus === 'Refunded';

      if (isPaid) {
        renderPaymentHandoffHtml({
          statusCode: 200,
          pageTitle: 'Payment Already Completed',
          badgeLabel: 'Paid · Link Closed',
          badgeTone: 'emerald',
          heading: 'Payment Already Received',
          message:
            'This payment link is now closed because payment for this order has already been completed.',
          orderNumber: orderData.orderNumber,
          amount: orderData.amount,
          payeeName: orderData.payeeName,
        });
        return;
      }

      if (isCancelledOrRefunded || orderData.amount <= 0) {
        renderPaymentHandoffHtml({
          statusCode: 410,
          pageTitle: 'Payment Link Closed',
          badgeLabel: 'Closed · Cancelled',
          badgeTone: 'rose',
          heading: 'Payment Link Closed',
          message:
            'This order has been cancelled or closed, so online payments are no longer accepted on this link.',
          orderNumber: orderData.orderNumber,
          payeeName: orderData.payeeName,
        });
        return;
      }

      const upiParams = [
        `pa=${encodeURIComponent(orderData.upiId)}`,
        `pn=${encodeURIComponent(orderData.payeeName)}`,
        `am=${encodeURIComponent(String(orderData.amount))}`,
        'cu=INR',
        `tn=${encodeURIComponent(`Neydhal Clothing - Order ${orderData.orderNumber}`)}`,
      ];
      const upiDeepLink = `upi://pay?${upiParams.join('&')}`;

      renderPaymentHandoffHtml({
        statusCode: 200,
        pageTitle: `Pay ${orderData.orderNumber}`,
        badgeLabel: 'Opening UPI Payment',
        badgeTone: 'plum',
        heading: 'Redirecting to Your UPI App',
        message: 'Confirm and complete your order payment directly in your preferred UPI app.',
        orderNumber: orderData.orderNumber,
        amount: orderData.amount,
        payeeName: orderData.payeeName,
        upiDeepLink,
      });
    } catch (err) {
      console.error('Short payment link resolution error:', err);
      next();
    }
  });

  return app;
}

async function startServer(): Promise<void> {
  const app = createApiApp();

  if (isProduction) {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
  } else {
    const viteModuleName = 'vite';
    const { createServer: createViteServer } = (await import(
      /* @vite-ignore */ viteModuleName
    )) as typeof import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'mpa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server listening on http://0.0.0.0:${PORT}`);
  });
}

if (!isVercel) {
  startServer().catch((err) => {
    console.error('Failed to start server:', err);
    process.exit(1);
  });
}
