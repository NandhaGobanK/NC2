import express from 'express';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import dotenv from 'dotenv';
import { createClient, type SupabaseClient } from '@supabase/supabase-js';
import * as webpush from 'web-push';
import PDFDocument from 'pdfkit';
import { trackStCourierAwb, type StCourierTrackingResult } from './lib/tracking/stcourier.ts';

dotenv.config();

const __dirname =
  typeof import.meta !== 'undefined' && import.meta.url
    ? path.dirname(fileURLToPath(import.meta.url))
    : process.cwd();
function resolveCliArg(flag: string): string {
  const argv = process.argv.slice(2);
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === flag && i + 1 < argv.length) {
      return String(argv[i + 1] || '').trim();
    }
    if (arg.startsWith(`${flag}=`)) {
      return arg.slice(flag.length + 1).trim();
    }
  }
  return '';
}

const isProduction = process.env.NODE_ENV === 'production';
const isVercel = Boolean(process.env.VERCEL);
const cliPort = Number(resolveCliArg('--port'));
const envPort = Number(process.env.PORT);
const PORT =
  Number.isInteger(cliPort) && cliPort > 0 && cliPort < 65536
    ? cliPort
    : Number.isInteger(envPort) && envPort > 0 && envPort < 65536
      ? envPort
      : 3000;
const HOST = resolveCliArg('--host') || '0.0.0.0';

const DATA_DIR = path.resolve(__dirname, '.data');
const AUTH_STORE_FILE = path.resolve(DATA_DIR, 'admin-auth.json');
const STAFF_AUTH_STORE_FILE = path.resolve(DATA_DIR, 'staff-auth.json');
const CUSTOMER_AUTH_STORE_FILE = path.resolve(DATA_DIR, 'customer-auth.json');
const CUSTOMER_SESSIONS_STORE_FILE = path.resolve(DATA_DIR, 'customer-sessions.json');
const SCHEMA_SQL_FILE = path.resolve(__dirname, 'supabase', 'schema.sql');
const SESSION_SECRET_FILE = path.resolve(DATA_DIR, 'session-secret');
const SESSION_COOKIE_NAME = 'nc_admin_session';
const STAFF_SESSION_COOKIE_NAME = 'nc_staff_session';
const CUSTOMER_SESSION_COOKIE_NAME = 'nc_customer_session';
const CUSTOMER_GOOGLE_PENDING_COOKIE = 'nc_customer_google_pending';
const OAUTH_STATE_COOKIE_NAME = 'oauth_state_nonce';
const SESSION_TTL_SECONDS = 60 * 60 * 12; // 12 hours
const CUSTOMER_SESSION_TTL_SECONDS = 60 * 60 * 24 * 7; // 7 days
const OAUTH_STATE_TTL_MS = 10 * 60 * 1000; // 10 minutes
const MAX_PENDING_OAUTH_STATES = 1000;
const ST_TRACKING_STORE_FILE = path.resolve(DATA_DIR, 'st-tracking-cache.json');
const ST_TRACKING_CACHE_TTL_MS = 45 * 60 * 1000; // 45 minutes
const ST_COURIER_FALLBACK_URL = 'https://stcourier.com/track/shipment';
const ST_AWB_REGEX = /^\d{8,15}$/;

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

const R2_ACCOUNT_ID = stripWrappingQuotes(process.env.R2_ACCOUNT_ID || '');
const R2_ACCESS_KEY_ID = stripWrappingQuotes(process.env.R2_ACCESS_KEY_ID || '');
const R2_SECRET_ACCESS_KEY = stripWrappingQuotes(process.env.R2_SECRET_ACCESS_KEY || '');
const R2_BUCKET_NAME = stripWrappingQuotes(process.env.R2_BUCKET_NAME || '');
const R2_PUBLIC_BASE_URL = stripWrappingQuotes(process.env.R2_PUBLIC_BASE_URL || '').replace(/\/+$/, '');
const R2_CATALOG_KEY = 'catalog/bootstrap.json';

const RAZORPAY_KEY_ID = stripWrappingQuotes(process.env.RAZORPAY_KEY_ID || '');
const RAZORPAY_KEY_SECRET = stripWrappingQuotes(process.env.RAZORPAY_KEY_SECRET || '');
const RAZORPAY_WEBHOOK_SECRET = stripWrappingQuotes(process.env.RAZORPAY_WEBHOOK_SECRET || '');

const GOOGLE_CLIENT_ID = stripWrappingQuotes(process.env['GOOGLE_CLIENT_ID'] || '');
const GOOGLE_CLIENT_SECRET = stripWrappingQuotes(process.env['GOOGLE_CLIENT_SECRET'] || '');

function isGoogleOAuthConfigured(): boolean {
  return Boolean(GOOGLE_CLIENT_ID && GOOGLE_CLIENT_SECRET);
}

const GOOGLE_JWKS_URL = 'https://www.googleapis.com/oauth2/v3/certs';

interface GoogleJwkKey {
  kid?: string;
  kty?: string;
  alg?: string;
  use?: string;
  n?: string;
  e?: string;
}

interface VerifiedGoogleIdTokenPayload {
  sub: string;
  email: string;
  name: string;
  picture: string;
  emailVerified: boolean;
}

let googleJwksCache: { keys: GoogleJwkKey[]; expiresAt: number; lastFetchAt: number } | null = null;
let googleJwksFetchInFlight: Promise<GoogleJwkKey[]> | null = null;

function parseMaxAgeSeconds(cacheControl: string | null): number {
  if (!cacheControl) return 3600;
  const match = cacheControl.match(/max-age=(\d+)/i);
  if (!match) return 3600;
  const parsed = Number.parseInt(match[1], 10);
  if (!Number.isFinite(parsed) || parsed < 60) return 60;
  return Math.min(parsed, 86400);
}

async function fetchGooglePublicKeys(forceRefresh = false): Promise<GoogleJwkKey[]> {
  const now = Date.now();
  if (!forceRefresh && googleJwksCache && googleJwksCache.expiresAt > now && googleJwksCache.keys.length > 0) {
    return googleJwksCache.keys;
  }
  if (forceRefresh && googleJwksCache && now - googleJwksCache.lastFetchAt < 5000 && googleJwksCache.keys.length > 0) {
    return googleJwksCache.keys;
  }
  if (googleJwksFetchInFlight) {
    return googleJwksFetchInFlight;
  }

  const run = (async () => {
    const resp = await fetch(GOOGLE_JWKS_URL, {
      method: 'GET',
      headers: { Accept: 'application/json' },
    });
    if (!resp.ok) {
      throw new Error(`Failed to fetch Google OAuth 2.0 public keys (${resp.status})`);
    }
    const json = (await resp.json().catch(() => null)) as { keys?: GoogleJwkKey[] } | null;
    const keys = Array.isArray(json?.keys) ? json.keys.filter((k) => Boolean(k && k.kid && k.kty)) : [];
    if (keys.length === 0) {
      throw new Error('Google OAuth 2.0 public keys response contained no usable keys');
    }
    const ttlMs = parseMaxAgeSeconds(resp.headers.get('cache-control')) * 1000;
    const fetchedAt = Date.now();
    googleJwksCache = {
      keys,
      lastFetchAt: fetchedAt,
      expiresAt: fetchedAt + ttlMs,
    };
    return keys;
  })();

  googleJwksFetchInFlight = run;
  try {
    return await run;
  } finally {
    if (googleJwksFetchInFlight === run) {
      googleJwksFetchInFlight = null;
    }
  }
}

async function verifyGoogleIdToken(idToken: string): Promise<VerifiedGoogleIdTokenPayload | null> {
  const cleanToken = typeof idToken === 'string' ? idToken.trim() : '';
  if (!cleanToken || !GOOGLE_CLIENT_ID) return null;
  const parts = cleanToken.split('.');
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, sigB64] = parts;
  if (!headerB64 || !payloadB64 || !sigB64) return null;

  let header: { alg?: string; kid?: string } | null = null;
  let payload: {
    iss?: string;
    aud?: string | string[];
    azp?: string;
    sub?: string;
    email?: string;
    email_verified?: boolean | string;
    name?: string;
    picture?: string;
    exp?: number;
    nbf?: number;
  } | null = null;

  try {
    header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8')) as { alg?: string; kid?: string };
    payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
  } catch {
    return null;
  }

  if (!header || header.alg !== 'RS256' || !header.kid) return null;
  if (!payload || typeof payload !== 'object') return null;

  let keys: GoogleJwkKey[];
  try {
    keys = await fetchGooglePublicKeys(false);
    if (!keys.some((k) => k.kid === header!.kid)) {
      keys = await fetchGooglePublicKeys(true);
    }
  } catch (err) {
    console.error('[Google JWKS] Public key lookup failed:', err instanceof Error ? err.message : err);
    return null;
  }

  const matchedKey = keys.find(
    (k) => k.kid === header!.kid && k.kty === 'RSA' && (!k.use || k.use === 'sig')
  );
  if (!matchedKey) return null;

  try {
    const publicKey = crypto.createPublicKey({
      key: matchedKey as unknown as crypto.JsonWebKey,
      format: 'jwk',
    });
    const signedContent = Buffer.from(`${headerB64}.${payloadB64}`, 'utf8');
    const signatureBuf = Buffer.from(sigB64, 'base64url');
    const sigValid = crypto.verify('RSA-SHA256', signedContent, publicKey, signatureBuf);
    if (!sigValid) return null;
  } catch {
    return null;
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const validIssuer =
    payload.iss === 'https://accounts.google.com' || payload.iss === 'accounts.google.com';
  const audList = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  const validAudience = audList.includes(GOOGLE_CLIENT_ID);
  const validExp = typeof payload.exp === 'number' && payload.exp > nowSec - 60;
  const validNbf = payload.nbf === undefined || (typeof payload.nbf === 'number' && payload.nbf <= nowSec + 60);
  const sub = String(payload.sub || '').trim();
  const email = String(payload.email || '').trim().toLowerCase();
  const emailVerified = payload.email_verified === true || payload.email_verified === 'true';

  if (!validIssuer || !validAudience || !validExp || !validNbf || !sub || !email || !emailVerified) {
    return null;
  }

  return {
    sub,
    email,
    name: String(payload.name || '').trim().slice(0, 100),
    picture: String(payload.picture || '').trim(),
    emailVerified: true,
  };
}

function maskEmailForDisplay(rawEmail: unknown): string {
  const email = String(rawEmail || '').trim().toLowerCase();
  const atIdx = email.indexOf('@');
  if (atIdx <= 0) return '';
  const local = email.slice(0, atIdx);
  const domain = email.slice(atIdx + 1);
  if (!domain) return '';
  if (local.length <= 2) {
    return `${local[0]}***@${domain}`;
  }
  return `${local.slice(0, 2)}***${local.slice(-1)}@${domain}`;
}

function getRazorpayConfigStatus() {
  const configured = Boolean(RAZORPAY_KEY_ID && RAZORPAY_KEY_SECRET);
  const webhookConfigured = Boolean(RAZORPAY_WEBHOOK_SECRET);
  const mode: 'live' | 'test' | 'unconfigured' = !configured
    ? 'unconfigured'
    : RAZORPAY_KEY_ID.startsWith('rzp_live_')
      ? 'live'
      : 'test';
  const maskedKeyId = RAZORPAY_KEY_ID
    ? RAZORPAY_KEY_ID.length > 12
      ? `${RAZORPAY_KEY_ID.slice(0, 10)}••••${RAZORPAY_KEY_ID.slice(-4)}`
      : RAZORPAY_KEY_ID
    : '';
  return {
    configured,
    webhookConfigured,
    keyId: configured ? RAZORPAY_KEY_ID : '',
    maskedKeyId,
    mode,
  };
}

function timingSafeHexEqual(expectedHex: string, actualHex: string): boolean {
  const cleanExpected = String(expectedHex || '').trim().toLowerCase();
  const cleanActual = String(actualHex || '').trim().toLowerCase();
  if (!cleanExpected || !cleanActual || cleanExpected.length !== cleanActual.length) {
    return false;
  }
  const bufA = Buffer.from(cleanExpected, 'utf8');
  const bufB = Buffer.from(cleanActual, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function verifyRazorpayPaymentSignature(
  razorpayOrderId: string,
  razorpayPaymentId: string,
  razorpaySignature: string
): boolean {
  if (!RAZORPAY_KEY_SECRET || !razorpayOrderId || !razorpayPaymentId || !razorpaySignature) {
    return false;
  }
  const expected = crypto
    .createHmac('sha256', RAZORPAY_KEY_SECRET)
    .update(`${razorpayOrderId}|${razorpayPaymentId}`, 'utf8')
    .digest('hex');
  return timingSafeHexEqual(expected, razorpaySignature);
}

function verifyRazorpayWebhookSignature(rawBody: Buffer | string, signatureHeader: string): boolean {
  if (!RAZORPAY_WEBHOOK_SECRET || !signatureHeader) return false;
  const payloadBuf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(String(rawBody || ''), 'utf8');
  if (payloadBuf.length === 0) return false;
  const expected = crypto
    .createHmac('sha256', RAZORPAY_WEBHOOK_SECRET)
    .update(payloadBuf)
    .digest('hex');
  return timingSafeHexEqual(expected, signatureHeader);
}

async function razorpayApiRequest<T = Record<string, unknown>>(
  method: 'GET' | 'POST',
  apiPath: string,
  body?: Record<string, unknown>
): Promise<T> {
  if (!RAZORPAY_KEY_ID || !RAZORPAY_KEY_SECRET) {
    throw new Error('Razorpay API credentials are not configured on the server.');
  }
  const authToken = Buffer.from(`${RAZORPAY_KEY_ID}:${RAZORPAY_KEY_SECRET}`, 'utf8').toString('base64');
  const resp = await fetch(`https://api.razorpay.com/v1${apiPath}`, {
    method,
    headers: {
      Authorization: `Basic ${authToken}`,
      'Content-Type': 'application/json',
    },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(15000),
  });
  const text = await resp.text().catch(() => '');
  let parsed: Record<string, unknown> = {};
  if (text) {
    try {
      parsed = JSON.parse(text) as Record<string, unknown>;
    } catch {
      parsed = {};
    }
  }
  if (!resp.ok) {
    const rzpErr = parsed.error && typeof parsed.error === 'object' ? (parsed.error as Record<string, unknown>) : null;
    const msg = String(rzpErr?.description || rzpErr?.reason || parsed.message || `Razorpay API error (${resp.status})`);
    throw new Error(msg);
  }
  return parsed as T;
}

function formatRazorpayMethodLabel(method: unknown): string {
  const raw = String(method || '').trim().toLowerCase();
  if (!raw) return 'Razorpay';
  if (raw === 'upi') return 'Razorpay (UPI)';
  if (raw === 'card') return 'Razorpay (Card)';
  if (raw === 'netbanking') return 'Razorpay (NetBanking)';
  if (raw === 'wallet') return 'Razorpay (Wallet)';
  if (raw === 'emi') return 'Razorpay (EMI)';
  if (raw === 'paylater') return 'Razorpay (Pay Later)';
  return `Razorpay (${raw.charAt(0).toUpperCase()}${raw.slice(1)})`;
}

function extractRazorpayOrderIdFromLog(activityLog: unknown[]): string {
  for (let i = activityLog.length - 1; i >= 0; i -= 1) {
    const rec = activityLog[i];
    if (!rec || typeof rec !== 'object') continue;
    const details = String((rec as Record<string, unknown>).details || '');
    const m = details.match(/\b(order_[A-Za-z0-9]+)\b/);
    if (m && m[1]) return m[1];
  }
  return '';
}

function isValidR2PublicBaseUrl(rawUrl: string): boolean {
  if (!rawUrl) return false;
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return false;
    const host = parsed.hostname.toLowerCase();
    if (
      host === 'localhost' ||
      host === '127.0.0.1' ||
      host === '::1' ||
      host.startsWith('169.254.') ||
      host.startsWith('10.') ||
      host.startsWith('192.168.')
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

function isR2Configured(): boolean {
  return Boolean(
    R2_ACCOUNT_ID &&
      /^[a-z0-9-]{8,64}$/i.test(R2_ACCOUNT_ID) &&
      R2_ACCESS_KEY_ID &&
      R2_SECRET_ACCESS_KEY &&
      R2_BUCKET_NAME &&
      /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(R2_BUCKET_NAME) &&
      isValidR2PublicBaseUrl(R2_PUBLIC_BASE_URL)
  );
}

function encodeR2ObjectKey(key: string): string {
  return key
    .split('/')
    .filter(Boolean)
    .map((seg) => encodeURIComponent(seg))
    .join('/');
}

function hmacSha256(key: string | Buffer, data: string): Buffer {
  return crypto.createHmac('sha256', key).update(data, 'utf8').digest();
}

function sha256Hex(data: string | Buffer): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

async function r2PutObject(
  objectKey: string,
  body: Buffer,
  contentType: string,
  cacheControl: string
): Promise<string> {
  if (!isR2Configured()) {
    throw new Error('Cloudflare R2 environment variables are not configured.');
  }
  const cleanKey = objectKey.replace(/^\/+/, '');
  const encodedKey = encodeR2ObjectKey(cleanKey);
  if (!encodedKey) {
    throw new Error('Invalid R2 object key.');
  }

  const host = `${R2_ACCOUNT_ID}.r2.cloudflarestorage.com`;
  const canonicalUri = `/${encodeURIComponent(R2_BUCKET_NAME)}/${encodedKey}`;
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = sha256Hex(body);
  const region = 'auto';
  const service = 's3';

  const canonicalHeaders =
    `cache-control:${cacheControl}\n` +
    `content-type:${contentType}\n` +
    `host:${host}\n` +
    `x-amz-content-sha256:${payloadHash}\n` +
    `x-amz-date:${amzDate}\n`;
  const signedHeaders = 'cache-control;content-type;host;x-amz-content-sha256;x-amz-date';
  const canonicalRequest = [
    'PUT',
    canonicalUri,
    '',
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join('\n');

  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest),
  ].join('\n');

  const kDate = hmacSha256(`AWS4${R2_SECRET_ACCESS_KEY}`, dateStamp);
  const kRegion = hmacSha256(kDate, region);
  const kService = hmacSha256(kRegion, service);
  const kSigning = hmacSha256(kService, 'aws4_request');
  const signature = crypto
    .createHmac('sha256', kSigning)
    .update(stringToSign, 'utf8')
    .digest('hex');

  const authorization =
    `AWS4-HMAC-SHA256 Credential=${R2_ACCESS_KEY_ID}/${credentialScope}, ` +
    `SignedHeaders=${signedHeaders}, Signature=${signature}`;

  const endpointUrl = `https://${host}${canonicalUri}`;
  const resp = await fetch(endpointUrl, {
    method: 'PUT',
    headers: {
      'Cache-Control': cacheControl,
      'Content-Type': contentType,
      Host: host,
      'x-amz-content-sha256': payloadHash,
      'x-amz-date': amzDate,
      Authorization: authorization,
    },
    body: new Uint8Array(body),
    signal: AbortSignal.timeout(15000),
  });

  if (!resp.ok) {
    const errText = await resp.text().catch(() => '');
    throw new Error(`R2 upload failed (${resp.status}): ${errText.slice(0, 200) || resp.statusText}`);
  }

  return `${R2_PUBLIC_BASE_URL}/${encodedKey}`;
}

async function r2GetObject(objectKey: string): Promise<Buffer | null> {
  if (!isR2Configured()) return null;
  const cleanKey = objectKey.replace(/^\/+/, '');
  const encodedKey = encodeR2ObjectKey(cleanKey);
  if (!encodedKey) return null;

  const host = `${R2_ACCOUNT_ID}.r2.cloudflarestorage.com`;
  const canonicalUri = `/${encodeURIComponent(R2_BUCKET_NAME)}/${encodedKey}`;
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = sha256Hex('');
  const region = 'auto';
  const service = 's3';

  const canonicalHeaders =
    `host:${host}\n` +
    `x-amz-content-sha256:${payloadHash}\n` +
    `x-amz-date:${amzDate}\n`;
  const signedHeaders = 'host;x-amz-content-sha256;x-amz-date';
  const canonicalRequest = [
    'GET',
    canonicalUri,
    '',
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join('\n');

  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest),
  ].join('\n');

  const kDate = hmacSha256(`AWS4${R2_SECRET_ACCESS_KEY}`, dateStamp);
  const kRegion = hmacSha256(kDate, region);
  const kService = hmacSha256(kRegion, service);
  const kSigning = hmacSha256(kService, 'aws4_request');
  const signature = crypto
    .createHmac('sha256', kSigning)
    .update(stringToSign, 'utf8')
    .digest('hex');

  const authorization =
    `AWS4-HMAC-SHA256 Credential=${R2_ACCESS_KEY_ID}/${credentialScope}, ` +
    `SignedHeaders=${signedHeaders}, Signature=${signature}`;

  const endpointUrl = `https://${host}${canonicalUri}`;
  const resp = await fetch(endpointUrl, {
    method: 'GET',
    cache: 'no-store',
    headers: {
      Host: host,
      'x-amz-content-sha256': payloadHash,
      'x-amz-date': amzDate,
      Authorization: authorization,
    },
    signal: AbortSignal.timeout(4000),
  });

  if (resp.status === 404) return null;
  if (!resp.ok) {
    throw new Error(`R2 GET failed (${resp.status})`);
  }
  const ab = await resp.arrayBuffer();
  return Buffer.from(ab);
}

const MAX_R2_IMAGE_BYTES = 5 * 1024 * 1024; // 5 MB

function resolveAllowedImageFormat(rawType: string): { contentType: string; ext: string } | null {
  const clean = String(rawType || '').split(';')[0].trim().toLowerCase();
  if (clean === 'image/jpeg' || clean === 'image/jpg') {
    return { contentType: 'image/jpeg', ext: 'jpg' };
  }
  if (clean === 'image/png') {
    return { contentType: 'image/png', ext: 'png' };
  }
  if (clean === 'image/webp') {
    return { contentType: 'image/webp', ext: 'webp' };
  }
  if (clean === 'image/avif') {
    return { contentType: 'image/avif', ext: 'avif' };
  }
  if (clean === 'image/gif') {
    return { contentType: 'image/gif', ext: 'gif' };
  }
  return null;
}

function createR2PresignedPutUrl(
  objectKey: string,
  expiresSeconds = 300
): { uploadUrl: string; publicUrl: string } {
  if (!isR2Configured()) {
    throw new Error('Cloudflare R2 environment variables are not configured.');
  }
  const cleanKey = objectKey.replace(/^\/+/, '');
  const encodedKey = encodeR2ObjectKey(cleanKey);
  if (!encodedKey) {
    throw new Error('Invalid R2 object key.');
  }

  const safeExpires = Math.max(60, Math.min(900, Math.round(expiresSeconds)));
  const host = `${R2_ACCOUNT_ID}.r2.cloudflarestorage.com`;
  const canonicalUri = `/${encodeURIComponent(R2_BUCKET_NAME)}/${encodedKey}`;
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const region = 'auto';
  const service = 's3';
  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;

  const canonicalQuery = [
    ['X-Amz-Algorithm', 'AWS4-HMAC-SHA256'],
    ['X-Amz-Credential', `${R2_ACCESS_KEY_ID}/${credentialScope}`],
    ['X-Amz-Date', amzDate],
    ['X-Amz-Expires', String(safeExpires)],
    ['X-Amz-SignedHeaders', 'host'],
  ]
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join('&');

  const canonicalHeaders = `host:${host}\n`;
  const signedHeaders = 'host';
  const canonicalRequest = [
    'PUT',
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    signedHeaders,
    'UNSIGNED-PAYLOAD',
  ].join('\n');

  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest),
  ].join('\n');

  const kDate = hmacSha256(`AWS4${R2_SECRET_ACCESS_KEY}`, dateStamp);
  const kRegion = hmacSha256(kDate, region);
  const kService = hmacSha256(kRegion, service);
  const kSigning = hmacSha256(kService, 'aws4_request');
  const signature = crypto
    .createHmac('sha256', kSigning)
    .update(stringToSign, 'utf8')
    .digest('hex');

  return {
    uploadUrl: `https://${host}${canonicalUri}?${canonicalQuery}&X-Amz-Signature=${signature}`,
    publicUrl: `${R2_PUBLIC_BASE_URL}/${encodedKey}`,
  };
}

function extractR2ObjectKeyFromUrl(rawUrl: string): string | null {
  if (!isR2Configured()) return null;
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed || trimmed.startsWith('data:')) return null;
  try {
    const parsedUrl = new URL(trimmed);
    const baseUrl = new URL(R2_PUBLIC_BASE_URL);
    if (parsedUrl.origin.toLowerCase() !== baseUrl.origin.toLowerCase()) {
      return null;
    }
    const basePath = baseUrl.pathname.replace(/\/+$/, '');
    let relPath = parsedUrl.pathname;
    if (basePath) {
      if (relPath !== basePath && !relPath.startsWith(`${basePath}/`)) {
        return null;
      }
      relPath = relPath.slice(basePath.length);
    }
    const cleanRel = relPath.replace(/^\/+/, '');
    if (!cleanRel) return null;
    const decodedKey = cleanRel
      .split('/')
      .filter(Boolean)
      .map((seg) => {
        try {
          return decodeURIComponent(seg);
        } catch {
          return seg;
        }
      })
      .join('/');
    if (!decodedKey || decodedKey === R2_CATALOG_KEY || decodedKey.startsWith('catalog/')) {
      return null;
    }
    return decodedKey;
  } catch {
    return null;
  }
}

async function r2DeleteObject(objectKey: string): Promise<boolean> {
  if (!isR2Configured()) return false;
  const cleanKey = objectKey.replace(/^\/+/, '');
  if (!cleanKey || cleanKey === R2_CATALOG_KEY || cleanKey.startsWith('catalog/')) {
    return false;
  }
  const encodedKey = encodeR2ObjectKey(cleanKey);
  if (!encodedKey) return false;

  const host = `${R2_ACCOUNT_ID}.r2.cloudflarestorage.com`;
  const canonicalUri = `/${encodeURIComponent(R2_BUCKET_NAME)}/${encodedKey}`;
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = sha256Hex('');
  const region = 'auto';
  const service = 's3';

  const canonicalHeaders =
    `host:${host}\n` +
    `x-amz-content-sha256:${payloadHash}\n` +
    `x-amz-date:${amzDate}\n`;
  const signedHeaders = 'host;x-amz-content-sha256;x-amz-date';
  const canonicalRequest = [
    'DELETE',
    canonicalUri,
    '',
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join('\n');

  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest),
  ].join('\n');

  const kDate = hmacSha256(`AWS4${R2_SECRET_ACCESS_KEY}`, dateStamp);
  const kRegion = hmacSha256(kDate, region);
  const kService = hmacSha256(kRegion, service);
  const kSigning = hmacSha256(kService, 'aws4_request');
  const signature = crypto
    .createHmac('sha256', kSigning)
    .update(stringToSign, 'utf8')
    .digest('hex');

  const authorization =
    `AWS4-HMAC-SHA256 Credential=${R2_ACCESS_KEY_ID}/${credentialScope}, ` +
    `SignedHeaders=${signedHeaders}, Signature=${signature}`;

  const endpointUrl = `https://${host}${canonicalUri}`;
  const resp = await fetch(endpointUrl, {
    method: 'DELETE',
    headers: {
      Host: host,
      'x-amz-content-sha256': payloadHash,
      'x-amz-date': amzDate,
      Authorization: authorization,
    },
    signal: AbortSignal.timeout(10000),
  });

  if (!resp.ok && resp.status !== 404) {
    const errText = await resp.text().catch(() => '');
    throw new Error(`R2 delete failed (${resp.status}): ${errText.slice(0, 200) || resp.statusText}`);
  }
  return true;
}

async function deleteR2MediaUrlsIfUnused(rawUrls: Array<string | null | undefined>): Promise<number> {
  if (!isR2Configured() || !supabaseAdmin) return 0;
  const candidateMap = new Map<string, string>(); // key -> trimmed URL
  for (const raw of rawUrls) {
    const cleanUrl = String(raw || '').trim();
    if (!cleanUrl) continue;
    const key = extractR2ObjectKeyFromUrl(cleanUrl);
    if (key && !candidateMap.has(cleanUrl)) {
      candidateMap.set(cleanUrl, key);
    }
  }
  if (candidateMap.size === 0) return 0;

  const candidateUrls = Array.from(candidateMap.keys());
  const stillUsedSet = new Set<string>();
  try {
    const [prodRefRes, catRefRes, settingsRefRow] = await Promise.all([
      (async () => {
        const selectCols = productsImagesColumnSupported ? 'image_url, images' : 'image_url';
        const first = await supabaseAdmin!
          .from('products')
          .select(selectCols)
          .limit(1000);
        if (first.error && isMissingImagesColumnError(first.error)) {
          productsImagesColumnSupported = false;
          return supabaseAdmin!.from('products').select('image_url').limit(1000);
        }
        return first;
      })(),
      supabaseAdmin.from('categories').select('image_url').in('image_url', candidateUrls).limit(200),
      fetchStoreSettingsRow(supabaseAdmin, 'public').catch(() => null),
    ]);
    for (const row of prodRefRes.data || []) {
      const rec = row as Record<string, unknown>;
      const u = String(rec.image_url || '').trim();
      if (u) stillUsedSet.add(u);
      if (Array.isArray(rec.images)) {
        for (const img of rec.images) {
          const clean = String(img || '').trim();
          if (clean) stillUsedSet.add(clean);
        }
      }
    }
    if (settingsRefRow) {
      const fbMap = extractFallbackProductImagesMap(settingsRefRow);
      Object.values(fbMap).forEach((arr) => {
        arr.forEach((u) => {
          const clean = String(u || '').trim();
          if (clean) stillUsedSet.add(clean);
        });
      });
      const activeBanners = extractHomeBannersFromSettingsRow(settingsRefRow);
      activeBanners.forEach((banner) => {
        const clean = String(banner.imageUrl || '').trim();
        if (clean) stillUsedSet.add(clean);
      });
      const activeSellerTaxProfile = extractSellerTaxProfileFromSettingsRow(settingsRefRow);
      if (activeSellerTaxProfile.signatureImageUrl) {
        stillUsedSet.add(String(activeSellerTaxProfile.signatureImageUrl).trim());
      }
    }
    for (const row of catRefRes.data || []) {
      const u = String((row as Record<string, unknown>).image_url || '').trim();
      if (u) stillUsedSet.add(u);
    }
  } catch (err) {
    console.warn('[R2] Could not verify unused references before delete:', err instanceof Error ? err.message : err);
    return 0;
  }

  let deletedCount = 0;
  const keysToDelete: string[] = [];
  for (const [url, key] of candidateMap.entries()) {
    if (!stillUsedSet.has(url)) {
      keysToDelete.push(key);
    }
  }

  const batchSize = 8;
  for (let i = 0; i < keysToDelete.length; i += batchSize) {
    const chunk = keysToDelete.slice(i, i + batchSize);
    const results = await Promise.allSettled(chunk.map((key) => r2DeleteObject(key)));
    for (const r of results) {
      if (r.status === 'fulfilled' && r.value) {
        deletedCount += 1;
      } else if (r.status === 'rejected') {
        console.warn('[R2] Object delete warning:', r.reason instanceof Error ? r.reason.message : r.reason);
      }
    }
  }
  return deletedCount;
}

function parseImageDataUri(dataUri: string): {
  buffer: Buffer;
  contentType: string;
  ext: string;
} | null {
  const match = String(dataUri || '')
    .trim()
    .match(/^data:image\/(webp|jpeg|jpg|png|avif|gif);base64,([A-Za-z0-9+/=\s]+)$/i);
  if (!match) return null;

  const subtype = match[1].toLowerCase();
  const base64Body = match[2].replace(/\s+/g, '');
  const buffer = Buffer.from(base64Body, 'base64');
  if (buffer.length === 0 || buffer.length > MAX_R2_IMAGE_BYTES) {
    return null;
  }

  const resolved = resolveAllowedImageFormat(`image/${subtype}`);
  if (!resolved) return null;
  return { buffer, contentType: resolved.contentType, ext: resolved.ext };
}

function sanitizeR2EntitySegment(raw: string, fallback: string): string {
  const cleaned = String(raw || '')
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 56);
  return cleaned || fallback;
}

async function offloadImageDataUriToR2(
  imageUrl: string,
  folder: 'products' | 'categories' | 'banners' | 'signatures',
  entityId: string,
  throwOnError = false
): Promise<string> {
  const trimmed = String(imageUrl || '').trim();
  if (!trimmed || !trimmed.startsWith('data:image/') || !isR2Configured()) {
    return trimmed;
  }
  const parsed = parseImageDataUri(trimmed);
  if (!parsed) {
    if (throwOnError) {
      throw new Error('Invalid or oversized image data (max 5 MB, JPEG/PNG/WebP/AVIF/GIF).');
    }
    return trimmed;
  }
  const safeName = sanitizeR2EntitySegment(
    entityId,
    folder === 'products'
      ? 'item'
      : folder === 'banners'
        ? 'banner'
        : folder === 'signatures'
          ? 'seller-signature'
          : 'category'
  );
  const hash8 = sha256Hex(parsed.buffer).slice(0, 8);
  const key = `${folder}/${safeName}-${hash8}.${parsed.ext}`;
  try {
    return await r2PutObject(key, parsed.buffer, parsed.contentType, 'public, max-age=31536000, immutable');
  } catch (err) {
    if (throwOnError) throw err;
    console.warn('[R2] Inline image offload failed, keeping existing value:', err instanceof Error ? err.message : err);
    return trimmed;
  }
}

async function offloadProductGalleryToR2(
  productId: string,
  images: string[],
  throwOnError = false
): Promise<{ images: string[]; image_url: string }> {
  const cleanList = Array.isArray(images)
    ? images.map((u) => String(u || '').trim()).filter(Boolean)
    : [];
  if (!isR2Configured() || cleanList.length === 0) {
    return { images: cleanList, image_url: cleanList[0] || '' };
  }
  const out: string[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < cleanList.length; i += 1) {
    let url = cleanList[i];
    if (url.startsWith('data:image/')) {
      const entityKey = i === 0 ? productId : `${productId}-g${i + 1}`;
      url = await offloadImageDataUriToR2(url, 'products', entityKey, throwOnError);
    }
    if (url && !seen.has(url)) {
      seen.add(url);
      out.push(url);
    }
  }
  return { images: out, image_url: out[0] || '' };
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
  googleEmail?: string;
  googleSub?: string;
  isPermanent?: boolean;
  createdAt: string;
  updatedAt: string;
}

interface StaffUserRecord {
  id: string;
  username: string;
  fullName: string;
  passwordHash: string;
  salt: string;
  googleEmail: string;
  googleSub: string;
  isActive: boolean;
  createdAt: string;
  updatedAt: string;
}

interface CustomerSavedAddress {
  id: string;
  label: string;
  recipientName: string;
  phone: string;
  doorNumber: string;
  streetName: string;
  townVillage: string;
  cityName: string;
  deliveryState: string;
  pincode: string;
  isDefault: boolean;
  updatedAt: string;
}

export interface CustomerBagItem {
  productId: string;
  size: string;
  quantity: number;
}

interface CustomerUserRecord {
  id: string;
  fullName: string;
  email: string;
  whatsappNumber: string;
  upiNumber: string;
  useBothForCheckout: boolean;
  passwordHash: string;
  salt: string;
  recoveryPinHash: string;
  recoveryPinSalt: string;
  googleSub: string;
  googleEmail: string;
  avatarUrl: string;
  savedAddresses?: CustomerSavedAddress[];
  bagItems?: CustomerBagItem[];
  sessionVersion: number;
  createdAt: string;
  updatedAt: string;
}

interface CustomerSessionRecord {
  id: string;
  customerId: string;
  sessionTokenHash: string;
  refreshTokenHash: string;
  userAgent: string;
  expiresAt: string;
  createdAt: string;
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

interface StaffAuthStore {
  staffs: StaffUserRecord[];
  source?: 'supabase' | 'local';
  supabaseSchemaMissing?: boolean;
  supabaseWarning?: string;
}

interface CustomerAuthStore {
  customers: CustomerUserRecord[];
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
let adminExtendedColsSupported = true;

let staffStoreCache: { expiresAt: number; store: StaffAuthStore } | null = null;
let staffStoreFetchInFlight: Promise<StaffAuthStore> | null = null;

let customerStoreCache: { expiresAt: number; store: CustomerAuthStore } | null = null;
let customerStoreFetchInFlight: Promise<CustomerAuthStore> | null = null;
let customerAddressColSupported = true;
let customerBagColSupported = true;
let customerSessionVersionColSupported = true;
let customerRecoveryPinColsSupported = true;
let customerSessionsTableSupported = true;
let customerRebindRpcSupported = true;
let customerRebind10ParamRpcSupported = true;

function invalidateAuthStoreCache(): void {
  authStoreCache = null;
}

function invalidateStaffStoreCache(): void {
  staffStoreCache = null;
}

function invalidateCustomerStoreCache(): void {
  customerStoreCache = null;
}

function ensureDataDir(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function normalizeGoogleEmail(raw: unknown): string {
  const s = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
  return s;
}

function normalizeGoogleAccountIdentifier(raw: unknown): { email: string; sub: string } {
  const s = typeof raw === 'string' ? raw.trim() : '';
  if (!s) return { email: '', sub: '' };
  if (s.includes('@')) {
    return { email: s.toLowerCase(), sub: '' };
  }
  return { email: '', sub: s };
}

function isValidEmailAddress(value: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(value);
}

function isValidGoogleAccountInput(value: string): boolean {
  if (!value) return false;
  if (value.includes('@')) return isValidEmailAddress(value);
  return /^[a-zA-Z0-9._-]{6,128}$/.test(value);
}

function normalizePhoneDigits(raw: unknown): string {
  const digits = String(raw || '').replace(/\D+/g, '');
  if (digits.length === 12 && digits.startsWith('91')) {
    return digits.slice(2);
  }
  if (digits.length === 11 && digits.startsWith('0')) {
    return digits.slice(1);
  }
  return digits;
}

function ensurePermanentAdminFlag(admins: AdminUserRecord[]): AdminUserRecord[] {
  if (!Array.isArray(admins) || admins.length === 0) return [];
  const hasExplicit = admins.some((a) => Boolean(a.isPermanent));
  if (hasExplicit) {
    let found = false;
    return admins.map((a) => {
      if (a.isPermanent && !found) {
        found = true;
        return { ...a, isPermanent: true };
      }
      return { ...a, isPermanent: false };
    });
  }
  return admins.map((a, idx) => ({ ...a, isPermanent: idx === 0 }));
}

function readLocalAuthStore(): AdminAuthStore {
  try {
    if (!fs.existsSync(AUTH_STORE_FILE)) {
      return { admins: [], resetPasscode: null, source: 'local' };
    }
    const raw = fs.readFileSync(AUTH_STORE_FILE, 'utf8');
    const parsed = JSON.parse(raw) as Partial<AdminAuthStore>;
    const admins = Array.isArray(parsed.admins)
      ? parsed.admins.map((a) => ({
          ...a,
          googleEmail: normalizeGoogleEmail(a.googleEmail),
          googleSub: typeof a.googleSub === 'string' ? a.googleSub.trim() : '',
          isPermanent: Boolean(a.isPermanent),
        }))
      : [];
    return {
      admins: ensurePermanentAdminFlag(admins),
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
    admins: ensurePermanentAdminFlag(store.admins),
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
      const selectCols = adminExtendedColsSupported
        ? 'id, username, password_hash, salt, google_email, google_sub, is_permanent, created_at, updated_at'
        : 'id, username, password_hash, salt, created_at, updated_at';

      let usersRes = await supabaseAdmin
        .from('admin_users')
        .select(selectCols as '*')
        .order('created_at', { ascending: true });

      if (
        usersRes.error &&
        adminExtendedColsSupported &&
        (isMissingColumnNamedError(usersRes.error, 'google_email') ||
          isMissingColumnNamedError(usersRes.error, 'google_sub') ||
          isMissingColumnNamedError(usersRes.error, 'is_permanent'))
      ) {
        adminExtendedColsSupported = false;
        usersRes = await supabaseAdmin
          .from('admin_users')
          .select('id, username, password_hash, salt, created_at, updated_at' as '*')
          .order('created_at', { ascending: true });
      }

      const settingsRes = await supabaseAdmin
        .from('store_settings')
        .select('reset_passcode_hash, reset_passcode_salt, reset_passcode_updated_at')
        .eq('id', 'default')
        .maybeSingle();

      if (usersRes.error) throw usersRes.error;
      if (settingsRes.error) throw settingsRes.error;

      const localFallback = !adminExtendedColsSupported ? readLocalAuthStore() : null;
      const localById = new Map((localFallback?.admins || []).map((a) => [a.id, a]));

      const rawAdmins: AdminUserRecord[] = ((usersRes.data || []) as Array<Record<string, unknown>>).map(
        (row) => {
          const id = String(row.id);
          const localMatch = localById.get(id);
          return {
            id,
            username: String(row.username),
            passwordHash: String(row.password_hash),
            salt: String(row.salt),
            googleEmail: adminExtendedColsSupported
              ? normalizeGoogleEmail(row.google_email)
              : normalizeGoogleEmail(localMatch?.googleEmail),
            googleSub: adminExtendedColsSupported
              ? String(row.google_sub || '').trim()
              : String(localMatch?.googleSub || '').trim(),
            isPermanent: adminExtendedColsSupported
              ? Boolean(row.is_permanent)
              : Boolean(localMatch?.isPermanent),
            createdAt: String(row.created_at || new Date().toISOString()),
            updatedAt: String(row.updated_at || new Date().toISOString()),
          };
        }
      );

      const admins = ensurePermanentAdminFlag(rawAdmins);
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

function readLocalStaffAuthStore(): StaffAuthStore {
  try {
    if (!fs.existsSync(STAFF_AUTH_STORE_FILE)) {
      return { staffs: [], source: 'local' };
    }
    const raw = fs.readFileSync(STAFF_AUTH_STORE_FILE, 'utf8');
    const parsed = JSON.parse(raw) as Partial<StaffAuthStore>;
    const staffs: StaffUserRecord[] = Array.isArray(parsed.staffs)
      ? parsed.staffs.map((s) => ({
          id: String(s.id || ''),
          username: String(s.username || ''),
          fullName: String(s.fullName || ''),
          passwordHash: String(s.passwordHash || ''),
          salt: String(s.salt || ''),
          googleEmail: normalizeGoogleEmail(s.googleEmail),
          googleSub: String(s.googleSub || '').trim(),
          isActive: s.isActive !== false,
          createdAt: String(s.createdAt || new Date().toISOString()),
          updatedAt: String(s.updatedAt || new Date().toISOString()),
        }))
      : [];
    return { staffs, source: 'local' };
  } catch {
    return { staffs: [], source: 'local' };
  }
}

function writeLocalStaffAuthStore(store: StaffAuthStore): void {
  ensureDataDir();
  const tempFile = `${STAFF_AUTH_STORE_FILE}.${process.pid}.tmp`;
  fs.writeFileSync(tempFile, JSON.stringify({ staffs: store.staffs }, null, 2), {
    encoding: 'utf8',
    mode: 0o600,
  });
  fs.renameSync(tempFile, STAFF_AUTH_STORE_FILE);
  invalidateStaffStoreCache();
}

async function readStaffAuthStore(options?: { forceRefresh?: boolean }): Promise<StaffAuthStore> {
  if (!supabaseAdmin) {
    return readLocalStaffAuthStore();
  }
  const forceRefresh = Boolean(options?.forceRefresh);
  const now = Date.now();
  if (!forceRefresh && staffStoreCache && staffStoreCache.expiresAt > now) {
    return staffStoreCache.store;
  }
  if (!forceRefresh && staffStoreFetchInFlight) {
    return staffStoreFetchInFlight;
  }
  const run = (async (): Promise<StaffAuthStore> => {
    try {
      const res = await supabaseAdmin
        .from('staff_users')
        .select('id, username, full_name, password_hash, salt, google_email, google_sub, is_active, created_at, updated_at')
        .order('created_at', { ascending: true });
      if (res.error) throw res.error;
      const staffs: StaffUserRecord[] = ((res.data || []) as Array<Record<string, unknown>>).map((row) => ({
        id: String(row.id),
        username: String(row.username),
        fullName: String(row.full_name || ''),
        passwordHash: String(row.password_hash || ''),
        salt: String(row.salt || ''),
        googleEmail: normalizeGoogleEmail(row.google_email),
        googleSub: String(row.google_sub || '').trim(),
        isActive: row.is_active !== false,
        createdAt: String(row.created_at || new Date().toISOString()),
        updatedAt: String(row.updated_at || new Date().toISOString()),
      }));
      const store: StaffAuthStore = { staffs, source: 'supabase' };
      staffStoreCache = { expiresAt: Date.now() + AUTH_STORE_CACHE_TTL_MS, store };
      return store;
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.warn(`[Staff Auth] Supabase fallback to local store: ${diag.friendlyMessage}`);
      const local = readLocalStaffAuthStore();
      local.supabaseSchemaMissing = diag.schemaMissing;
      local.supabaseWarning = diag.friendlyMessage;
      return local;
    } finally {
      staffStoreFetchInFlight = null;
    }
  })();
  if (!forceRefresh) {
    staffStoreFetchInFlight = run;
  }
  return run;
}

function sanitizeCustomerSavedAddresses(raw: unknown): CustomerSavedAddress[] {
  let list: unknown[] = [];
  if (Array.isArray(raw)) {
    list = raw;
  } else if (typeof raw === 'string' && raw.trim()) {
    try {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) list = parsed;
    } catch {
      list = [];
    }
  }
  const normalized: CustomerSavedAddress[] = [];
  for (const item of list.slice(0, 5)) {
    if (!item || typeof item !== 'object') continue;
    const obj = item as Record<string, unknown>;
    const doorNumber = String(obj.doorNumber || '').trim().slice(0, 120);
    const streetName = String(obj.streetName || '').trim().slice(0, 160);
    const townVillage = String(obj.townVillage || '').trim().slice(0, 120);
    const cityName = String(obj.cityName || '').trim().slice(0, 120);
    const deliveryState = String(obj.deliveryState || '').trim().slice(0, 80);
    const pincode = String(obj.pincode || '').replace(/\D+/g, '').slice(0, 6);
    if (!doorNumber || !streetName || !townVillage || !cityName || !deliveryState || pincode.length !== 6) {
      continue;
    }
    const rawId = String(obj.id || '').trim();
    const id = /^addr-[a-zA-Z0-9_-]{3,60}$/.test(rawId)
      ? rawId
      : `addr-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
    normalized.push({
      id,
      label: String(obj.label || '').trim().slice(0, 40),
      recipientName: String(obj.recipientName || '').trim().slice(0, 100),
      phone: normalizePhoneDigits(obj.phone).slice(0, 15),
      doorNumber,
      streetName,
      townVillage,
      cityName,
      deliveryState,
      pincode,
      isDefault: Boolean(obj.isDefault),
      updatedAt: String(obj.updatedAt || new Date().toISOString()),
    });
  }
  if (normalized.length > 0 && !normalized.some((a) => a.isDefault)) {
    normalized[0].isDefault = true;
  } else if (normalized.filter((a) => a.isDefault).length > 1) {
    let seen = false;
    for (const a of normalized) {
      if (a.isDefault && !seen) {
        seen = true;
      } else {
        a.isDefault = false;
      }
    }
  }
  return normalized;
}

function sanitizeCustomerBagItems(raw: unknown): CustomerBagItem[] {
  if (!Array.isArray(raw)) return [];
  const merged = new Map<string, CustomerBagItem>();
  for (const item of raw) {
    if (merged.size >= 100) break;
    if (!item || typeof item !== 'object') continue;
    const obj = item as Record<string, unknown>;
    const productId = String(obj.productId || obj.id || '').trim().slice(0, 100);
    if (!productId) continue;
    const size = String(obj.size || 'Standard').trim().slice(0, 32) || 'Standard';
    const rawQty = Math.floor(Number(obj.quantity) || 0);
    if (!Number.isFinite(rawQty) || rawQty < 1) continue;
    const quantity = Math.min(50, rawQty);
    const key = `${productId}::${size}`;
    const existing = merged.get(key);
    if (existing) {
      existing.quantity = Math.min(50, Math.max(existing.quantity, quantity));
    } else {
      merged.set(key, { productId, size, quantity });
    }
  }
  return Array.from(merged.values());
}

function mergeCustomerBagItems(existingRaw: unknown, guestRaw: unknown): CustomerBagItem[] {
  const existing = sanitizeCustomerBagItems(existingRaw);
  const guest = sanitizeCustomerBagItems(guestRaw);
  const merged = new Map<string, CustomerBagItem>();
  for (const item of existing) {
    merged.set(`${item.productId}::${item.size}`, { ...item });
  }
  for (const item of guest) {
    if (merged.size >= 100) break;
    const key = `${item.productId}::${item.size}`;
    const prev = merged.get(key);
    if (prev) {
      prev.quantity = Math.min(50, Math.max(prev.quantity, item.quantity));
    } else {
      merged.set(key, { ...item });
    }
  }
  return Array.from(merged.values());
}

function readLocalCustomerAuthStore(): CustomerAuthStore {
  try {
    if (!fs.existsSync(CUSTOMER_AUTH_STORE_FILE)) {
      return { customers: [], source: 'local' };
    }
    const raw = fs.readFileSync(CUSTOMER_AUTH_STORE_FILE, 'utf8');
    const parsed = JSON.parse(raw) as Partial<CustomerAuthStore>;
    const customers: CustomerUserRecord[] = Array.isArray(parsed.customers)
      ? parsed.customers.map((c) => ({
          id: String(c.id || ''),
          fullName: String(c.fullName || ''),
          email: normalizeGoogleEmail(c.email),
          whatsappNumber: normalizePhoneDigits(c.whatsappNumber),
          upiNumber: String(c.upiNumber || '').trim(),
          useBothForCheckout: c.useBothForCheckout !== false,
          passwordHash: String(c.passwordHash || ''),
          salt: String(c.salt || ''),
          recoveryPinHash: String(c.recoveryPinHash || ''),
          recoveryPinSalt: String(c.recoveryPinSalt || ''),
          googleSub: String(c.googleSub || '').trim(),
          googleEmail: normalizeGoogleEmail(c.googleEmail),
          avatarUrl: String(c.avatarUrl || '').trim(),
          savedAddresses: sanitizeCustomerSavedAddresses(c.savedAddresses),
          bagItems: sanitizeCustomerBagItems(c.bagItems),
          sessionVersion:
            typeof c.sessionVersion === 'number' && Number.isFinite(c.sessionVersion) && c.sessionVersion >= 1
              ? Math.floor(c.sessionVersion)
              : 1,
          createdAt: String(c.createdAt || new Date().toISOString()),
          updatedAt: String(c.updatedAt || new Date().toISOString()),
        }))
      : [];
    return { customers, source: 'local' };
  } catch {
    return { customers: [], source: 'local' };
  }
}

function writeLocalCustomerAuthStore(store: CustomerAuthStore): void {
  ensureDataDir();
  const tempFile = `${CUSTOMER_AUTH_STORE_FILE}.${process.pid}.tmp`;
  fs.writeFileSync(tempFile, JSON.stringify({ customers: store.customers }, null, 2), {
    encoding: 'utf8',
    mode: 0o600,
  });
  fs.renameSync(tempFile, CUSTOMER_AUTH_STORE_FILE);
  invalidateCustomerStoreCache();
}

function readLocalCustomerSessions(): CustomerSessionRecord[] {
  try {
    if (!fs.existsSync(CUSTOMER_SESSIONS_STORE_FILE)) return [];
    const raw = fs.readFileSync(CUSTOMER_SESSIONS_STORE_FILE, 'utf8');
    const parsed = JSON.parse(raw) as { sessions?: unknown };
    if (!Array.isArray(parsed.sessions)) return [];
    const nowMs = Date.now();
    return parsed.sessions
      .filter((item): item is Record<string, unknown> => Boolean(item && typeof item === 'object'))
      .map((s) => ({
        id: String(s.id || ''),
        customerId: String(s.customerId || ''),
        sessionTokenHash: String(s.sessionTokenHash || ''),
        refreshTokenHash: String(s.refreshTokenHash || ''),
        userAgent: String(s.userAgent || ''),
        expiresAt: String(s.expiresAt || ''),
        createdAt: String(s.createdAt || ''),
      }))
      .filter((s) => s.id && s.customerId && (!s.expiresAt || Date.parse(s.expiresAt) > nowMs));
  } catch {
    return [];
  }
}

function writeLocalCustomerSessions(sessions: CustomerSessionRecord[]): void {
  ensureDataDir();
  const nowMs = Date.now();
  const active = sessions.filter((s) => !s.expiresAt || Date.parse(s.expiresAt) > nowMs);
  const tempFile = `${CUSTOMER_SESSIONS_STORE_FILE}.${process.pid}.tmp`;
  fs.writeFileSync(tempFile, JSON.stringify({ sessions: active }, null, 2), {
    encoding: 'utf8',
    mode: 0o600,
  });
  fs.renameSync(tempFile, CUSTOMER_SESSIONS_STORE_FILE);
}

const RECOVERY_PIN_FALLBACK_PREFIX = 'recovery_pin_v1:';

function isValidRecoveryPin(pin: string): boolean {
  return /^\d{6}$/.test(pin);
}

function customerHasRecoveryPin(c: CustomerUserRecord): boolean {
  return Boolean(c.recoveryPinHash && c.recoveryPinSalt);
}

function mapSupabaseCustomerRowToRecord(
  row: Record<string, unknown>,
  localMatch?: CustomerUserRecord
): CustomerUserRecord {
  const id = String(row.id);
  const rawSv = Number(row.session_version);
  const rawPwdHash = String(row.password_hash || '');
  const rawSalt = String(row.salt || '');
  const isFallbackRecoveryPin = rawPwdHash.startsWith(RECOVERY_PIN_FALLBACK_PREFIX);
  const directPinHash = customerRecoveryPinColsSupported ? String(row.recovery_pin_hash || '') : '';
  const directPinSalt = customerRecoveryPinColsSupported ? String(row.recovery_pin_salt || '') : '';

  const recoveryPinHash =
    directPinHash ||
    (isFallbackRecoveryPin ? rawPwdHash.slice(RECOVERY_PIN_FALLBACK_PREFIX.length) : '') ||
    String(localMatch?.recoveryPinHash || '');
  const recoveryPinSalt =
    (directPinHash ? directPinSalt : '') ||
    (isFallbackRecoveryPin ? rawSalt : '') ||
    String(localMatch?.recoveryPinSalt || '');

  return {
    id,
    fullName: String(row.full_name || ''),
    email: normalizeGoogleEmail(row.email),
    whatsappNumber: normalizePhoneDigits(row.whatsapp_number),
    upiNumber: String(row.upi_number || '').trim(),
    useBothForCheckout: row.use_both_for_checkout !== false,
    passwordHash: isFallbackRecoveryPin ? '' : rawPwdHash,
    salt: isFallbackRecoveryPin ? '' : rawSalt,
    recoveryPinHash,
    recoveryPinSalt,
    googleSub: String(row.google_sub || '').trim(),
    googleEmail: normalizeGoogleEmail(row.google_email),
    avatarUrl: String(row.avatar_url || '').trim(),
    savedAddresses: customerAddressColSupported
      ? sanitizeCustomerSavedAddresses(row.saved_addresses)
      : sanitizeCustomerSavedAddresses(localMatch?.savedAddresses),
    bagItems: customerBagColSupported
      ? sanitizeCustomerBagItems(row.bag_items)
      : sanitizeCustomerBagItems(localMatch?.bagItems),
    sessionVersion: Number.isFinite(rawSv) && rawSv >= 1 ? Math.floor(rawSv) : 1,
    createdAt: String(row.created_at || new Date().toISOString()),
    updatedAt: String(row.updated_at || new Date().toISOString()),
  };
}

async function readCustomerAuthStore(options?: { forceRefresh?: boolean }): Promise<CustomerAuthStore> {
  if (!supabaseAdmin) {
    return readLocalCustomerAuthStore();
  }
  const forceRefresh = Boolean(options?.forceRefresh);
  const now = Date.now();
  if (!forceRefresh && customerStoreCache && customerStoreCache.expiresAt > now) {
    return customerStoreCache.store;
  }
  if (!forceRefresh && customerStoreFetchInFlight) {
    return customerStoreFetchInFlight;
  }
  const run = (async (): Promise<CustomerAuthStore> => {
    try {
      const buildSelectCols = () => {
        const cols = [
          'id',
          'full_name',
          'email',
          'whatsapp_number',
          'upi_number',
          'use_both_for_checkout',
          'password_hash',
          'salt',
          'google_sub',
          'google_email',
          'avatar_url',
        ];
        if (customerRecoveryPinColsSupported) {
          cols.push('recovery_pin_hash', 'recovery_pin_salt');
        }
        if (customerAddressColSupported) cols.push('saved_addresses');
        if (customerBagColSupported) cols.push('bag_items');
        if (customerSessionVersionColSupported) cols.push('session_version');
        cols.push('created_at', 'updated_at');
        return cols.join(', ') as '*';
      };

      let res = await supabaseAdmin
        .from('customer_users')
        .select(buildSelectCols())
        .order('created_at', { ascending: true });

      for (let attempt = 0; attempt < 4 && res.error; attempt += 1) {
        let changed = false;
        if (
          customerRecoveryPinColsSupported &&
          (isMissingColumnNamedError(res.error, 'recovery_pin_hash') ||
            isMissingColumnNamedError(res.error, 'recovery_pin_salt'))
        ) {
          customerRecoveryPinColsSupported = false;
          changed = true;
        }
        if (customerAddressColSupported && isMissingColumnNamedError(res.error, 'saved_addresses')) {
          customerAddressColSupported = false;
          changed = true;
        }
        if (customerBagColSupported && isMissingColumnNamedError(res.error, 'bag_items')) {
          customerBagColSupported = false;
          changed = true;
        }
        if (
          customerSessionVersionColSupported &&
          isMissingColumnNamedError(res.error, 'session_version')
        ) {
          customerSessionVersionColSupported = false;
          changed = true;
        }
        if (!changed) break;
        res = await supabaseAdmin
          .from('customer_users')
          .select(buildSelectCols())
          .order('created_at', { ascending: true });
      }

      if (res.error) throw res.error;
      const localFallback =
        !customerAddressColSupported || !customerBagColSupported || !customerRecoveryPinColsSupported
          ? readLocalCustomerAuthStore()
          : null;
      const localById = new Map((localFallback?.customers || []).map((c) => [c.id, c]));

      const customers: CustomerUserRecord[] = ((res.data || []) as Array<Record<string, unknown>>).map(
        (row) => {
          const id = String(row.id);
          return mapSupabaseCustomerRowToRecord(row, localById.get(id));
        }
      );
      const store: CustomerAuthStore = { customers, source: 'supabase' };
      customerStoreCache = { expiresAt: Date.now() + AUTH_STORE_CACHE_TTL_MS, store };
      return store;
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.warn(`[Customer Auth] Supabase fallback to local store: ${diag.friendlyMessage}`);
      const local = readLocalCustomerAuthStore();
      local.supabaseSchemaMissing = diag.schemaMissing;
      local.supabaseWarning = diag.friendlyMessage;
      return local;
    } finally {
      customerStoreFetchInFlight = null;
    }
  })();
  if (!forceRefresh) {
    customerStoreFetchInFlight = run;
  }
  return run;
}

function hashSecret(secret: string, salt?: string): { hash: string; salt: string } {
  const actualSalt = salt || crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(secret, actualSalt, 64).toString('hex');
  return { hash: derived, salt: actualSalt };
}

function getRecoveryPinEncryptionKey(): Buffer {
  return crypto
    .createHash('sha256')
    .update(`neydhal-recovery-pin-v1:${SESSION_SIGNING_SECRET}`)
    .digest();
}

function hashRecoveryPinWithReveal(pin: string): { hash: string; salt: string } {
  const baseSalt = crypto.randomBytes(16).toString('hex');
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', getRecoveryPinEncryptionKey(), iv);
  const encrypted = Buffer.concat([cipher.update(pin, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  const packedSalt = `${baseSalt}.enc.${iv.toString('hex')}.${tag.toString('hex')}.${encrypted.toString('hex')}`;
  return hashSecret(pin, packedSalt);
}

function decryptRecoveryPinFromSalt(salt: string): string | null {
  if (!salt || typeof salt !== 'string') return null;
  const encIdx = salt.indexOf('.enc.');
  if (encIdx === -1) return null;
  const payload = salt.slice(encIdx + 5);
  const parts = payload.split('.');
  if (parts.length !== 3) return null;
  const [ivHex, tagHex, cipherHex] = parts;
  if (!ivHex || !tagHex || !cipherHex) return null;
  try {
    const iv = Buffer.from(ivHex, 'hex');
    const tag = Buffer.from(tagHex, 'hex');
    const encrypted = Buffer.from(cipherHex, 'hex');
    if (iv.length !== 12 || tag.length !== 16 || encrypted.length === 0) return null;
    const decipher = crypto.createDecipheriv('aes-256-gcm', getRecoveryPinEncryptionKey(), iv);
    decipher.setAuthTag(tag);
    const decrypted = Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8').trim();
    return isValidRecoveryPin(decrypted) ? decrypted : null;
  } catch {
    return null;
  }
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

function signPayloadToken(payloadObj: Record<string, unknown>, ttlSeconds: number): string {
  const payload = {
    ...payloadObj,
    exp: Math.floor(Date.now() / 1000) + ttlSeconds,
  };
  const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SIGNING_SECRET)
    .update(payloadB64)
    .digest('base64url');
  return `${payloadB64}.${sig}`;
}

function verifyPayloadToken<T extends Record<string, unknown>>(token: string | undefined): T | null {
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

    const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as T & {
      exp?: number;
    };
    if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000)) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

function signSessionToken(username: string): string {
  return signPayloadToken({ username, role: 'admin' }, SESSION_TTL_SECONDS);
}

function verifySessionToken(token: string | undefined): { username: string } | null {
  const payload = verifyPayloadToken<{ username?: string; role?: string }>(token);
  if (!payload || !payload.username) return null;
  if (payload.role && payload.role !== 'admin') return null;
  return { username: payload.username };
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

function extractBearerToken(req: express.Request): string | undefined {
  const authHeader = req.get('authorization');
  return authHeader && authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : undefined;
}

async function getAuthenticatedAdmin(req: express.Request): Promise<AdminUserRecord | null> {
  const cookies = parseCookies(req.headers.cookie);
  const bearerToken = extractBearerToken(req);
  const cookieVerified = verifySessionToken(cookies[SESSION_COOKIE_NAME]);
  const bearerVerified = verifySessionToken(bearerToken);
  if (!cookieVerified && !bearerVerified) return null;

  const store = await readAuthStore();
  if (cookieVerified) {
    const cookieMatch = store.admins.find(
      (a) => a.username.toLowerCase() === cookieVerified.username.toLowerCase()
    );
    if (cookieMatch) return cookieMatch;
  }
  if (bearerVerified) {
    const bearerMatch = store.admins.find(
      (a) => a.username.toLowerCase() === bearerVerified.username.toLowerCase()
    );
    if (bearerMatch) return bearerMatch;
  }
  return null;
}

async function getAuthenticatedStaff(req: express.Request): Promise<StaffUserRecord | null> {
  const cookies = parseCookies(req.headers.cookie);
  const bearerToken = extractBearerToken(req);
  const cookieVerified = verifyPayloadToken<{ role?: string; staffId?: string; username?: string }>(
    cookies[STAFF_SESSION_COOKIE_NAME]
  );
  const bearerVerified = verifyPayloadToken<{ role?: string; staffId?: string; username?: string }>(
    bearerToken
  );
  const candidates = [cookieVerified, bearerVerified].filter(
    (v): v is { role?: string; staffId?: string; username?: string } =>
      Boolean(v && v.role === 'staff' && v.username)
  );
  if (candidates.length === 0) return null;

  const store = await readStaffAuthStore();
  for (const verified of candidates) {
    const match = store.staffs.find(
      (s) =>
        s.isActive &&
        ((verified.staffId && s.id === verified.staffId) ||
          s.username.toLowerCase() === verified.username!.toLowerCase())
    );
    if (match) return match;
  }
  return null;
}

async function getAuthenticatedCustomer(req: express.Request): Promise<CustomerUserRecord | null> {
  const cookies = parseCookies(req.headers.cookie);
  const bearerToken = extractBearerToken(req);
  const cookieVerified = verifyPayloadToken<{
    role?: string;
    customerId?: string;
    sid?: string;
    sv?: number;
  }>(cookies[CUSTOMER_SESSION_COOKIE_NAME]);
  const bearerVerified = verifyPayloadToken<{
    role?: string;
    customerId?: string;
    sid?: string;
    sv?: number;
  }>(bearerToken);
  const candidates = [cookieVerified, bearerVerified].filter(
    (v): v is { role?: string; customerId?: string; sid?: string; sv?: number } =>
      Boolean(v && v.role === 'customer' && v.customerId)
  );
  if (candidates.length === 0) return null;

  const store = await readCustomerAuthStore();
  for (const verified of candidates) {
    const match = store.customers.find((c) => c.id === verified.customerId);
    if (!match) continue;
    const expectedSv = match.sessionVersion || 1;
    const tokenSv = typeof verified.sv === 'number' ? verified.sv : 1;
    if (tokenSv !== expectedSv) continue;

    if (verified.sid) {
      const sidOk = await verifyCustomerSessionExists(match.id, verified.sid, store.source);
      if (!sidOk) continue;
    }
    return match;
  }
  return null;
}

interface PendingGoogleCustomerProfile {
  sub: string;
  email: string;
  name: string;
  picture: string;
}

function getPendingGoogleCustomerProfile(req: express.Request): PendingGoogleCustomerProfile | null {
  const cookies = parseCookies(req.headers.cookie);
  const headerPending = String(req.get('x-customer-pending-google') || '').trim();
  const candidates = [cookies[CUSTOMER_GOOGLE_PENDING_COOKIE], headerPending];
  for (const token of candidates) {
    const verified = verifyPayloadToken<{
      purpose?: string;
      sub?: string;
      email?: string;
      name?: string;
      picture?: string;
    }>(token);
    if (verified && verified.purpose === 'customer_google_register' && verified.sub && verified.email) {
      return {
        sub: String(verified.sub),
        email: normalizeGoogleEmail(verified.email),
        name: String(verified.name || ''),
        picture: String(verified.picture || ''),
      };
    }
  }
  return null;
}

type VerifiedOwnerProof =
  | {
      kind: 'google';
      nonce: string;
      sub: string;
      email: string;
      exp?: number;
    }
  | {
      kind: 'recovery';
      nonce: string;
      customerId: string;
      whatsappNumber: string;
      forGoogleSub: string;
      verifiedBy: 'recovery_pin' | 'order_details';
      exp?: number;
    };

function getVerifiedOwnerProof(req: express.Request, rawBodyToken?: unknown): VerifiedOwnerProof | null {
  const candidates = [
    typeof rawBodyToken === 'string' ? rawBodyToken.trim() : '',
    String(req.get('x-customer-owner-verify') || '').trim(),
  ].filter(Boolean);

  for (const token of candidates) {
    const verified = verifyPayloadToken<{
      purpose?: string;
      nonce?: string;
      sub?: string;
      email?: string;
      customerId?: string;
      whatsappNumber?: string;
      forGoogleSub?: string;
      verifiedBy?: string;
      exp?: number;
    }>(token);
    if (
      verified &&
      verified.purpose === 'customer_owner_google_verify' &&
      verified.nonce &&
      verified.sub &&
      verified.email
    ) {
      return {
        kind: 'google',
        nonce: String(verified.nonce),
        sub: String(verified.sub),
        email: normalizeGoogleEmail(verified.email),
        exp: verified.exp,
      };
    }
    if (
      verified &&
      verified.purpose === 'customer_owner_recovery_verify' &&
      verified.nonce &&
      verified.customerId &&
      verified.whatsappNumber &&
      verified.forGoogleSub &&
      (verified.verifiedBy === 'recovery_pin' || verified.verifiedBy === 'order_details')
    ) {
      return {
        kind: 'recovery',
        nonce: String(verified.nonce),
        customerId: String(verified.customerId),
        whatsappNumber: normalizePhoneDigits(verified.whatsappNumber),
        forGoogleSub: String(verified.forGoogleSub),
        verifiedBy: verified.verifiedBy,
        exp: verified.exp,
      };
    }
  }
  return null;
}

function doesGoogleIdentityOwnCustomer(
  customer: CustomerUserRecord,
  googleSub: string,
  googleEmail: string
): boolean {
  if (!customer || !googleSub) return false;
  if (customer.googleSub) {
    return customer.googleSub === googleSub;
  }
  const cleanEmail = normalizeGoogleEmail(googleEmail);
  if (!cleanEmail) return false;
  return Boolean(
    (customer.googleEmail && normalizeGoogleEmail(customer.googleEmail) === cleanEmail) ||
      (customer.email && normalizeGoogleEmail(customer.email) === cleanEmail)
  );
}

function isHttpsRequest(req: express.Request): boolean {
  const proto = req.get('x-forwarded-proto');
  if (proto) {
    return proto.split(',')[0].trim().toLowerCase() === 'https';
  }
  const appUrl = String(process.env['APP_URL'] || '').trim();
  if (appUrl.toLowerCase().startsWith('https://')) {
    return true;
  }
  return req.secure;
}

function buildCookieAttributes(req: express.Request, cookiePath = '/', maxAgeSeconds?: number): string {
  const parts = [`Path=${cookiePath}`];
  if (typeof maxAgeSeconds === 'number') {
    parts.push(`Max-Age=${maxAgeSeconds}`);
  }
  // Unpartitioned SameSite=None; Secure so cookies set inside top-level OAuth popups
  // remain readable from the cross-site AI Studio preview iframe.
  if (isHttpsRequest(req)) {
    parts.push('HttpOnly', 'Secure', 'SameSite=None');
  } else {
    parts.push('HttpOnly', 'SameSite=Lax');
  }
  return parts.join('; ');
}

function setSignedCookie(
  req: express.Request,
  res: express.Response,
  cookieName: string,
  value: string,
  maxAgeSeconds: number,
  cookiePath = '/'
): void {
  const attrs = buildCookieAttributes(req, cookiePath, maxAgeSeconds);
  res.append('Set-Cookie', `${cookieName}=${encodeURIComponent(value)}; ${attrs}`);
}

function clearNamedCookie(
  req: express.Request,
  res: express.Response,
  cookieName: string,
  cookiePath = '/'
): void {
  const attrs = buildCookieAttributes(req, cookiePath, 0);
  res.append('Set-Cookie', `${cookieName}=; ${attrs}`);
}

function setSessionCookie(req: express.Request, res: express.Response, username: string): string {
  const token = signSessionToken(username);
  setSignedCookie(req, res, SESSION_COOKIE_NAME, token, SESSION_TTL_SECONDS, '/');
  return token;
}

function clearSessionCookie(req: express.Request, res: express.Response): void {
  clearNamedCookie(req, res, SESSION_COOKIE_NAME, '/');
}

function setStaffSessionCookie(req: express.Request, res: express.Response, staff: StaffUserRecord): string {
  const token = signPayloadToken(
    { role: 'staff', staffId: staff.id, username: staff.username },
    SESSION_TTL_SECONDS
  );
  setSignedCookie(req, res, STAFF_SESSION_COOKIE_NAME, token, SESSION_TTL_SECONDS, '/');
  return token;
}

function hashTokenSha256(val: string): string {
  return crypto.createHash('sha256').update(val).digest('hex');
}

async function verifyCustomerSessionExists(
  customerId: string,
  sessionId: string,
  storeSource?: 'supabase' | 'local'
): Promise<boolean> {
  if (!customerId || !sessionId) return false;
  if (supabaseAdmin && storeSource === 'supabase' && customerSessionsTableSupported) {
    try {
      const { data, error } = await supabaseAdmin
        .from('customer_sessions')
        .select('id, expires_at')
        .eq('id', sessionId)
        .eq('customer_id', customerId)
        .maybeSingle();
      if (error) {
        if (isMissingTableNamedError(error, 'customer_sessions')) {
          customerSessionsTableSupported = false;
        } else {
          return false;
        }
      } else {
        if (!data) return false;
        const expMs = Date.parse(String((data as Record<string, unknown>).expires_at || ''));
        return !Number.isFinite(expMs) || expMs > Date.now();
      }
    } catch {
      return false;
    }
  }
  const localSessions = readLocalCustomerSessions();
  if (localSessions.length === 0 && storeSource === 'supabase') {
    return true;
  }
  return localSessions.some((s) => s.id === sessionId && s.customerId === customerId);
}

async function issueCustomerSession(
  req: express.Request,
  res: express.Response,
  customer: CustomerUserRecord
): Promise<string> {
  const sessionId = `csess-${Date.now()}-${crypto.randomBytes(6).toString('hex')}`;
  const refreshSecret = crypto.randomBytes(24).toString('base64url');
  const nowIso = new Date().toISOString();
  const expiresAtIso = new Date(Date.now() + CUSTOMER_SESSION_TTL_SECONDS * 1000).toISOString();
  const token = signPayloadToken(
    {
      role: 'customer',
      customerId: customer.id,
      sid: sessionId,
      sv: customer.sessionVersion || 1,
    },
    CUSTOMER_SESSION_TTL_SECONDS
  );
  const sessionTokenHash = hashTokenSha256(token);
  const refreshTokenHash = hashTokenSha256(refreshSecret);
  const userAgent = String(req.get('user-agent') || '').slice(0, 240);

  if (supabaseAdmin && customerSessionsTableSupported) {
    try {
      const { error } = await supabaseAdmin.from('customer_sessions').insert([
        {
          id: sessionId,
          customer_id: customer.id,
          session_token_hash: sessionTokenHash,
          refresh_token_hash: refreshTokenHash,
          user_agent: userAgent,
          expires_at: expiresAtIso,
          created_at: nowIso,
        },
      ]);
      if (error && isMissingTableNamedError(error, 'customer_sessions')) {
        customerSessionsTableSupported = false;
      }
    } catch {
      // Fallback handled by sv version token + local session store
    }
  }
  if (!supabaseAdmin || !customerSessionsTableSupported) {
    const existing = readLocalCustomerSessions();
    existing.push({
      id: sessionId,
      customerId: customer.id,
      sessionTokenHash,
      refreshTokenHash,
      userAgent,
      expiresAt: expiresAtIso,
      createdAt: nowIso,
    });
    writeLocalCustomerSessions(existing);
  }

  setSignedCookie(req, res, CUSTOMER_SESSION_COOKIE_NAME, token, CUSTOMER_SESSION_TTL_SECONDS, '/');
  return token;
}

async function revokeCustomerSessionsForIds(customerIds: string[]): Promise<void> {
  const cleanIds = Array.from(new Set(customerIds.filter(Boolean)));
  if (cleanIds.length === 0) return;

  if (supabaseAdmin && customerSessionsTableSupported) {
    try {
      const { error } = await supabaseAdmin
        .from('customer_sessions')
        .delete()
        .in('customer_id', cleanIds);
      if (error && isMissingTableNamedError(error, 'customer_sessions')) {
        customerSessionsTableSupported = false;
      }
    } catch {
      // Ignore if table not yet created
    }
  }
  const existing = readLocalCustomerSessions();
  if (existing.length > 0) {
    const idSet = new Set(cleanIds);
    writeLocalCustomerSessions(existing.filter((s) => !idSet.has(s.customerId)));
  }
}

async function revokeSingleCustomerSession(req: express.Request): Promise<void> {
  const cookies = parseCookies(req.headers.cookie);
  const bearerToken = extractBearerToken(req);
  const sids: string[] = [];
  for (const tok of [cookies[CUSTOMER_SESSION_COOKIE_NAME], bearerToken]) {
    const p = verifyPayloadToken<{ role?: string; sid?: string }>(tok);
    if (p && p.role === 'customer' && p.sid) sids.push(p.sid);
  }
  if (sids.length === 0) return;

  if (supabaseAdmin && customerSessionsTableSupported) {
    try {
      const { error } = await supabaseAdmin.from('customer_sessions').delete().in('id', sids);
      if (error && isMissingTableNamedError(error, 'customer_sessions')) {
        customerSessionsTableSupported = false;
      }
    } catch {}
  }
  const existing = readLocalCustomerSessions();
  if (existing.length > 0) {
    const sidSet = new Set(sids);
    writeLocalCustomerSessions(existing.filter((s) => !sidSet.has(s.id)));
  }
}

type OAuthRole = 'customer' | 'staff' | 'admin';
type OAuthIntent = 'login' | 'register' | 'verify_owner';

interface PendingOAuthStateEntry {
  role: OAuthRole;
  intent: OAuthIntent;
  nonceHash: string;
  clientChallenge?: string;
  expiresAt: number;
}

interface PendingOAuthHandoffEntry {
  role: 'admin' | 'staff' | 'customer' | 'customer_pending' | 'customer_owner_verify';
  token: string;
  expiresAt: number;
}

const globalOAuthStore = globalThis as typeof globalThis & {
  __ncOAuthPendingStates?: Map<string, PendingOAuthStateEntry>;
  __ncOAuthConsumedStateHashes?: Map<string, number>;
  __ncOAuthPendingHandoffs?: Map<string, PendingOAuthHandoffEntry>;
  __ncConsumedRebindNonces?: Map<string, number>;
};
const pendingOAuthStates = (globalOAuthStore.__ncOAuthPendingStates ??= new Map());
const consumedOAuthStateHashes = (globalOAuthStore.__ncOAuthConsumedStateHashes ??= new Map());
const pendingOAuthHandoffs = (globalOAuthStore.__ncOAuthPendingHandoffs ??= new Map());
const consumedRebindNonces = (globalOAuthStore.__ncConsumedRebindNonces ??= new Map());

function markRebindNonceConsumed(nonce: string, expUnixSeconds?: number): boolean {
  const cleanNonce = String(nonce || '').trim();
  if (!cleanNonce) return false;
  const now = Date.now();
  for (const [k, exp] of consumedRebindNonces.entries()) {
    if (exp <= now) consumedRebindNonces.delete(k);
  }
  if (consumedRebindNonces.has(cleanNonce)) return false;
  while (consumedRebindNonces.size >= MAX_PENDING_OAUTH_STATES) {
    const oldest = consumedRebindNonces.keys().next().value;
    if (!oldest) break;
    consumedRebindNonces.delete(oldest);
  }
  const expMs = expUnixSeconds ? Math.max(now + 60 * 1000, expUnixSeconds * 1000) : now + 10 * 60 * 1000;
  consumedRebindNonces.set(cleanNonce, expMs);
  return true;
}

function createOAuthHandoffCode(entry: Omit<PendingOAuthHandoffEntry, 'expiresAt'>): string {
  const now = Date.now();
  for (const [k, v] of pendingOAuthHandoffs.entries()) {
    if (v.expiresAt <= now) pendingOAuthHandoffs.delete(k);
  }
  while (pendingOAuthHandoffs.size >= MAX_PENDING_OAUTH_STATES) {
    const oldest = pendingOAuthHandoffs.keys().next().value;
    if (!oldest) break;
    pendingOAuthHandoffs.delete(oldest);
  }
  const code = crypto.randomBytes(32).toString('hex');
  pendingOAuthHandoffs.set(code, {
    ...entry,
    expiresAt: now + 60 * 1000,
  });
  return code;
}

function consumeOAuthHandoffCode(rawCode: string | undefined): PendingOAuthHandoffEntry | null {
  const code = String(rawCode || '').trim();
  if (!code) return null;
  const entry = pendingOAuthHandoffs.get(code);
  if (!entry) return null;
  pendingOAuthHandoffs.delete(code);
  if (entry.expiresAt <= Date.now()) return null;
  return entry;
}

function markOAuthStateHashConsumed(stateHash: string): boolean {
  const now = Date.now();
  for (const [k, exp] of consumedOAuthStateHashes.entries()) {
    if (exp <= now) consumedOAuthStateHashes.delete(k);
  }
  if (consumedOAuthStateHashes.has(stateHash)) {
    return false;
  }
  while (consumedOAuthStateHashes.size >= MAX_PENDING_OAUTH_STATES) {
    const oldest = consumedOAuthStateHashes.keys().next().value;
    if (!oldest) break;
    consumedOAuthStateHashes.delete(oldest);
  }
  consumedOAuthStateHashes.set(stateHash, now + OAUTH_STATE_TTL_MS);
  return true;
}

function getOAuthAppUrl(req: express.Request): string {
  const envAppUrl = stripWrappingQuotes(process.env['APP_URL'] || '').replace(/\/+$/, '');
  if (envAppUrl && /^https?:\/\//i.test(envAppUrl)) {
    return envAppUrl;
  }
  const origin = resolveOriginFromRequest(req);
  if (origin) return origin.replace(/\/+$/, '');
  return `http://localhost:${PORT}`;
}

function getGoogleRedirectUri(req: express.Request): string {
  return `${getOAuthAppUrl(req)}/auth/callback`;
}

function createGoogleOAuthState(
  role: OAuthRole,
  intent: OAuthIntent = 'login',
  rawClientChallenge = ''
): {
  state: string;
  cookieToken: string;
  challengeToken: string;
} {
  const now = Date.now();
  for (const [k, entry] of pendingOAuthStates.entries()) {
    if (entry.expiresAt <= now) pendingOAuthStates.delete(k);
  }
  while (pendingOAuthStates.size >= MAX_PENDING_OAUTH_STATES) {
    const oldest = pendingOAuthStates.keys().next().value;
    if (!oldest) break;
    pendingOAuthStates.delete(oldest);
  }
  const state = crypto.randomBytes(32).toString('hex');
  const nonce = crypto.randomBytes(32).toString('hex');
  const nonceHash = sha256Hex(nonce);
  const normalizedChallenge = /^[a-f0-9]{64}$/i.test(rawClientChallenge.trim())
    ? rawClientChallenge.trim().toLowerCase()
    : '';
  pendingOAuthStates.set(state, {
    role,
    intent,
    nonceHash,
    ...(normalizedChallenge ? { clientChallenge: normalizedChallenge } : {}),
    expiresAt: now + OAUTH_STATE_TTL_MS,
  });
  // Sign state verification payload into an HttpOnly cookie as well so multi-instance
  // serverless deployments (e.g. Vercel) can verify state even across cold starts.
  const stateHash = sha256Hex(state);
  const ttlSeconds = Math.floor(OAUTH_STATE_TTL_MS / 1000);
  const cookieToken = signPayloadToken(
    {
      purpose: 'google_oauth_state',
      stateHash,
      nonceHash,
      role,
      intent,
    },
    ttlSeconds
  );
  const challengeToken = normalizedChallenge
    ? signPayloadToken(
        {
          purpose: 'google_oauth_challenge',
          stateHash,
          clientChallenge: normalizedChallenge,
          role,
          intent,
        },
        ttlSeconds
      )
    : '';
  return { state, cookieToken, challengeToken };
}

function consumeGoogleOAuthState(
  incomingState: string | undefined,
  cookieToken: string | undefined
): PendingOAuthStateEntry | null {
  if (!incomingState || !cookieToken) return null;
  const verified = verifyPayloadToken<{
    purpose?: string;
    stateHash?: string;
    nonceHash?: string;
    role?: OAuthRole;
    intent?: OAuthIntent;
  }>(cookieToken);
  if (
    !verified ||
    verified.purpose !== 'google_oauth_state' ||
    !verified.stateHash ||
    !verified.nonceHash ||
    (verified.role !== 'admin' && verified.role !== 'staff' && verified.role !== 'customer')
  ) {
    return null;
  }

  const actualStateHash = sha256Hex(incomingState);
  const expectedStateBuf = Buffer.from(verified.stateHash, 'utf8');
  const actualStateBuf = Buffer.from(actualStateHash, 'utf8');
  if (
    expectedStateBuf.length !== actualStateBuf.length ||
    !crypto.timingSafeEqual(expectedStateBuf, actualStateBuf)
  ) {
    return null;
  }

  const entry = pendingOAuthStates.get(incomingState);
  if (entry) {
    pendingOAuthStates.delete(incomingState);
    if (entry.expiresAt <= Date.now()) return null;
    const expectedNonceBuf = Buffer.from(entry.nonceHash, 'utf8');
    const actualNonceBuf = Buffer.from(verified.nonceHash, 'utf8');
    if (
      expectedNonceBuf.length !== actualNonceBuf.length ||
      !crypto.timingSafeEqual(expectedNonceBuf, actualNonceBuf)
    ) {
      return null;
    }
    if (!markOAuthStateHashConsumed(actualStateHash)) {
      return null;
    }
    return entry;
  }

  if (!markOAuthStateHashConsumed(actualStateHash)) {
    return null;
  }

  return {
    role: verified.role,
    intent: verified.intent === 'register' ? 'register' : 'login',
    nonceHash: verified.nonceHash,
    expiresAt: Date.now() + OAUTH_STATE_TTL_MS,
  };
}

function consumeGoogleOAuthChallenge(
  incomingState: string | undefined,
  clientNonce: string | undefined,
  challengeToken: string | undefined
): PendingOAuthStateEntry | null {
  if (!incomingState || !clientNonce || !challengeToken) return null;
  const verified = verifyPayloadToken<{
    purpose?: string;
    stateHash?: string;
    clientChallenge?: string;
    role?: OAuthRole;
    intent?: OAuthIntent;
  }>(challengeToken);
  if (
    !verified ||
    verified.purpose !== 'google_oauth_challenge' ||
    !verified.stateHash ||
    !verified.clientChallenge ||
    (verified.role !== 'admin' && verified.role !== 'staff' && verified.role !== 'customer')
  ) {
    return null;
  }

  const actualStateHash = sha256Hex(incomingState);
  const expectedStateBuf = Buffer.from(verified.stateHash, 'utf8');
  const actualStateBuf = Buffer.from(actualStateHash, 'utf8');
  if (
    expectedStateBuf.length !== actualStateBuf.length ||
    !crypto.timingSafeEqual(expectedStateBuf, actualStateBuf)
  ) {
    return null;
  }

  const actualChallenge = sha256Hex(clientNonce);
  const expectedChallengeBuf = Buffer.from(verified.clientChallenge, 'utf8');
  const actualChallengeBuf = Buffer.from(actualChallenge, 'utf8');
  if (
    expectedChallengeBuf.length !== actualChallengeBuf.length ||
    !crypto.timingSafeEqual(expectedChallengeBuf, actualChallengeBuf)
  ) {
    return null;
  }

  const entry = pendingOAuthStates.get(incomingState);
  if (entry) {
    pendingOAuthStates.delete(incomingState);
    if (entry.expiresAt <= Date.now()) return null;
    if (entry.clientChallenge) {
      const entryBuf = Buffer.from(entry.clientChallenge, 'utf8');
      if (
        entryBuf.length !== actualChallengeBuf.length ||
        !crypto.timingSafeEqual(entryBuf, actualChallengeBuf)
      ) {
        return null;
      }
    }
  }

  if (!markOAuthStateHashConsumed(actualStateHash)) {
    return null;
  }

  return {
    role: verified.role,
    intent: verified.intent === 'register' ? 'register' : 'login',
    nonceHash: '',
    clientChallenge: verified.clientChallenge,
    expiresAt: Date.now() + OAUTH_STATE_TTL_MS,
  };
}

function renderGoogleOAuthChallengeBridgeHtml(code: string, state: string): string {
  const safeCodeAttr = code
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
  const safeStateAttr = state
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
  const safeStateJson = JSON.stringify(state).replace(/</g, '\\u003c');
  const expiredMsgJson = JSON.stringify('Sign-in verification expired or was invalid. Please try again.').replace(/</g, '\\u003c');
  return `<!doctype html>
<html lang="en">
  <head><meta charset="utf-8" /><title>Verifying Google Sign-In...</title></head>
  <body style="font-family:Inter,system-ui,sans-serif;background:#FAF7FC;color:#1B1224;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:24px;text-align:center;">
    <div>
      <p id="status-text" style="font-size:14px;font-weight:600;color:#431067;">Completing Google Sign-In...</p>
    </div>
    <form id="oauth-complete-form" method="POST" action="/api/auth/callback/complete" style="display:none;">
      <input type="hidden" name="code" value="${safeCodeAttr}" />
      <input type="hidden" name="state" value="${safeStateAttr}" />
      <input type="hidden" id="client-nonce-input" name="clientNonce" value="" />
      <input type="hidden" id="challenge-token-input" name="challengeToken" value="" />
    </form>
    <script>
      (function () {
        var expectedState = ${safeStateJson};
        var expiredMsg = ${expiredMsgJson};
        var submitted = false;
        var statusEl = document.getElementById('status-text');

        function failOut() {
          if (submitted) return;
          submitted = true;
          if (statusEl) statusEl.textContent = expiredMsg;
          if (window.opener) {
            try {
              window.opener.postMessage({ type: 'OAUTH_AUTH_ERROR', error: expiredMsg }, window.location.origin);
            } catch (_) {}
            window.close();
          }
        }

        if (!window.opener) {
          failOut();
          return;
        }

        var timer = setTimeout(failOut, 2500);

        window.addEventListener('message', function (event) {
          if (submitted) return;
          if (event.origin !== window.location.origin || event.source !== window.opener) return;
          var msg = event.data;
          if (!msg || typeof msg !== 'object') return;
          if (
            msg.type === 'OAUTH_CHALLENGE_RESPONSE' &&
            msg.state === expectedState &&
            typeof msg.clientNonce === 'string' &&
            typeof msg.challengeToken === 'string' &&
            msg.clientNonce &&
            msg.challengeToken
          ) {
            submitted = true;
            clearTimeout(timer);
            document.getElementById('client-nonce-input').value = msg.clientNonce;
            document.getElementById('challenge-token-input').value = msg.challengeToken;
            document.getElementById('oauth-complete-form').submit();
          }
        });

        try {
          window.opener.postMessage(
            { type: 'OAUTH_CHALLENGE_REQUEST', state: expectedState },
            window.location.origin
          );
        } catch (_) {
          failOut();
        }
      })();
    </script>
  </body>
</html>`;
}

function renderGoogleOAuthCallbackHtml(
  payload: Record<string, unknown>,
  fallbackRedirect = '/',
  statusText = 'Authentication completed. This window will close automatically.'
): string {
  const safeJson = JSON.stringify(payload).replace(/</g, '\\u003c');
  const safeRedirect = JSON.stringify(fallbackRedirect).replace(/</g, '\\u003c');
  const safeText = statusText
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
  return `<!doctype html>
<html lang="en">
  <head><meta charset="utf-8" /><title>Google Sign-In</title></head>
  <body style="font-family:Inter,system-ui,sans-serif;background:#FAF7FC;color:#1B1224;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:24px;text-align:center;">
    <div>
      <p style="font-size:14px;font-weight:600;color:#431067;">${safeText}</p>
    </div>
    <script>
      (function () {
        var msg = ${safeJson};
        if (window.opener) {
          try {
            window.opener.postMessage(msg, window.location.origin);
          } catch (_) {}
          window.close();
        } else {
          window.location.href = ${safeRedirect};
        }
      })();
    </script>
  </body>
</html>`;
}

function normalizeHostForSameOrigin(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/:(80|443)$/, '');
}

function isSameOriginStateChange(req: express.Request): boolean {
  const secFetchSite = String(req.get('sec-fetch-site') || '').trim().toLowerCase();
  if (secFetchSite === 'cross-site') {
    return false;
  }

  const allowedHosts = new Set<string>();
  const addHostHeaderCandidates = (headerVal: string | undefined) => {
    if (!headerVal) return;
    headerVal.split(',').forEach((entry) => {
      const normalized = normalizeHostForSameOrigin(entry);
      if (normalized) allowedHosts.add(normalized);
    });
  };
  addHostHeaderCandidates(req.get('x-forwarded-host'));
  addHostHeaderCandidates(req.get('host'));

  const envAppUrl = stripWrappingQuotes(process.env['APP_URL'] || '');
  let expectedOrigin = '';
  if (envAppUrl) {
    try {
      const parsedAppUrl = new URL(envAppUrl);
      expectedOrigin = parsedAppUrl.origin;
      const appHost = normalizeHostForSameOrigin(parsedAppUrl.host);
      if (appHost) allowedHosts.add(appHost);
    } catch {
      expectedOrigin = '';
    }
  }

  const origin = req.get('origin');
  if (origin) {
    try {
      const originUrl = new URL(origin);
      if (originUrl.protocol !== 'http:' && originUrl.protocol !== 'https:') return false;
      const originHost = normalizeHostForSameOrigin(originUrl.host);
      const matchesAppUrl = Boolean(expectedOrigin && originUrl.origin === expectedOrigin);
      const matchesHost = Boolean(originHost && allowedHosts.has(originHost));
      if (!matchesAppUrl && !matchesHost) return false;
    } catch {
      return false;
    }
  } else {
    const referer = req.get('referer');
    if (referer) {
      try {
        const refUrl = new URL(referer);
        const refHost = normalizeHostForSameOrigin(refUrl.host);
        const matchesAppUrl = Boolean(expectedOrigin && refUrl.origin === expectedOrigin);
        const matchesHost = Boolean(refHost && allowedHosts.has(refHost));
        if (!matchesAppUrl && !matchesHost) return false;
      } catch {
        return false;
      }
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

const SELLER_DEFAULT_STATE = 'Tamil Nadu';
const GSTIN_REGEX = /^[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z]{1}[1-9A-Z]{1}Z[0-9A-Z]{1}$/;
const INDIA_STATES_AND_UTS_LIST = [
  'Andhra Pradesh',
  'Arunachal Pradesh',
  'Assam',
  'Bihar',
  'Chhattisgarh',
  'Goa',
  'Gujarat',
  'Haryana',
  'Himachal Pradesh',
  'Jharkhand',
  'Karnataka',
  'Kerala',
  'Madhya Pradesh',
  'Maharashtra',
  'Manipur',
  'Meghalaya',
  'Mizoram',
  'Nagaland',
  'Odisha',
  'Punjab',
  'Rajasthan',
  'Sikkim',
  'Tamil Nadu',
  'Telangana',
  'Tripura',
  'Uttar Pradesh',
  'Uttarakhand',
  'West Bengal',
  'Andaman and Nicobar Islands',
  'Chandigarh',
  'Dadra and Nagar Haveli and Daman and Diu',
  'Delhi',
  'Jammu and Kashmir',
  'Ladakh',
  'Lakshadweep',
  'Puducherry',
] as const;

const INDIA_STATE_GST_CODES: Record<string, string> = {
  'Jammu and Kashmir': '01',
  'Himachal Pradesh': '02',
  'Punjab': '03',
  'Chandigarh': '04',
  'Uttarakhand': '05',
  'Haryana': '06',
  'Delhi': '07',
  'Rajasthan': '08',
  'Uttar Pradesh': '09',
  'Bihar': '10',
  'Sikkim': '11',
  'Arunachal Pradesh': '12',
  'Nagaland': '13',
  'Manipur': '14',
  'Mizoram': '15',
  'Tripura': '16',
  'Meghalaya': '17',
  'Assam': '18',
  'West Bengal': '19',
  'Jharkhand': '20',
  'Odisha': '21',
  'Chhattisgarh': '22',
  'Madhya Pradesh': '23',
  'Gujarat': '24',
  'Dadra and Nagar Haveli and Daman and Diu': '26',
  'Maharashtra': '27',
  'Karnataka': '29',
  'Goa': '30',
  'Lakshadweep': '31',
  'Kerala': '32',
  'Tamil Nadu': '33',
  'Puducherry': '34',
  'Andaman and Nicobar Islands': '35',
  'Telangana': '36',
  'Andhra Pradesh': '37',
  'Ladakh': '38',
};

function getIndianStateGstCode(stateName: unknown, gstin?: unknown): string {
  const cleanGstin = String(gstin || '').trim().toUpperCase();
  if (/^[0-9]{2}/.test(cleanGstin)) {
    return cleanGstin.slice(0, 2);
  }
  const canonical = canonicalizeIndianStateName(stateName);
  if (canonical && INDIA_STATE_GST_CODES[canonical]) {
    return INDIA_STATE_GST_CODES[canonical];
  }
  return INDIA_STATE_GST_CODES[SELLER_DEFAULT_STATE] || '33';
}

function getIndianStateFromGstinPrefix(gstin: unknown): string {
  const cleanGstin = String(gstin || '').trim().toUpperCase();
  if (!/^[0-9]{2}/.test(cleanGstin)) return '';
  const code = cleanGstin.slice(0, 2);
  const found = Object.entries(INDIA_STATE_GST_CODES).find(([, val]) => val === code);
  return found ? found[0] : '';
}

interface GstCategoryRule {
  id: string;
  name: string;
  rule_type: 'fixed' | 'threshold';
  hsn_code: string;
  fixed_rate: number | null;
  threshold_amount: number;
  low_rate: number;
  high_rate: number;
  sort_order: number;
}

const DEFAULT_GST_CATEGORIES: GstCategoryRule[] = [
  {
    id: 'gst-saree-5',
    name: 'Handloom & Silk Sarees (5% Fixed)',
    rule_type: 'fixed',
    hsn_code: '5007',
    fixed_rate: 5,
    threshold_amount: 2500,
    low_rate: 5,
    high_rate: 5,
    sort_order: 1,
  },
  {
    id: 'gst-zari-3',
    name: 'Pure Zari & Bullion Sarees (3% Fixed)',
    rule_type: 'fixed',
    hsn_code: '5605',
    fixed_rate: 3,
    threshold_amount: 2500,
    low_rate: 3,
    high_rate: 3,
    sort_order: 2,
  },
  {
    id: 'gst-apparel-threshold',
    name: 'Tailored Blouses & Apparel (5% ≤ ₹2,500 / 18% > ₹2,500)',
    rule_type: 'threshold',
    hsn_code: '6206',
    fixed_rate: null,
    threshold_amount: 2500,
    low_rate: 5,
    high_rate: 18,
    sort_order: 3,
  },
];

let latestKnownGstCategories: GstCategoryRule[] = [...DEFAULT_GST_CATEGORIES];

interface SellerTaxProfile {
  legalName: string;
  tradeName: string;
  gstin: string;
  pan: string;
  phone: string;
  email: string;
  address: string;
  shipFromAddress: string;
  state: string;
  stateCode: string;
  bankName: string;
  bankAccountNo: string;
  bankIfsc: string;
  bankBranch: string;
  termsAndConditions: string;
  signatureImageUrl: string;
}

const DEFAULT_SELLER_TAX_PROFILE: SellerTaxProfile = {
  legalName: 'Neydhal Clothing',
  tradeName: 'Neydhal Clothing',
  gstin: '',
  pan: '',
  phone: '',
  email: '',
  address: 'Tamil Nadu, India',
  shipFromAddress: '',
  state: SELLER_DEFAULT_STATE,
  stateCode: '33',
  bankName: '',
  bankAccountNo: '',
  bankIfsc: '',
  bankBranch: '',
  termsAndConditions:
    '1. Goods once sold can only be returned or exchanged for manufacturing defects / transit damage per store policy.\n2. All disputes are subject to jurisdiction of the Seller Origin State courts.\n3. All product and shipping charges are inclusive of applicable Indian GST.',
  signatureImageUrl: '',
};

function sanitizeSignatureImageUrl(raw: unknown): string {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return '';
  if (trimmed.startsWith('data:image/')) {
    const parsed = parseImageDataUri(trimmed);
    return parsed ? trimmed : '';
  }
  if (trimmed.length > 2000) return '';
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return '';
    const host = parsed.hostname.toLowerCase();
    if (
      !host ||
      host === 'localhost' ||
      host === '127.0.0.1' ||
      host === '::1' ||
      host === '0.0.0.0' ||
      host.endsWith('.local') ||
      host.startsWith('169.254.') ||
      host.startsWith('10.') ||
      host.startsWith('192.168.') ||
      /^172\.(1[6-9]|2\d|3[0-1])\./.test(host)
    ) {
      return '';
    }
    return parsed.toString();
  } catch {
    return '';
  }
}

function isPngOrJpegBuffer(buf: Buffer): boolean {
  if (!Buffer.isBuffer(buf) || buf.length < 8) return false;
  const isPng = buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47;
  const isJpg = buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
  return isPng || isJpg;
}

function detectSafeImageMimeFromBuffer(buf: Buffer): string | null {
  if (!Buffer.isBuffer(buf) || buf.length < 8) return null;
  if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return 'image/png';
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'image/jpeg';
  if (
    buf.length >= 12 &&
    buf.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buf.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return 'image/webp';
  }
  if (buf.subarray(0, 4).toString('ascii') === 'GIF8') return 'image/gif';
  return null;
}

async function fetchSafeSignatureMedia(
  rawUrl: unknown
): Promise<{ buffer: Buffer; contentType: string } | null> {
  const clean = sanitizeSignatureImageUrl(rawUrl);
  if (!clean) return null;
  if (clean.startsWith('data:image/')) {
    const parsed = parseImageDataUri(clean);
    if (!parsed) return null;
    return { buffer: parsed.buffer, contentType: parsed.contentType };
  }
  const r2Key = extractR2ObjectKeyFromUrl(clean);
  if (r2Key) {
    try {
      const r2Buf = await r2GetObject(r2Key);
      if (r2Buf && r2Buf.length > 0 && r2Buf.length <= MAX_R2_IMAGE_BYTES) {
        const mime = detectSafeImageMimeFromBuffer(r2Buf);
        if (mime) return { buffer: r2Buf, contentType: mime };
      }
    } catch {
      // Fall through to safe external HTTPS fetch if direct R2 read failed
    }
  }
  try {
    const resp = await fetch(clean, {
      method: 'GET',
      redirect: 'error',
      signal: AbortSignal.timeout(4500),
    });
    if (!resp.ok) return null;
    const len = Number(resp.headers.get('content-length') || 0);
    if (len > MAX_R2_IMAGE_BYTES) return null;
    const ab = await resp.arrayBuffer();
    const buf = Buffer.from(ab);
    if (buf.length === 0 || buf.length > MAX_R2_IMAGE_BYTES) return null;
    const mime = detectSafeImageMimeFromBuffer(buf);
    if (!mime) return null;
    return { buffer: buf, contentType: mime };
  } catch {
    return null;
  }
}

async function fetchSafeSignatureBufferForPdf(rawUrl: unknown): Promise<Buffer | null> {
  const media = await fetchSafeSignatureMedia(rawUrl);
  if (!media) return null;
  return isPngOrJpegBuffer(media.buffer) ? media.buffer : null;
}

type ShippingGstMode = 'highest_item_rate' | 'custom';

interface ShippingGstRule {
  mode: ShippingGstMode;
  customRate: number;
}

const DEFAULT_SHIPPING_GST_RULE: ShippingGstRule = {
  mode: 'highest_item_rate',
  customRate: 18,
};

let latestKnownShippingGstRule: ShippingGstRule = { ...DEFAULT_SHIPPING_GST_RULE };

function normalizeShippingGstRule(raw: unknown): ShippingGstRule {
  const rec = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {};
  const mode: ShippingGstMode =
    String(rec.mode || '').trim().toLowerCase() === 'custom' ? 'custom' : 'highest_item_rate';
  const rawRate = Number(rec.customRate ?? rec.custom_rate ?? rec.rate);
  const customRate =
    Number.isFinite(rawRate) && rawRate >= 0 && rawRate <= 100
      ? Number(rawRate.toFixed(2))
      : DEFAULT_SHIPPING_GST_RULE.customRate;
  return { mode, customRate };
}

const DEFAULT_FALLBACK_PRODUCTS: Array<Record<string, unknown>> = [
  {
    id: 'saree-1',
    sku: 'NC-SAR-101',
    category: 'saree',
    subcategory: 'Kanjivaram Silks',
    title: 'Royal Plum Kanjivaram Silk Saree',
    fabric: 'Pure Kanjivaram Silk · Zari Border',
    price: 14500,
    discount_price: 12760,
    discount_percent: 12,
    sizes: ['Standard'],
    size_stock: { Standard: 6 },
    saree_length: '6.2m',
    with_blouse: true,
    gst_category_id: 'gst-saree-5',
    hsn_code: '5007',
    image_url: '/src/assets/images/saree_kanjivaram_plum_gold_1796205997384.jpg',
  },
  {
    id: 'blouse-1',
    sku: 'NC-BLS-201',
    category: 'blouse',
    subcategory: 'Bridal & Maggam',
    title: 'Kanjivaram Silk Embroidery Blouse',
    fabric: 'Kanjivaram Silk · Maggam Work',
    price: 4950,
    discount_price: 4200,
    discount_percent: 15,
    sizes: ['S', 'M', 'L', 'XL'],
    size_stock: { S: 2, M: 5, L: 1, XL: 0 },
    gst_category_id: 'gst-apparel-threshold',
    hsn_code: '6206',
    image_url: '/src/assets/images/blouse_kanjivaram_burgundy_1796205349803.jpg',
  },
  {
    id: 'saree-2',
    sku: 'NC-SAR-102',
    category: 'saree',
    subcategory: 'Banarasi Silks',
    title: 'Crimson Banarasi Katan Silk Saree',
    fabric: 'Banarasi Katan · Floral Jaal',
    price: 14500,
    discount_price: null,
    discount_percent: 0,
    sizes: ['Standard'],
    size_stock: { Standard: 3 },
    saree_length: '6.2m',
    with_blouse: true,
    gst_category_id: 'gst-saree-5',
    hsn_code: '5007',
    image_url: '/src/assets/images/saree_banarasi_crimson_1796205997451.jpg',
  },
  {
    id: 'blouse-2',
    sku: 'NC-BLS-202',
    category: 'blouse',
    subcategory: 'Banarasi Brocade',
    title: 'Emerald Banarasi Brocade Blouse',
    fabric: 'Banarasi Silk · Gold Butti',
    price: 4200,
    discount_price: 3570,
    discount_percent: 15,
    sizes: ['S', 'M', 'L', 'XL', 'XXL'],
    size_stock: { S: 1, M: 3, L: 4, XL: 2, XXL: 0 },
    gst_category_id: 'gst-apparel-threshold',
    hsn_code: '6206',
    image_url: '/src/assets/images/blouse_banarasi_emerald_1796205350580.jpg',
  },
  {
    id: 'saree-3',
    sku: 'NC-SAR-103',
    category: 'saree',
    subcategory: 'Organza & Festive',
    title: 'Champagne Zari Organza Saree',
    fabric: 'Silk Organza · Pearl Border',
    price: 9800,
    discount_price: 8330,
    discount_percent: 15,
    sizes: ['Standard'],
    size_stock: { Standard: 6 },
    saree_length: '5.5m',
    with_blouse: false,
    gst_category_id: 'gst-saree-5',
    hsn_code: '5007',
    image_url: '/src/assets/images/saree_pastel_organza_1796205997567.jpg',
  },
  {
    id: 'blouse-3',
    sku: 'NC-BLS-203',
    category: 'blouse',
    subcategory: 'Chikankari & Threadwork',
    title: 'Ivory Pearl Chikankari Blouse',
    fabric: 'Raw Silk · Lucknowi Threadwork',
    price: 3450,
    discount_price: null,
    discount_percent: 0,
    sizes: ['S', 'M', 'L'],
    size_stock: { S: 2, M: 0, L: 3 },
    gst_category_id: 'gst-apparel-threshold',
    hsn_code: '6206',
    image_url: '/src/assets/images/blouse_ivory_chikankari_1796205352125.jpg',
  },
  {
    id: 'blouse-4',
    sku: 'NC-BLS-204',
    category: 'blouse',
    subcategory: 'Tussar & Mirror Work',
    title: 'Mustard Tussar Mirror-Work Blouse',
    fabric: 'Tussar Silk · Kutch Craft',
    price: 3400,
    discount_price: 2890,
    discount_percent: 15,
    sizes: ['M', 'L', 'XL', 'XXL'],
    size_stock: { M: 4, L: 2, XL: 3, XXL: 1 },
    gst_category_id: 'gst-apparel-threshold',
    hsn_code: '6206',
    image_url: '/src/assets/images/blouse_mustard_tussar_1796205352383.jpg',
  },
  {
    id: 'saree-4',
    sku: 'NC-SAR-104',
    category: 'saree',
    subcategory: 'Paithani Heritage',
    title: 'Handloom Paithani Lotus Silk Saree',
    fabric: 'Paithani Silk · Woven Pallu',
    price: 16200,
    discount_price: null,
    discount_percent: 0,
    sizes: ['Standard'],
    size_stock: { Standard: 0 },
    saree_length: '6.2m',
    with_blouse: true,
    gst_category_id: 'gst-zari-3',
    hsn_code: '5605',
    image_url: '',
    out_of_stock: true,
  },
  {
    id: 'blouse-5',
    sku: 'NC-BLS-205',
    category: 'blouse',
    subcategory: 'Velvet & Partywear',
    title: 'Midnight Velvet Zardozi Blouse',
    fabric: 'Silk Velvet · Antique Zardozi',
    price: 4800,
    discount_price: null,
    discount_percent: 0,
    sizes: ['S', 'M', 'L', 'XL'],
    size_stock: { S: 0, M: 0, L: 0, XL: 0 },
    gst_category_id: 'gst-apparel-threshold',
    hsn_code: '6206',
    image_url: '/src/assets/images/blouse_midnight_velvet_1796205352684.jpg',
    out_of_stock: true,
  },
  {
    id: 'blouse-6',
    sku: 'NC-BLS-206',
    category: 'blouse',
    subcategory: 'Bridal & Maggam',
    title: 'Rosewood Bridal Zari Atelier Blouse',
    fabric: 'Kanjivaram Silk · Bridal Edit',
    price: 6200,
    discount_price: 4960,
    discount_percent: 20,
    sizes: ['S', 'M', 'L', 'XL', 'XXL'],
    size_stock: { S: 1, M: 2, L: 2, XL: 1, XXL: 1 },
    size_prices: { S: 5800, M: 6200, L: 6500, XL: 6800, XXL: 7100 },
    gst_category_id: 'gst-apparel-threshold',
    hsn_code: '6206',
    image_url: '/src/assets/images/hero_saree_blouse_atelier_1796205351330.jpg',
  },
  {
    id: 'blouse-7',
    sku: 'NC-BLS-207',
    category: 'blouse',
    subcategory: 'Banarasi Brocade',
    title: 'Temple Border Paithani Silk Blouse',
    fabric: 'Paithani Silk · Handloom Weave',
    price: 3950,
    discount_price: null,
    discount_percent: 0,
    sizes: ['S', 'M', 'L', 'XL'],
    size_stock: { S: 2, M: 3, L: 1, XL: 2 },
    gst_category_id: 'gst-apparel-threshold',
    hsn_code: '6206',
    image_url: '',
  },
  {
    id: 'blouse-8',
    sku: 'NC-BLS-208',
    category: 'blouse',
    subcategory: 'Velvet & Partywear',
    title: 'Royal Plum Organza Sequined Blouse',
    fabric: 'Silk Organza · Tonal Sequins',
    price: 2650,
    discount_price: null,
    discount_percent: 0,
    sizes: ['M', 'L', 'XL'],
    size_stock: { M: 0, L: 0, XL: 0 },
    gst_category_id: 'gst-apparel-threshold',
    hsn_code: '6206',
    image_url: '',
    out_of_stock: true,
  },
];

function inferDefaultGstCategoryId(category: string, id = ''): string {
  const cleanId = String(id || '').trim().toLowerCase();
  if (cleanId === 'saree-4') return 'gst-zari-3';
  const cleanCat = String(category || '').trim().toLowerCase();
  return cleanCat === 'saree' ? 'gst-saree-5' : 'gst-apparel-threshold';
}

function defaultHsnForGstCategory(
  gstCategoryId: string,
  category = '',
  gstCategoriesList: GstCategoryRule[] = latestKnownGstCategories
): string {
  const source = Array.isArray(gstCategoriesList) && gstCategoriesList.length > 0
    ? gstCategoriesList
    : DEFAULT_GST_CATEGORIES;
  const found = source.find((c) => c.id === gstCategoryId) || DEFAULT_GST_CATEGORIES.find((c) => c.id === gstCategoryId);
  if (found?.hsn_code) return found.hsn_code;
  return String(category || '').toLowerCase() === 'saree' ? '5007' : '6206';
}

function canonicalizeIndianStateName(raw: unknown): string {
  const clean = String(raw || '').trim();
  if (!clean) return '';
  const match = INDIA_STATES_AND_UTS_LIST.find((s) => s.toLowerCase() === clean.toLowerCase());
  return match || '';
}

function sanitizeOptionalGstin(raw: unknown): { valid: boolean; gstin: string } {
  const clean = String(raw || '').trim().toUpperCase().replace(/\s+/g, '');
  if (!clean) return { valid: true, gstin: '' };
  return { valid: GSTIN_REGEX.test(clean), gstin: clean };
}

function toPaiseInt(amountInr: number): number {
  return Math.round((Number(amountInr) || 0) * 100);
}

function fromPaiseInt(paise: number): number {
  return Number((Math.round(paise) / 100).toFixed(2));
}

function escapeInvoiceHtml(raw: unknown): string {
  return String(raw ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatInrExact(amount: number): string {
  const num = Number(amount || 0);
  const hasFraction = Math.round(num * 100) % 100 !== 0;
  return num.toLocaleString('en-IN', {
    minimumFractionDigits: hasFraction ? 2 : 0,
    maximumFractionDigits: 2,
  });
}

function formatInrTwoDecimals(amount: number): string {
  return Number(amount || 0).toLocaleString('en-IN', {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  });
}

interface GstBreakdownLine {
  lineType: 'item' | 'shipping';
  productId?: string;
  sku?: string;
  title: string;
  size?: string;
  hsnCode: string;
  gstCategoryId: string;
  gstCategoryName: string;
  ruleApplied: string;
  quantity: number;
  inclusiveUnitPrice: number;
  originalInclusiveUnitPrice?: number;
  discountAmount?: number;
  totalInclusive: number;
  gstRate: number;
  taxableValue: number;
  totalTax: number;
  cgst: number;
  sgst: number;
  igst: number;
}

interface GstRateGroup {
  rate: number;
  halfRate: number;
  taxableValue: number;
  cgst: number;
  sgst: number;
  igst: number;
  totalTax: number;
  totalInclusive: number;
}

interface GstOrderBreakdownResult {
  sellerState: string;
  sellerStateCode?: string;
  shippingState: string;
  shippingStateCode?: string;
  isEstimate: boolean;
  supplyType: 'intra_state' | 'inter_state';
  supplyClass?: 'B2B' | 'B2C';
  customerGstin: string;
  customerBusinessName?: string;
  customerBillingAddress?: string;
  buyerState?: string;
  buyerStateCode?: string;
  items: GstBreakdownLine[];
  shipping: GstBreakdownLine;
  rateGroups: GstRateGroup[];
  totals: {
    itemsInclusive: number;
    deliveryInclusive: number;
    grandTotal: number;
    taxableTotal: number;
    cgstTotal: number;
    sgstTotal: number;
    igstTotal: number;
    totalGst: number;
    originalItemsTotal?: number;
    discountSavingsTotal?: number;
  };
}

function resolveItemGstRateForRule(
  inclusiveUnitPrice: number,
  rule: GstCategoryRule
): { gstRate: number; ruleApplied: string } {
  if (rule.rule_type === 'fixed') {
    const rawRate = Number(rule.fixed_rate ?? rule.low_rate);
    const rate = Number.isFinite(rawRate) && rawRate >= 0 ? rawRate : 5;
    return {
      gstRate: rate,
      ruleApplied: `${rate}% Fixed`,
    };
  }
  const rawThresh = Number(rule.threshold_amount);
  const rawLow = Number(rule.low_rate);
  const rawHigh = Number(rule.high_rate);
  const thresholdAmount = Number.isFinite(rawThresh) && rawThresh >= 0 ? rawThresh : 2500;
  const lowRate = Number.isFinite(rawLow) && rawLow >= 0 ? rawLow : 5;
  const highRate = Number.isFinite(rawHigh) && rawHigh >= 0 ? rawHigh : 18;
  const preTaxBase = Number((inclusiveUnitPrice / (1 + lowRate / 100)).toFixed(2));
  if (preTaxBase <= thresholdAmount) {
    return {
      gstRate: lowRate,
      ruleApplied: `${lowRate}% (pre-tax ₹${formatInrTwoDecimals(preTaxBase)} ≤ ₹${thresholdAmount.toLocaleString('en-IN')})`,
    };
  }
  return {
    gstRate: highRate,
    ruleApplied: `${highRate}% (pre-tax > ₹${thresholdAmount.toLocaleString('en-IN')})`,
  };
}

function computeExactGstLine(params: {
  lineType: 'item' | 'shipping';
  productId?: string;
  sku?: string;
  title: string;
  size?: string;
  hsnCode: string;
  gstCategoryId: string;
  gstCategoryName: string;
  ruleApplied: string;
  quantity: number;
  inclusiveUnitPrice: number;
  originalInclusiveUnitPrice?: number;
  gstRate: number;
  isIntraState: boolean;
}): GstBreakdownLine {
  const qty = Math.max(1, Math.floor(Number(params.quantity) || 1));
  const unitIncl = Math.max(0, Number(Number(params.inclusiveUnitPrice || 0).toFixed(2)));
  const origUnitIncl =
    params.originalInclusiveUnitPrice && Number(params.originalInclusiveUnitPrice) > unitIncl
      ? Number(Number(params.originalInclusiveUnitPrice).toFixed(2))
      : unitIncl;
  const totalInclusive = Number((unitIncl * qty).toFixed(2));
  const discountAmount = Number(Math.max(0, (origUnitIncl - unitIncl) * qty).toFixed(2));
  const taxableValue = Number((totalInclusive / (1 + params.gstRate / 100)).toFixed(2));
  const totalTax = Number((totalInclusive - taxableValue).toFixed(2));
  const cgst = params.isIntraState ? Number((totalTax / 2).toFixed(2)) : 0;
  const sgst = params.isIntraState ? Number((totalTax - cgst).toFixed(2)) : 0;
  const igst = params.isIntraState ? 0 : totalTax;

  return {
    lineType: params.lineType,
    ...(params.productId ? { productId: params.productId } : {}),
    ...(params.sku ? { sku: params.sku } : {}),
    title: params.title,
    ...(params.size ? { size: params.size } : {}),
    hsnCode: params.hsnCode,
    gstCategoryId: params.gstCategoryId,
    gstCategoryName: params.gstCategoryName,
    ruleApplied: params.ruleApplied,
    quantity: qty,
    inclusiveUnitPrice: unitIncl,
    ...(origUnitIncl > unitIncl ? { originalInclusiveUnitPrice: origUnitIncl, discountAmount } : {}),
    totalInclusive,
    gstRate: params.gstRate,
    taxableValue,
    totalTax,
    cgst,
    sgst,
    igst,
  };
}

function buildRateGroupsFromActiveLines(lines: GstBreakdownLine[]): GstRateGroup[] {
  const groupAccum = new Map<
    number,
    {
      taxablePaise: number;
      cgstPaise: number;
      sgstPaise: number;
      igstPaise: number;
      totalTaxPaise: number;
      totalInclusivePaise: number;
    }
  >();
  lines.forEach((l) => {
    const lTaxableP = toPaiseInt(l.taxableValue);
    const lCgstP = toPaiseInt(l.cgst);
    const lSgstP = toPaiseInt(l.sgst);
    const lIgstP = toPaiseInt(l.igst);
    const lTotalTaxP = toPaiseInt(l.totalTax);
    const lInclP = toPaiseInt(l.totalInclusive);
    const prev = groupAccum.get(l.gstRate) || {
      taxablePaise: 0,
      cgstPaise: 0,
      sgstPaise: 0,
      igstPaise: 0,
      totalTaxPaise: 0,
      totalInclusivePaise: 0,
    };
    prev.taxablePaise += lTaxableP;
    prev.cgstPaise += lCgstP;
    prev.sgstPaise += lSgstP;
    prev.igstPaise += lIgstP;
    prev.totalTaxPaise += lTotalTaxP;
    prev.totalInclusivePaise += lInclP;
    groupAccum.set(l.gstRate, prev);
  });

  return Array.from(groupAccum.entries())
    .sort((a, b) => a[0] - b[0])
    .map(([rate, g]) => ({
      rate,
      halfRate: Number((rate / 2).toFixed(2)),
      taxableValue: fromPaiseInt(g.taxablePaise),
      cgst: fromPaiseInt(g.cgstPaise),
      sgst: fromPaiseInt(g.sgstPaise),
      igst: fromPaiseInt(g.igstPaise),
      totalTax: fromPaiseInt(g.totalTaxPaise),
      totalInclusive: fromPaiseInt(g.totalInclusivePaise),
    }));
}

function calculateGstOrderBreakdown(params: {
  items: Array<{
    productId?: string;
    sku?: string;
    title: string;
    category?: string;
    size?: string;
    quantity: number;
    inclusiveUnitPrice: number;
    originalInclusiveUnitPrice?: number;
    gstCategoryId?: string;
    hsnCode?: string;
  }>;
  deliveryCharge: number;
  shippingState: string;
  sellerState?: string;
  isEstimate?: boolean;
  customerGstin?: string;
  customerBusinessName?: string;
  customerBillingAddress?: string;
  gstCategories: GstCategoryRule[];
  shippingGstRule?: ShippingGstRule;
}): GstOrderBreakdownResult {
  const sellerState = canonicalizeIndianStateName(params.sellerState) || SELLER_DEFAULT_STATE;
  const sellerStateCode = getIndianStateGstCode(sellerState);
  const normalizedShipping = canonicalizeIndianStateName(params.shippingState) || sellerState;
  const shippingStateCode = getIndianStateGstCode(normalizedShipping);
  const isEstimate = Boolean(params.isEstimate || !canonicalizeIndianStateName(params.shippingState));
  const isIntraState = normalizedShipping.toLowerCase() === sellerState.toLowerCase();
  const supplyType: 'intra_state' | 'inter_state' = isIntraState ? 'intra_state' : 'inter_state';
  const cleanGstin = String(params.customerGstin || '').trim().toUpperCase();
  const supplyClass: 'B2B' | 'B2C' = cleanGstin ? 'B2B' : 'B2C';
  const buyerState = (cleanGstin ? getIndianStateFromGstinPrefix(cleanGstin) : '') || normalizedShipping;
  const buyerStateCode = cleanGstin ? cleanGstin.slice(0, 2) : shippingStateCode;

  const ruleMap = new Map<string, GstCategoryRule>();
  (params.gstCategories.length > 0 ? params.gstCategories : DEFAULT_GST_CATEGORIES).forEach((r) => {
    ruleMap.set(r.id, r);
  });

  const itemLines: GstBreakdownLine[] = params.items.map((item) => {
    const inferredId = inferDefaultGstCategoryId(item.category || 'blouse', item.productId || '');
    const rule =
      (item.gstCategoryId && ruleMap.get(item.gstCategoryId)) ||
      ruleMap.get(inferredId) ||
      DEFAULT_GST_CATEGORIES[0];
    const hsnCode = String(item.hsnCode || rule.hsn_code || defaultHsnForGstCategory(rule.id, item.category)).trim();
    const { gstRate, ruleApplied } = resolveItemGstRateForRule(item.inclusiveUnitPrice, rule);
    return computeExactGstLine({
      lineType: 'item',
      productId: item.productId,
      sku: item.sku,
      title: item.title,
      size: item.size,
      hsnCode,
      gstCategoryId: rule.id,
      gstCategoryName: rule.name,
      ruleApplied,
      quantity: item.quantity,
      inclusiveUnitPrice: item.inclusiveUnitPrice,
      originalInclusiveUnitPrice: item.originalInclusiveUnitPrice,
      gstRate,
      isIntraState,
    });
  });

  const shippingRule = normalizeShippingGstRule(params.shippingGstRule || latestKnownShippingGstRule);
  const maxItemRate =
    itemLines.length > 0 ? Math.max(...itemLines.map((l) => l.gstRate)) : 5;
  const highestItemRate = Number.isFinite(maxItemRate) && maxItemRate >= 0 ? maxItemRate : 5;
  const isCustomShippingRate = shippingRule.mode === 'custom';
  const shippingRate = isCustomShippingRate ? shippingRule.customRate : highestItemRate;
  const shippingRuleCategoryName = isCustomShippingRate
    ? `Custom Shipping GST (${shippingRate}%)`
    : `Highest Cart GST Rate (${shippingRate}%)`;
  const cleanDeliveryCharge = Math.max(0, Number(Number(params.deliveryCharge || 0).toFixed(2)));
  const shippingLine: GstBreakdownLine =
    cleanDeliveryCharge > 0
      ? computeExactGstLine({
          lineType: 'shipping',
          title: 'Shipping & Handling Charges',
          hsnCode: '9968',
          gstCategoryId: 'shipping',
          gstCategoryName: shippingRuleCategoryName,
          ruleApplied: isCustomShippingRate
            ? `${shippingRate}% (Custom Shipping Rule)`
            : `${shippingRate}% (Highest Cart Item Rate)`,
          quantity: 1,
          inclusiveUnitPrice: cleanDeliveryCharge,
          gstRate: shippingRate,
          isIntraState,
        })
      : {
          lineType: 'shipping',
          title: 'Shipping & Handling Charges',
          hsnCode: '9968',
          gstCategoryId: 'shipping',
          gstCategoryName: shippingRuleCategoryName,
          ruleApplied: isCustomShippingRate
            ? `${shippingRate}% (Free Shipping · Custom Rule)`
            : `${shippingRate}% (Free Shipping)`,
          quantity: 1,
          inclusiveUnitPrice: 0,
          totalInclusive: 0,
          gstRate: shippingRate,
          taxableValue: 0,
          totalTax: 0,
          cgst: 0,
          sgst: 0,
          igst: 0,
        };

  const activeLines = [
    ...itemLines,
    ...(shippingLine.totalInclusive > 0 ? [shippingLine] : []),
  ];
  const rateGroups = buildRateGroupsFromActiveLines(activeLines);

  let itemsInclusivePaise = 0;
  let originalItemsPaise = 0;
  let discountSavingsPaise = 0;
  let taxablePaise = 0;
  let cgstPaise = 0;
  let sgstPaise = 0;
  let igstPaise = 0;

  itemLines.forEach((l) => {
    itemsInclusivePaise += toPaiseInt(l.totalInclusive);
    const origIncl = l.originalInclusiveUnitPrice && l.originalInclusiveUnitPrice > l.inclusiveUnitPrice
      ? toPaiseInt(l.originalInclusiveUnitPrice) * l.quantity
      : toPaiseInt(l.totalInclusive);
    originalItemsPaise += origIncl;
    discountSavingsPaise += Math.max(0, origIncl - toPaiseInt(l.totalInclusive));
  });

  activeLines.forEach((l) => {
    taxablePaise += toPaiseInt(l.taxableValue);
    cgstPaise += toPaiseInt(l.cgst);
    sgstPaise += toPaiseInt(l.sgst);
    igstPaise += toPaiseInt(l.igst);
  });

  const deliveryInclusivePaise = toPaiseInt(shippingLine.totalInclusive);
  const grandTotalPaise = itemsInclusivePaise + deliveryInclusivePaise;
  const totalGstPaise = cgstPaise + sgstPaise + igstPaise;

  return {
    sellerState,
    sellerStateCode,
    shippingState: normalizedShipping,
    shippingStateCode,
    isEstimate,
    supplyType,
    supplyClass,
    customerGstin: cleanGstin,
    ...(params.customerBusinessName ? { customerBusinessName: String(params.customerBusinessName).trim().slice(0, 120) } : {}),
    ...(params.customerBillingAddress ? { customerBillingAddress: String(params.customerBillingAddress).trim().slice(0, 300) } : {}),
    buyerState,
    buyerStateCode,
    items: itemLines,
    shipping: shippingLine,
    rateGroups,
    totals: {
      itemsInclusive: fromPaiseInt(itemsInclusivePaise),
      deliveryInclusive: fromPaiseInt(deliveryInclusivePaise),
      grandTotal: fromPaiseInt(grandTotalPaise),
      taxableTotal: fromPaiseInt(taxablePaise),
      cgstTotal: fromPaiseInt(cgstPaise),
      sgstTotal: fromPaiseInt(sgstPaise),
      igstTotal: fromPaiseInt(igstPaise),
      totalGst: fromPaiseInt(totalGstPaise),
      ...(discountSavingsPaise > 0
        ? {
            originalItemsTotal: fromPaiseInt(originalItemsPaise),
            discountSavingsTotal: fromPaiseInt(discountSavingsPaise),
          }
        : {}),
    },
  };
}

function computeGstCreditNoteBreakdown(params: {
  originalBreakdown: GstOrderBreakdownResult;
  refundAmount: number;
  deliveryChargeRefunded?: number;
}): GstOrderBreakdownResult {
  const orig = params.originalBreakdown;
  const isIntraState = orig.supplyType === 'intra_state';
  const origGrandPaise = Math.max(0, toPaiseInt(orig.totals.grandTotal));
  const origItemsPaise = Math.max(0, toPaiseInt(orig.totals.itemsInclusive));
  const origDelivPaise = Math.max(0, toPaiseInt(orig.totals.deliveryInclusive));

  const targetGrandPaise = Math.max(0, Math.min(origGrandPaise || toPaiseInt(params.refundAmount), toPaiseInt(params.refundAmount)));
  const requestedDelivPaise =
    params.deliveryChargeRefunded !== undefined
      ? Math.max(0, Math.min(origDelivPaise, toPaiseInt(params.deliveryChargeRefunded)))
      : targetGrandPaise >= origGrandPaise
        ? origDelivPaise
        : 0;
  const targetDelivPaise = Math.min(targetGrandPaise, requestedDelivPaise);
  const targetItemsPaise = Math.max(0, targetGrandPaise - targetDelivPaise);

  const allocateLinesExact = (lines: GstBreakdownLine[], targetTotalPaise: number): GstBreakdownLine[] => {
    if (lines.length === 0 || targetTotalPaise <= 0) return [];
    const baseTotalPaise = lines.reduce((sum, l) => sum + Math.max(0, toPaiseInt(l.totalInclusive)), 0);
    if (baseTotalPaise <= 0) return [];
    const allocatedPaise = lines.map((l) =>
      Math.round((Math.max(0, toPaiseInt(l.totalInclusive)) / baseTotalPaise) * targetTotalPaise)
    );
    const allocatedSum = allocatedPaise.reduce((s, v) => s + v, 0);
    const delta = targetTotalPaise - allocatedSum;
    if (delta !== 0) {
      let largestIdx = 0;
      allocatedPaise.forEach((v, idx) => {
        if (v >= allocatedPaise[largestIdx]) largestIdx = idx;
      });
      allocatedPaise[largestIdx] = Math.max(0, allocatedPaise[largestIdx] + delta);
    }

    return lines
      .map((line, idx) => {
        const linePaise = allocatedPaise[idx];
        if (linePaise <= 0) return null;
        const inclVal = fromPaiseInt(linePaise);
        const taxableVal = Number((inclVal / (1 + line.gstRate / 100)).toFixed(2));
        const totalTax = Number((inclVal - taxableVal).toFixed(2));
        const cgst = isIntraState ? Number((totalTax / 2).toFixed(2)) : 0;
        const sgst = isIntraState ? Number((totalTax - cgst).toFixed(2)) : 0;
        const igst = isIntraState ? 0 : totalTax;
        const qty = Math.max(1, Number(line.quantity) || 1);
        return {
          ...line,
          inclusiveUnitPrice: Number((inclVal / qty).toFixed(2)),
          totalInclusive: inclVal,
          taxableValue: taxableVal,
          totalTax,
          cgst,
          sgst,
          igst,
        };
      })
      .filter((x): x is GstBreakdownLine => Boolean(x));
  };

  const creditItems = allocateLinesExact(orig.items || [], targetItemsPaise);
  const creditShippingList =
    targetDelivPaise > 0 && orig.shipping
      ? allocateLinesExact([{ ...orig.shipping, totalInclusive: fromPaiseInt(origDelivPaise || targetDelivPaise) }], targetDelivPaise)
      : [];
  const creditShipping: GstBreakdownLine =
    creditShippingList[0] || {
      lineType: 'shipping',
      title: 'Shipping & Handling Charges (Not Refunded)',
      hsnCode: '9968',
      gstCategoryId: 'shipping',
      gstCategoryName: orig.shipping?.gstCategoryName || 'Shipping',
      ruleApplied: '₹0.00 Refunded',
      quantity: 1,
      inclusiveUnitPrice: 0,
      totalInclusive: 0,
      gstRate: orig.shipping?.gstRate ?? 5,
      taxableValue: 0,
      totalTax: 0,
      cgst: 0,
      sgst: 0,
      igst: 0,
    };

  const activeLines = [...creditItems, ...(creditShipping.totalInclusive > 0 ? [creditShipping] : [])];
  const rateGroups = buildRateGroupsFromActiveLines(activeLines);

  let taxablePaise = 0;
  let cgstPaise = 0;
  let sgstPaise = 0;
  let igstPaise = 0;
  activeLines.forEach((l) => {
    taxablePaise += toPaiseInt(l.taxableValue);
    cgstPaise += toPaiseInt(l.cgst);
    sgstPaise += toPaiseInt(l.sgst);
    igstPaise += toPaiseInt(l.igst);
  });

  return {
    ...orig,
    items: creditItems,
    shipping: creditShipping,
    rateGroups,
    totals: {
      itemsInclusive: fromPaiseInt(targetItemsPaise),
      deliveryInclusive: fromPaiseInt(targetDelivPaise),
      grandTotal: fromPaiseInt(targetGrandPaise),
      taxableTotal: fromPaiseInt(taxablePaise),
      cgstTotal: fromPaiseInt(cgstPaise),
      sgstTotal: fromPaiseInt(sgstPaise),
      igstTotal: fromPaiseInt(igstPaise),
      totalGst: fromPaiseInt(cgstPaise + sgstPaise + igstPaise),
    },
  };
}

function buildCreditNoteNumber(orderNumber: string, invoiceNumber: string, orderId: string): string {
  const cleanOrderNum = String(orderNumber || '').trim();
  if (cleanOrderNum) return `CN-${cleanOrderNum}`;
  const cleanInv = String(invoiceNumber || '').trim().replace(/^INV-/i, '');
  if (cleanInv) return `CN-${cleanInv}`;
  return `CN-${String(orderId || 'REF').trim()}`;
}

interface OrderCreditNoteData {
  creditNoteNumber: string;
  creditNoteDate: string;
  reason: string;
  isDamagedReturn: boolean;
  originalInvoiceNumber: string;
  originalInvoiceDate: string;
  refundAmount: number;
  itemsRefunded: number;
  deliveryChargeRefunded: number;
  breakdown: GstOrderBreakdownResult;
}

function createOrderInvoiceToken(orderId: string): string {
  const cleanId = String(orderId || '').trim();
  if (!cleanId) return '';
  const exp = Date.now() + 30 * 24 * 60 * 60 * 1000;
  const payload = Buffer.from(JSON.stringify({ orderId: cleanId, exp }), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SIGNING_SECRET)
    .update(`invoice:${payload}`, 'utf8')
    .digest('hex');
  return `${payload}.${sig}`;
}

function verifyOrderInvoiceToken(token: string, expectedOrderId: string): boolean {
  const clean = String(token || '').trim();
  const dotIdx = clean.indexOf('.');
  if (dotIdx <= 0) return false;
  const payload = clean.slice(0, dotIdx);
  const sig = clean.slice(dotIdx + 1);
  if (!payload || !sig) return false;
  const expectedSig = crypto
    .createHmac('sha256', SESSION_SIGNING_SECRET)
    .update(`invoice:${payload}`, 'utf8')
    .digest('hex');
  if (!timingSafeHexEqual(expectedSig, sig)) return false;
  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as {
      orderId?: string;
      exp?: number;
    };
    if (!parsed || String(parsed.orderId || '') !== String(expectedOrderId || '')) {
      return false;
    }
    if (!Number.isFinite(parsed.exp) || Number(parsed.exp) < Date.now()) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

const ONES_WORDS = [
  '',
  'One',
  'Two',
  'Three',
  'Four',
  'Five',
  'Six',
  'Seven',
  'Eight',
  'Nine',
  'Ten',
  'Eleven',
  'Twelve',
  'Thirteen',
  'Fourteen',
  'Fifteen',
  'Sixteen',
  'Seventeen',
  'Eighteen',
  'Nineteen',
];
const TENS_WORDS = ['', '', 'Twenty', 'Thirty', 'Forty', 'Fifty', 'Sixty', 'Seventy', 'Eighty', 'Ninety'];

function twoDigitsToWords(n: number): string {
  if (n < 20) return ONES_WORDS[n] || '';
  const t = Math.floor(n / 10);
  const o = n % 10;
  return `${TENS_WORDS[t]}${o ? ` ${ONES_WORDS[o]}` : ''}`.trim();
}

function integerToIndianWords(num: number): string {
  const n = Math.floor(Math.max(0, num));
  if (n === 0) return 'Zero';
  const crore = Math.floor(n / 10000000);
  const lakh = Math.floor((n % 10000000) / 100000);
  const thousand = Math.floor((n % 100000) / 1000);
  const hundred = Math.floor((n % 1000) / 100);
  const rest = n % 100;
  const parts: string[] = [];
  if (crore) parts.push(`${integerToIndianWords(crore)} Crore`);
  if (lakh) parts.push(`${twoDigitsToWords(lakh)} Lakh`);
  if (thousand) parts.push(`${twoDigitsToWords(thousand)} Thousand`);
  if (hundred) parts.push(`${ONES_WORDS[hundred]} Hundred`);
  if (rest) parts.push(twoDigitsToWords(rest));
  return parts.join(' ').replace(/\s+/g, ' ').trim();
}

function amountInrToWords(amount: number): string {
  const paiseTotal = toPaiseInt(amount);
  const rupees = Math.floor(paiseTotal / 100);
  const paise = paiseTotal % 100;
  const rupeePart = `${integerToIndianWords(rupees)} Rupees`;
  if (paise > 0) {
    return `${rupeePart} and ${twoDigitsToWords(paise)} Paise Only`;
  }
  return `${rupeePart} Only`;
}

function slugifyId(prefix: string, name: string): string {
  const slug = String(name || '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
  return `${prefix}-${slug || crypto.randomBytes(3).toString('hex')}`;
}

function extractServerSkuLetters(text: unknown, fallback: string): string {
  const raw = String(text || '').trim();
  const alphaOnly = raw.replace(/[^a-zA-Z]/g, '').toUpperCase();
  if (alphaOnly.length >= 3) return alphaOnly.slice(0, 3);
  const alphaNum = raw.replace(/[^a-zA-Z0-9]/g, '').toUpperCase();
  const base = alphaOnly.length > 0 ? alphaOnly : alphaNum;
  if (!base) return fallback.slice(0, 3).toUpperCase().padEnd(3, 'X');
  return base.slice(0, 3).padEnd(3, 'X');
}

function generateUniqueServerSku(
  category: 'saree' | 'blouse',
  subcategory: string,
  title: string,
  usedSkus?: Set<string>
): string {
  const typeCode = category === 'saree' ? 'SAR' : 'BLS';
  const catCode = extractServerSkuLetters(subcategory, typeCode);
  const titleCode = extractServerSkuLetters(title, 'PRD');
  const prefix = `NC-${typeCode}-${catCode}-${titleCode}`;
  let num = 1;
  while (true) {
    const candidate = `${prefix}-${String(num).padStart(3, '0')}`;
    if (!usedSkus || !usedSkus.has(candidate)) {
      return candidate;
    }
    num += 1;
  }
}

function normalizeServerProduct(raw: Record<string, unknown>, usedSkus?: Set<string>) {
  const rawCat = String(raw.category || '').toLowerCase();
  const category: 'saree' | 'blouse' = rawCat === 'saree' ? 'saree' : 'blouse';
  const defaultSub = category === 'saree' ? DEFAULT_CATEGORIES.saree[0] : DEFAULT_CATEGORIES.blouse[0];
  const subcategory = String(raw.subcategory || '').trim() || defaultSub;
  const title = String(
    raw.title || (category === 'saree' ? 'Untitled Handloom Saree' : 'Untitled Saree Blouse')
  ).trim();
  const id =
    String(raw.id || '').trim() ||
    `${category}-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`;
  const sku =
    String(raw.sku || '').trim().toUpperCase() ||
    generateUniqueServerSku(category, subcategory, title, usedSkus);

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
  const rawCostVal = raw.cost_price ?? raw.costPrice;
  const rawCostNum =
    rawCostVal !== undefined && rawCostVal !== null && String(rawCostVal).trim() !== ''
      ? Number(rawCostVal)
      : null;
  const cost_price =
    rawCostNum !== null && Number.isFinite(rawCostNum) && rawCostNum >= 0
      ? Number(rawCostNum.toFixed(2))
      : null;
  const cost_gst_mode = 'inclusive' as 'inclusive' | 'exclusive';

  const rawPrimaryImg = String(raw.image_url || '').trim();
  const normalizeImagesList = (): string[] => {
    const out: string[] = [];
    const seen = new Set<string>();
    const pushUrl = (val: unknown) => {
      const clean = typeof val === 'string' ? val.trim() : '';
      if (!clean || seen.has(clean)) return;
      seen.add(clean);
      out.push(clean);
    };
    let parsedList: unknown[] | null = null;
    if (Array.isArray(raw.images)) {
      parsedList = raw.images;
    } else if (typeof raw.images === 'string' && raw.images.trim().startsWith('[')) {
      try {
        const parsed = JSON.parse(raw.images);
        if (Array.isArray(parsed)) parsedList = parsed;
      } catch {
        parsedList = null;
      }
    }
    if (parsedList !== null) {
      parsedList.forEach(pushUrl);
      if (rawPrimaryImg && !seen.has(rawPrimaryImg)) {
        out.unshift(rawPrimaryImg);
      }
      return out.slice(0, 12);
    }
    if (rawPrimaryImg) pushUrl(rawPrimaryImg);
    return out;
  };
  const images = normalizeImagesList();
  const image_url = images[0] || '';
  const color_variants = sanitizeColorVariantsList(raw.color_variants ?? raw.colorVariants, id);
  const offer_zone = Boolean(raw.offer_zone ?? raw.offerZone);
  const with_blouse =
    category === 'saree'
      ? parseSareeWithBlouse(raw.with_blouse ?? raw.withBlouse ?? raw.saree_blouse, true)
      : false;
  const saree_length =
    category === 'saree'
      ? normalizeSareeLength(raw.saree_length ?? raw.sareeLength, with_blouse)
      : '';
  const createdAt = raw.created_at ? String(raw.created_at) : raw.createdAt ? String(raw.createdAt) : '';

  const rawReviewAvg = Number(raw.review_average ?? raw.reviewAverage);
  const rawReviewCnt = parseInt(String(raw.review_count ?? raw.reviewCount ?? '0'), 10);
  const review_count = Number.isFinite(rawReviewCnt) && rawReviewCnt > 0 ? rawReviewCnt : 0;
  const review_average =
    review_count > 0 && Number.isFinite(rawReviewAvg) && rawReviewAvg >= 0 && rawReviewAvg <= 5
      ? Math.round(rawReviewAvg * 10) / 10
      : 0;

  const rawGstCat = String(raw.gst_category_id ?? raw.gstCategoryId ?? '').trim();
  const gst_category_id = rawGstCat || inferDefaultGstCategoryId(category, id);
  const rawHsn = String(raw.hsn_code ?? raw.hsnCode ?? '').trim().toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 16);
  const hsn_code = rawHsn || defaultHsnForGstCategory(gst_category_id, category);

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
    cost_price,
    cost_gst_mode,
    stock_quantity,
    sizes,
    size_stock,
    size_prices,
    image_url,
    images,
    color_variants,
    offer_zone,
    saree_length,
    with_blouse,
    gst_category_id,
    hsn_code,
    review_average,
    review_count,
    out_of_stock: Boolean(raw.out_of_stock) || stock_quantity <= 0,
    ...(createdAt ? { createdAt } : {}),
  };
}

function parseSareeWithBlouse(rawVal: unknown, fallback = true): boolean {
  if (typeof rawVal === 'boolean') return rawVal;
  if (typeof rawVal === 'number') return rawVal !== 0;
  if (typeof rawVal === 'string') {
    const clean = rawVal.trim().toLowerCase();
    if (clean === 'false' || clean === '0' || clean === 'no' || clean === 'without' || clean === 'without blouse') {
      return false;
    }
    if (clean === 'true' || clean === '1' || clean === 'yes' || clean === 'with' || clean === 'with blouse') {
      return true;
    }
  }
  return fallback;
}

function normalizeSareeLength(rawVal: unknown, withBlouse: boolean): string {
  const clean = String(rawVal ?? '').trim().slice(0, 40);
  if (clean) return clean;
  return withBlouse ? '6.2m' : '5.5m';
}

function sanitizeColorVariantsList(rawVal: unknown, selfId?: string): string[] {
  let list: unknown[] = [];
  if (Array.isArray(rawVal)) {
    list = rawVal;
  } else if (typeof rawVal === 'string' && rawVal.trim().startsWith('[')) {
    try {
      const parsed = JSON.parse(rawVal);
      if (Array.isArray(parsed)) list = parsed;
    } catch {
      list = [];
    }
  }
  const seen = new Set<string>();
  const out: string[] = [];
  const cleanSelf = String(selfId || '').trim();
  for (const item of list) {
    const pid = String(item || '').trim();
    if (!pid || pid === cleanSelf || seen.has(pid)) continue;
    seen.add(pid);
    out.push(pid);
    if (out.length >= 24) break;
  }
  return out;
}

function parseRefundDetailsFromActivityLog(
  activityLog: unknown[],
  fallbackSubtotal: number
): { refundDetails: Record<string, unknown>; refundedAt: string } | null {
  let latestRefundIdx = -1;
  let latestCancelIdx = -1;
  let latestRefundEntry: Record<string, unknown> | null = null;

  activityLog.forEach((entry, idx) => {
    if (!entry || typeof entry !== 'object') return;
    const rec = entry as Record<string, unknown>;
    const action = String(rec.action || '');
    if (
      action === 'Order Refunded' ||
      action === 'Refund Details Edited' ||
      action === 'Order Refunded (Razorpay)' ||
      (action.startsWith('Razorpay ') && action.includes('Refund Initiated'))
    ) {
      latestRefundIdx = idx;
      latestRefundEntry = rec;
    } else if (
      action === 'Order Cancelled' ||
      action === 'Order Cancelled & Refund Initiated'
    ) {
      latestCancelIdx = idx;
    }
  });

  if (!latestRefundEntry || latestRefundIdx < latestCancelIdx) {
    return null;
  }

  const entryRec = latestRefundEntry as Record<string, unknown>;
  const detailsStr = String(entryRec.details || '');
  const timestamp = String(entryRec.timestamp || new Date().toISOString());
  const amtMatch = detailsStr.match(/Amount:\s*₹\s*([\d,]+)/i);
  const modeMatch = detailsStr.match(/Mode:\s*([^·]+)/i);
  const refMatch = detailsStr.match(/(?:Refund\s*ID|Ref(?:\s*No)?):\s*([^\n·]+)/i);
  const parsedAmount = amtMatch
    ? Math.max(0, Math.round(Number(amtMatch[1].replace(/,/g, '')) || 0))
    : fallbackSubtotal;
  const parsedMode = modeMatch
    ? modeMatch[1].trim()
    : String(entryRec.action || '').includes('Razorpay')
      ? 'Razorpay Refund'
      : '';
  const rawRef = refMatch ? refMatch[1].trim() : '';
  const parsedRef = /^not provided$/i.test(rawRef) || rawRef === '-' ? '' : rawRef;

  return {
    refundedAt: timestamp,
    refundDetails: {
      amount: parsedAmount,
      mode: parsedMode,
      refNumber: parsedRef,
      refundedAt: timestamp,
    },
  };
}

function extractPackingStateFromActivityLog(
  activityLog: unknown[]
): { toBePacked: boolean; toBePackedAt: string | null; packedReady: boolean; packedReadyAt: string | null } {
  for (let i = activityLog.length - 1; i >= 0; i -= 1) {
    const entry = activityLog[i];
    if (!entry || typeof entry !== 'object') continue;
    const rec = entry as Record<string, unknown>;
    const action = String(rec.action || '').trim();
    if (action === 'Pushed to Packed and Ready to Dispatch') {
      return {
        toBePacked: false,
        toBePackedAt: null,
        packedReady: true,
        packedReadyAt: rec.timestamp ? String(rec.timestamp) : null,
      };
    }
    if (action === 'Pushed to Yet to be Packed' || action === 'Moved Back to Yet to be Packed') {
      return {
        toBePacked: true,
        toBePackedAt: rec.timestamp ? String(rec.timestamp) : null,
        packedReady: false,
        packedReadyAt: null,
      };
    }
    if (
      action === 'Moved Back to Confirmed & Paid' ||
      action === 'Removed from Yet to be Packed' ||
      action === 'Removed from Packed and Ready to Dispatch' ||
      action === 'Order Marked as Dispatched' ||
      action === 'Order Cancelled' ||
      action === 'Order Cancelled & Refund Initiated' ||
      action === 'Order Refunded'
    ) {
      return { toBePacked: false, toBePackedAt: null, packedReady: false, packedReadyAt: null };
    }
  }
  return { toBePacked: false, toBePackedAt: null, packedReady: false, packedReadyAt: null };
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
  const logPackingState = extractPackingStateFromActivityLog(activityLog);

  const subtotal = Number(row.subtotal) || 0;
  const rawRefundDetails =
    row.refund_details && typeof row.refund_details === 'object'
      ? (row.refund_details as Record<string, unknown>)
      : null;
  const logRefundFallback = parseRefundDetailsFromActivityLog(activityLog, subtotal);

  const rawOrderStatus = String(row.order_status || 'New');
  const rawPaymentStatus = String(row.payment_status || 'Pending');
  const hasPaidPaymentId =
    Boolean(String(row.razorpay_payment_id || '').trim()) ||
    String(row.payment_utr || '').trim().startsWith('pay_');
  const isPaid =
    rawPaymentStatus === 'Paid' ||
    Boolean(paidAt) ||
    rawOrderStatus === 'Paid' ||
    hasPaidPaymentId;
  const rawRefundedAt = row.refunded_at
    ? String(row.refunded_at)
    : rawRefundDetails?.refundedAt
      ? String(rawRefundDetails.refundedAt)
      : null;

  const isRefunded =
    rawOrderStatus === 'Refunded' ||
    rawPaymentStatus === 'Refunded' ||
    Boolean(rawRefundedAt) ||
    Boolean(logRefundFallback);

  const orderStatus = isRefunded
    ? 'Refunded'
    : rawOrderStatus === 'Cancelled' || rawOrderStatus === 'Dispatched'
      ? rawOrderStatus
      : isPaid
        ? 'Confirmed'
        : rawOrderStatus;
  const paymentStatus = isRefunded
    ? 'Refunded'
    : isPaid
      ? 'Paid'
      : rawPaymentStatus;
  const refundStatus = isRefunded
    ? 'Refunded'
    : orderStatus === 'Cancelled'
      ? paymentStatus === 'Paid' || Boolean(paidAt)
        ? 'Pending'
        : 'Not Required'
      : '';
  const rawPackedReady =
    row.packed_ready !== undefined && row.packed_ready !== null
      ? Boolean(row.packed_ready)
      : logPackingState.packedReady;
  const packedReady =
    !isRefunded &&
    orderStatus !== 'Cancelled' &&
    orderStatus !== 'Dispatched' &&
    isPaid &&
    rawPackedReady;
  const packedReadyAt = packedReady
    ? (row.packed_ready_at ? String(row.packed_ready_at) : logPackingState.packedReadyAt)
    : null;
  const rawToBePacked =
    row.to_be_packed !== undefined && row.to_be_packed !== null
      ? Boolean(row.to_be_packed)
      : logPackingState.toBePacked;
  const toBePacked =
    !isRefunded &&
    orderStatus !== 'Cancelled' &&
    orderStatus !== 'Dispatched' &&
    isPaid &&
    !packedReady &&
    rawToBePacked;
  const toBePackedAt = toBePacked
    ? (row.to_be_packed_at ? String(row.to_be_packed_at) : logPackingState.toBePackedAt)
    : null;
  const refundDetails = rawRefundDetails || logRefundFallback?.refundDetails || null;
  const refundedAt = rawRefundedAt || (isRefunded ? logRefundFallback?.refundedAt || null : null);

  const rawGstBreakdown =
    row.gst_breakdown && typeof row.gst_breakdown === 'object'
      ? (row.gst_breakdown as GstOrderBreakdownResult)
      : null;
  const orderIdStr = String(row.id);
  const orderNumberStr = String(row.order_number || '');
  const fallbackDeliveryState = String(row.delivery_state || '').trim() || SELLER_DEFAULT_STATE;
  const fallbackSellerState = String(row.seller_state || '').trim() || SELLER_DEFAULT_STATE;
  const rawItemsArr = Array.isArray(row.items) ? row.items : [];
  const computedFallbackBreakdown =
    rawGstBreakdown ||
    calculateGstOrderBreakdown({
      items: rawItemsArr.map((it) => {
        const rec = (it && typeof it === 'object' ? it : {}) as Record<string, unknown>;
        const qty = Math.max(1, Math.floor(Number(rec.quantity ?? rec.qty) || 1));
        const unitIncl = Number(rec.unitPrice ?? rec.inclusiveUnitPrice ?? 0) || 0;
        const cat = String(rec.category || 'blouse');
        const pid = String(rec.productId || rec.id || '');
        return {
          productId: pid,
          sku: String(rec.sku || ''),
          title: String(rec.title || 'Item'),
          category: cat,
          size: String(rec.size || ''),
          quantity: qty,
          inclusiveUnitPrice: unitIncl,
          gstCategoryId: String(rec.gstCategoryId || rec.gst_category_id || inferDefaultGstCategoryId(cat, pid)),
          hsnCode: String(rec.hsnCode || rec.hsn_code || ''),
        };
      }),
      deliveryCharge: Number(row.delivery_charge) || 0,
      shippingState: fallbackDeliveryState,
      sellerState: fallbackSellerState,
      isEstimate: !canonicalizeIndianStateName(row.delivery_state),
      customerGstin: String(row.customer_gstin || ''),
      gstCategories: DEFAULT_GST_CATEGORIES,
      shippingGstRule: latestKnownShippingGstRule,
    });

  const taxableSubtotal =
    row.taxable_subtotal !== undefined && row.taxable_subtotal !== null && Number(row.taxable_subtotal) > 0
      ? Number(row.taxable_subtotal)
      : computedFallbackBreakdown.totals.taxableTotal;
  const cgstTotal =
    row.cgst_total !== undefined && row.cgst_total !== null && row.gst_breakdown
      ? Number(row.cgst_total)
      : computedFallbackBreakdown.totals.cgstTotal;
  const sgstTotal =
    row.sgst_total !== undefined && row.sgst_total !== null && row.gst_breakdown
      ? Number(row.sgst_total)
      : computedFallbackBreakdown.totals.sgstTotal;
  const igstTotal =
    row.igst_total !== undefined && row.igst_total !== null && row.gst_breakdown
      ? Number(row.igst_total)
      : computedFallbackBreakdown.totals.igstTotal;
  const totalGst =
    row.total_gst !== undefined && row.total_gst !== null && row.gst_breakdown
      ? Number(row.total_gst)
      : computedFallbackBreakdown.totals.totalGst;

  const invoiceNumberStr =
    String(row.invoice_number || '').trim() || (orderNumberStr ? `INV-${orderNumberStr}` : '');
  const cleanCustomerGstin = String(row.customer_gstin || computedFallbackBreakdown.customerGstin || '')
    .trim()
    .toUpperCase();
  const customerBusinessName = String(
    row.customer_business_name || computedFallbackBreakdown.customerBusinessName || ''
  )
    .trim()
    .slice(0, 120);
  const customerBillingAddress = String(
    computedFallbackBreakdown.customerBillingAddress || ''
  )
    .trim()
    .slice(0, 300);
  const supplyClass: 'B2B' | 'B2C' = cleanCustomerGstin ? 'B2B' : 'B2C';

  let creditNote: OrderCreditNoteData | null = null;
  if (isRefunded) {
    const rawCnFromCol =
      row.credit_note_breakdown && typeof row.credit_note_breakdown === 'object'
        ? (row.credit_note_breakdown as GstOrderBreakdownResult)
        : null;
    const rawCnFromRefund =
      refundDetails &&
      typeof refundDetails === 'object' &&
      (refundDetails as Record<string, unknown>).creditNoteBreakdown &&
      typeof (refundDetails as Record<string, unknown>).creditNoteBreakdown === 'object'
        ? ((refundDetails as Record<string, unknown>).creditNoteBreakdown as GstOrderBreakdownResult)
        : null;
    const refundRec = (refundDetails && typeof refundDetails === 'object'
      ? (refundDetails as Record<string, unknown>)
      : {}) as Record<string, unknown>;
    const refundAmt = Number(refundRec.amount ?? subtotal) || subtotal;
    const deliveryRefunded =
      refundRec.deliveryChargeRefunded !== undefined
        ? Math.max(0, Number(refundRec.deliveryChargeRefunded) || 0)
        : refundRec.includeDeliveryCharge === false
          ? 0
          : refundAmt >= subtotal
            ? Number(row.delivery_charge) || 0
            : 0;
    const itemsRefunded =
      refundRec.itemsAmount !== undefined
        ? Math.max(0, Number(refundRec.itemsAmount) || 0)
        : Math.max(0, refundAmt - deliveryRefunded);

    const cnNumber =
      String(row.credit_note_number || refundRec.creditNoteNumber || '').trim() ||
      buildCreditNoteNumber(orderNumberStr, invoiceNumberStr, orderIdStr);
    const cnDate =
      (row.credit_note_date ? String(row.credit_note_date) : '') ||
      String(refundRec.creditNoteAt || refundRec.creditNoteDate || refundedAt || new Date().toISOString());
    const cnReason =
      String(
        row.credit_note_reason ||
          refundRec.creditNoteReason ||
          refundRec.reason ||
          row.cancellation_reason ||
          'Order Return / Refund'
      )
        .trim()
        .slice(0, 240) || 'Order Return / Refund';
    const isDamagedReturn =
      Boolean(refundRec.isDamagedReturn) || /damag|defect/i.test(cnReason);
    const cnBreakdown =
      rawCnFromCol ||
      rawCnFromRefund ||
      computeGstCreditNoteBreakdown({
        originalBreakdown: computedFallbackBreakdown,
        refundAmount: refundAmt,
        deliveryChargeRefunded: deliveryRefunded,
      });

    creditNote = {
      creditNoteNumber: cnNumber,
      creditNoteDate: cnDate,
      reason: cnReason,
      isDamagedReturn,
      originalInvoiceNumber: invoiceNumberStr || (orderNumberStr ? `INV-${orderNumberStr}` : `INV-${orderIdStr}`),
      originalInvoiceDate: paidAt || String(row.created_at || new Date().toISOString()),
      refundAmount: cnBreakdown.totals.grandTotal,
      itemsRefunded: itemsRefunded || cnBreakdown.totals.itemsInclusive,
      deliveryChargeRefunded: deliveryRefunded || cnBreakdown.totals.deliveryInclusive,
      breakdown: cnBreakdown,
    };
  }

  return {
    id: orderIdStr,
    orderNumber: orderNumberStr,
    invoiceNumber: invoiceNumberStr,
    invoiceToken: createOrderInvoiceToken(orderIdStr),
    createdAt: String(row.created_at || new Date().toISOString()),
    customerId: String(row.customer_id || ''),
    customerName: String(row.customer_name || ''),
    customerBusinessName,
    customerBillingAddress,
    customerEmail: normalizeGoogleEmail(row.customer_email),
    customerPhone: String(row.customer_phone || ''),
    customerPhoneWa: String(row.customer_phone_wa || ''),
    customerGstin: cleanCustomerGstin,
    supplyClass,
    sellerState: fallbackSellerState,
    doorNumber: String(row.door_number || ''),
    streetName: String(row.street_name || ''),
    townVillage: String(row.town_village || ''),
    cityName: String(row.city_name || ''),
    deliveryState: String(row.delivery_state || ''),
    pincode: String(row.pincode || ''),
    deliveryNotes: String(row.delivery_notes || ''),
    deliveryAddress: String(row.delivery_address || ''),
    items: rawItemsArr,
    totalUnits: Number(row.total_units) || 0,
    itemsSubtotal: Number(row.items_subtotal) || 0,
    deliveryCharge: Number(row.delivery_charge) || 0,
    subtotal,
    totalSavings: Number(row.total_savings) || 0,
    taxableSubtotal,
    cgstTotal,
    sgstTotal,
    igstTotal,
    totalGst,
    gstBreakdown: computedFallbackBreakdown,
    creditNote,
    orderStatus,
    paymentStatus,
    refundStatus,
    paymentMode: String(row.payment_mode || ''),
    paymentUtr: String(row.payment_utr || ''),
    razorpayOrderId:
      String(row.razorpay_order_id || '').trim() ||
      extractRazorpayOrderIdFromLog(activityLog) ||
      (String(row.payment_utr || '').startsWith('order_') ? String(row.payment_utr) : ''),
    razorpayPaymentId:
      String(row.razorpay_payment_id || '').trim() ||
      (String(row.payment_utr || '').startsWith('pay_') ? String(row.payment_utr) : ''),
    paymentSendCount: Number(row.payment_send_count) || 0,
    paymentRequestCount: Number(row.payment_send_count) || 0,
    lastPaymentRequestedAt: row.last_payment_requested_at ? String(row.last_payment_requested_at) : null,
    paidAt,
    toBePacked,
    toBePackedAt,
    packedReady,
    packedReadyAt,
    stockDeducted,
    stockDeductedAt: paidAt || (stockDeducted ? String(row.created_at || '') || null : null),
    dispatchDetails: row.dispatch_details || null,
    dispatchedAt: row.dispatched_at ? String(row.dispatched_at) : null,
    cancellationReason: String(row.cancellation_reason || ''),
    cancelledAt: row.cancelled_at ? String(row.cancelled_at) : null,
    refundDetails,
    refundedAt,
    assignedStaffId:
      typeof row.assigned_staff_id === 'string' && row.assigned_staff_id.trim()
        ? row.assigned_staff_id.trim()
        : cachedOrderAssignmentsFallback[String(row.id)]?.assignedStaffId || '',
    assignedStaffUsername:
      typeof row.assigned_staff_username === 'string' && row.assigned_staff_username.trim()
        ? row.assigned_staff_username.trim()
        : cachedOrderAssignmentsFallback[String(row.id)]?.assignedStaffUsername || '',
    assignedAt: row.assigned_at
      ? String(row.assigned_at)
      : cachedOrderAssignmentsFallback[String(row.id)]?.assignedAt || null,
    activityLog,
  };
}

function renderTaxInvoiceHtml(
  order: ReturnType<typeof mapOrderRowToClient>,
  sellerProfile: SellerTaxProfile,
  docType: 'tax_invoice' | 'credit_note' = 'tax_invoice'
): string {
  const isCreditNote = docType === 'credit_note' && Boolean(order.creditNote);
  const cn = order.creditNote;
  const gst = isCreditNote && cn ? cn.breakdown : order.gstBreakdown;
  const isIntra = gst.supplyType === 'intra_state';
  const cleanCustomerGstin = String(order.customerGstin || gst.customerGstin || '').trim().toUpperCase();
  const isB2B = Boolean(cleanCustomerGstin);

  const origInvoiceNo =
    order.invoiceNumber || (order.orderNumber ? `INV-${order.orderNumber}` : `INV-${order.id}`);
  const docNumber = isCreditNote && cn ? cn.creditNoteNumber : origInvoiceNo;
  const docBadgeLabel = isCreditNote
    ? 'GST Credit Note'
    : isB2B
      ? 'Tax Invoice · B2B'
      : 'Tax Invoice · B2C';
  const issueDate = new Date(
    (isCreditNote && cn ? cn.creditNoteDate : order.paidAt || order.createdAt) || Date.now()
  ).toLocaleDateString('en-IN', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
  });
  const origIssueDate = new Date(order.paidAt || order.createdAt || Date.now()).toLocaleDateString('en-IN', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
  });

  const sellerState = sellerProfile.state || gst.sellerState || SELLER_DEFAULT_STATE;
  const sellerStateCode = sellerProfile.stateCode || getIndianStateGstCode(sellerState, sellerProfile.gstin);
  const sellerPan =
    sellerProfile.pan ||
    (sellerProfile.gstin && sellerProfile.gstin.length >= 12 ? sellerProfile.gstin.slice(2, 12) : '');
  const shippingStateDisplay = order.deliveryState || gst.shippingState || sellerState;
  const shippingStateCode = gst.shippingStateCode || getIndianStateGstCode(shippingStateDisplay);
  const buyerStateDisplay = (cleanCustomerGstin ? getIndianStateFromGstinPrefix(cleanCustomerGstin) : '') || shippingStateDisplay;
  const buyerStateCode = cleanCustomerGstin ? cleanCustomerGstin.slice(0, 2) : shippingStateCode;

  const dispatchObj =
    order.dispatchDetails && typeof order.dispatchDetails === 'object'
      ? (order.dispatchDetails as Record<string, unknown>)
      : null;
  const awbNumber = String(dispatchObj?.awbNumber || '').trim();
  const courierName = String(dispatchObj?.courierName || '').trim();

  const deliveredToAddress =
    order.deliveryAddress ||
    [order.doorNumber, order.streetName, order.townVillage, order.cityName, shippingStateDisplay]
      .filter(Boolean)
      .join(', ') + (order.pincode ? ` - ${order.pincode}` : '');
  const billToAddress = order.customerBillingAddress || deliveredToAddress;
  const hasBankDetails = Boolean(
    sellerProfile.bankName || sellerProfile.bankAccountNo || sellerProfile.bankIfsc
  );

  const activeLines = [
    ...gst.items,
    ...(gst.shipping && gst.shipping.totalInclusive > 0 ? [gst.shipping] : []),
  ];
  const totalItemUnits = activeLines
    .filter((l) => l.lineType !== 'shipping')
    .reduce((acc, l) => acc + Math.max(1, Number(l.quantity) || 1), 0);

  const rowsHtml = activeLines
    .map((line, idx) => {
      const taxCols = isIntra
        ? `<td class="num">${escapeInvoiceHtml(String(Number((line.gstRate / 2).toFixed(2))))}%<br><span class="sub">₹${formatInrTwoDecimals(line.cgst)}</span></td>
           <td class="num">${escapeInvoiceHtml(String(Number((line.gstRate / 2).toFixed(2))))}%<br><span class="sub">₹${formatInrTwoDecimals(line.sgst)}</span></td>`
        : `<td class="num">${escapeInvoiceHtml(String(line.gstRate))}%<br><span class="sub">₹${formatInrTwoDecimals(line.igst)}</span></td>`;
      const subtitleParts = [
        line.sku ? `SKU: ${line.sku}` : '',
        line.size && line.size !== 'Standard' ? `Size: ${line.size}` : '',
        line.ruleApplied ? line.ruleApplied : '',
      ].filter(Boolean);
      const rateExtra =
        !isCreditNote &&
        line.originalInclusiveUnitPrice &&
        line.originalInclusiveUnitPrice > line.inclusiveUnitPrice
          ? `<div class="sub" style="text-decoration:line-through;">MRP ₹${formatInrTwoDecimals(line.originalInclusiveUnitPrice)}</div>`
          : '';
      return `<tr>
        <td class="center">${idx + 1}</td>
        <td>
          <div class="item-title">${escapeInvoiceHtml(line.title)}</div>
          ${subtitleParts.length > 0 ? `<div class="sub">${escapeInvoiceHtml(subtitleParts.join(' · '))}</div>` : ''}
        </td>
        <td class="center mono">${escapeInvoiceHtml(line.hsnCode || '-')}</td>
        <td class="center">${line.quantity}</td>
        <td class="num">₹${formatInrTwoDecimals(line.inclusiveUnitPrice)}${rateExtra}</td>
        <td class="num">₹${formatInrTwoDecimals(line.taxableValue)}</td>
        ${taxCols}
        <td class="num bold">${isCreditNote ? '−' : ''}₹${formatInrTwoDecimals(line.totalInclusive)}</td>
      </tr>`;
    })
    .join('');

  const rateSummaryRowsHtml = gst.rateGroups
    .map((grp) => {
      if (isIntra) {
        return `<tr>
          <td>GST @ ${escapeInvoiceHtml(String(grp.rate))}% (CGST ${grp.halfRate}% + SGST ${grp.halfRate}%)</td>
          <td class="num">₹${formatInrTwoDecimals(grp.taxableValue)}</td>
          <td class="num">₹${formatInrTwoDecimals(grp.cgst)}</td>
          <td class="num">₹${formatInrTwoDecimals(grp.sgst)}</td>
          <td class="num bold">₹${formatInrTwoDecimals(grp.totalTax)}</td>
        </tr>`;
      }
      return `<tr>
        <td>IGST @ ${escapeInvoiceHtml(String(grp.rate))}%</td>
        <td class="num">₹${formatInrTwoDecimals(grp.taxableValue)}</td>
        <td class="num">₹${formatInrTwoDecimals(grp.igst)}</td>
        <td class="num bold">₹${formatInrTwoDecimals(grp.totalTax)}</td>
      </tr>`;
    })
    .join('');

  const reconciledCheck =
    toPaiseInt(gst.totals.taxableTotal) +
      toPaiseInt(gst.totals.cgstTotal) +
      toPaiseInt(gst.totals.sgstTotal) +
      toPaiseInt(gst.totals.igstTotal) ===
    toPaiseInt(gst.totals.grandTotal);

  const totalSavingsAmt =
    !isCreditNote ? Number(gst.totals.discountSavingsTotal || order.totalSavings || 0) : 0;
  const accentColor = isCreditNote ? '#9f1239' : '#431067';
  const accentSoft = isCreditNote ? '#fff1f2' : '#f3eaf9';
  const regulatoryNotice = isCreditNote
    ? 'GST Credit Note issued under Section 34 of the CGST Act, 2017'
    : isB2B
      ? 'B2B Tax Invoice · Eligible for Input Tax Credit (ITC) u/s 16 of CGST Act'
      : '* NOT VALID FOR INPUT TAX CREDIT (B2C Retail Supply) *';
  const termsText =
    sellerProfile.termsAndConditions || DEFAULT_SELLER_TAX_PROFILE.termsAndConditions;
  const termsLinesHtml = termsText
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => `<div>${escapeInvoiceHtml(line)}</div>`)
    .join('');

  const switchDocUrl = `/api/store/orders/${encodeURIComponent(order.id)}/invoice?format=html&token=${encodeURIComponent(order.invoiceToken)}${isCreditNote ? '' : '&doc=credit_note'}`;

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${escapeInvoiceHtml(docBadgeLabel)} ${escapeInvoiceHtml(docNumber)} — ${escapeInvoiceHtml(sellerProfile.tradeName || 'Neydhal Clothing')}</title>
  <style>
    @page { size: A4; margin: 10mm; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; color: #1c1917; background: #f5f5f4; font-size: 11.5px; line-height: 1.42; }
    .toolbar { width: clamp(210mm, 84%, 92%); max-width: 94%; margin: 14px auto 0; display: flex; justify-content: space-between; align-items: center; gap: 10px; padding: 10px 14px; background: #fff; border: 1px solid #e7e5e4; border-radius: 10px; }
    .btn { display: inline-flex; align-items: center; gap: 6px; padding: 8px 14px; border-radius: 8px; border: 1px solid #d6d3d1; background: #fff; color: #1c1917; font-size: 12px; font-weight: 600; cursor: pointer; text-decoration: none; }
    .btn-primary { background: ${accentColor}; border-color: ${accentColor}; color: #fff; }
    .sheet { width: clamp(210mm, 84%, 92%); max-width: 94%; min-height: 297mm; margin: 14px auto 28px; background: #fff; border: 1px solid #e7e5e4; padding: 13mm; box-shadow: 0 8px 28px rgba(28, 25, 23, 0.08); }
    .header { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; border-bottom: 2px solid ${accentColor}; padding-bottom: 12px; margin-bottom: 12px; }
    .brand { font-size: 19px; font-weight: 700; color: ${accentColor}; letter-spacing: 0.01em; margin: 0 0 4px; }
    .doc-badge { display: inline-block; font-size: 10.5px; font-weight: 700; letter-spacing: 0.1em; text-transform: uppercase; color: ${accentColor}; background: ${accentSoft}; padding: 4px 10px; border-radius: 6px; margin-bottom: 6px; border: 1px solid ${isCreditNote ? '#fecdd3' : '#e9d5ff'}; }
    .notice-banner { margin-bottom: 12px; padding: 8px 12px; border-radius: 8px; border: 1px solid ${isCreditNote ? '#fecdd3' : '#fde68a'}; background: ${isCreditNote ? '#fff1f2' : '#fffbeb'}; color: ${isCreditNote ? '#9f1239' : '#92400e'}; font-size: 11px; display: flex; justify-content: space-between; align-items: center; gap: 10px; }
    .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-bottom: 12px; }
    .box { border: 1px solid #e7e5e4; border-radius: 8px; padding: 9px 11px; background: #fafaf9; }
    .box h4 { margin: 0 0 5px; font-size: 9.5px; text-transform: uppercase; letter-spacing: 0.08em; color: #78716c; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    .sub { font-size: 10px; color: #57534e; }
    .bold { font-weight: 700; }
    table { width: 100%; border-collapse: collapse; margin-bottom: 12px; }
    th { background: ${accentColor}; color: #fff; font-size: 9.5px; text-transform: uppercase; letter-spacing: 0.05em; padding: 6.5px 6px; text-align: left; }
    td { border-bottom: 1px solid #e7e5e4; padding: 6.5px 6px; vertical-align: top; font-size: 11px; }
    th.num, td.num { text-align: right; font-variant-numeric: tabular-nums; }
    th.center, td.center { text-align: center; }
    .item-title { font-weight: 600; color: #1c1917; }
    .summary-grid { display: grid; grid-template-columns: 1.25fr 0.9fr; gap: 12px; align-items: start; }
    .totals-table td { padding: 4.5px 8px; border-bottom: 1px solid #e7e5e4; }
    .totals-table tr.grand td { border-top: 2px solid ${accentColor}; border-bottom: none; font-size: 13.5px; font-weight: 700; color: ${accentColor}; padding-top: 7px; }
    .bottom-meta { display: grid; grid-template-columns: 1.25fr 0.9fr; gap: 12px; margin-top: 12px; align-items: end; }
    .sign-box { text-align: right; font-size: 10.5px; padding-top: 8px; }
    .sign-image-wrap { min-height: 76px; max-height: 94px; margin: 8px 0 6px; display: flex; justify-content: flex-end; align-items: center; }
    .sign-image { max-height: 88px; max-width: 220px; width: auto; height: auto; object-fit: contain; display: block; }
    .reg-line { margin-top: 12px; padding-top: 8px; border-top: 1px dashed #d6d3d1; display: flex; justify-content: space-between; align-items: center; gap: 10px; font-size: 10px; color: #57534e; }
    @media print {
      body { background: #fff; }
      .toolbar { display: none !important; }
      .sheet { width: auto; max-width: none; min-height: auto; margin: 0; border: none; box-shadow: none; padding: 0; }
    }
  </style>
</head>
<body>
  <div class="toolbar">
    <div style="font-size:12px;color:#57534e;">A4 ${escapeInvoiceHtml(docBadgeLabel)} · <strong style="color:#1c1917;">${escapeInvoiceHtml(docNumber)}</strong></div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;">
      ${cn ? `<a class="btn" href="${escapeInvoiceHtml(switchDocUrl)}">${isCreditNote ? 'View Original Tax Invoice' : 'View GST Credit Note'}</a>` : ''}
      <a class="btn" href="/my-orders.html">Back to Orders</a>
      <button class="btn btn-primary" onclick="window.print()">Print / Save PDF</button>
    </div>
  </div>
  <div class="sheet">
    <div class="header">
      <div style="max-width:56%;">
        <div style="font-size:9.5px;text-transform:uppercase;letter-spacing:0.08em;color:#78716c;font-weight:700;margin-bottom:2px;">Sold By</div>
        <h1 class="brand">${escapeInvoiceHtml(sellerProfile.legalName || 'Neydhal Clothing')}</h1>
        <div>${escapeInvoiceHtml(sellerProfile.address || 'Tamil Nadu, India')}</div>
        ${sellerProfile.shipFromAddress ? `<div class="sub"><strong>Ship From:</strong> ${escapeInvoiceHtml(sellerProfile.shipFromAddress)}</div>` : ''}
        <div>
          State: <strong>${escapeInvoiceHtml(sellerState)}</strong> · State Code: <strong class="mono">${escapeInvoiceHtml(sellerStateCode)}</strong>
          ${sellerProfile.gstin ? ` · GSTIN: <strong class="mono">${escapeInvoiceHtml(sellerProfile.gstin)}</strong>` : ''}
          ${sellerPan ? ` · PAN: <strong class="mono">${escapeInvoiceHtml(sellerPan)}</strong>` : ''}
        </div>
        ${sellerProfile.phone || sellerProfile.email ? `<div class="sub">${sellerProfile.phone ? `Tel: <span class="mono">${escapeInvoiceHtml(sellerProfile.phone)}</span>` : ''}${sellerProfile.phone && sellerProfile.email ? ' · ' : ''}${sellerProfile.email ? `Email: ${escapeInvoiceHtml(sellerProfile.email)}` : ''}</div>` : ''}
      </div>
      <div style="text-align:right;min-width:40%;">
        <div class="doc-badge">${escapeInvoiceHtml(docBadgeLabel)}</div>
        <div><strong>${isCreditNote ? 'Credit Note No:' : 'Invoice No:'}</strong> <span class="mono bold">${escapeInvoiceHtml(docNumber)}</span></div>
        <div><strong>${isCreditNote ? 'Credit Note Date:' : 'Invoice Date:'}</strong> ${escapeInvoiceHtml(issueDate)}</div>
        <div><strong>Order No:</strong> <span class="mono">${escapeInvoiceHtml(order.orderNumber || order.id)}</span></div>
        <div><strong>Payment Method:</strong> ${escapeInvoiceHtml(order.paymentMode || 'Razorpay')} (${escapeInvoiceHtml(order.paymentStatus)})</div>
        ${isCreditNote && cn ? `<div><strong>Orig. Invoice No:</strong> <span class="mono">${escapeInvoiceHtml(cn.originalInvoiceNumber)}</span> (${escapeInvoiceHtml(origIssueDate)})</div>` : ''}
      </div>
    </div>

    ${
      isCreditNote && cn
        ? `<div class="notice-banner">
             <div><strong>Return / Refund Reason:</strong> ${escapeInvoiceHtml(cn.reason)}${cn.isDamagedReturn ? ' · Damaged Product Return' : ''}</div>
             <div class="mono bold">Credit Against ${escapeInvoiceHtml(cn.originalInvoiceNumber)}</div>
           </div>`
        : cn
          ? `<div class="notice-banner">
               <div><strong>Refund &amp; GST Credit Note Issued:</strong> Credit Note <span class="mono bold">${escapeInvoiceHtml(cn.creditNoteNumber)}</span> (${escapeInvoiceHtml(cn.reason)}) for ₹${formatInrTwoDecimals(cn.refundAmount)}.</div>
             </div>`
          : ''
    }

    <div class="grid-2">
      <div class="box">
        <h4>Bill To (${isB2B ? 'B2B Registered Buyer' : 'B2C Retail Customer'})</h4>
        ${isB2B && order.customerBusinessName ? `<div class="bold" style="color:${accentColor};">${escapeInvoiceHtml(order.customerBusinessName)}</div>` : ''}
        <div class="bold">${escapeInvoiceHtml(order.customerName)}</div>
        <div>${escapeInvoiceHtml(billToAddress)}</div>
        <div>Tel: <span class="mono">${escapeInvoiceHtml(order.customerPhone)}</span>${order.customerEmail ? ` · Email: ${escapeInvoiceHtml(order.customerEmail)}` : ''}</div>
        <div>State: <strong>${escapeInvoiceHtml(buyerStateDisplay)}</strong> · State Code: <strong class="mono">${escapeInvoiceHtml(buyerStateCode)}</strong></div>
        ${
          isB2B
            ? `<div>Buyer GSTIN: <strong class="mono">${escapeInvoiceHtml(cleanCustomerGstin)}</strong></div>`
            : `<div class="sub">Buyer GSTIN: Unregistered / B2C Supply</div>`
        }
      </div>
      <div class="box">
        <h4>Place of Supply</h4>
        <div class="bold">${escapeInvoiceHtml(order.customerName)}</div>
        <div>${escapeInvoiceHtml(deliveredToAddress)}</div>
        <div><strong>Place of Supply:</strong> ${escapeInvoiceHtml(shippingStateDisplay)} (Code: <span class="mono bold">${escapeInvoiceHtml(shippingStateCode)}</span>)</div>
        <div><strong>Tax Regime:</strong> ${isIntra ? 'Intra-State (CGST + SGST)' : 'Inter-State (IGST)'} · Supply: <strong>${isB2B ? 'B2B' : 'B2C'}</strong></div>
        ${awbNumber || courierName ? `<div><strong>Dispatch:</strong> ${escapeInvoiceHtml(courierName || 'Courier')}${awbNumber ? ` · AWB: <span class="mono">${escapeInvoiceHtml(awbNumber)}</span>` : ''}</div>` : ''}
        ${order.razorpayPaymentId ? `<div class="sub"><strong>Payment Ref:</strong> <span class="mono">${escapeInvoiceHtml(order.razorpayPaymentId)}</span></div>` : ''}
      </div>
    </div>

    <table>
      <thead>
        <tr>
          <th class="center">#</th>
          <th>Description of Goods / Services</th>
          <th class="center">HSN/SAC</th>
          <th class="center">Qty</th>
          <th class="num">Incl. Rate</th>
          <th class="num">Taxable Value</th>
          ${isIntra ? '<th class="num">CGST</th><th class="num">SGST</th>' : '<th class="num">IGST</th>'}
          <th class="num">${isCreditNote ? 'Credit (Incl.)' : 'Total (Incl.)'}</th>
        </tr>
      </thead>
      <tbody>
        ${rowsHtml}
      </tbody>
    </table>

    <div class="summary-grid">
      <div>
        <table>
          <thead>
            <tr>
              <th>GST Rate Slab Summary</th>
              <th class="num">Taxable</th>
              ${isIntra ? '<th class="num">CGST</th><th class="num">SGST</th>' : '<th class="num">IGST</th>'}
              <th class="num">Total Tax</th>
            </tr>
          </thead>
          <tbody>
            ${rateSummaryRowsHtml}
          </tbody>
        </table>
        <div class="box" style="margin-bottom:10px;">
          <h4>${isCreditNote ? 'Credit Note Amount in Words (INR)' : 'Invoice Amount in Words (INR)'}</h4>
          <div class="bold">${escapeInvoiceHtml(amountInrToWords(gst.totals.grandTotal))}</div>
          <div class="sub" style="margin-top:4px;">No. of Line Items: <strong>${activeLines.length}</strong> · Total Units: <strong>${totalItemUnits}</strong></div>
        </div>
        ${
          hasBankDetails
            ? `<div class="box">
                 <h4>Seller Bank Details</h4>
                 <div>${sellerProfile.bankName ? `<strong>${escapeInvoiceHtml(sellerProfile.bankName)}</strong>` : ''}${sellerProfile.bankBranch ? ` · ${escapeInvoiceHtml(sellerProfile.bankBranch)}` : ''}</div>
                 <div class="mono sub">${sellerProfile.bankAccountNo ? `A/C: ${escapeInvoiceHtml(sellerProfile.bankAccountNo)}` : ''}${sellerProfile.bankAccountNo && sellerProfile.bankIfsc ? ' · ' : ''}${sellerProfile.bankIfsc ? `IFSC: ${escapeInvoiceHtml(sellerProfile.bankIfsc)}` : ''}</div>
               </div>`
            : ''
        }
      </div>

      <div class="box" style="background:#fff;">
        <h4>${isCreditNote ? 'Credit Note Tax Reversal' : 'Exact-Paisa Tax Reconciliation'}</h4>
        <table class="totals-table" style="margin-bottom:0;">
          <tbody>
            ${totalSavingsAmt > 0 ? `<tr><td>Discount Savings (on MRP)</td><td class="num" style="color:#047857;">−₹${formatInrTwoDecimals(totalSavingsAmt)}</td></tr>` : ''}
            <tr><td>Total Taxable Value</td><td class="num">₹${formatInrTwoDecimals(gst.totals.taxableTotal)}</td></tr>
            ${
              isIntra
                ? `<tr><td>Total CGST</td><td class="num">₹${formatInrTwoDecimals(gst.totals.cgstTotal)}</td></tr>
                   <tr><td>Total SGST</td><td class="num">₹${formatInrTwoDecimals(gst.totals.sgstTotal)}</td></tr>`
                : `<tr><td>Total IGST</td><td class="num">₹${formatInrTwoDecimals(gst.totals.igstTotal)}</td></tr>`
            }
            <tr><td>Total GST (Inclusive)</td><td class="num bold">₹${formatInrTwoDecimals(gst.totals.totalGst)}</td></tr>
            <tr><td>Items ${isCreditNote ? 'Credited' : 'Subtotal'} (Incl. GST)</td><td class="num">₹${formatInrTwoDecimals(gst.totals.itemsInclusive)}</td></tr>
            <tr><td>Shipping (Incl. ${gst.shipping.gstRate}% GST)</td><td class="num">₹${formatInrTwoDecimals(gst.totals.deliveryInclusive)}</td></tr>
            <tr class="grand"><td>${isCreditNote ? 'Total Credit Value' : 'Grand Total Paid'}</td><td class="num">${isCreditNote ? '−' : ''}₹${formatInrTwoDecimals(gst.totals.grandTotal)}</td></tr>
          </tbody>
        </table>
        ${reconciledCheck ? `<div class="sub" style="margin-top:6px;color:#047857;">✓ Taxable + GST matches ${isCreditNote ? 'Credit Total' : 'Grand Total'} to exact paisa</div>` : ''}
      </div>
    </div>

    <div class="bottom-meta">
      <div class="box">
        <h4>Terms &amp; Conditions</h4>
        <div class="sub">${termsLinesHtml}</div>
      </div>
      <div class="sign-box">
        <div class="bold" style="color:${accentColor};">For ${escapeInvoiceHtml(sellerProfile.legalName || 'Neydhal Clothing')}</div>
        ${
          sanitizeSignatureImageUrl(sellerProfile.signatureImageUrl)
            ? `<div class="sign-image-wrap"><img class="sign-image" src="${escapeInvoiceHtml(sanitizeSignatureImageUrl(sellerProfile.signatureImageUrl))}" alt="Authorized Signatory Signature" /></div>`
            : `<div style="height:36px;"></div>`
        }
        <div class="bold">Authorized Signatory</div>
        <div class="sub">Digital / System-Generated Signature</div>
      </div>
    </div>

    <div class="reg-line">
      <div class="bold">${escapeInvoiceHtml(regulatoryNotice)}</div>
      <div>E. &amp; O.E. · Page 1 of 1</div>
    </div>
  </div>
</body>
</html>`;
}

const IST_MONTH_NAMES = [
  'January',
  'February',
  'March',
  'April',
  'May',
  'June',
  'July',
  'August',
  'September',
  'October',
  'November',
  'December',
];

function formatIstMonthLabel(monthKey: string): string {
  const m = /^(\d{4})-(\d{2})$/.exec(String(monthKey || '').trim());
  if (!m) return monthKey || 'Unknown';
  const year = m[1];
  const monthIdx = Math.max(0, Math.min(11, Number(m[2]) - 1));
  return `${IST_MONTH_NAMES[monthIdx] || m[2]} ${year}`;
}

function toIstDateParts(rawTimestamp: unknown): {
  valid: boolean;
  dateKey: string;
  monthKey: string;
  displayDate: string;
  monthLabel: string;
  iso: string;
} {
  const rawStr = String(rawTimestamp || '').trim();
  const parsed = rawStr ? new Date(rawStr) : new Date(NaN);
  if (Number.isNaN(parsed.getTime())) {
    return {
      valid: false,
      dateKey: '',
      monthKey: '',
      displayDate: '',
      monthLabel: '',
      iso: '',
    };
  }
  const istMs = parsed.getTime() + 330 * 60 * 1000;
  const istDate = new Date(istMs);
  const yyyy = String(istDate.getUTCFullYear());
  const mm = String(istDate.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(istDate.getUTCDate()).padStart(2, '0');
  const dateKey = `${yyyy}-${mm}-${dd}`;
  const monthKey = `${yyyy}-${mm}`;
  return {
    valid: true,
    dateKey,
    monthKey,
    displayDate: `${dd}-${mm}-${yyyy}`,
    monthLabel: formatIstMonthLabel(monthKey),
    iso: parsed.toISOString(),
  };
}

function normalizeIstDateBound(raw: unknown): string {
  const clean = String(raw || '').trim();
  return /^\d{4}-\d{2}-\d{2}$/.test(clean) ? clean : '';
}

function buildGstSalesReport(params: {
  rows: Array<Record<string, unknown>>;
  gstCategories: GstCategoryRule[];
  sellerTaxProfile: SellerTaxProfile;
  shippingGstRule?: ShippingGstRule;
  fromDate?: string;
  toDate?: string;
  scope?: string;
  supplyType?: string;
}) {
  const fromDate = normalizeIstDateBound(params.fromDate);
  const toDate = normalizeIstDateBound(params.toDate);
  const scopeRaw = String(params.scope || 'paid_active').trim().toLowerCase();
  const scope =
    scopeRaw === 'active' || scopeRaw === 'cancelled_refunded' || scopeRaw === 'all'
      ? scopeRaw
      : 'paid_active';
  const supplyRaw = String(params.supplyType || 'ALL').trim();
  const supplyType =
    supplyRaw === 'intra_state' ||
    supplyRaw === 'inter_state' ||
    supplyRaw === 'b2b' ||
    supplyRaw === 'b2c'
      ? supplyRaw
      : 'ALL';

  const activeGstRules =
    Array.isArray(params.gstCategories) && params.gstCategories.length > 0
      ? params.gstCategories
      : DEFAULT_GST_CATEGORIES;
  const sellerProfile = params.sellerTaxProfile || DEFAULT_SELLER_TAX_PROFILE;
  const fallbackSellerState = canonicalizeIndianStateName(sellerProfile.state) || SELLER_DEFAULT_STATE;

  let ordersInDateRange = 0;
  let excludedUnpaidCount = 0;
  let excludedCancelledRefundedCount = 0;

  type InvoiceRow = {
    orderId: string;
    orderNumber: string;
    invoiceNumber: string;
    invoiceToken: string;
    createdAt: string;
    paidAt: string | null;
    taxDateIst: string;
    taxDateDisplay: string;
    taxMonthKey: string;
    taxMonthLabel: string;
    orderStatus: string;
    paymentStatus: string;
    refundStatus: string;
    paymentMode: string;
    paymentRef: string;
    customerName: string;
    customerBusinessName: string;
    customerPhone: string;
    customerGstin: string;
    supplyClass: 'B2B' | 'B2C';
    placeOfSupplyState: string;
    sellerState: string;
    supplyType: 'intra_state' | 'inter_state';
    supplyTypeLabel: 'Intra-State' | 'Inter-State';
    units: number;
    itemsInclusive: number;
    deliveryInclusive: number;
    taxableValue: number;
    cgst: number;
    sgst: number;
    igst: number;
    totalGst: number;
    grandTotal: number;
    hsnCodes: string;
    gstRates: string;
    creditNoteNumber: string;
    creditNoteDate: string;
    creditNoteReason: string;
    creditNoteTaxable: number;
    creditNoteGst: number;
    creditNoteGrandTotal: number;
  };

  const invoices: InvoiceRow[] = [];

  const monthMap = new Map<
    string,
    {
      monthKey: string;
      monthLabel: string;
      invoiceCount: number;
      b2bCount: number;
      b2cCount: number;
      unitsSold: number;
      itemsInclPaise: number;
      deliveryInclPaise: number;
      taxablePaise: number;
      cgstPaise: number;
      sgstPaise: number;
      igstPaise: number;
      totalGstPaise: number;
      grandTotalPaise: number;
    }
  >();

  const rateStateMap = new Map<
    string,
    {
      supplyType: 'intra_state' | 'inter_state';
      supplyTypeLabel: 'Intra-State' | 'Inter-State';
      state: string;
      gstRate: number;
      orderIds: Set<string>;
      taxablePaise: number;
      cgstPaise: number;
      sgstPaise: number;
      igstPaise: number;
      totalTaxPaise: number;
      totalInclusivePaise: number;
    }
  >();

  const hsnMap = new Map<
    string,
    {
      hsnCode: string;
      description: string;
      uqc: string;
      gstRate: number;
      quantity: number;
      taxablePaise: number;
      cgstPaise: number;
      sgstPaise: number;
      igstPaise: number;
      totalTaxPaise: number;
      totalInclusivePaise: number;
    }
  >();

  let totalUnitsSold = 0;
  let totalB2bCount = 0;
  let totalB2cCount = 0;
  let totalItemsInclPaise = 0;
  let totalDeliveryInclPaise = 0;
  let totalTaxablePaise = 0;
  let totalCgstPaise = 0;
  let totalSgstPaise = 0;
  let totalIgstPaise = 0;
  let totalGstPaise = 0;
  let totalGrandPaise = 0;
  let creditNoteCount = 0;
  let cnTaxablePaise = 0;
  let cnCgstPaise = 0;
  let cnSgstPaise = 0;
  let cnIgstPaise = 0;
  let cnGstPaise = 0;
  let cnGrandPaise = 0;

  for (const row of params.rows || []) {
    if (!row || typeof row !== 'object') continue;
    const mapped = mapOrderRowToClient(row);

    // Recompute breakdown if no persisted gst_breakdown so live gstCategories & sellerState apply
    let gst: GstOrderBreakdownResult = mapped.gstBreakdown;
    const hasStoredBreakdown = Boolean(row.gst_breakdown && typeof row.gst_breakdown === 'object');
    if (!hasStoredBreakdown) {
      const rawItemsArr = Array.isArray(row.items) ? row.items : [];
      gst = calculateGstOrderBreakdown({
        items: rawItemsArr.map((it) => {
          const rec = (it && typeof it === 'object' ? it : {}) as Record<string, unknown>;
          const qty = Math.max(1, Math.floor(Number(rec.quantity ?? rec.qty) || 1));
          const unitIncl = Number(rec.unitPrice ?? rec.inclusiveUnitPrice ?? 0) || 0;
          const cat = String(rec.category || 'blouse');
          const pid = String(rec.productId || rec.id || '');
          return {
            productId: pid,
            sku: String(rec.sku || ''),
            title: String(rec.title || 'Item'),
            category: cat,
            size: String(rec.size || ''),
            quantity: qty,
            inclusiveUnitPrice: unitIncl,
            gstCategoryId: String(rec.gstCategoryId || rec.gst_category_id || inferDefaultGstCategoryId(cat, pid)),
            hsnCode: String(rec.hsnCode || rec.hsn_code || ''),
          };
        }),
        deliveryCharge: Number(mapped.deliveryCharge) || 0,
        shippingState: mapped.deliveryState || fallbackSellerState,
        sellerState: String(row.seller_state || '').trim() || fallbackSellerState,
        isEstimate: !canonicalizeIndianStateName(row.delivery_state),
        customerGstin: mapped.customerGstin || '',
        gstCategories: activeGstRules,
        shippingGstRule: params.shippingGstRule || latestKnownShippingGstRule,
      });
    }

    const taxTimestamp = mapped.paidAt || mapped.createdAt;
    const ist = toIstDateParts(taxTimestamp);
    if (!ist.valid) continue;

    if (fromDate && ist.dateKey < fromDate) continue;
    if (toDate && ist.dateKey > toDate) continue;

    ordersInDateRange += 1;

    const status = String(mapped.orderStatus || '').trim();
    const isRefunded = status === 'Refunded' || String(mapped.paymentStatus || '') === 'Refunded' || Boolean(mapped.refundedAt);
    const isCancelled = status === 'Cancelled';
    const isPaid = String(mapped.paymentStatus || '') === 'Paid' || Boolean(mapped.paidAt) || Boolean(mapped.stockDeducted);

    if (isCancelled || isRefunded) {
      excludedCancelledRefundedCount += 1;
    } else if (!isPaid) {
      excludedUnpaidCount += 1;
    }

    const rowGstinCheck = String(mapped.customerGstin || gst.customerGstin || '').trim().toUpperCase();
    const rowSupplyClass: 'B2B' | 'B2C' = rowGstinCheck ? 'B2B' : 'B2C';
    const rowOrderSupplyType: 'intra_state' | 'inter_state' =
      gst.supplyType === 'inter_state' ? 'inter_state' : 'intra_state';
    const matchesSupplyFilter =
      (supplyType !== 'intra_state' || rowOrderSupplyType === 'intra_state') &&
      (supplyType !== 'inter_state' || rowOrderSupplyType === 'inter_state') &&
      (supplyType !== 'b2b' || rowSupplyClass === 'B2B') &&
      (supplyType !== 'b2c' || rowSupplyClass === 'B2C');

    if (isRefunded && mapped.creditNote && matchesSupplyFilter) {
      creditNoteCount += 1;
      const cnTotals = mapped.creditNote.breakdown.totals;
      cnTaxablePaise += toPaiseInt(cnTotals.taxableTotal);
      cnCgstPaise += toPaiseInt(cnTotals.cgstTotal);
      cnSgstPaise += toPaiseInt(cnTotals.sgstTotal);
      cnIgstPaise += toPaiseInt(cnTotals.igstTotal);
      cnGstPaise += toPaiseInt(cnTotals.totalGst);
      cnGrandPaise += toPaiseInt(cnTotals.grandTotal);
    }

    if (scope === 'paid_active') {
      if (!isPaid || isCancelled || isRefunded) continue;
    } else if (scope === 'active') {
      if (isCancelled || isRefunded) continue;
    } else if (scope === 'cancelled_refunded') {
      if (!isCancelled && !isRefunded) continue;
    }

    const cleanCustomerGstin = rowGstinCheck;
    const supplyClass: 'B2B' | 'B2C' = rowSupplyClass;
    const orderSupplyType: 'intra_state' | 'inter_state' = rowOrderSupplyType;

    if (supplyType === 'intra_state' && orderSupplyType !== 'intra_state') continue;
    if (supplyType === 'inter_state' && orderSupplyType !== 'inter_state') continue;
    if (supplyType === 'b2b' && supplyClass !== 'B2B') continue;
    if (supplyType === 'b2c' && supplyClass !== 'B2C') continue;

    const placeOfSupplyState =
      canonicalizeIndianStateName(mapped.deliveryState || gst.shippingState) ||
      String(mapped.deliveryState || gst.shippingState || fallbackSellerState).trim() ||
      fallbackSellerState;

    const activeLines = [
      ...(Array.isArray(gst.items) ? gst.items : []),
      ...(gst.shipping && Number(gst.shipping.totalInclusive) > 0 ? [gst.shipping] : []),
    ];

    const units =
      Number(mapped.totalUnits) > 0
        ? Number(mapped.totalUnits)
        : (Array.isArray(gst.items) ? gst.items : []).reduce((acc, l) => acc + Math.max(1, Number(l.quantity) || 1), 0);

    const hsnSet = new Set<string>();
    const rateSet = new Set<string>();
    activeLines.forEach((line) => {
      const hsn = String(line.hsnCode || (line.lineType === 'shipping' ? '9968' : '5007')).trim();
      if (hsn) hsnSet.add(hsn);
      const rateNum = Number(line.gstRate);
      if (Number.isFinite(rateNum)) rateSet.add(`${rateNum}%`);

      const hsnKey = `${hsn || 'OTHER'}__${Number.isFinite(rateNum) ? rateNum : 0}`;
      const existingHsn = hsnMap.get(hsnKey) || {
        hsnCode: hsn || 'OTHER',
        description:
          line.lineType === 'shipping'
            ? 'Shipping & Handling Charges (SAC 9968)'
            : String(line.gstCategoryName || 'Apparel & Handloom Goods'),
        uqc: line.lineType === 'shipping' ? 'OTH' : 'PCS',
        gstRate: Number.isFinite(rateNum) ? rateNum : 0,
        quantity: 0,
        taxablePaise: 0,
        cgstPaise: 0,
        sgstPaise: 0,
        igstPaise: 0,
        totalTaxPaise: 0,
        totalInclusivePaise: 0,
      };
      existingHsn.quantity += Math.max(1, Math.floor(Number(line.quantity) || 1));
      existingHsn.taxablePaise += toPaiseInt(line.taxableValue);
      existingHsn.cgstPaise += toPaiseInt(line.cgst);
      existingHsn.sgstPaise += toPaiseInt(line.sgst);
      existingHsn.igstPaise += toPaiseInt(line.igst);
      existingHsn.totalTaxPaise += toPaiseInt(line.totalTax);
      existingHsn.totalInclusivePaise += toPaiseInt(line.totalInclusive);
      hsnMap.set(hsnKey, existingHsn);
    });

    (Array.isArray(gst.rateGroups) ? gst.rateGroups : []).forEach((rg) => {
      const rateVal = Number(rg.rate);
      const rsKey = `${orderSupplyType}__${placeOfSupplyState}__${rateVal}`;
      const prevRs = rateStateMap.get(rsKey) || {
        supplyType: orderSupplyType,
        supplyTypeLabel: orderSupplyType === 'intra_state' ? 'Intra-State' : 'Inter-State',
        state: placeOfSupplyState,
        gstRate: Number.isFinite(rateVal) ? rateVal : 0,
        orderIds: new Set<string>(),
        taxablePaise: 0,
        cgstPaise: 0,
        sgstPaise: 0,
        igstPaise: 0,
        totalTaxPaise: 0,
        totalInclusivePaise: 0,
      };
      prevRs.orderIds.add(mapped.id || mapped.orderNumber || mapped.invoiceNumber);
      prevRs.taxablePaise += toPaiseInt(rg.taxableValue);
      prevRs.cgstPaise += toPaiseInt(rg.cgst);
      prevRs.sgstPaise += toPaiseInt(rg.sgst);
      prevRs.igstPaise += toPaiseInt(rg.igst);
      prevRs.totalTaxPaise += toPaiseInt(rg.totalTax);
      prevRs.totalInclusivePaise += toPaiseInt(rg.totalInclusive);
      rateStateMap.set(rsKey, prevRs);
    });

    const itemsInclPaise = toPaiseInt(gst.totals.itemsInclusive);
    const deliveryInclPaise = toPaiseInt(gst.totals.deliveryInclusive);
    const taxablePaise = toPaiseInt(gst.totals.taxableTotal);
    const cgstPaise = toPaiseInt(gst.totals.cgstTotal);
    const sgstPaise = toPaiseInt(gst.totals.sgstTotal);
    const igstPaise = toPaiseInt(gst.totals.igstTotal);
    const gstPaise = toPaiseInt(gst.totals.totalGst);
    const grandPaise = toPaiseInt(gst.totals.grandTotal);

    totalUnitsSold += units;
    if (supplyClass === 'B2B') totalB2bCount += 1;
    else totalB2cCount += 1;
    totalItemsInclPaise += itemsInclPaise;
    totalDeliveryInclPaise += deliveryInclPaise;
    totalTaxablePaise += taxablePaise;
    totalCgstPaise += cgstPaise;
    totalSgstPaise += sgstPaise;
    totalIgstPaise += igstPaise;
    totalGstPaise += gstPaise;
    totalGrandPaise += grandPaise;

    const mEntry = monthMap.get(ist.monthKey) || {
      monthKey: ist.monthKey,
      monthLabel: ist.monthLabel,
      invoiceCount: 0,
      b2bCount: 0,
      b2cCount: 0,
      unitsSold: 0,
      itemsInclPaise: 0,
      deliveryInclPaise: 0,
      taxablePaise: 0,
      cgstPaise: 0,
      sgstPaise: 0,
      igstPaise: 0,
      totalGstPaise: 0,
      grandTotalPaise: 0,
    };
    mEntry.invoiceCount += 1;
    if (supplyClass === 'B2B') mEntry.b2bCount += 1;
    else mEntry.b2cCount += 1;
    mEntry.unitsSold += units;
    mEntry.itemsInclPaise += itemsInclPaise;
    mEntry.deliveryInclPaise += deliveryInclPaise;
    mEntry.taxablePaise += taxablePaise;
    mEntry.cgstPaise += cgstPaise;
    mEntry.sgstPaise += sgstPaise;
    mEntry.igstPaise += igstPaise;
    mEntry.totalGstPaise += gstPaise;
    mEntry.grandTotalPaise += grandPaise;
    monthMap.set(ist.monthKey, mEntry);

    invoices.push({
      orderId: mapped.id,
      orderNumber: mapped.orderNumber,
      invoiceNumber: mapped.invoiceNumber || (mapped.orderNumber ? `INV-${mapped.orderNumber}` : `INV-${mapped.id}`),
      invoiceToken: mapped.invoiceToken || createOrderInvoiceToken(mapped.id),
      createdAt: mapped.createdAt,
      paidAt: mapped.paidAt,
      taxDateIst: ist.dateKey,
      taxDateDisplay: ist.displayDate,
      taxMonthKey: ist.monthKey,
      taxMonthLabel: ist.monthLabel,
      orderStatus: mapped.orderStatus,
      paymentStatus: mapped.paymentStatus,
      refundStatus: mapped.refundStatus,
      paymentMode: mapped.paymentMode,
      paymentRef: mapped.razorpayPaymentId || mapped.paymentUtr || '',
      customerName: mapped.customerName,
      customerBusinessName: mapped.customerBusinessName || '',
      customerPhone: mapped.customerPhoneWa || mapped.customerPhone,
      customerGstin: cleanCustomerGstin,
      supplyClass,
      placeOfSupplyState,
      sellerState: gst.sellerState || fallbackSellerState,
      supplyType: orderSupplyType,
      supplyTypeLabel: orderSupplyType === 'intra_state' ? 'Intra-State' : 'Inter-State',
      units,
      itemsInclusive: fromPaiseInt(itemsInclPaise),
      deliveryInclusive: fromPaiseInt(deliveryInclPaise),
      taxableValue: fromPaiseInt(taxablePaise),
      cgst: fromPaiseInt(cgstPaise),
      sgst: fromPaiseInt(sgstPaise),
      igst: fromPaiseInt(igstPaise),
      totalGst: fromPaiseInt(gstPaise),
      grandTotal: fromPaiseInt(grandPaise),
      hsnCodes: Array.from(hsnSet).sort().join(', '),
      gstRates: Array.from(rateSet).sort((a, b) => parseFloat(a) - parseFloat(b)).join(', '),
      creditNoteNumber: mapped.creditNote?.creditNoteNumber || '',
      creditNoteDate: mapped.creditNote?.creditNoteDate || '',
      creditNoteReason: mapped.creditNote?.reason || '',
      creditNoteTaxable: mapped.creditNote?.breakdown.totals.taxableTotal || 0,
      creditNoteGst: mapped.creditNote?.breakdown.totals.totalGst || 0,
      creditNoteGrandTotal: mapped.creditNote?.breakdown.totals.grandTotal || 0,
    });
  }

  invoices.sort((a, b) => {
    if (a.taxDateIst !== b.taxDateIst) return a.taxDateIst.localeCompare(b.taxDateIst);
    return (a.invoiceNumber || a.orderNumber).localeCompare(b.invoiceNumber || b.orderNumber);
  });

  // Chronological monthly summary with running cumulative totals
  const sortedMonths = Array.from(monthMap.values()).sort((a, b) => a.monthKey.localeCompare(b.monthKey));
  let cumInvoices = 0;
  let cumUnits = 0;
  let cumTaxablePaise = 0;
  let cumCgstPaise = 0;
  let cumSgstPaise = 0;
  let cumIgstPaise = 0;
  let cumGstPaise = 0;
  let cumGrandPaise = 0;

  const monthlySummary = sortedMonths.map((m) => {
    cumInvoices += m.invoiceCount;
    cumUnits += m.unitsSold;
    cumTaxablePaise += m.taxablePaise;
    cumCgstPaise += m.cgstPaise;
    cumSgstPaise += m.sgstPaise;
    cumIgstPaise += m.igstPaise;
    cumGstPaise += m.totalGstPaise;
    cumGrandPaise += m.grandTotalPaise;
    return {
      monthKey: m.monthKey,
      monthLabel: m.monthLabel,
      invoiceCount: m.invoiceCount,
      b2bCount: m.b2bCount,
      b2cCount: m.b2cCount,
      unitsSold: m.unitsSold,
      itemsInclusive: fromPaiseInt(m.itemsInclPaise),
      deliveryInclusive: fromPaiseInt(m.deliveryInclPaise),
      taxableTotal: fromPaiseInt(m.taxablePaise),
      cgstTotal: fromPaiseInt(m.cgstPaise),
      sgstTotal: fromPaiseInt(m.sgstPaise),
      igstTotal: fromPaiseInt(m.igstPaise),
      totalGst: fromPaiseInt(m.totalGstPaise),
      grandTotal: fromPaiseInt(m.grandTotalPaise),
      cumulativeInvoices: cumInvoices,
      cumulativeUnits: cumUnits,
      cumulativeTaxable: fromPaiseInt(cumTaxablePaise),
      cumulativeCgst: fromPaiseInt(cumCgstPaise),
      cumulativeSgst: fromPaiseInt(cumSgstPaise),
      cumulativeIgst: fromPaiseInt(cumIgstPaise),
      cumulativeGst: fromPaiseInt(cumGstPaise),
      cumulativeGrandTotal: fromPaiseInt(cumGrandPaise),
    };
  });

  const rateStateSummary = Array.from(rateStateMap.values())
    .sort((a, b) => {
      if (a.supplyType !== b.supplyType) return a.supplyType.localeCompare(b.supplyType);
      if (a.state !== b.state) return a.state.localeCompare(b.state);
      return a.gstRate - b.gstRate;
    })
    .map((entry) => ({
      supplyType: entry.supplyType,
      supplyTypeLabel: entry.supplyTypeLabel,
      state: entry.state,
      gstRate: entry.gstRate,
      invoiceCount: entry.orderIds.size,
      taxableValue: fromPaiseInt(entry.taxablePaise),
      cgst: fromPaiseInt(entry.cgstPaise),
      sgst: fromPaiseInt(entry.sgstPaise),
      igst: fromPaiseInt(entry.igstPaise),
      totalTax: fromPaiseInt(entry.totalTaxPaise),
      totalInclusive: fromPaiseInt(entry.totalInclusivePaise),
    }));

  const hsnSummary = Array.from(hsnMap.values())
    .sort((a, b) => {
      if (a.hsnCode !== b.hsnCode) return a.hsnCode.localeCompare(b.hsnCode);
      return a.gstRate - b.gstRate;
    })
    .map((entry) => ({
      hsnCode: entry.hsnCode,
      description: entry.description,
      uqc: entry.uqc,
      gstRate: entry.gstRate,
      quantity: entry.quantity,
      taxableValue: fromPaiseInt(entry.taxablePaise),
      cgst: fromPaiseInt(entry.cgstPaise),
      sgst: fromPaiseInt(entry.sgstPaise),
      igst: fromPaiseInt(entry.igstPaise),
      totalTax: fromPaiseInt(entry.totalTaxPaise),
      totalInclusive: fromPaiseInt(entry.totalInclusivePaise),
    }));

  return {
    filters: {
      fromDate: fromDate || null,
      toDate: toDate || null,
      scope,
      supplyType,
    },
    sellerTaxProfile: sellerProfile,
    meta: {
      ordersInDateRange,
      includedCount: invoices.length,
      excludedUnpaidCount,
      excludedCancelledRefundedCount,
      generatedAt: new Date().toISOString(),
    },
    totals: {
      invoiceCount: invoices.length,
      b2bCount: totalB2bCount,
      b2cCount: totalB2cCount,
      unitsSold: totalUnitsSold,
      itemsInclusive: fromPaiseInt(totalItemsInclPaise),
      deliveryInclusive: fromPaiseInt(totalDeliveryInclPaise),
      taxableTotal: fromPaiseInt(totalTaxablePaise),
      cgstTotal: fromPaiseInt(totalCgstPaise),
      sgstTotal: fromPaiseInt(totalSgstPaise),
      igstTotal: fromPaiseInt(totalIgstPaise),
      totalGst: fromPaiseInt(totalGstPaise),
      grandTotal: fromPaiseInt(totalGrandPaise),
      creditNoteCount,
      creditNoteTaxableTotal: fromPaiseInt(cnTaxablePaise),
      creditNoteCgstTotal: fromPaiseInt(cnCgstPaise),
      creditNoteSgstTotal: fromPaiseInt(cnSgstPaise),
      creditNoteIgstTotal: fromPaiseInt(cnIgstPaise),
      creditNoteGstTotal: fromPaiseInt(cnGstPaise),
      creditNoteGrandTotal: fromPaiseInt(cnGrandPaise),
      netTaxableTotal: fromPaiseInt(scope === 'all' ? totalTaxablePaise - cnTaxablePaise : totalTaxablePaise),
      netGstTotal: fromPaiseInt(scope === 'all' ? totalGstPaise - cnGstPaise : totalGstPaise),
      netGrandTotal: fromPaiseInt(scope === 'all' ? totalGrandPaise - cnGrandPaise : totalGrandPaise),
    },
    monthlySummary,
    rateStateSummary,
    hsnSummary,
    invoices,
  };
}

export interface InvoicePdfOrderInput {
  id?: string;
  orderNumber?: string;
  invoiceNumber?: string;
  createdAt?: string;
  paidAt?: string | null;
  customerName?: string;
  customerBusinessName?: string;
  customerBillingAddress?: string;
  customerEmail?: string;
  customerPhone?: string;
  customerGstin?: string;
  sellerState?: string;
  doorNumber?: string;
  streetName?: string;
  townVillage?: string;
  cityName?: string;
  deliveryState?: string;
  pincode?: string;
  deliveryAddress?: string;
  totalSavings?: number;
  orderStatus?: string;
  paymentStatus?: string;
  paymentMode?: string;
  paymentUtr?: string;
  stockDeducted?: boolean;
  razorpayPaymentId?: string;
  dispatchDetails?: unknown;
  gstBreakdown: GstOrderBreakdownResult;
  creditNote?: OrderCreditNoteData | null;
}

const PDF_REGULAR_FONT_CANDIDATES = [
  '/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf',
  '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf',
];
const PDF_BOLD_FONT_CANDIDATES = [
  '/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf',
  '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf',
];
const PDF_MONO_FONT_CANDIDATES = [
  '/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf',
  '/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf',
];

function resolveFirstExistingPath(candidates: string[]): string | null {
  for (const p of candidates) {
    try {
      if (fs.existsSync(p)) return p;
    } catch {
      // Ignore probe error
    }
  }
  return null;
}

async function renderTaxInvoicePdfBuffer(
  order: InvoicePdfOrderInput,
  sellerProfile: SellerTaxProfile,
  docType: 'tax_invoice' | 'credit_note' = 'tax_invoice'
): Promise<Buffer> {
  const sigImgBuffer = await fetchSafeSignatureBufferForPdf(sellerProfile.signatureImageUrl);
  return new Promise((resolve, reject) => {
    try {
      const isCreditNote = docType === 'credit_note' && Boolean(order.creditNote);
      const cn = order.creditNote;
      const gst = isCreditNote && cn ? cn.breakdown : order.gstBreakdown;
      const isIntra = gst.supplyType === 'intra_state';
      const cleanCustomerGstin = String(order.customerGstin || gst.customerGstin || '')
        .trim()
        .toUpperCase();
      const isB2B = Boolean(cleanCustomerGstin);

      const origInvoiceNo =
        String(order.invoiceNumber || '').trim() ||
        (order.orderNumber ? `INV-${order.orderNumber}` : `INV-${order.id || 'ORDER'}`);
      const invoiceNo = isCreditNote && cn ? cn.creditNoteNumber : origInvoiceNo;
      const docBadgeText = isCreditNote
        ? 'GST CREDIT NOTE'
        : isB2B
          ? 'TAX INVOICE (B2B)'
          : 'TAX INVOICE (B2C)';

      const issueDate = new Date(
        (isCreditNote && cn ? cn.creditNoteDate : order.paidAt || order.createdAt) || Date.now()
      ).toLocaleDateString('en-IN', {
        day: '2-digit',
        month: 'short',
        year: 'numeric',
      });
      const origIssueDate = new Date(order.paidAt || order.createdAt || Date.now()).toLocaleDateString('en-IN', {
        day: '2-digit',
        month: 'short',
        year: 'numeric',
      });

      const sellerState = sellerProfile.state || gst.sellerState || SELLER_DEFAULT_STATE;
      const sellerStateCode =
        sellerProfile.stateCode || getIndianStateGstCode(sellerState, sellerProfile.gstin);
      const sellerPan =
        sellerProfile.pan ||
        (sellerProfile.gstin && sellerProfile.gstin.length >= 12 ? sellerProfile.gstin.slice(2, 12) : '');
      const shippingStateDisplay =
        String(order.deliveryState || '').trim() ||
        String(gst.shippingState || '').trim() ||
        sellerState;
      const shippingStateCode = gst.shippingStateCode || getIndianStateGstCode(shippingStateDisplay);
      const buyerStateDisplay =
        (cleanCustomerGstin ? getIndianStateFromGstinPrefix(cleanCustomerGstin) : '') || shippingStateDisplay;
      const buyerStateCode = cleanCustomerGstin ? cleanCustomerGstin.slice(0, 2) : shippingStateCode;

      const activeLines = [
        ...(Array.isArray(gst.items) ? gst.items : []),
        ...(gst.shipping && Number(gst.shipping.totalInclusive) > 0 ? [gst.shipping] : []),
      ];

      const doc = new PDFDocument({
        size: 'A4',
        margin: 34,
        info: {
          Title: `${docBadgeText} ${invoiceNo} — ${sellerProfile.tradeName || 'Neydhal Clothing'}`,
          Author: sellerProfile.legalName || 'Neydhal Clothing',
          Subject: `${docBadgeText} ${invoiceNo}`,
        },
      });

      const chunks: Buffer[] = [];
      doc.on('data', (chunk: Buffer) => chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)));
      doc.on('end', () => resolve(Buffer.concat(chunks)));
      doc.on('error', (err: Error) => reject(err));

      const regPath = resolveFirstExistingPath(PDF_REGULAR_FONT_CANDIDATES);
      const boldPath = resolveFirstExistingPath(PDF_BOLD_FONT_CANDIDATES);
      const monoPath = resolveFirstExistingPath(PDF_MONO_FONT_CANDIDATES);

      let fontRegular = 'Helvetica';
      let fontBold = 'Helvetica-Bold';
      let fontMono = 'Courier';
      let hasUnicodeRupee = false;

      if (regPath && boldPath) {
        doc.registerFont('InvoiceRegular', regPath);
        doc.registerFont('InvoiceBold', boldPath);
        fontRegular = 'InvoiceRegular';
        fontBold = 'InvoiceBold';
        hasUnicodeRupee = true;
        if (monoPath) {
          doc.registerFont('InvoiceMono', monoPath);
          fontMono = 'InvoiceMono';
        } else {
          fontMono = 'InvoiceRegular';
        }
      }

      const money = (amount: number): string => {
        const formatted = formatInrTwoDecimals(Number(amount) || 0);
        return hasUnicodeRupee ? `₹${formatted}` : `Rs. ${formatted}`;
      };

      const PLUM = isCreditNote ? '#9F1239' : '#431067';
      const PLUM_LIGHT = isCreditNote ? '#FFF1F2' : '#F3EAF9';
      const INK = '#1C1917';
      const MUTED = '#57534E';
      const SUBTLE = '#78716C';
      const BORDER = '#D6D3D1';
      const CARD_BG = '#FAFAF9';
      const EMERALD = '#047857';

      const pageLeft = 34;
      const pageWidth = doc.page.width - 68; // ~527.28pt on A4
      const pageBottom = doc.page.height - 38;

      let y = 34;

      // Top Header
      const legalName = sellerProfile.legalName || 'Neydhal Clothing';
      const sellerAddr = sellerProfile.address || 'Tamil Nadu, India';
      const sellerStateLine = `State: ${sellerState} (Code: ${sellerStateCode})${
        sellerProfile.gstin ? `  |  GSTIN: ${sellerProfile.gstin}` : ''
      }${sellerPan ? `  |  PAN: ${sellerPan}` : ''}`;
      const sellerContactLine = [
        sellerProfile.phone ? `Tel: ${sellerProfile.phone}` : '',
        sellerProfile.email ? `Email: ${sellerProfile.email}` : '',
      ]
        .filter(Boolean)
        .join('  |  ');

      doc.font(fontBold).fontSize(7.2).fillColor(SUBTLE).text('SOLD BY', pageLeft, y, { width: 300 });
      doc.font(fontBold).fontSize(16.5).fillColor(PLUM).text(legalName, pageLeft, doc.y + 1, { width: 300 });
      doc.font(fontRegular).fontSize(8.2).fillColor(MUTED).text(sellerAddr, pageLeft, doc.y + 2, { width: 300 });
      if (sellerProfile.shipFromAddress) {
        doc.font(fontRegular).fontSize(7.6).fillColor(MUTED).text(`Ship From: ${sellerProfile.shipFromAddress}`, pageLeft, doc.y + 1.5, { width: 305 });
      }
      doc.font(fontRegular).fontSize(8.2).fillColor(INK).text(sellerStateLine, pageLeft, doc.y + 2, { width: 312 });
      if (sellerContactLine) {
        doc.font(fontRegular).fontSize(7.8).fillColor(MUTED).text(sellerContactLine, pageLeft, doc.y + 1.5, { width: 310 });
      }
      const headerLeftBottom = doc.y;

      const rightColW = 205;
      const rightColX = pageLeft + pageWidth - rightColW;
      const badgeW = 114;
      doc.save();
      doc.roundedRect(rightColX + rightColW - badgeW, y, badgeW, 17, 4).fillColor(PLUM_LIGHT).fill();
      doc.restore();
      doc
        .font(fontBold)
        .fontSize(7.3)
        .fillColor(PLUM)
        .text(docBadgeText, rightColX + rightColW - badgeW, y + 4.5, { width: badgeW, align: 'center' });

      let ry = y + 22;
      const drawMetaRow = (label: string, val: string, mono = false) => {
        doc.font(fontBold).fontSize(8.0).fillColor(INK).text(label, rightColX, ry, { width: 82, align: 'right' });
        doc
          .font(mono ? fontMono : fontRegular)
          .fontSize(8.0)
          .fillColor(INK)
          .text(val, rightColX + 86, ry, { width: rightColW - 86, align: 'right' });
        ry = doc.y + 1.5;
      };
      drawMetaRow(isCreditNote ? 'Credit Note No:' : 'Invoice No:', invoiceNo, true);
      drawMetaRow(isCreditNote ? 'CN Date:' : 'Invoice Date:', issueDate);
      drawMetaRow('Order No:', String(order.orderNumber || order.id || '-'), true);
      drawMetaRow(
        'Payment:',
        `${order.paymentMode || 'Razorpay'} (${order.paymentStatus || 'Paid'})`
      );
      if (isCreditNote && cn) {
        drawMetaRow('Orig. Invoice:', `${cn.originalInvoiceNumber} (${origIssueDate})`, true);
      }

      y = Math.max(headerLeftBottom, ry) + 8;
      doc.save();
      doc.moveTo(pageLeft, y).lineTo(pageLeft + pageWidth, y).lineWidth(1.6).strokeColor(PLUM).stroke();
      doc.restore();
      y += 9;

      if (cn) {
        const bannerBg = isCreditNote ? '#FFF1F2' : '#FFFBEB';
        const bannerStroke = isCreditNote ? '#FECDD3' : '#FDE68A';
        const bannerText = isCreditNote
          ? `Return / Refund Reason: ${cn.reason}${cn.isDamagedReturn ? '  |  Damaged Product Return' : ''}  |  Against Invoice: ${cn.originalInvoiceNumber}`
          : `Refund & GST Credit Note Issued: ${cn.creditNoteNumber} (${cn.reason}) for ${money(cn.refundAmount)}`;
        doc.font(fontBold).fontSize(7.8);
        const bH = Math.max(20, doc.heightOfString(bannerText, { width: pageWidth - 18 }) + 10);
        doc.save();
        doc.roundedRect(pageLeft, y, pageWidth, bH, 4).fillColor(bannerBg).fill();
        doc.roundedRect(pageLeft, y, pageWidth, bH, 4).lineWidth(0.7).strokeColor(bannerStroke).stroke();
        doc.restore();
        doc.font(fontBold).fontSize(7.8).fillColor(isCreditNote ? '#9F1239' : '#92400E').text(bannerText, pageLeft + 9, y + 5.5, { width: pageWidth - 18 });
        y += bH + 8;
      }

      // Bill To / Place of Supply Boxes
      const gap = 10;
      const boxW = (pageWidth - gap) / 2;
      const fullAddr =
        String(order.deliveryAddress || '').trim() ||
        [order.doorNumber, order.streetName, order.townVillage, order.cityName, shippingStateDisplay]
          .filter(Boolean)
          .join(', ') + (order.pincode ? ` - ${order.pincode}` : '');
      const billAddr = String(order.customerBillingAddress || '').trim() || fullAddr || shippingStateDisplay;
      const dispatchObj =
        order.dispatchDetails && typeof order.dispatchDetails === 'object'
          ? (order.dispatchDetails as Record<string, unknown>)
          : null;
      const awbNumber = String(dispatchObj?.awbNumber || '').trim();
      const courierName = String(dispatchObj?.courierName || '').trim();

      const billLines = [
        ...(isB2B && order.customerBusinessName
          ? [{ text: String(order.customerBusinessName), bold: true }]
          : []),
        { text: String(order.customerName || 'Valued Customer'), bold: true },
        { text: billAddr, bold: false },
        {
          text: `Tel: ${order.customerPhone || '-'}${order.customerEmail ? `  |  Email: ${order.customerEmail}` : ''}`,
          bold: false,
        },
        { text: `State: ${buyerStateDisplay}  |  State Code: ${buyerStateCode}`, bold: false },
        isB2B
          ? { text: `Buyer GSTIN: ${cleanCustomerGstin}`, bold: true }
          : { text: 'Buyer GSTIN: Unregistered / B2C Supply', bold: false },
      ];

      const supplyLines = [
        { text: String(order.customerName || 'Valued Customer'), bold: true },
        { text: fullAddr || shippingStateDisplay, bold: false },
        { text: `Place of Supply: ${shippingStateDisplay} (Code: ${shippingStateCode})`, bold: false },
        {
          text: `Regime: ${isIntra ? 'Intra-State (CGST + SGST)' : 'Inter-State (IGST)'}  |  Type: ${isB2B ? 'B2B' : 'B2C'}`,
          bold: false,
        },
        ...(awbNumber || courierName
          ? [{ text: `Dispatch: ${courierName || 'Courier'}${awbNumber ? ` · AWB: ${awbNumber}` : ''}`, bold: false }]
          : []),
        ...(order.razorpayPaymentId ? [{ text: `Payment Ref: ${order.razorpayPaymentId}`, bold: false }] : []),
      ];

      const measureBoxHeight = (lines: Array<{ text: string; bold: boolean }>) => {
        let h = 23;
        for (const l of lines) {
          doc.font(l.bold ? fontBold : fontRegular).fontSize(7.9);
          h += doc.heightOfString(l.text, { width: boxW - 18 }) + 2;
        }
        return h + 5;
      };

      const infoBoxH = Math.max(measureBoxHeight(billLines), measureBoxHeight(supplyLines));
      const drawInfoBox = (bx: number, title: string, lines: Array<{ text: string; bold: boolean }>) => {
        doc.save();
        doc.roundedRect(bx, y, boxW, infoBoxH, 5).fillColor(CARD_BG).fill();
        doc.roundedRect(bx, y, boxW, infoBoxH, 5).lineWidth(0.7).strokeColor(BORDER).stroke();
        doc.restore();

        let cy = y + 7;
        doc.font(fontBold).fontSize(7.0).fillColor(SUBTLE).text(title.toUpperCase(), bx + 9, cy, { width: boxW - 18 });
        cy = doc.y + 3.5;
        for (const l of lines) {
          doc.font(l.bold ? fontBold : fontRegular).fontSize(7.9).fillColor(INK).text(l.text, bx + 9, cy, { width: boxW - 18 });
          cy = doc.y + 1.8;
        }
      };

      drawInfoBox(
        pageLeft,
        isB2B ? 'Bill To (B2B Registered Buyer)' : 'Bill To (B2C Retail Customer)',
        billLines
      );
      drawInfoBox(
        pageLeft + boxW + gap,
        'Place of Supply',
        supplyLines
      );
      y += infoBoxH + 10;

      // Line Items Table Column Layout (total = pageWidth ~ 527.28)
      type ColDef = {
        key: string;
        label: string;
        width: number;
        align: 'left' | 'center' | 'right';
      };

      const itemCols: ColDef[] = isIntra
        ? [
            { key: 'idx', label: '#', width: 22, align: 'center' },
            { key: 'desc', label: 'Description of Goods / Services', width: 165, align: 'left' },
            { key: 'hsn', label: 'HSN/SAC', width: 46, align: 'center' },
            { key: 'qty', label: 'Qty', width: 26, align: 'center' },
            { key: 'rate', label: 'Incl. Rate', width: 58, align: 'right' },
            { key: 'taxable', label: 'Taxable', width: 58, align: 'right' },
            { key: 'cgst', label: 'CGST', width: 45, align: 'right' },
            { key: 'sgst', label: 'SGST', width: 45, align: 'right' },
            { key: 'total', label: 'Total (Incl.)', width: pageWidth - (22 + 165 + 46 + 26 + 58 + 58 + 45 + 45), align: 'right' },
          ]
        : [
            { key: 'idx', label: '#', width: 22, align: 'center' },
            { key: 'desc', label: 'Description of Goods / Services', width: 185, align: 'left' },
            { key: 'hsn', label: 'HSN/SAC', width: 50, align: 'center' },
            { key: 'qty', label: 'Qty', width: 28, align: 'center' },
            { key: 'rate', label: 'Incl. Rate', width: 62, align: 'right' },
            { key: 'taxable', label: 'Taxable', width: 62, align: 'right' },
            { key: 'igst', label: 'IGST', width: 54, align: 'right' },
            { key: 'total', label: 'Total (Incl.)', width: pageWidth - (22 + 185 + 50 + 28 + 62 + 62 + 54), align: 'right' },
          ];

      const drawItemTableHeader = () => {
        const headerH = 21;
        doc.save();
        doc.rect(pageLeft, y, pageWidth, headerH).fillColor(PLUM).fill();
        doc.restore();
        let cx = pageLeft;
        for (const col of itemCols) {
          doc
            .font(fontBold)
            .fontSize(7.2)
            .fillColor('#FFFFFF')
            .text(col.label.toUpperCase(), cx + 4, y + 6.5, {
              width: col.width - 8,
              align: col.align,
            });
          cx += col.width;
        }
        y += headerH;
      };

      drawItemTableHeader();

      for (let idx = 0; idx < activeLines.length; idx += 1) {
        const line = activeLines[idx];
        const halfRate = Number((Number(line.gstRate || 0) / 2).toFixed(2));
        const subParts = [
          line.sku ? `SKU: ${line.sku}` : '',
          line.size && line.size !== 'Standard' ? `Size: ${line.size}` : '',
          line.ruleApplied || '',
        ].filter(Boolean);
        const subText = subParts.join(' · ');

        const descWidth = itemCols[1].width - 8;
        doc.font(fontBold).fontSize(8.1);
        const titleH = doc.heightOfString(String(line.title || 'Item'), { width: descWidth });
        doc.font(fontRegular).fontSize(7.0);
        const subH = subText ? doc.heightOfString(subText, { width: descWidth }) + 2 : 0;
        const rowH = Math.max(25, titleH + subH + 10);

        if (y + rowH > pageBottom - 20) {
          doc.addPage();
          y = 34;
          drawItemTableHeader();
        }

        const rowTop = y;
        let cx = pageLeft;
        for (const col of itemCols) {
          const padW = col.width - 8;
          if (col.key === 'idx') {
            doc.font(fontRegular).fontSize(8).fillColor(INK).text(String(idx + 1), cx + 4, rowTop + 6, { width: padW, align: 'center' });
          } else if (col.key === 'desc') {
            doc.font(fontBold).fontSize(8.1).fillColor(INK).text(String(line.title || 'Item'), cx + 4, rowTop + 5, { width: padW, align: 'left' });
            if (subText) {
              doc.font(fontRegular).fontSize(7.0).fillColor(MUTED).text(subText, cx + 4, doc.y + 1.5, { width: padW, align: 'left' });
            }
          } else if (col.key === 'hsn') {
            doc.font(fontMono).fontSize(7.8).fillColor(INK).text(String(line.hsnCode || '-'), cx + 4, rowTop + 6, { width: padW, align: 'center' });
          } else if (col.key === 'qty') {
            doc.font(fontRegular).fontSize(8).fillColor(INK).text(String(Number(line.quantity || 1)), cx + 4, rowTop + 6, { width: padW, align: 'center' });
          } else if (col.key === 'rate') {
            doc.font(fontRegular).fontSize(8).fillColor(INK).text(money(line.inclusiveUnitPrice), cx + 4, rowTop + 6, { width: padW, align: 'right' });
          } else if (col.key === 'taxable') {
            doc.font(fontRegular).fontSize(8).fillColor(INK).text(money(line.taxableValue), cx + 4, rowTop + 6, { width: padW, align: 'right' });
          } else if (col.key === 'cgst') {
            doc.font(fontRegular).fontSize(7.5).fillColor(INK).text(`${halfRate}%`, cx + 4, rowTop + 4.5, { width: padW, align: 'right' });
            doc.font(fontRegular).fontSize(7.2).fillColor(MUTED).text(money(line.cgst), cx + 4, doc.y + 1, { width: padW, align: 'right' });
          } else if (col.key === 'sgst') {
            doc.font(fontRegular).fontSize(7.5).fillColor(INK).text(`${halfRate}%`, cx + 4, rowTop + 4.5, { width: padW, align: 'right' });
            doc.font(fontRegular).fontSize(7.2).fillColor(MUTED).text(money(line.sgst), cx + 4, doc.y + 1, { width: padW, align: 'right' });
          } else if (col.key === 'igst') {
            doc.font(fontRegular).fontSize(7.5).fillColor(INK).text(`${Number(line.gstRate || 0)}%`, cx + 4, rowTop + 4.5, { width: padW, align: 'right' });
            doc.font(fontRegular).fontSize(7.2).fillColor(MUTED).text(money(line.igst), cx + 4, doc.y + 1, { width: padW, align: 'right' });
          } else if (col.key === 'total') {
            doc.font(fontBold).fontSize(8.2).fillColor(INK).text(money(line.totalInclusive), cx + 4, rowTop + 6, { width: padW, align: 'right' });
          }
          cx += col.width;
        }

        y = rowTop + rowH;
        doc.save();
        doc.moveTo(pageLeft, y).lineTo(pageLeft + pageWidth, y).lineWidth(0.5).strokeColor('#E7E5E4').stroke();
        doc.restore();
      }

      y += 14;

      // Estimate summary height so we don't split the summary across pages
      const rateGroups = Array.isArray(gst.rateGroups) ? gst.rateGroups : [];
      const totals = gst.totals || {
        taxableTotal: 0,
        cgstTotal: 0,
        sgstTotal: 0,
        igstTotal: 0,
        totalGst: 0,
        itemsInclusive: 0,
        deliveryInclusive: 0,
        grandTotal: 0,
      };
      const reconciledCheck =
        toPaiseInt(totals.taxableTotal) +
          toPaiseInt(totals.cgstTotal) +
          toPaiseInt(totals.sgstTotal) +
          toPaiseInt(totals.igstTotal) ===
        toPaiseInt(totals.grandTotal);

      const estimatedSummaryH = Math.max(
        21 + Math.max(1, rateGroups.length) * 20 + 62,
        isIntra ? 166 : 148
      );
      if (y + estimatedSummaryH + 34 > pageBottom) {
        doc.addPage();
        y = 34;
      }

      const leftSummaryW = Math.round(pageWidth * 0.56);
      const rightSummaryW = pageWidth - leftSummaryW - 12;
      const rightSummaryX = pageLeft + leftSummaryW + 12;

      // Left Summary: GST Rate Slab Table
      let ly = y;
      const slabCols: ColDef[] = isIntra
        ? [
            { key: 'slab', label: 'GST Rate Slab Summary', width: 132, align: 'left' },
            { key: 'taxable', label: 'Taxable', width: 44, align: 'right' },
            { key: 'cgst', label: 'CGST', width: 38, align: 'right' },
            { key: 'sgst', label: 'SGST', width: 38, align: 'right' },
            { key: 'tax', label: 'Total Tax', width: leftSummaryW - (132 + 44 + 38 + 38), align: 'right' },
          ]
        : [
            { key: 'slab', label: 'GST Rate Slab Summary', width: 152, align: 'left' },
            { key: 'taxable', label: 'Taxable', width: 48, align: 'right' },
            { key: 'igst', label: 'IGST', width: 46, align: 'right' },
            { key: 'tax', label: 'Total Tax', width: leftSummaryW - (152 + 48 + 46), align: 'right' },
          ];

      doc.save();
      doc.rect(pageLeft, ly, leftSummaryW, 19).fillColor(PLUM).fill();
      doc.restore();
      let sx = pageLeft;
      for (const col of slabCols) {
        doc.font(fontBold).fontSize(6.8).fillColor('#FFFFFF').text(col.label.toUpperCase(), sx + 4, ly + 6, { width: col.width - 8, align: col.align });
        sx += col.width;
      }
      ly += 19;

      for (const grp of rateGroups) {
        const slabLabel = isIntra
          ? `GST @ ${grp.rate}% (CGST ${grp.halfRate}% + SGST ${grp.halfRate}%)`
          : `IGST @ ${grp.rate}%`;
        doc.font(fontRegular).fontSize(7.6);
        const sh = Math.max(18, doc.heightOfString(slabLabel, { width: slabCols[0].width - 8 }) + 8);
        sx = pageLeft;
        for (const col of slabCols) {
          const padW = col.width - 8;
          if (col.key === 'slab') {
            doc.font(fontRegular).fontSize(7.6).fillColor(INK).text(slabLabel, sx + 4, ly + 4.5, { width: padW, align: 'left' });
          } else if (col.key === 'taxable') {
            doc.font(fontRegular).fontSize(7.6).fillColor(INK).text(money(grp.taxableValue), sx + 4, ly + 4.5, { width: padW, align: 'right' });
          } else if (col.key === 'cgst') {
            doc.font(fontRegular).fontSize(7.6).fillColor(INK).text(money(grp.cgst), sx + 4, ly + 4.5, { width: padW, align: 'right' });
          } else if (col.key === 'sgst') {
            doc.font(fontRegular).fontSize(7.6).fillColor(INK).text(money(grp.sgst), sx + 4, ly + 4.5, { width: padW, align: 'right' });
          } else if (col.key === 'igst') {
            doc.font(fontRegular).fontSize(7.6).fillColor(INK).text(money(grp.igst), sx + 4, ly + 4.5, { width: padW, align: 'right' });
          } else if (col.key === 'tax') {
            doc.font(fontBold).fontSize(7.6).fillColor(INK).text(money(grp.totalTax), sx + 4, ly + 4.5, { width: padW, align: 'right' });
          }
          sx += col.width;
        }
        ly += sh;
        doc.save();
        doc.moveTo(pageLeft, ly).lineTo(pageLeft + leftSummaryW, ly).lineWidth(0.5).strokeColor('#E7E5E4').stroke();
        doc.restore();
      }

      ly += 8;
      const totalItemUnits = activeLines
        .filter((l) => l.lineType !== 'shipping')
        .reduce((acc, l) => acc + Math.max(1, Number(l.quantity) || 1), 0);
      const wordsText = amountInrToWords(totals.grandTotal || 0);
      const wordsMetaLine = `Items: ${activeLines.length}  |  Total Units: ${totalItemUnits}`;
      doc.font(fontBold).fontSize(8.1);
      const wordsH = doc.heightOfString(wordsText, { width: leftSummaryW - 18 }) + 38;
      doc.save();
      doc.roundedRect(pageLeft, ly, leftSummaryW, wordsH, 5).fillColor(CARD_BG).fill();
      doc.roundedRect(pageLeft, ly, leftSummaryW, wordsH, 5).lineWidth(0.7).strokeColor(BORDER).stroke();
      doc.restore();
      doc.font(fontBold).fontSize(6.9).fillColor(SUBTLE).text(isCreditNote ? 'CREDIT AMOUNT IN WORDS (INR)' : 'AMOUNT IN WORDS (INR)', pageLeft + 9, ly + 6.5, { width: leftSummaryW - 18 });
      doc.font(fontBold).fontSize(8.1).fillColor(INK).text(wordsText, pageLeft + 9, doc.y + 2.5, { width: leftSummaryW - 18 });
      doc.font(fontRegular).fontSize(7.2).fillColor(MUTED).text(wordsMetaLine, pageLeft + 9, doc.y + 2, { width: leftSummaryW - 18 });
      let leftSummaryBottom = ly + wordsH;

      const hasBankDetails = Boolean(
        sellerProfile.bankName || sellerProfile.bankAccountNo || sellerProfile.bankIfsc
      );
      if (hasBankDetails) {
        const bY = leftSummaryBottom + 7;
        const bankHeaderLine = [sellerProfile.bankName, sellerProfile.bankBranch].filter(Boolean).join(' · ');
        const bankAccLine = [
          sellerProfile.bankAccountNo ? `A/C: ${sellerProfile.bankAccountNo}` : '',
          sellerProfile.bankIfsc ? `IFSC: ${sellerProfile.bankIfsc}` : '',
        ]
          .filter(Boolean)
          .join('  |  ');
        const bankBoxH = 38;
        doc.save();
        doc.roundedRect(pageLeft, bY, leftSummaryW, bankBoxH, 5).fillColor(CARD_BG).fill();
        doc.roundedRect(pageLeft, bY, leftSummaryW, bankBoxH, 5).lineWidth(0.7).strokeColor(BORDER).stroke();
        doc.restore();
        doc.font(fontBold).fontSize(6.8).fillColor(SUBTLE).text('SELLER BANK DETAILS', pageLeft + 9, bY + 6, { width: leftSummaryW - 18 });
        if (bankHeaderLine) {
          doc.font(fontBold).fontSize(7.6).fillColor(INK).text(bankHeaderLine, pageLeft + 9, doc.y + 2, { width: leftSummaryW - 18 });
        }
        if (bankAccLine) {
          doc.font(fontMono).fontSize(7.2).fillColor(MUTED).text(bankAccLine, pageLeft + 9, doc.y + 1.5, { width: leftSummaryW - 18 });
        }
        leftSummaryBottom = bY + bankBoxH;
      }

      // Right Summary: Exact-Paisa Tax Reconciliation
      const totalSavingsAmt = !isCreditNote ? Number(totals.discountSavingsTotal || order.totalSavings || 0) : 0;
      const summaryRows: Array<{ label: string; value: string; bold?: boolean; grand?: boolean }> = [
        ...(totalSavingsAmt > 0 ? [{ label: 'Discount Savings (MRP)', value: `-${money(totalSavingsAmt)}` }] : []),
        { label: 'Total Taxable Value', value: money(totals.taxableTotal) },
        ...(isIntra
          ? [
              { label: 'Total CGST', value: money(totals.cgstTotal) },
              { label: 'Total SGST', value: money(totals.sgstTotal) },
            ]
          : [{ label: 'Total IGST', value: money(totals.igstTotal) }]),
        { label: 'Total GST (Inclusive)', value: money(totals.totalGst), bold: true },
        { label: isCreditNote ? 'Items Credited (Incl. GST)' : 'Items Subtotal (Incl. GST)', value: money(totals.itemsInclusive) },
        {
          label: `Shipping (Incl. ${gst.shipping && gst.shipping.gstRate != null ? gst.shipping.gstRate : 5}% GST)`,
          value: money(totals.deliveryInclusive),
        },
        { label: isCreditNote ? 'Total Credit Value' : 'Grand Total Paid', value: money(totals.grandTotal), bold: true, grand: true },
      ];

      const recBoxH = 26 + summaryRows.length * 17.5 + (reconciledCheck ? 18 : 6);
      doc.save();
      doc.roundedRect(rightSummaryX, y, rightSummaryW, recBoxH, 5).fillColor('#FFFFFF').fill();
      doc.roundedRect(rightSummaryX, y, rightSummaryW, recBoxH, 5).lineWidth(0.7).strokeColor(BORDER).stroke();
      doc.restore();

      let rsy = y + 8;
      doc.font(fontBold).fontSize(7.0).fillColor(SUBTLE).text(isCreditNote ? 'CREDIT NOTE TAX REVERSAL' : 'EXACT-PAISA TAX RECONCILIATION', rightSummaryX + 9, rsy, { width: rightSummaryW - 18 });
      rsy += 14;

      for (const row of summaryRows) {
        if (row.grand) {
          doc.save();
          doc.moveTo(rightSummaryX + 9, rsy).lineTo(rightSummaryX + rightSummaryW - 9, rsy).lineWidth(1.4).strokeColor(PLUM).stroke();
          doc.restore();
          rsy += 5;
          doc.font(fontBold).fontSize(9.6).fillColor(PLUM).text(row.label, rightSummaryX + 9, rsy, { width: rightSummaryW - 86 });
          doc.font(fontBold).fontSize(9.6).fillColor(PLUM).text(row.value, rightSummaryX + 9, rsy, { width: rightSummaryW - 18, align: 'right' });
          rsy += 16;
        } else {
          doc.font(row.bold ? fontBold : fontRegular).fontSize(7.9).fillColor(INK).text(row.label, rightSummaryX + 9, rsy + 2, { width: rightSummaryW - 84 });
          doc.font(row.bold ? fontBold : fontRegular).fontSize(7.9).fillColor(INK).text(row.value, rightSummaryX + 9, rsy + 2, { width: rightSummaryW - 18, align: 'right' });
          rsy += 17;
          doc.save();
          doc.moveTo(rightSummaryX + 9, rsy).lineTo(rightSummaryX + rightSummaryW - 9, rsy).lineWidth(0.4).strokeColor('#E7E5E4').stroke();
          doc.restore();
        }
      }

      if (reconciledCheck) {
        const checkPrefix = hasUnicodeRupee ? '✓ ' : '';
        doc
          .font(fontRegular)
          .fontSize(7.0)
          .fillColor(EMERALD)
          .text(`${checkPrefix}Taxable + GST matches ${isCreditNote ? 'Credit Total' : 'Grand Total'} to exact paisa`, rightSummaryX + 9, rsy + 3, {
            width: rightSummaryW - 18,
          });
      }

      const rightSummaryBottom = y + recBoxH;
      let bottomY = Math.max(leftSummaryBottom, rightSummaryBottom) + 12;

      const termsText =
        sellerProfile.termsAndConditions || DEFAULT_SELLER_TAX_PROFILE.termsAndConditions;
      doc.font(fontRegular).fontSize(7.1);
      const termsH = Math.max(42, doc.heightOfString(termsText, { width: leftSummaryW - 16 }) + 20);
      const minSignBlockH = sigImgBuffer ? 104 : 48;
      const bottomBlockH = Math.max(termsH, minSignBlockH);
      if (bottomY + bottomBlockH + 26 > pageBottom) {
        doc.addPage();
        bottomY = 34;
      }

      doc.save();
      doc.roundedRect(pageLeft, bottomY, leftSummaryW, termsH, 5).fillColor(CARD_BG).fill();
      doc.roundedRect(pageLeft, bottomY, leftSummaryW, termsH, 5).lineWidth(0.6).strokeColor(BORDER).stroke();
      doc.restore();
      doc.font(fontBold).fontSize(6.8).fillColor(SUBTLE).text('TERMS & CONDITIONS', pageLeft + 8, bottomY + 6, { width: leftSummaryW - 16 });
      doc.font(fontRegular).fontSize(7.1).fillColor(MUTED).text(termsText, pageLeft + 8, doc.y + 2, { width: leftSummaryW - 16 });

      doc.font(fontBold).fontSize(8.2).fillColor(PLUM).text(`For ${legalName}`, rightSummaryX, bottomY + 4, { width: rightSummaryW, align: 'right' });
      if (sigImgBuffer) {
        const sigFitW = Math.min(170, rightSummaryW - 8);
        const sigFitH = Math.max(48, bottomBlockH - 42);
        try {
          doc.image(sigImgBuffer, rightSummaryX + rightSummaryW - sigFitW, bottomY + 17, {
            fit: [sigFitW, sigFitH],
            align: 'right',
            valign: 'center',
          });
        } catch {
          // Ignore invalid image decode error and fall back to text signatory
        }
      }
      doc.font(fontBold).fontSize(8.0).fillColor(INK).text('Authorized Signatory', rightSummaryX, bottomY + bottomBlockH - 20, { width: rightSummaryW, align: 'right' });
      doc.font(fontRegular).fontSize(6.8).fillColor(MUTED).text('Digital / System-Generated Signature', rightSummaryX, bottomY + bottomBlockH - 10, { width: rightSummaryW, align: 'right' });

      const footerY = bottomY + bottomBlockH + 10;
      doc.save();
      doc
        .moveTo(pageLeft, footerY)
        .lineTo(pageLeft + pageWidth, footerY)
        .dash(3, { space: 2 })
        .lineWidth(0.6)
        .strokeColor(BORDER)
        .stroke();
      doc.restore();

      const regNotice = isCreditNote
        ? 'GST Credit Note issued u/s 34 of CGST Act, 2017'
        : isB2B
          ? 'B2B Tax Invoice · Eligible for Input Tax Credit (ITC)'
          : '* NOT VALID FOR INPUT TAX CREDIT (B2C Retail Supply) *';
      doc
        .font(fontBold)
        .fontSize(7.2)
        .fillColor(MUTED)
        .text(regNotice, pageLeft, footerY + 6, {
          width: pageWidth * 0.65,
          align: 'left',
        });
      doc
        .font(fontRegular)
        .fontSize(7.2)
        .fillColor(MUTED)
        .text('E. & O.E. · Page 1 of 1', pageLeft + pageWidth * 0.65, footerY + 6, {
          width: pageWidth * 0.35,
          align: 'right',
        });

      doc.end();
    } catch (err) {
      reject(err);
    }
  });
}

interface OrderItemProductImageInfo {
  id: string;
  image_url: string;
}

function buildProductOrderImageLookup(
  products: Array<{ id?: unknown; sku?: unknown; title?: unknown; image_url?: unknown; images?: unknown }>
): {
  byId: Map<string, OrderItemProductImageInfo>;
  bySku: Map<string, OrderItemProductImageInfo>;
  byTitle: Map<string, OrderItemProductImageInfo>;
} {
  const byId = new Map<string, OrderItemProductImageInfo>();
  const bySku = new Map<string, OrderItemProductImageInfo>();
  const byTitle = new Map<string, OrderItemProductImageInfo>();
  for (const prod of products) {
    if (!prod || typeof prod !== 'object') continue;
    const id = String(prod.id || '').trim();
    const sku = String(prod.sku || '').trim().toUpperCase();
    const title = String(prod.title || '').trim().toLowerCase();
    const imgs = Array.isArray(prod.images) ? prod.images : [];
    const primary = String(prod.image_url || (imgs.length > 0 ? imgs[0] : '') || '').trim();
    if (!id && !sku && !title) continue;
    const info: OrderItemProductImageInfo = { id, image_url: primary };
    if (id && !byId.has(id)) byId.set(id, info);
    if (sku && !bySku.has(sku)) bySku.set(sku, info);
    if (title && !byTitle.has(title)) byTitle.set(title, info);
  }
  return { byId, bySku, byTitle };
}

function enrichOrdersItemsWithLookup<T extends { items?: unknown }>(
  orders: T[],
  lookup: ReturnType<typeof buildProductOrderImageLookup>
): T[] {
  return orders.map((order) => {
    const rawItems = Array.isArray(order.items) ? order.items : [];
    if (rawItems.length === 0) return order;
    const nextItems = rawItems.map((entry) => {
      if (!entry || typeof entry !== 'object') return entry;
      const rec = entry as Record<string, unknown>;
      const pid = String(rec.productId || rec.id || '').trim();
      const sku = String(rec.sku || '').trim().toUpperCase();
      const title = String(rec.title || '').trim().toLowerCase();
      const matched =
        (pid && lookup.byId.get(pid)) ||
        (sku && lookup.bySku.get(sku)) ||
        (title && lookup.byTitle.get(title)) ||
        null;
      const existingImg = String(rec.image_url || rec.imageUrl || rec.image || '').trim();
      const resolvedImg = existingImg || (matched ? matched.image_url : '');
      const resolvedPid = pid || (matched ? matched.id : '');
      return {
        ...rec,
        ...(resolvedPid ? { productId: resolvedPid } : {}),
        ...(resolvedImg ? { image_url: resolvedImg } : {}),
      };
    });
    return {
      ...order,
      items: nextItems,
    };
  });
}

function isStCourierPartnerInfo(
  courierName: string,
  trackingLink: string,
  courierCode?: unknown,
  trackingMode?: unknown
): boolean {
  const mode = String(trackingMode || '').trim().toUpperCase();
  if (mode === 'PORTAL_LINK') return false;
  const code = String(courierCode || '').trim().toUpperCase();
  if (code === 'ST_COURIER' || mode === 'ST_COURIER') return true;
  const cleanName = String(courierName || '').trim();
  const cleanLink = String(trackingLink || '').trim();
  return (
    cleanName.toUpperCase() === 'ST_COURIER' ||
    /\bst[\s_-]*courier\b/i.test(cleanName) ||
    /stcourier\.com/i.test(cleanLink)
  );
}

function mapCourierRowToClient(row: Record<string, unknown>) {
  const link = String(row.tracking_url_template || '');
  const name = String(row.name || '');
  const isStCourier = isStCourierPartnerInfo(name, link);
  return {
    id: String(row.id),
    name,
    courierCode: isStCourier ? 'ST_COURIER' : 'PORTAL_LINK',
    trackingMode: isStCourier ? 'ST_COURIER' : 'PORTAL_LINK',
    trackingLink: link || (isStCourier ? ST_COURIER_FALLBACK_URL : ''),
    trackingUrlTemplate: link || (isStCourier ? ST_COURIER_FALLBACK_URL : ''),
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

interface StoreYoutubeShort {
  id: string;
  url: string;
  videoId: string;
  title: string;
  productIds: string[];
  createdAt: string;
}

interface StoreHomeBanner {
  id: string;
  eyebrow: string;
  title: string;
  subtitle: string;
  ctaLabel: string;
  imageUrl: string;
  mobileImageUrl?: string;
  productIds: string[];
  createdAt: string;
}

const YOUTUBE_SHORTS_FILE = path.resolve(DATA_DIR, 'youtube-shorts.json');
const HOME_BANNERS_FILE = path.resolve(DATA_DIR, 'home-banners.json');
const YT_THUMBS_DIR = path.resolve(DATA_DIR, 'yt-thumbs');
const YT_THUMB_CACHE_TTL_MS = 1000 * 60 * 60 * 24 * 7; // 7 days
const YT_THUMB_MAX_MEM_ITEMS = 100;

interface CachedYoutubeThumb {
  buffer: Buffer;
  contentType: string;
  etag: string;
  cachedAt: number;
}

const ytThumbMemCache = new Map<string, CachedYoutubeThumb>();
const ytThumbInFlight = new Map<string, Promise<CachedYoutubeThumb | null>>();

function readJpegDimensions(buf: Buffer): { width: number; height: number } | null {
  if (!Buffer.isBuffer(buf) || buf.length < 24 || buf[0] !== 0xff || buf[1] !== 0xd8) {
    return null;
  }
  let offset = 2;
  while (offset + 4 < buf.length) {
    if (buf[offset] !== 0xff) {
      offset += 1;
      continue;
    }
    const marker = buf[offset + 1];
    if (marker === 0xd8 || marker === 0xd9 || (marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) {
      offset += 2;
      continue;
    }
    const segLen = buf.readUInt16BE(offset + 2);
    if (segLen < 2 || offset + 2 + segLen > buf.length) break;
    if (
      (marker >= 0xc0 && marker <= 0xc3) ||
      (marker >= 0xc5 && marker <= 0xc7) ||
      (marker >= 0xc9 && marker <= 0xcb) ||
      (marker >= 0xcd && marker <= 0xcf)
    ) {
      if (offset + 9 < buf.length) {
        const height = buf.readUInt16BE(offset + 5);
        const width = buf.readUInt16BE(offset + 7);
        return { width, height };
      }
      break;
    }
    offset += 2 + segLen;
  }
  return null;
}

function setYtThumbMemCache(videoId: string, entry: CachedYoutubeThumb): void {
  if (ytThumbMemCache.has(videoId)) {
    ytThumbMemCache.delete(videoId);
  }
  ytThumbMemCache.set(videoId, entry);
  while (ytThumbMemCache.size > YT_THUMB_MAX_MEM_ITEMS) {
    const oldestKey = ytThumbMemCache.keys().next().value;
    if (!oldestKey) break;
    ytThumbMemCache.delete(oldestKey);
  }
}

async function fetchYoutubeThumbCandidate(
  url: string,
  minWidth: number,
  minHeight: number,
  minBytes: number
): Promise<{ buffer: Buffer; contentType: string; width: number; height: number } | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const resp = await fetch(url, {
      signal: controller.signal,
      headers: { 'User-Agent': 'NeydhalClothing-ThumbCache/1.0' },
    });
    if (!resp.ok) return null;
    const ct = String(resp.headers.get('content-type') || 'image/jpeg').toLowerCase();
    if (!ct.startsWith('image/')) return null;
    const arr = await resp.arrayBuffer();
    const buffer = Buffer.from(arr);
    if (buffer.length < minBytes) return null;
    const dims = readJpegDimensions(buffer);
    if (dims) {
      if (dims.width < minWidth || dims.height < minHeight) return null;
      return { buffer, contentType: 'image/jpeg', width: dims.width, height: dims.height };
    }
    return { buffer, contentType: ct.split(';')[0] || 'image/jpeg', width: minWidth, height: minHeight };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function resolveAndCacheYoutubeThumb(
  rawVideoId: string,
  forceRefresh = false
): Promise<CachedYoutubeThumb | null> {
  const videoId = String(rawVideoId || '').trim();
  if (!/^[a-zA-Z0-9_-]{11}$/.test(videoId)) return null;

  const now = Date.now();
  if (!forceRefresh) {
    const memHit = ytThumbMemCache.get(videoId);
    if (memHit && now - memHit.cachedAt < YT_THUMB_CACHE_TTL_MS) {
      return memHit;
    }
    try {
      const diskPath = path.join(YT_THUMBS_DIR, `${videoId}.jpg`);
      if (fs.existsSync(diskPath)) {
        const stat = fs.statSync(diskPath);
        if (stat.size >= 4000 && now - stat.mtimeMs < YT_THUMB_CACHE_TTL_MS) {
          const buffer = fs.readFileSync(diskPath);
          const entry: CachedYoutubeThumb = {
            buffer,
            contentType: 'image/jpeg',
            etag: `"yt-${videoId}-${sha256Hex(buffer).slice(0, 12)}"`,
            cachedAt: stat.mtimeMs,
          };
          setYtThumbMemCache(videoId, entry);
          return entry;
        }
      }
    } catch {
      // ignore disk read errors
    }
  }

  const existingPromise = ytThumbInFlight.get(videoId);
  if (existingPromise) return existingPromise;

  const run = (async (): Promise<CachedYoutubeThumb | null> => {
    const base = `https://i.ytimg.com/vi/${encodeURIComponent(videoId)}`;
    const candidates: Array<{ url: string; minW: number; minH: number; minB: number }> = [
      // True 9:16 portrait HD Shorts thumbnail when 700px+ tall
      { url: `${base}/oar2.jpg`, minW: 360, minH: 700, minB: 12000 },
      // Standard 1280x720 HD YouTube thumbnail
      { url: `${base}/maxresdefault.jpg`, minW: 1000, minH: 560, minB: 15000 },
      { url: `${base}/hq720.jpg`, minW: 1000, minH: 560, minB: 15000 },
      // Portrait Shorts fallback (e.g. 405x720 or 360x640)
      { url: `${base}/oar2.jpg`, minW: 320, minH: 560, minB: 8000 },
      { url: `${base}/oardefault.jpg`, minW: 320, minH: 560, minB: 8000 },
      // SD 640x480 fallback
      { url: `${base}/sddefault.jpg`, minW: 600, minH: 400, minB: 8000 },
      // 480x360 fallback
      { url: `${base}/hqdefault.jpg`, minW: 320, minH: 240, minB: 2500 },
    ];

    let chosen: { buffer: Buffer; contentType: string } | null = null;
    for (const c of candidates) {
      const hit = await fetchYoutubeThumbCandidate(c.url, c.minW, c.minH, c.minB);
      if (hit) {
        chosen = { buffer: hit.buffer, contentType: hit.contentType };
        break;
      }
    }
    if (!chosen) return null;

    const entry: CachedYoutubeThumb = {
      buffer: chosen.buffer,
      contentType: chosen.contentType,
      etag: `"yt-${videoId}-${sha256Hex(chosen.buffer).slice(0, 12)}"`,
      cachedAt: Date.now(),
    };
    setYtThumbMemCache(videoId, entry);

    try {
      if (!fs.existsSync(YT_THUMBS_DIR)) {
        fs.mkdirSync(YT_THUMBS_DIR, { recursive: true });
      }
      const diskPath = path.join(YT_THUMBS_DIR, `${videoId}.jpg`);
      const tmp = `${diskPath}.${process.pid}.tmp`;
      fs.writeFileSync(tmp, entry.buffer);
      fs.renameSync(tmp, diskPath);
    } catch {
      // ignore read-only fs errors
    }

    return entry;
  })().finally(() => {
    ytThumbInFlight.delete(videoId);
  });

  ytThumbInFlight.set(videoId, run);
  return run;
}

function extractYoutubeVideoId(rawUrl: unknown): string {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed) return '';
  if (/^[a-zA-Z0-9_-]{11}$/.test(trimmed)) return trimmed;
  const candidate = /^[a-zA-Z][a-zA-Z\d+\-.]*:/.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    const parsed = new URL(candidate);
    const host = parsed.hostname.toLowerCase();
    if (host === 'youtu.be' || host.endsWith('.youtu.be')) {
      const seg = parsed.pathname.split('/').filter(Boolean)[0] || '';
      return /^[a-zA-Z0-9_-]{11}$/.test(seg) ? seg : '';
    }
    if (host === 'youtube.com' || host.endsWith('.youtube.com') || host === 'youtube-nocookie.com' || host.endsWith('.youtube-nocookie.com')) {
      const segments = parsed.pathname.split('/').filter(Boolean);
      if (segments[0] === 'shorts' || segments[0] === 'embed' || segments[0] === 'live' || segments[0] === 'v') {
        const seg = segments[1] || '';
        return /^[a-zA-Z0-9_-]{11}$/.test(seg) ? seg : '';
      }
      const vParam = parsed.searchParams.get('v') || '';
      return /^[a-zA-Z0-9_-]{11}$/.test(vParam) ? vParam : '';
    }
  } catch {
    return '';
  }
  return '';
}

function sanitizeYoutubeShorts(raw: unknown): StoreYoutubeShort[] {
  if (!Array.isArray(raw)) return [];
  const seenIds = new Set<string>();
  const out: StoreYoutubeShort[] = [];
  raw.slice(0, 30).forEach((entry, idx) => {
    if (!entry || typeof entry !== 'object') return;
    const rec = entry as Record<string, unknown>;
    const rawUrl = String(rec.url || '').trim();
    const videoId = extractYoutubeVideoId(rec.videoId || rawUrl);
    if (!videoId) return;
    let id = String(rec.id || `short-${videoId}-${idx + 1}`).trim().replace(/[^a-zA-Z0-9_-]/g, '');
    if (!id) id = `short-${videoId}-${idx + 1}`;
    if (seenIds.has(id)) id = `${id}-${idx + 1}`;
    seenIds.add(id);
    const canonicalUrl = sanitizeSocialUrl(rawUrl) || `https://www.youtube.com/shorts/${videoId}`;
    const title = String(rec.title || '').trim().slice(0, 120);
    const rawProductIds = Array.isArray(rec.productIds) ? rec.productIds : [];
    const seenPids = new Set<string>();
    const productIds: string[] = [];
    rawProductIds.forEach((pid) => {
      const cleanPid = String(pid || '').trim();
      if (cleanPid && !seenPids.has(cleanPid)) {
        seenPids.add(cleanPid);
        productIds.push(cleanPid);
      }
    });
    const createdAt = String(rec.createdAt || new Date().toISOString());
    out.push({
      id,
      url: canonicalUrl,
      videoId,
      title,
      productIds: productIds.slice(0, 24),
      createdAt,
    });
  });
  return out;
}

function readYoutubeShortsFallbackFile(): StoreYoutubeShort[] {
  try {
    if (!fs.existsSync(YOUTUBE_SHORTS_FILE)) return [];
    const parsed = JSON.parse(fs.readFileSync(YOUTUBE_SHORTS_FILE, 'utf8'));
    return sanitizeYoutubeShorts(parsed);
  } catch {
    return [];
  }
}

function writeYoutubeShortsFallbackFile(shorts: StoreYoutubeShort[]): void {
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    const tmp = `${YOUTUBE_SHORTS_FILE}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(shorts, null, 2), 'utf8');
    fs.renameSync(tmp, YOUTUBE_SHORTS_FILE);
  } catch {
    // ignore read-only fs errors
  }
}

function extractYoutubeShortsFromSettingsRow(row: Record<string, unknown> | null | undefined): StoreYoutubeShort[] {
  const colVal = row && Array.isArray(row.youtube_shorts) ? row.youtube_shorts : null;
  const stateMap =
    row && row.delivery_state_prices && typeof row.delivery_state_prices === 'object'
      ? (row.delivery_state_prices as Record<string, unknown>)
      : {};
  const embeddedVal = Array.isArray(stateMap.__youtubeShorts) ? stateMap.__youtubeShorts : null;
  if (colVal && colVal.length > 0) return sanitizeYoutubeShorts(colVal);
  if (embeddedVal) return sanitizeYoutubeShorts(embeddedVal);
  if (colVal) return [];
  return readYoutubeShortsFallbackFile();
}

function sanitizeBannerImageUrl(raw: unknown): string {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return '';
  if (trimmed.startsWith('data:image/')) return trimmed.slice(0, 2_500_000);
  if (trimmed.startsWith('/')) return trimmed.slice(0, 1000);
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.toString().slice(0, 1000);
    }
  } catch {
    return '';
  }
  return '';
}

function sanitizeHomeBanners(raw: unknown): StoreHomeBanner[] {
  if (!Array.isArray(raw)) return [];
  const seenIds = new Set<string>();
  const out: StoreHomeBanner[] = [];
  raw.slice(0, 15).forEach((entry, idx) => {
    if (!entry || typeof entry !== 'object') return;
    const rec = entry as Record<string, unknown>;
    const imageUrl = sanitizeBannerImageUrl(rec.imageUrl ?? rec.image_url);
    const mobileImageUrl = sanitizeBannerImageUrl(rec.mobileImageUrl ?? rec.mobile_image_url);
    if (!imageUrl) return;
    let id = String(rec.id || `banner-${idx + 1}`).trim().replace(/[^a-zA-Z0-9_-]/g, '');
    if (!id) id = `banner-${idx + 1}`;
    if (seenIds.has(id)) id = `${id}-${idx + 1}`;
    seenIds.add(id);
    const eyebrow = String(rec.eyebrow || '').trim().slice(0, 48);
    const title = String(rec.title || '').trim().slice(0, 120);
    const subtitle = String(rec.subtitle || '').trim().slice(0, 180);
    const ctaLabel = String(rec.ctaLabel ?? rec.cta_label ?? '').trim().slice(0, 40);
    const rawProductIds = Array.isArray(rec.productIds) ? rec.productIds : [];
    const seenPids = new Set<string>();
    const productIds: string[] = [];
    rawProductIds.forEach((pid) => {
      const cleanPid = String(pid || '').trim();
      if (cleanPid && !seenPids.has(cleanPid)) {
        seenPids.add(cleanPid);
        productIds.push(cleanPid);
      }
    });
    const createdAt = String(rec.createdAt || new Date().toISOString());
    out.push({
      id,
      eyebrow,
      title,
      subtitle,
      ctaLabel,
      imageUrl,
      ...(mobileImageUrl ? { mobileImageUrl } : {}),
      productIds: productIds.slice(0, 80),
      createdAt,
    });
  });
  return out;
}

function readHomeBannersFallbackFile(): StoreHomeBanner[] {
  try {
    if (!fs.existsSync(HOME_BANNERS_FILE)) return [];
    const parsed = JSON.parse(fs.readFileSync(HOME_BANNERS_FILE, 'utf8'));
    return sanitizeHomeBanners(parsed);
  } catch {
    return [];
  }
}

function writeHomeBannersFallbackFile(banners: StoreHomeBanner[]): void {
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    const tmp = `${HOME_BANNERS_FILE}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(banners, null, 2), 'utf8');
    fs.renameSync(tmp, HOME_BANNERS_FILE);
  } catch {
    // ignore read-only fs errors
  }
}

function extractHomeBannersFromSettingsRow(row: Record<string, unknown> | null | undefined): StoreHomeBanner[] {
  const colVal = row && Array.isArray(row.home_banners) ? row.home_banners : null;
  const stateMap =
    row && row.delivery_state_prices && typeof row.delivery_state_prices === 'object'
      ? (row.delivery_state_prices as Record<string, unknown>)
      : {};
  const embeddedVal = Array.isArray(stateMap.__homeBanners) ? stateMap.__homeBanners : null;
  if (colVal && colVal.length > 0) return sanitizeHomeBanners(colVal);
  if (embeddedVal) return sanitizeHomeBanners(embeddedVal);
  if (colVal) return [];
  return readHomeBannersFallbackFile();
}

async function offloadHomeBannersToR2(banners: StoreHomeBanner[]): Promise<StoreHomeBanner[]> {
  if (!isR2Configured() || banners.length === 0) return banners;
  const out: StoreHomeBanner[] = [];
  for (const banner of banners) {
    let imageUrl = banner.imageUrl;
    let mobileImageUrl = banner.mobileImageUrl || '';
    if (imageUrl.startsWith('data:image/')) {
      try {
        imageUrl = await offloadImageDataUriToR2(imageUrl, 'banners', banner.id, false);
      } catch (err) {
        console.warn(`[R2] Banner image offload failed for ${banner.id}:`, err instanceof Error ? err.message : err);
      }
    }
    if (mobileImageUrl.startsWith('data:image/')) {
      try {
        mobileImageUrl = await offloadImageDataUriToR2(mobileImageUrl, 'banners', `${banner.id}-mobile`, false);
      } catch (err) {
        console.warn(`[R2] Mobile banner image offload failed for ${banner.id}:`, err instanceof Error ? err.message : err);
      }
    }
    out.push({
      ...banner,
      imageUrl,
      ...(mobileImageUrl ? { mobileImageUrl } : {}),
    });
  }
  return out;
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
    if (key.startsWith('__')) return;
    const num = Number(val);
    if (Number.isFinite(num) && num >= 0) {
      out[key] = Math.round(num);
    }
  });
  return out;
}

function extractInternalStatePriceMeta(raw: unknown): Record<string, unknown> {
  const meta: Record<string, unknown> = {};
  if (!raw || typeof raw !== 'object') return meta;
  Object.entries(raw as Record<string, unknown>).forEach(([key, val]) => {
    if (key.startsWith('__') && val !== undefined) {
      meta[key] = val;
    }
  });
  return meta;
}

function extractSellerTaxProfileFromSettingsRow(
  row: Record<string, unknown> | null | undefined
): SellerTaxProfile {
  const stateMap =
    row && row.delivery_state_prices && typeof row.delivery_state_prices === 'object'
      ? (row.delivery_state_prices as Record<string, unknown>)
      : {};
  const rawProfile =
    stateMap.__sellerTaxProfile && typeof stateMap.__sellerTaxProfile === 'object'
      ? (stateMap.__sellerTaxProfile as Record<string, unknown>)
      : {};
  const gstinCheck = sanitizeOptionalGstin(rawProfile.gstin);
  const validGstin = gstinCheck.valid ? gstinCheck.gstin : '';
  const state = canonicalizeIndianStateName(rawProfile.state) || SELLER_DEFAULT_STATE;
  const rawPan = String(rawProfile.pan || '').trim().toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 10);
  const derivedPan = rawPan || (validGstin.length >= 12 ? validGstin.slice(2, 12) : '');
  const stateCode =
    String(rawProfile.stateCode || '').trim().replace(/\D/g, '').slice(0, 2) ||
    getIndianStateGstCode(state) ||
    '33';
  return {
    legalName: String(rawProfile.legalName || DEFAULT_SELLER_TAX_PROFILE.legalName).trim().slice(0, 120) || DEFAULT_SELLER_TAX_PROFILE.legalName,
    tradeName: String(rawProfile.tradeName || rawProfile.legalName || DEFAULT_SELLER_TAX_PROFILE.tradeName).trim().slice(0, 120) || DEFAULT_SELLER_TAX_PROFILE.tradeName,
    gstin: validGstin,
    pan: derivedPan,
    phone: String(rawProfile.phone || '').trim().slice(0, 40),
    email: String(rawProfile.email || '').trim().slice(0, 120),
    address: String(rawProfile.address || DEFAULT_SELLER_TAX_PROFILE.address).trim().slice(0, 240) || DEFAULT_SELLER_TAX_PROFILE.address,
    shipFromAddress: String(rawProfile.shipFromAddress || '').trim().slice(0, 240),
    state,
    stateCode,
    bankName: String(rawProfile.bankName || '').trim().slice(0, 100),
    bankAccountNo: String(rawProfile.bankAccountNo || '').trim().slice(0, 50),
    bankIfsc: String(rawProfile.bankIfsc || '').trim().toUpperCase().slice(0, 20),
    bankBranch: String(rawProfile.bankBranch || '').trim().slice(0, 100),
    termsAndConditions:
      String(rawProfile.termsAndConditions ?? DEFAULT_SELLER_TAX_PROFILE.termsAndConditions)
        .trim()
        .slice(0, 1000) || DEFAULT_SELLER_TAX_PROFILE.termsAndConditions,
    signatureImageUrl: sanitizeSignatureImageUrl(rawProfile.signatureImageUrl),
  };
}

function extractShippingGstRuleFromSettingsRow(
  row: Record<string, unknown> | null | undefined
): ShippingGstRule {
  const stateMap =
    row && row.delivery_state_prices && typeof row.delivery_state_prices === 'object'
      ? (row.delivery_state_prices as Record<string, unknown>)
      : {};
  const normalized = normalizeShippingGstRule(stateMap.__shippingGstRule);
  latestKnownShippingGstRule = normalized;
  return normalized;
}

const STAFF_FEATURE_KEYS = [
  'staff_buckets',
  'inventory',
  'offers',
  'analytics',
  'notifications',
  'settings_banners',
  'settings_delivery',
  'ledger_staffs',
] as const;

const ADMIN_EXTRA_FEATURE_KEYS = [
  'order_deletion',
  'staff_permissions',
  'settings_system',
] as const;

const ADMIN_FEATURE_KEYS = [
  ...STAFF_FEATURE_KEYS,
  ...ADMIN_EXTRA_FEATURE_KEYS,
] as const;

type StaffFeatureKey = (typeof STAFF_FEATURE_KEYS)[number];
type ConsoleFeatureKey = (typeof ADMIN_FEATURE_KEYS)[number];

interface StaffFeaturePermission {
  view: boolean;
  write: boolean;
}

type StaffFeaturePermissionMap = Record<StaffFeatureKey, StaffFeaturePermission>;
type ConsoleFeaturePermissionMap = Record<ConsoleFeatureKey, StaffFeaturePermission>;

interface StaffPermissionsConfig {
  defaultPermissions: StaffFeaturePermissionMap;
  staffOverrides: Record<string, StaffFeaturePermissionMap>;
}

interface AdminPermissionsConfig {
  defaultPermissions: ConsoleFeaturePermissionMap;
  adminOverrides: Record<string, ConsoleFeaturePermissionMap>;
}

interface OrderAssignmentRecord {
  assignedStaffId: string;
  assignedStaffUsername: string;
  assignedAt: string | null;
}

const STAFF_PERMISSIONS_FILE = path.resolve(DATA_DIR, 'staff-permissions.json');
const ADMIN_PERMISSIONS_FILE = path.resolve(DATA_DIR, 'admin-permissions.json');
const ORDER_ASSIGNMENTS_FILE = path.resolve(DATA_DIR, 'order-assignments.json');

const DEFAULT_STAFF_FEATURE_PERMISSIONS: StaffFeaturePermissionMap = {
  staff_buckets: { view: true, write: true },
  inventory: { view: true, write: false },
  offers: { view: true, write: false },
  analytics: { view: true, write: false },
  notifications: { view: true, write: false },
  settings_banners: { view: false, write: false },
  settings_delivery: { view: false, write: false },
  ledger_staffs: { view: false, write: false },
};

const DEFAULT_OTHER_ADMIN_FEATURE_PERMISSIONS: ConsoleFeaturePermissionMap = {
  staff_buckets: { view: true, write: true },
  inventory: { view: true, write: true },
  offers: { view: true, write: true },
  analytics: { view: true, write: true },
  notifications: { view: true, write: true },
  settings_banners: { view: true, write: true },
  settings_delivery: { view: true, write: true },
  ledger_staffs: { view: true, write: true },
  order_deletion: { view: false, write: false },
  staff_permissions: { view: false, write: false },
  settings_system: { view: false, write: false },
};

const FULL_ADMIN_FEATURE_PERMISSIONS: ConsoleFeaturePermissionMap = {
  staff_buckets: { view: true, write: true },
  inventory: { view: true, write: true },
  offers: { view: true, write: true },
  analytics: { view: true, write: true },
  notifications: { view: true, write: true },
  settings_banners: { view: true, write: true },
  settings_delivery: { view: true, write: true },
  ledger_staffs: { view: true, write: true },
  order_deletion: { view: true, write: true },
  staff_permissions: { view: true, write: true },
  settings_system: { view: true, write: true },
};

let cachedStaffPermissionsConfig: StaffPermissionsConfig | null = null;
let cachedAdminPermissionsConfig: AdminPermissionsConfig | null = null;
let cachedOrderAssignmentsFallback: Record<string, OrderAssignmentRecord> = {};

function cloneFeaturePermissionMap(
  src?: Partial<Record<StaffFeatureKey, Partial<StaffFeaturePermission>>>
): StaffFeaturePermissionMap {
  const out = {} as StaffFeaturePermissionMap;
  STAFF_FEATURE_KEYS.forEach((key) => {
    const base = DEFAULT_STAFF_FEATURE_PERMISSIONS[key];
    const entry = src && src[key] && typeof src[key] === 'object' ? src[key] : undefined;
    const write = entry && typeof entry.write === 'boolean' ? entry.write : base.write;
    const rawView = entry && typeof entry.view === 'boolean' ? entry.view : base.view;
    out[key] = {
      view: write ? true : rawView,
      write: rawView === false && entry?.write !== true ? false : write,
    };
  });
  return out;
}

function toFullStaffConsolePermissions(staffMap: StaffFeaturePermissionMap): ConsoleFeaturePermissionMap {
  return {
    ...staffMap,
    order_deletion: { view: false, write: false },
    staff_permissions: { view: false, write: false },
    settings_system: { view: false, write: false },
  };
}

function cloneAdminFeaturePermissionMap(
  src?: Partial<Record<ConsoleFeatureKey, Partial<StaffFeaturePermission>>>
): ConsoleFeaturePermissionMap {
  const out = {} as ConsoleFeaturePermissionMap;
  ADMIN_FEATURE_KEYS.forEach((key) => {
    const base = DEFAULT_OTHER_ADMIN_FEATURE_PERMISSIONS[key];
    const entry = src && src[key] && typeof src[key] === 'object' ? src[key] : undefined;
    const write = entry && typeof entry.write === 'boolean' ? entry.write : base.write;
    const rawView = entry && typeof entry.view === 'boolean' ? entry.view : base.view;
    out[key] = {
      view: write ? true : rawView,
      write: rawView === false && entry?.write !== true ? false : write,
    };
  });
  return out;
}

function sanitizeAdminPermissionsConfig(raw: unknown): AdminPermissionsConfig {
  const rec = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {};
  const defaultPermissions = cloneAdminFeaturePermissionMap(
    rec.defaultPermissions && typeof rec.defaultPermissions === 'object'
      ? (rec.defaultPermissions as Partial<Record<ConsoleFeatureKey, Partial<StaffFeaturePermission>>>)
      : undefined
  );
  const adminOverrides: Record<string, ConsoleFeaturePermissionMap> = {};
  if (rec.adminOverrides && typeof rec.adminOverrides === 'object') {
    Object.entries(rec.adminOverrides as Record<string, unknown>).forEach(([adminId, val]) => {
      const cleanId = String(adminId || '').trim();
      if (!cleanId || !val || typeof val !== 'object') return;
      adminOverrides[cleanId] = cloneAdminFeaturePermissionMap(
        val as Partial<Record<ConsoleFeatureKey, Partial<StaffFeaturePermission>>>
      );
    });
  }
  return { defaultPermissions, adminOverrides };
}

function sanitizeStaffPermissionsConfig(raw: unknown): StaffPermissionsConfig {
  const rec = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {};
  const defaultPermissions = cloneFeaturePermissionMap(
    rec.defaultPermissions && typeof rec.defaultPermissions === 'object'
      ? (rec.defaultPermissions as Partial<Record<StaffFeatureKey, Partial<StaffFeaturePermission>>>)
      : undefined
  );
  const staffOverrides: Record<string, StaffFeaturePermissionMap> = {};
  if (rec.staffOverrides && typeof rec.staffOverrides === 'object') {
    Object.entries(rec.staffOverrides as Record<string, unknown>).forEach(([staffId, val]) => {
      const cleanId = String(staffId || '').trim();
      if (!cleanId || !val || typeof val !== 'object') return;
      staffOverrides[cleanId] = cloneFeaturePermissionMap(
        val as Partial<Record<StaffFeatureKey, Partial<StaffFeaturePermission>>>
      );
    });
  }
  return { defaultPermissions, staffOverrides };
}

function readStaffPermissionsFallbackFile(): StaffPermissionsConfig {
  try {
    if (!fs.existsSync(STAFF_PERMISSIONS_FILE)) {
      return cachedStaffPermissionsConfig || sanitizeStaffPermissionsConfig(null);
    }
    const parsed = JSON.parse(fs.readFileSync(STAFF_PERMISSIONS_FILE, 'utf8'));
    const clean = sanitizeStaffPermissionsConfig(parsed);
    cachedStaffPermissionsConfig = clean;
    return clean;
  } catch {
    return cachedStaffPermissionsConfig || sanitizeStaffPermissionsConfig(null);
  }
}

function writeStaffPermissionsFallbackFile(config: StaffPermissionsConfig): void {
  const clean = sanitizeStaffPermissionsConfig(config);
  cachedStaffPermissionsConfig = clean;
  try {
    ensureDataDir();
    const tmp = `${STAFF_PERMISSIONS_FILE}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(clean, null, 2), 'utf8');
    fs.renameSync(tmp, STAFF_PERMISSIONS_FILE);
  } catch {
    // ignore read-only fs errors
  }
}

function extractStaffPermissionsFromSettingsRow(
  row: Record<string, unknown> | null | undefined
): StaffPermissionsConfig {
  const colVal =
    row && row.staff_permissions && typeof row.staff_permissions === 'object'
      ? (row.staff_permissions as Record<string, unknown>)
      : null;
  if (colVal && Object.keys(colVal).length > 0) {
    const clean = sanitizeStaffPermissionsConfig(colVal);
    cachedStaffPermissionsConfig = clean;
    return clean;
  }
  const stateMap =
    row && row.delivery_state_prices && typeof row.delivery_state_prices === 'object'
      ? (row.delivery_state_prices as Record<string, unknown>)
      : {};
  const embedded =
    stateMap.__staffPermissions && typeof stateMap.__staffPermissions === 'object'
      ? (stateMap.__staffPermissions as Record<string, unknown>)
      : null;
  if (embedded && Object.keys(embedded).length > 0) {
    const clean = sanitizeStaffPermissionsConfig(embedded);
    cachedStaffPermissionsConfig = clean;
    return clean;
  }
  return readStaffPermissionsFallbackFile();
}

function readAdminPermissionsFallbackFile(): AdminPermissionsConfig {
  try {
    if (!fs.existsSync(ADMIN_PERMISSIONS_FILE)) {
      return cachedAdminPermissionsConfig || sanitizeAdminPermissionsConfig(null);
    }
    const parsed = JSON.parse(fs.readFileSync(ADMIN_PERMISSIONS_FILE, 'utf8'));
    const clean = sanitizeAdminPermissionsConfig(parsed);
    cachedAdminPermissionsConfig = clean;
    return clean;
  } catch {
    return cachedAdminPermissionsConfig || sanitizeAdminPermissionsConfig(null);
  }
}

function writeAdminPermissionsFallbackFile(config: AdminPermissionsConfig): void {
  const clean = sanitizeAdminPermissionsConfig(config);
  cachedAdminPermissionsConfig = clean;
  try {
    ensureDataDir();
    const tmp = `${ADMIN_PERMISSIONS_FILE}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(clean, null, 2), 'utf8');
    fs.renameSync(tmp, ADMIN_PERMISSIONS_FILE);
  } catch {
    // ignore read-only fs errors
  }
}

function extractAdminPermissionsFromSettingsRow(
  row: Record<string, unknown> | null | undefined
): AdminPermissionsConfig {
  const stateMap =
    row && row.delivery_state_prices && typeof row.delivery_state_prices === 'object'
      ? (row.delivery_state_prices as Record<string, unknown>)
      : {};
  const embedded =
    stateMap.__adminPermissions && typeof stateMap.__adminPermissions === 'object'
      ? (stateMap.__adminPermissions as Record<string, unknown>)
      : null;
  if (embedded && Object.keys(embedded).length > 0) {
    const clean = sanitizeAdminPermissionsConfig(embedded);
    cachedAdminPermissionsConfig = clean;
    return clean;
  }
  return readAdminPermissionsFallbackFile();
}

function sanitizeOrderAssignmentsMap(raw: unknown): Record<string, OrderAssignmentRecord> {
  const out: Record<string, OrderAssignmentRecord> = {};
  if (!raw || typeof raw !== 'object') return out;
  Object.entries(raw as Record<string, unknown>).forEach(([orderId, val]) => {
    const cleanOrderId = String(orderId || '').trim();
    if (!cleanOrderId || !val || typeof val !== 'object') return;
    const rec = val as Record<string, unknown>;
    const assignedStaffId = String(rec.assignedStaffId || '').trim();
    const assignedStaffUsername = String(rec.assignedStaffUsername || '').trim();
    const assignedAt = rec.assignedAt ? String(rec.assignedAt) : null;
    if (assignedStaffId) {
      out[cleanOrderId] = { assignedStaffId, assignedStaffUsername, assignedAt };
    }
  });
  return out;
}

function readOrderAssignmentsFallbackFile(): Record<string, OrderAssignmentRecord> {
  try {
    if (!fs.existsSync(ORDER_ASSIGNMENTS_FILE)) {
      return cachedOrderAssignmentsFallback;
    }
    const parsed = JSON.parse(fs.readFileSync(ORDER_ASSIGNMENTS_FILE, 'utf8'));
    const clean = sanitizeOrderAssignmentsMap(parsed);
    cachedOrderAssignmentsFallback = clean;
    return clean;
  } catch {
    return cachedOrderAssignmentsFallback;
  }
}

function writeOrderAssignmentsFallbackFile(map: Record<string, OrderAssignmentRecord>): void {
  const clean = sanitizeOrderAssignmentsMap(map);
  cachedOrderAssignmentsFallback = clean;
  try {
    ensureDataDir();
    const tmp = `${ORDER_ASSIGNMENTS_FILE}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(clean, null, 2), 'utf8');
    fs.renameSync(tmp, ORDER_ASSIGNMENTS_FILE);
  } catch {
    // ignore read-only fs errors
  }
}

function syncOrderAssignmentsCacheFromSettingsRow(
  row: Record<string, unknown> | null | undefined
): Record<string, OrderAssignmentRecord> {
  const stateMap =
    row && row.delivery_state_prices && typeof row.delivery_state_prices === 'object'
      ? (row.delivery_state_prices as Record<string, unknown>)
      : {};
  const embedded =
    stateMap.__orderAssignments && typeof stateMap.__orderAssignments === 'object'
      ? sanitizeOrderAssignmentsMap(stateMap.__orderAssignments)
      : {};
  const fileMap = readOrderAssignmentsFallbackFile();
  const merged = { ...fileMap, ...embedded };
  cachedOrderAssignmentsFallback = merged;
  return merged;
}

readOrderAssignmentsFallbackFile();

function resolveEffectiveStaffPermissions(
  staffId: string,
  config: StaffPermissionsConfig
): ConsoleFeaturePermissionMap {
  if (staffId && config.staffOverrides && config.staffOverrides[staffId]) {
    return toFullStaffConsolePermissions(cloneFeaturePermissionMap(config.staffOverrides[staffId]));
  }
  return toFullStaffConsolePermissions(cloneFeaturePermissionMap(config.defaultPermissions));
}

function resolveEffectiveAdminPermissions(
  adminId: string,
  isPermanent: boolean,
  config: AdminPermissionsConfig
): ConsoleFeaturePermissionMap {
  if (isPermanent) {
    return FULL_ADMIN_FEATURE_PERMISSIONS;
  }
  if (adminId && config.adminOverrides && config.adminOverrides[adminId]) {
    return cloneAdminFeaturePermissionMap(config.adminOverrides[adminId]);
  }
  return cloneAdminFeaturePermissionMap(config.defaultPermissions);
}

function hasFeatureAccess(
  perms: ConsoleFeaturePermissionMap,
  features: ConsoleFeatureKey | ConsoleFeatureKey[],
  mode: 'view' | 'write'
): boolean {
  const list = Array.isArray(features) ? features : [features];
  return list.some((key) => {
    const p = perms[key];
    if (!p) return false;
    return mode === 'write' ? Boolean(p.write) : Boolean(p.view || p.write);
  });
}

interface WebPushVapidConfig {
  publicKey: string;
  privateKey: string;
  subject: string;
  source: 'env' | 'supabase' | 'local';
}

interface StoredPushSubscription {
  id: string;
  endpoint: string;
  keys: {
    p256dh: string;
    auth: string;
  };
  adminUsername: string;
  userAgent: string;
  updatedAt: string;
}

const WEB_PUSH_FILE = path.resolve(DATA_DIR, 'web-push.json');
let cachedVapidConfig: WebPushVapidConfig | null = null;
let cachedPushSubsFallback: StoredPushSubscription[] = [];

function normalizeVapidSubject(raw: string): string {
  const cleaned = stripWrappingQuotes(raw || '');
  if (!cleaned) return 'mailto:admin@neydhalclothing.com';
  if (cleaned.startsWith('mailto:') || cleaned.startsWith('https://')) return cleaned;
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleaned)) return `mailto:${cleaned}`;
  return 'mailto:admin@neydhalclothing.com';
}

function makePushSubscriptionId(endpoint: string): string {
  return `push-${crypto.createHash('sha256').update(endpoint).digest('hex').slice(0, 24)}`;
}

function sanitizeStoredPushSubscriptions(raw: unknown): StoredPushSubscription[] {
  if (!Array.isArray(raw)) return [];
  const dedup = new Map<string, StoredPushSubscription>();
  raw.forEach((item) => {
    if (!item || typeof item !== 'object') return;
    const rec = item as Record<string, unknown>;
    const endpoint = String(rec.endpoint || '').trim();
    const keysObj =
      rec.keys && typeof rec.keys === 'object' ? (rec.keys as Record<string, unknown>) : {};
    const p256dh = String(keysObj.p256dh || rec.p256dh || '').trim();
    const auth = String(keysObj.auth || rec.auth || '').trim();
    if (!endpoint || !p256dh || !auth) return;
    dedup.set(endpoint, {
      id: String(rec.id || makePushSubscriptionId(endpoint)),
      endpoint,
      keys: { p256dh, auth },
      adminUsername: String(rec.adminUsername || rec.admin_username || ''),
      userAgent: String(rec.userAgent || rec.user_agent || ''),
      updatedAt: String(rec.updatedAt || rec.updated_at || new Date().toISOString()),
    });
  });
  return Array.from(dedup.values()).slice(0, 50);
}

function readLocalWebPushFile(): {
  vapid: { publicKey: string; privateKey: string; subject?: string } | null;
  subscriptions: StoredPushSubscription[];
} {
  try {
    if (!fs.existsSync(WEB_PUSH_FILE)) {
      return { vapid: null, subscriptions: cachedPushSubsFallback };
    }
    const parsed = JSON.parse(fs.readFileSync(WEB_PUSH_FILE, 'utf8')) as Record<string, unknown>;
    const vapidRaw =
      parsed.vapid && typeof parsed.vapid === 'object'
        ? (parsed.vapid as Record<string, unknown>)
        : null;
    const vapid =
      vapidRaw &&
      typeof vapidRaw.publicKey === 'string' &&
      typeof vapidRaw.privateKey === 'string' &&
      vapidRaw.publicKey.trim() &&
      vapidRaw.privateKey.trim()
        ? {
            publicKey: vapidRaw.publicKey.trim(),
            privateKey: vapidRaw.privateKey.trim(),
            subject: typeof vapidRaw.subject === 'string' ? vapidRaw.subject.trim() : undefined,
          }
        : null;
    const subscriptions = sanitizeStoredPushSubscriptions(parsed.subscriptions);
    cachedPushSubsFallback = subscriptions;
    return { vapid, subscriptions };
  } catch {
    return { vapid: null, subscriptions: cachedPushSubsFallback };
  }
}

function writeLocalWebPushFile(data: {
  vapid?: { publicKey: string; privateKey: string; subject?: string } | null;
  subscriptions?: StoredPushSubscription[];
}): void {
  try {
    const prev = readLocalWebPushFile();
    const next = {
      vapid: data.vapid !== undefined ? data.vapid : prev.vapid,
      subscriptions: data.subscriptions !== undefined ? data.subscriptions : prev.subscriptions,
    };
    if (next.subscriptions) cachedPushSubsFallback = next.subscriptions;
    ensureDataDir();
    const tmp = `${WEB_PUSH_FILE}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(next, null, 2), { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmp, WEB_PUSH_FILE);
  } catch {
    if (data.subscriptions) cachedPushSubsFallback = data.subscriptions;
  }
}

function validateIncomingPushSubscription(
  raw: unknown
): { endpoint: string; keys: { p256dh: string; auth: string } } | null {
  if (!raw || typeof raw !== 'object') return null;
  const obj = raw as Record<string, unknown>;
  const endpoint = typeof obj.endpoint === 'string' ? obj.endpoint.trim() : '';
  if (!endpoint || endpoint.length > 2048) return null;
  try {
    const parsed = new URL(endpoint);
    if (parsed.protocol !== 'https:') return null;
  } catch {
    return null;
  }
  const keys = obj.keys && typeof obj.keys === 'object' ? (obj.keys as Record<string, unknown>) : null;
  if (!keys) return null;
  const p256dh = typeof keys.p256dh === 'string' ? keys.p256dh.trim() : '';
  const auth = typeof keys.auth === 'string' ? keys.auth.trim() : '';
  if (p256dh.length < 16 || p256dh.length > 512) return null;
  if (auth.length < 8 || auth.length > 256) return null;
  if (!/^[A-Za-z0-9\-_=+/]+$/.test(p256dh) || !/^[A-Za-z0-9\-_=+/]+$/.test(auth)) return null;
  return { endpoint, keys: { p256dh, auth } };
}

let vapidInitInFlight: Promise<WebPushVapidConfig> | null = null;

async function getOrInitVapidConfig(): Promise<WebPushVapidConfig> {
  const envPublic = stripWrappingQuotes(process.env.VAPID_PUBLIC_KEY || '');
  const envPrivate = stripWrappingQuotes(process.env.VAPID_PRIVATE_KEY || '');
  const subject = normalizeVapidSubject(process.env.VAPID_SUBJECT || '');

  if (envPublic && envPrivate) {
    const cfg: WebPushVapidConfig = {
      publicKey: envPublic,
      privateKey: envPrivate,
      subject,
      source: 'env',
    };
    cachedVapidConfig = cfg;
    return cfg;
  }

  if (cachedVapidConfig) {
    return cachedVapidConfig;
  }

  if (vapidInitInFlight) {
    return vapidInitInFlight;
  }

  const run = (async (): Promise<WebPushVapidConfig> => {
    if (supabaseAdmin) {
      try {
        const settingsRow = (await fetchStoreSettingsRow(supabaseAdmin)) as Record<string, unknown>;
        const existingMap =
          settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
            ? (settingsRow.delivery_state_prices as Record<string, unknown>)
            : {};
        const embedded =
          existingMap.__webPushVapid && typeof existingMap.__webPushVapid === 'object'
            ? (existingMap.__webPushVapid as Record<string, unknown>)
            : null;
        const pub = embedded && typeof embedded.publicKey === 'string' ? embedded.publicKey.trim() : '';
        const priv = embedded && typeof embedded.privateKey === 'string' ? embedded.privateKey.trim() : '';
        if (pub && priv) {
          const cfg: WebPushVapidConfig = {
            publicKey: pub,
            privateKey: priv,
            subject: normalizeVapidSubject(String(embedded?.subject || subject)),
            source: 'supabase',
          };
          cachedVapidConfig = cfg;
          writeLocalWebPushFile({ vapid: { publicKey: cfg.publicKey, privateKey: cfg.privateKey, subject: cfg.subject } });
          return cfg;
        }

        const localExisting = readLocalWebPushFile().vapid;
        const generated = localExisting || webpush.generateVAPIDKeys();
        const cfg: WebPushVapidConfig = {
          publicKey: generated.publicKey,
          privateKey: generated.privateKey,
          subject,
          source: 'supabase',
        };
        const nextMap = {
          ...existingMap,
          __webPushVapid: {
            publicKey: cfg.publicKey,
            privateKey: cfg.privateKey,
            subject: cfg.subject,
          },
        };
        const { error: updateErr } = await supabaseAdmin
          .from('store_settings')
          .update({ delivery_state_prices: nextMap })
          .eq('id', 'default');
        if (updateErr) {
          console.warn('[WebPush] Could not persist VAPID keys to store_settings:', updateErr.message || updateErr);
        }
        cachedVapidConfig = cfg;
        writeLocalWebPushFile({ vapid: { publicKey: cfg.publicKey, privateKey: cfg.privateKey, subject: cfg.subject } });
        return cfg;
      } catch (err) {
        console.warn('[WebPush] Supabase VAPID lookup fallback:', err);
      }
    }

    const localData = readLocalWebPushFile();
    if (localData.vapid) {
      const cfg: WebPushVapidConfig = {
        publicKey: localData.vapid.publicKey,
        privateKey: localData.vapid.privateKey,
        subject: normalizeVapidSubject(localData.vapid.subject || subject),
        source: 'local',
      };
      cachedVapidConfig = cfg;
      return cfg;
    }

    const generated = webpush.generateVAPIDKeys();
    const cfg: WebPushVapidConfig = {
      publicKey: generated.publicKey,
      privateKey: generated.privateKey,
      subject,
      source: 'local',
    };
    cachedVapidConfig = cfg;
    writeLocalWebPushFile({ vapid: { publicKey: cfg.publicKey, privateKey: cfg.privateKey, subject: cfg.subject } });
    return cfg;
  })().finally(() => {
    vapidInitInFlight = null;
  });

  vapidInitInFlight = run;
  return run;
}

async function readAllPushSubscriptions(): Promise<StoredPushSubscription[]> {
  if (!supabaseAdmin) {
    return readLocalWebPushFile().subscriptions;
  }
  try {
    const { data, error } = await supabaseAdmin
      .from('admin_push_subscriptions')
      .select('id, endpoint, p256dh, auth, admin_username, user_agent, updated_at')
      .order('updated_at', { ascending: false })
      .limit(50);
    if (!error) {
      return sanitizeStoredPushSubscriptions(data || []);
    }
    const diag = getSupabaseDiagnostic(error);
    if (!diag.schemaMissing) {
      console.warn('[WebPush] Could not read admin_push_subscriptions:', diag.friendlyMessage);
    }
  } catch {
    // Fallback to store_settings metadata below
  }

  try {
    const settingsRow = (await fetchStoreSettingsRow(supabaseAdmin)) as Record<string, unknown>;
    const existingMap =
      settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
        ? (settingsRow.delivery_state_prices as Record<string, unknown>)
        : {};
    return sanitizeStoredPushSubscriptions(existingMap.__pushSubscriptions);
  } catch {
    return readLocalWebPushFile().subscriptions;
  }
}

async function upsertPushSubscription(
  sub: { endpoint: string; keys: { p256dh: string; auth: string } },
  adminUsername: string,
  userAgent: string
): Promise<number> {
  const id = makePushSubscriptionId(sub.endpoint);
  const nowIso = new Date().toISOString();
  const cleanUa = String(userAgent || '').slice(0, 240);
  const cleanUser = String(adminUsername || '').slice(0, 80);

  if (supabaseAdmin) {
    try {
      const { error } = await supabaseAdmin.from('admin_push_subscriptions').upsert(
        {
          id,
          endpoint: sub.endpoint,
          p256dh: sub.keys.p256dh,
          auth: sub.keys.auth,
          admin_username: cleanUser,
          user_agent: cleanUa,
          updated_at: nowIso,
        },
        { onConflict: 'endpoint' }
      );
      if (!error) {
        const all = await readAllPushSubscriptions();
        return all.length;
      }
      const diag = getSupabaseDiagnostic(error);
      if (!diag.schemaMissing) throw error;
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      if (!diag.schemaMissing) {
        console.warn('[WebPush] Table upsert fallback to store_settings:', diag.friendlyMessage);
      }
    }

    try {
      const settingsRow = (await fetchStoreSettingsRow(supabaseAdmin)) as Record<string, unknown>;
      const existingMap =
        settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
          ? (settingsRow.delivery_state_prices as Record<string, unknown>)
          : {};
      const prevList = sanitizeStoredPushSubscriptions(existingMap.__pushSubscriptions);
      const nextEntry: StoredPushSubscription = {
        id,
        endpoint: sub.endpoint,
        keys: sub.keys,
        adminUsername: cleanUser,
        userAgent: cleanUa,
        updatedAt: nowIso,
      };
      const nextList = [nextEntry, ...prevList.filter((item) => item.endpoint !== sub.endpoint)].slice(0, 50);
      await supabaseAdmin
        .from('store_settings')
        .update({
          delivery_state_prices: {
            ...existingMap,
            __pushSubscriptions: nextList,
          },
        })
        .eq('id', 'default');
      return nextList.length;
    } catch {
      // Fall through to local file
    }
  }

  const local = readLocalWebPushFile();
  const nextEntry: StoredPushSubscription = {
    id,
    endpoint: sub.endpoint,
    keys: sub.keys,
    adminUsername: cleanUser,
    userAgent: cleanUa,
    updatedAt: nowIso,
  };
  const nextList = [nextEntry, ...local.subscriptions.filter((item) => item.endpoint !== sub.endpoint)].slice(0, 50);
  writeLocalWebPushFile({ subscriptions: nextList });
  return nextList.length;
}

async function deletePushSubscriptionsByEndpoints(endpoints: string[]): Promise<number> {
  const cleanSet = new Set(endpoints.map((e) => String(e || '').trim()).filter(Boolean));
  if (cleanSet.size === 0) {
    return (await readAllPushSubscriptions()).length;
  }

  if (supabaseAdmin) {
    try {
      const { error } = await supabaseAdmin
        .from('admin_push_subscriptions')
        .delete()
        .in('endpoint', Array.from(cleanSet));
      if (!error) {
        const all = await readAllPushSubscriptions();
        return all.length;
      }
      const diag = getSupabaseDiagnostic(error);
      if (!diag.schemaMissing) throw error;
    } catch {
      // Fallback to store_settings metadata below
    }

    try {
      const settingsRow = (await fetchStoreSettingsRow(supabaseAdmin)) as Record<string, unknown>;
      const existingMap =
        settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
          ? (settingsRow.delivery_state_prices as Record<string, unknown>)
          : {};
      const prevList = sanitizeStoredPushSubscriptions(existingMap.__pushSubscriptions);
      const nextList = prevList.filter((item) => !cleanSet.has(item.endpoint));
      await supabaseAdmin
        .from('store_settings')
        .update({
          delivery_state_prices: {
            ...existingMap,
            __pushSubscriptions: nextList,
          },
        })
        .eq('id', 'default');
      return nextList.length;
    } catch {
      // Fall through to local file
    }
  }

  const local = readLocalWebPushFile();
  const nextList = local.subscriptions.filter((item) => !cleanSet.has(item.endpoint));
  writeLocalWebPushFile({ subscriptions: nextList });
  return nextList.length;
}

async function sendAdminWebPush(
  payload: Record<string, unknown>,
  targetEndpoints?: string[]
): Promise<{ attempted: number; sent: number; failed: number; pruned: number }> {
  const [subs, vapid] = await Promise.all([
    readAllPushSubscriptions(),
    getOrInitVapidConfig(),
  ]);
  const filtered =
    Array.isArray(targetEndpoints) && targetEndpoints.length > 0
      ? subs.filter((s) => targetEndpoints.includes(s.endpoint))
      : subs;
  if (filtered.length === 0) {
    return { attempted: 0, sent: 0, failed: 0, pruned: 0 };
  }

  const bodyStr = JSON.stringify(payload);
  const expiredEndpoints: string[] = [];
  let sent = 0;
  let failed = 0;

  await Promise.allSettled(
    filtered.map(async (sub) => {
      try {
        await webpush.sendNotification(
          {
            endpoint: sub.endpoint,
            keys: sub.keys,
          },
          bodyStr,
          {
            TTL: 60 * 60 * 12,
            urgency: 'high',
            vapidDetails: {
              subject: vapid.subject,
              publicKey: vapid.publicKey,
              privateKey: vapid.privateKey,
            },
          }
        );
        sent += 1;
      } catch (err) {
        failed += 1;
        const statusCode =
          err && typeof err === 'object' && 'statusCode' in err
            ? Number((err as { statusCode?: unknown }).statusCode)
            : 0;
        const errBody =
          err && typeof err === 'object' && 'body' in err
            ? String((err as { body?: unknown }).body || '')
            : '';
        console.warn(
          `[WebPush] Delivery failed (status=${statusCode || 'unknown'}): ${errBody || (err instanceof Error ? err.message : String(err))}`
        );
        if (statusCode === 404 || statusCode === 410 || statusCode === 403) {
          expiredEndpoints.push(sub.endpoint);
        }
      }
    })
  );

  if (expiredEndpoints.length > 0) {
    await deletePushSubscriptionsByEndpoints(expiredEndpoints).catch(() => {});
  }

  return {
    attempted: filtered.length,
    sent,
    failed,
    pruned: expiredEndpoints.length,
  };
}

type CustomerNotificationCategory = 'new_stock' | 'restock' | 'out_of_stock' | 'notice';

interface CustomerNotificationItem {
  id: string;
  category: CustomerNotificationCategory;
  title: string;
  message: string;
  productId: string | null;
  productSku: string | null;
  productImage: string | null;
  targetUrl: string;
  createdAt: string;
}

interface StoredCustomerPushSubscription {
  id: string;
  endpoint: string;
  keys: {
    p256dh: string;
    auth: string;
  };
  userAgent: string;
  updatedAt: string;
}

const CUSTOMER_FALLBACK_DIR = isVercel ? path.resolve('/tmp', 'neydhal-data') : DATA_DIR;
const CUSTOMER_NOTIFICATIONS_FILE = path.resolve(CUSTOMER_FALLBACK_DIR, 'customer-notifications.json');
const CUSTOMER_WEB_PUSH_FILE = path.resolve(CUSTOMER_FALLBACK_DIR, 'customer-web-push.json');
let cachedCustomerNotificationsFallback: CustomerNotificationItem[] = [];
let cachedCustomerPushSubsFallback: StoredCustomerPushSubscription[] = [];

function sanitizeCustomerTargetUrl(raw: unknown): string {
  const s = String(raw || '').trim();
  if (!s) return '/index.html';
  if (s.startsWith('/') && !s.startsWith('//') && !s.startsWith('/admin')) {
    return s.slice(0, 300);
  }
  return '/index.html';
}

function sanitizeCustomerNotificationImage(raw: unknown): string | null {
  const s = String(raw || '').trim();
  if (!s || s.startsWith('data:image/')) return null;
  if (s.startsWith('/') && !s.startsWith('//')) return s.slice(0, 400);
  try {
    const parsed = new URL(s);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return s.slice(0, 500);
    }
  } catch {
    return null;
  }
  return null;
}

function stripPieceCountFromNotificationMessage(message: string, title: string): string {
  const trimmed = String(message || '').trim();
  if (!trimmed) return '';
  if (/\s*[—–-]\s*\d+\s+pieces?\s+available\s+now\.?$/i.test(trimmed)) {
    const replacement = title.toLowerCase().startsWith('back in stock')
      ? ' is back in stock now.'
      : ' has been restocked and is available now.';
    return trimmed.replace(/\s*[—–-]\s*\d+\s+pieces?\s+available\s+now\.?$/i, replacement).slice(0, 360);
  }
  return trimmed.slice(0, 360);
}

interface NotificationProductStockSnapshot {
  id: string;
  sku?: string;
  hidden?: boolean;
  out_of_stock?: boolean;
  stock_quantity?: number;
  size_stock?: Record<string, number>;
}

function getNotificationProductKey(item: Pick<CustomerNotificationItem, 'productId' | 'productSku'>): string | null {
  const pid = String(item.productId || '').trim();
  if (pid) return `id:${pid}`;
  const sku = String(item.productSku || '').trim().toUpperCase();
  if (sku) return `sku:${sku}`;
  return null;
}

const RESTOCK_TAG_DURATION_MS = 2 * 24 * 60 * 60 * 1000; // 2 days

function isWithinRestockWindow(createdAtRaw: unknown, nowMs = Date.now()): boolean {
  const ts = Date.parse(String(createdAtRaw || ''));
  if (!Number.isFinite(ts) || ts <= 0) return false;
  const age = nowMs - ts;
  return age >= -60_000 && age <= RESTOCK_TAG_DURATION_MS;
}

function buildActiveRestockLookup(
  notifications: CustomerNotificationItem[] | null | undefined,
  nowMs = Date.now()
): { byId: Map<string, string>; bySku: Map<string, string> } {
  const byId = new Map<string, string>();
  const bySku = new Map<string, string>();
  if (!Array.isArray(notifications)) return { byId, bySku };
  const sorted = notifications
    .slice()
    .sort((a, b) => Date.parse(b.createdAt || '') - Date.parse(a.createdAt || ''));
  const seenKeys = new Set<string>();
  for (const n of sorted) {
    if (!n || n.category === 'notice') continue;
    const pid = n.productId ? String(n.productId).trim() : '';
    const psku = n.productSku ? String(n.productSku).trim().toUpperCase() : '';
    const key = pid ? `id:${pid}` : psku ? `sku:${psku}` : '';
    if (key) {
      if (seenKeys.has(key)) continue;
      seenKeys.add(key);
    }
    if (n.category === 'restock' && isWithinRestockWindow(n.createdAt, nowMs)) {
      if (pid) byId.set(pid, n.createdAt);
      if (psku) bySku.set(psku, n.createdAt);
    }
  }
  return { byId, bySku };
}

function attachRestockedAtToProduct<
  T extends { id?: string; sku?: string; out_of_stock?: boolean; stock_quantity?: number; restocked_at?: string | null }
>(
  product: T,
  lookup: { byId: Map<string, string>; bySku: Map<string, string> }
): T & { restocked_at: string | null } {
  const isOut = Boolean(product.out_of_stock) || Number(product.stock_quantity || 0) <= 0;
  if (isOut) {
    return { ...product, restocked_at: null };
  }
  const pid = product.id ? String(product.id).trim() : '';
  const psku = product.sku ? String(product.sku).trim().toUpperCase() : '';
  const ts = (pid ? lookup.byId.get(pid) : undefined) || (psku ? lookup.bySku.get(psku) : undefined) || null;
  return { ...product, restocked_at: ts };
}

function reconcileCustomerStockNotifications(
  items: CustomerNotificationItem[],
  productsList?: NotificationProductStockSnapshot[] | null
): CustomerNotificationItem[] {
  const byId = new Map<string, NotificationProductStockSnapshot>();
  const bySku = new Map<string, NotificationProductStockSnapshot>();
  if (Array.isArray(productsList)) {
    for (const p of productsList) {
      if (!p || !p.id) continue;
      byId.set(String(p.id), p);
      if (p.sku) {
        bySku.set(String(p.sku).trim().toUpperCase(), p);
      }
    }
  }
  const hasCatalog = byId.size > 0 || bySku.size > 0;
  const seenStockProductKeys = new Set<string>();
  const out: CustomerNotificationItem[] = [];

  for (const item of items) {
    if (item.category === 'notice') {
      out.push(item);
      continue;
    }

    const prodKey = getNotificationProductKey(item);
    if (prodKey) {
      if (seenStockProductKeys.has(prodKey)) {
        continue;
      }
      seenStockProductKeys.add(prodKey);
    }

    if (hasCatalog) {
      const prod =
        (item.productId ? byId.get(String(item.productId)) : undefined) ||
        (item.productSku ? bySku.get(String(item.productSku).trim().toUpperCase()) : undefined);
      if (prod) {
        if (prod.hidden) continue;
        const isOut = Boolean(prod.out_of_stock) || Number(prod.stock_quantity || 0) <= 0;
        if (isOut && (item.category === 'new_stock' || item.category === 'restock')) {
          continue;
        }
        if (!isOut && item.category === 'out_of_stock') {
          const isSizeOos = item.title.toLowerCase().startsWith('size out of stock');
          if (!isSizeOos) {
            continue;
          }
          const sizeEntries =
            prod.size_stock && typeof prod.size_stock === 'object'
              ? Object.values(prod.size_stock)
              : [];
          if (sizeEntries.length > 0 && sizeEntries.every((qty) => Number(qty || 0) > 0)) {
            continue;
          }
        }
      }
    }

    out.push(item);
  }

  return out;
}

function sanitizeCustomerNotifications(raw: unknown): CustomerNotificationItem[] {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<string>();
  const list: CustomerNotificationItem[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue;
    const rec = item as Record<string, unknown>;
    const title = String(rec.title || '').trim().slice(0, 140);
    const titleLower = title.toLowerCase();
    const rawCat = String(rec.category || '').trim().toLowerCase();
    let category: CustomerNotificationCategory =
      rawCat === 'new_stock' || rawCat === 'restock' || rawCat === 'out_of_stock' || rawCat === 'notice'
        ? rawCat
        : 'notice';
    if (
      category === 'restock' &&
      (titleLower.startsWith('out of stock') || titleLower.startsWith('size out of stock'))
    ) {
      category = 'out_of_stock';
    }
    const message = stripPieceCountFromNotificationMessage(String(rec.message || ''), title);
    if (!title || !message) continue;
    const id = String(rec.id || '').trim() || `cnotif-${crypto.randomBytes(6).toString('hex')}`;
    if (seen.has(id)) continue;
    seen.add(id);
    const createdAtRaw = String(rec.createdAt || rec.created_at || new Date().toISOString());
    const createdAtMs = new Date(createdAtRaw).getTime();
    list.push({
      id,
      category,
      title,
      message,
      productId: rec.productId ? String(rec.productId).slice(0, 120) : rec.product_id ? String(rec.product_id).slice(0, 120) : null,
      productSku: rec.productSku ? String(rec.productSku).slice(0, 80) : rec.product_sku ? String(rec.product_sku).slice(0, 80) : null,
      productImage: sanitizeCustomerNotificationImage(rec.productImage ?? rec.product_image),
      targetUrl: sanitizeCustomerTargetUrl(rec.targetUrl ?? rec.target_url),
      createdAt: Number.isFinite(createdAtMs) ? new Date(createdAtMs).toISOString() : new Date().toISOString(),
    });
  }
  list.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
  return reconcileCustomerStockNotifications(list).slice(0, 50);
}

function buildSyncedNoticeId(message: string): string {
  return `notice-sync-${sha256Hex(message.trim().toLowerCase()).slice(0, 10)}`;
}

const DEFAULT_SYNCED_NOTICE_FALLBACK_MS = Date.UTC(2026, 11, 1, 0, 0, 0);

function syncNoticeBoardCustomerNotifications(
  notices: string[],
  existingNotifs: CustomerNotificationItem[],
  fallbackMs = DEFAULT_SYNCED_NOTICE_FALLBACK_MS
): CustomerNotificationItem[] {
  const cleanExisting = sanitizeCustomerNotifications(existingNotifs);
  const stockAlerts = cleanExisting.filter((n) => n.category !== 'notice');
  const existingNoticeByText = new Map<string, CustomerNotificationItem>();
  cleanExisting
    .filter((n) => n.category === 'notice')
    .forEach((n) => {
      const key = n.message.trim().toLowerCase();
      if (key && !existingNoticeByText.has(key)) {
        existingNoticeByText.set(key, n);
      }
    });

  const seenNoticeMsgs = new Set<string>();
  const syncedNotices: CustomerNotificationItem[] = [];
  notices.forEach((rawMsg, idx) => {
    const msg = String(rawMsg || '').trim().slice(0, 360);
    const key = msg.toLowerCase();
    if (!msg || seenNoticeMsgs.has(key)) return;
    seenNoticeMsgs.add(key);
    const prev = existingNoticeByText.get(key);
    syncedNotices.push({
      id: buildSyncedNoticeId(msg),
      category: 'notice',
      title: 'Notice Board Announcement',
      message: msg,
      productId: null,
      productSku: null,
      productImage: null,
      targetUrl: '/index.html#running-notice-board',
      createdAt: prev ? prev.createdAt : new Date(fallbackMs - idx * 1000).toISOString(),
    });
  });

  const merged = [...syncedNotices, ...stockAlerts];
  merged.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
  return merged.slice(0, 50);
}

function readLocalCustomerNotificationsFile(): CustomerNotificationItem[] {
  try {
    if (!fs.existsSync(CUSTOMER_NOTIFICATIONS_FILE)) {
      return cachedCustomerNotificationsFallback;
    }
    const parsed = JSON.parse(fs.readFileSync(CUSTOMER_NOTIFICATIONS_FILE, 'utf8'));
    const clean = sanitizeCustomerNotifications(parsed);
    cachedCustomerNotificationsFallback = clean;
    return clean;
  } catch {
    return cachedCustomerNotificationsFallback;
  }
}

function writeLocalCustomerNotificationsFile(items: CustomerNotificationItem[]): void {
  const clean = sanitizeCustomerNotifications(items);
  cachedCustomerNotificationsFallback = clean;
  try {
    if (!fs.existsSync(CUSTOMER_FALLBACK_DIR)) {
      fs.mkdirSync(CUSTOMER_FALLBACK_DIR, { recursive: true });
    }
    const tmp = `${CUSTOMER_NOTIFICATIONS_FILE}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(clean, null, 2), { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmp, CUSTOMER_NOTIFICATIONS_FILE);
  } catch {
    // keep in-memory fallback
  }
}

async function readCustomerNotifications(
  client: SupabaseClient | null,
  settingsRow?: Record<string, unknown> | null
): Promise<CustomerNotificationItem[]> {
  if (!client) {
    return readLocalCustomerNotificationsFile();
  }
  try {
    const { data, error } = await client
      .from('customer_notifications')
      .select('id, category, title, message, product_id, product_sku, product_image, target_url, created_at')
      .order('created_at', { ascending: false })
      .limit(50);
    if (!error) {
      return sanitizeCustomerNotifications(data || []);
    }
    const diag = getSupabaseDiagnostic(error);
    if (!diag.schemaMissing) {
      console.warn('[CustomerNotif] Table read fallback:', diag.friendlyMessage);
    }
  } catch {
    // Fall back to store_settings metadata below
  }

  try {
    const row = settingsRow || ((await fetchStoreSettingsRow(client, 'public')) as Record<string, unknown>);
    const existingMap =
      row.delivery_state_prices && typeof row.delivery_state_prices === 'object'
        ? (row.delivery_state_prices as Record<string, unknown>)
        : {};
    const fromSettings = sanitizeCustomerNotifications(existingMap.__customerNotifications);
    if (fromSettings.length > 0) return fromSettings;
  } catch {
    // Fall back to local file
  }
  return readLocalCustomerNotificationsFile();
}

async function deleteCustomerStockNotificationsInDb(
  client: SupabaseClient | null,
  productId: string,
  categories: CustomerNotificationCategory[] = ['new_stock', 'restock', 'out_of_stock']
): Promise<void> {
  const cleanProdId = String(productId || '').trim();
  if (!cleanProdId || categories.length === 0) return;
  const catSet = new Set<CustomerNotificationCategory>(categories);
  const shouldDrop = (n: CustomerNotificationItem): boolean =>
    n.productId === cleanProdId && catSet.has(n.category);

  const localNext = readLocalCustomerNotificationsFile().filter((n) => !shouldDrop(n));
  writeLocalCustomerNotificationsFile(localNext);

  if (!client) return;

  try {
    const { error } = await client
      .from('customer_notifications')
      .delete()
      .eq('product_id', cleanProdId)
      .in('category', categories);
    if (error) {
      const diag = getSupabaseDiagnostic(error);
      if (diag.code === '23514' || diag.rawMessage.toLowerCase().includes('check')) {
        const mappedCats = Array.from(
          new Set(categories.map((c) => (c === 'out_of_stock' ? 'restock' : c)))
        );
        await client
          .from('customer_notifications')
          .delete()
          .eq('product_id', cleanProdId)
          .in('category', mappedCats);
      }
    }
  } catch {
    // Ignore table delete fallback errors
  }

  try {
    const settingsRow = (await fetchStoreSettingsRow(client, 'admin')) as Record<string, unknown>;
    const existingMap =
      settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
        ? (settingsRow.delivery_state_prices as Record<string, unknown>)
        : {};
    if (Array.isArray(existingMap.__customerNotifications)) {
      const prevList = sanitizeCustomerNotifications(existingMap.__customerNotifications);
      const nextList = prevList.filter((n) => !shouldDrop(n));
      if (nextList.length !== prevList.length) {
        await client
          .from('store_settings')
          .update({
            delivery_state_prices: {
              ...existingMap,
              __customerNotifications: nextList,
            },
          })
          .eq('id', 'default');
      }
    }
  } catch {
    // Ignore settings fallback errors
  }
}

async function appendCustomerNotification(
  client: SupabaseClient | null,
  input: Omit<CustomerNotificationItem, 'id' | 'createdAt'> & { id?: string; createdAt?: string }
): Promise<CustomerNotificationItem> {
  const item: CustomerNotificationItem = {
    id: input.id || `cnotif-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
    category: input.category,
    title: String(input.title || '').trim().slice(0, 140),
    message: String(input.message || '').trim().slice(0, 360),
    productId: input.productId ? String(input.productId).slice(0, 120) : null,
    productSku: input.productSku ? String(input.productSku).slice(0, 80) : null,
    productImage: sanitizeCustomerNotificationImage(input.productImage),
    targetUrl: sanitizeCustomerTargetUrl(input.targetUrl),
    createdAt: input.createdAt || new Date().toISOString(),
  };

  const isStockAlert = item.category !== 'notice' && Boolean(item.productId);
  const keepFilter = (n: CustomerNotificationItem): boolean => {
    if (n.id === item.id) return false;
    if (isStockAlert && n.category !== 'notice' && n.productId === item.productId) {
      return false;
    }
    return true;
  };

  if (client) {
    try {
      if (isStockAlert && item.productId) {
        await client
          .from('customer_notifications')
          .delete()
          .eq('product_id', item.productId)
          .in('category', ['new_stock', 'restock', 'out_of_stock']);
      }
      const insertPayload = {
        id: item.id,
        category: item.category,
        title: item.title,
        message: item.message,
        product_id: item.productId,
        product_sku: item.productSku,
        product_image: item.productImage,
        target_url: item.targetUrl,
        created_at: item.createdAt,
      };
      let { error } = await client.from('customer_notifications').insert(insertPayload);
      if (error && item.category === 'out_of_stock') {
        const diagErr = getSupabaseDiagnostic(error);
        if (diagErr.code === '23514' || diagErr.rawMessage.toLowerCase().includes('check')) {
          const retry = await client
            .from('customer_notifications')
            .insert({ ...insertPayload, category: 'restock' });
          error = retry.error;
        }
      }
      if (!error) {
        const localNext = [item, ...readLocalCustomerNotificationsFile().filter(keepFilter)].slice(0, 50);
        writeLocalCustomerNotificationsFile(localNext);
        return item;
      }
      const diag = getSupabaseDiagnostic(error);
      if (!diag.schemaMissing) {
        console.warn('[CustomerNotif] Table insert fallback:', diag.friendlyMessage);
      }
    } catch {
      // Fall back to store_settings metadata below
    }

    try {
      const settingsRow = (await fetchStoreSettingsRow(client, 'admin')) as Record<string, unknown>;
      const existingMap =
        settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
          ? (settingsRow.delivery_state_prices as Record<string, unknown>)
          : {};
      const prevList = sanitizeCustomerNotifications(existingMap.__customerNotifications);
      const nextList = [item, ...prevList.filter(keepFilter)].slice(0, 50);
      await client
        .from('store_settings')
        .update({
          delivery_state_prices: {
            ...existingMap,
            __customerNotifications: nextList,
          },
        })
        .eq('id', 'default');
      writeLocalCustomerNotificationsFile(nextList);
      return item;
    } catch {
      // Fall back to local file
    }
  }

  const nextLocal = [item, ...readLocalCustomerNotificationsFile().filter(keepFilter)].slice(0, 50);
  writeLocalCustomerNotificationsFile(nextLocal);
  return item;
}

async function replaceSyncedNoticeNotificationsInDb(
  client: SupabaseClient | null,
  notices: string[]
): Promise<CustomerNotificationItem[]> {
  const existing = await readCustomerNotifications(client);
  const syncedAll = syncNoticeBoardCustomerNotifications(notices, existing, Date.now());
  const syncedNotices = syncedAll.filter((n) => n.category === 'notice');
  writeLocalCustomerNotificationsFile(syncedAll);

  if (!client) {
    return syncedAll;
  }

  try {
    const { error: delErr } = await client.from('customer_notifications').delete().eq('category', 'notice');
    if (!delErr) {
      if (syncedNotices.length > 0) {
        const rows = syncedNotices.map((n) => ({
          id: n.id,
          category: 'notice',
          title: n.title,
          message: n.message,
          product_id: null,
          product_sku: null,
          product_image: '',
          target_url: n.targetUrl,
          created_at: n.createdAt,
        }));
        await client.from('customer_notifications').upsert(rows, { onConflict: 'id' });
      }
      return syncedAll;
    }
  } catch {
    // Fall back to store_settings metadata below
  }

  try {
    const settingsRow = (await fetchStoreSettingsRow(client, 'admin')) as Record<string, unknown>;
    const existingMap =
      settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
        ? (settingsRow.delivery_state_prices as Record<string, unknown>)
        : {};
    await client
      .from('store_settings')
      .update({
        delivery_state_prices: {
          ...existingMap,
          __customerNotifications: syncedAll,
        },
      })
      .eq('id', 'default');
  } catch {
    // Local fallback already updated above
  }

  return syncedAll;
}

function sanitizeCustomerPushSubscriptions(raw: unknown): StoredCustomerPushSubscription[] {
  if (!Array.isArray(raw)) return [];
  const dedup = new Map<string, StoredCustomerPushSubscription>();
  raw.forEach((item) => {
    if (!item || typeof item !== 'object') return;
    const rec = item as Record<string, unknown>;
    const endpoint = String(rec.endpoint || '').trim();
    const keysObj =
      rec.keys && typeof rec.keys === 'object' ? (rec.keys as Record<string, unknown>) : {};
    const p256dh = String(keysObj.p256dh || rec.p256dh || '').trim();
    const auth = String(keysObj.auth || rec.auth || '').trim();
    if (!endpoint || !p256dh || !auth) return;
    dedup.set(endpoint, {
      id: String(rec.id || `c${makePushSubscriptionId(endpoint)}`),
      endpoint,
      keys: { p256dh, auth },
      userAgent: String(rec.userAgent || rec.user_agent || ''),
      updatedAt: String(rec.updatedAt || rec.updated_at || new Date().toISOString()),
    });
  });
  return Array.from(dedup.values()).slice(0, 1000);
}

function readLocalCustomerWebPushFile(): StoredCustomerPushSubscription[] {
  try {
    if (!fs.existsSync(CUSTOMER_WEB_PUSH_FILE)) {
      return cachedCustomerPushSubsFallback;
    }
    const parsed = JSON.parse(fs.readFileSync(CUSTOMER_WEB_PUSH_FILE, 'utf8'));
    const subs = sanitizeCustomerPushSubscriptions(parsed);
    cachedCustomerPushSubsFallback = subs;
    return subs;
  } catch {
    return cachedCustomerPushSubsFallback;
  }
}

function writeLocalCustomerWebPushFile(subs: StoredCustomerPushSubscription[]): void {
  const clean = sanitizeCustomerPushSubscriptions(subs);
  cachedCustomerPushSubsFallback = clean;
  try {
    if (!fs.existsSync(CUSTOMER_FALLBACK_DIR)) {
      fs.mkdirSync(CUSTOMER_FALLBACK_DIR, { recursive: true });
    }
    const tmp = `${CUSTOMER_WEB_PUSH_FILE}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(clean, null, 2), { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmp, CUSTOMER_WEB_PUSH_FILE);
  } catch {
    // keep in-memory fallback
  }
}

async function readAllCustomerPushSubscriptions(): Promise<StoredCustomerPushSubscription[]> {
  if (!supabaseAdmin) {
    return readLocalCustomerWebPushFile();
  }
  try {
    const { data, error } = await supabaseAdmin
      .from('customer_push_subscriptions')
      .select('id, endpoint, p256dh, auth, user_agent, updated_at')
      .order('updated_at', { ascending: false })
      .limit(1000);
    if (!error) {
      return sanitizeCustomerPushSubscriptions(data || []);
    }
    const diag = getSupabaseDiagnostic(error);
    if (!diag.schemaMissing) {
      console.warn('[CustomerPush] Table read fallback:', diag.friendlyMessage);
    }
  } catch {
    // Fallback to store_settings metadata below
  }

  try {
    const settingsRow = (await fetchStoreSettingsRow(supabaseAdmin, 'admin')) as Record<string, unknown>;
    const existingMap =
      settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
        ? (settingsRow.delivery_state_prices as Record<string, unknown>)
        : {};
    return sanitizeCustomerPushSubscriptions(existingMap.__customerPushSubscriptions);
  } catch {
    return readLocalCustomerWebPushFile();
  }
}

async function upsertCustomerPushSubscription(
  sub: { endpoint: string; keys: { p256dh: string; auth: string } },
  userAgent: string
): Promise<void> {
  const id = `c${makePushSubscriptionId(sub.endpoint)}`;
  const nowIso = new Date().toISOString();
  const cleanUa = String(userAgent || '').slice(0, 240);

  if (supabaseAdmin) {
    try {
      const { error } = await supabaseAdmin.from('customer_push_subscriptions').upsert(
        {
          id,
          endpoint: sub.endpoint,
          p256dh: sub.keys.p256dh,
          auth: sub.keys.auth,
          user_agent: cleanUa,
          updated_at: nowIso,
        },
        { onConflict: 'endpoint' }
      );
      if (!error) return;
      const diag = getSupabaseDiagnostic(error);
      if (!diag.schemaMissing) throw error;
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      if (!diag.schemaMissing) {
        console.warn('[CustomerPush] Table upsert fallback:', diag.friendlyMessage);
      }
    }

    try {
      const settingsRow = (await fetchStoreSettingsRow(supabaseAdmin, 'admin')) as Record<string, unknown>;
      const existingMap =
        settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
          ? (settingsRow.delivery_state_prices as Record<string, unknown>)
          : {};
      const prevList = sanitizeCustomerPushSubscriptions(existingMap.__customerPushSubscriptions);
      const nextEntry: StoredCustomerPushSubscription = {
        id,
        endpoint: sub.endpoint,
        keys: sub.keys,
        userAgent: cleanUa,
        updatedAt: nowIso,
      };
      const nextList = [nextEntry, ...prevList.filter((item) => item.endpoint !== sub.endpoint)].slice(0, 250);
      await supabaseAdmin
        .from('store_settings')
        .update({
          delivery_state_prices: {
            ...existingMap,
            __customerPushSubscriptions: nextList,
          },
        })
        .eq('id', 'default');
      return;
    } catch {
      // Fall through to local file
    }
  }

  const prev = readLocalCustomerWebPushFile();
  const nextEntry: StoredCustomerPushSubscription = {
    id,
    endpoint: sub.endpoint,
    keys: sub.keys,
    userAgent: cleanUa,
    updatedAt: nowIso,
  };
  writeLocalCustomerWebPushFile([nextEntry, ...prev.filter((item) => item.endpoint !== sub.endpoint)]);
}

async function deleteCustomerPushSubscriptionsByEndpoints(endpoints: string[]): Promise<void> {
  const cleanSet = new Set(endpoints.map((e) => String(e || '').trim()).filter(Boolean));
  if (cleanSet.size === 0) return;

  if (supabaseAdmin) {
    try {
      const { error } = await supabaseAdmin
        .from('customer_push_subscriptions')
        .delete()
        .in('endpoint', Array.from(cleanSet));
      if (!error) return;
      const diag = getSupabaseDiagnostic(error);
      if (!diag.schemaMissing) throw error;
    } catch {
      // Fallback to store_settings metadata below
    }

    try {
      const settingsRow = (await fetchStoreSettingsRow(supabaseAdmin, 'admin')) as Record<string, unknown>;
      const existingMap =
        settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
          ? (settingsRow.delivery_state_prices as Record<string, unknown>)
          : {};
      const prevList = sanitizeCustomerPushSubscriptions(existingMap.__customerPushSubscriptions);
      const nextList = prevList.filter((item) => !cleanSet.has(item.endpoint));
      await supabaseAdmin
        .from('store_settings')
        .update({
          delivery_state_prices: {
            ...existingMap,
            __customerPushSubscriptions: nextList,
          },
        })
        .eq('id', 'default');
      return;
    } catch {
      // Fall through to local file
    }
  }

  const prev = readLocalCustomerWebPushFile();
  writeLocalCustomerWebPushFile(prev.filter((item) => !cleanSet.has(item.endpoint)));
}

async function sendCustomerWebPush(payload: Record<string, unknown>): Promise<void> {
  const [subs, vapid] = await Promise.all([
    readAllCustomerPushSubscriptions(),
    getOrInitVapidConfig(),
  ]);
  if (subs.length === 0) return;

  const bodyStr = JSON.stringify(payload);
  const expiredEndpoints: string[] = [];
  const batchSize = 50;

  for (let i = 0; i < subs.length; i += batchSize) {
    const batch = subs.slice(i, i + batchSize);
    await Promise.allSettled(
      batch.map(async (sub) => {
        try {
          await webpush.sendNotification(
            {
              endpoint: sub.endpoint,
              keys: sub.keys,
            },
            bodyStr,
            {
              TTL: 60 * 60 * 12,
              urgency: 'normal',
              vapidDetails: {
                subject: vapid.subject,
                publicKey: vapid.publicKey,
                privateKey: vapid.privateKey,
              },
            }
          );
        } catch (err) {
          const statusCode =
            err && typeof err === 'object' && 'statusCode' in err
              ? Number((err as { statusCode?: unknown }).statusCode)
              : 0;
          if (statusCode === 404 || statusCode === 410 || statusCode === 403) {
            expiredEndpoints.push(sub.endpoint);
          }
        }
      })
    );
  }

  if (expiredEndpoints.length > 0) {
    await deleteCustomerPushSubscriptionsByEndpoints(expiredEndpoints).catch(() => {});
  }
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

const PRODUCT_LIST_COLUMNS_BASE =
  'id, sku, category, subcategory, title, fabric, price, discount_price, discount_percent, stock_quantity, sizes, size_stock, size_prices, image_url, out_of_stock, created_at, updated_at';
const PRODUCT_DETAIL_COLUMNS_BASE =
  'id, sku, category, subcategory, title, fabric, description, price, discount_price, discount_percent, stock_quantity, sizes, size_stock, size_prices, image_url, out_of_stock, created_at, updated_at';
const CATEGORY_COLUMNS = 'id, type, name, image_url, sort_order';

let productsImagesColumnSupported = true;
let productsColorVariantsColumnSupported = true;
let productsOfferZoneColumnSupported = true;
let productsSareeLengthColumnSupported = true;
let productsWithBlouseColumnSupported = true;
let productsGstCategoryColumnSupported = true;
let productsHsnCodeColumnSupported = true;
let productsCostPriceColumnSupported = true;
let productsCostGstModeColumnSupported = true;
let gstCategoriesTableSupported = true;

function getProductColumns(kind: 'list' | 'detail'): '*' {
  const cols: string[] = [
    kind === 'detail' ? PRODUCT_DETAIL_COLUMNS_BASE : PRODUCT_LIST_COLUMNS_BASE,
  ];
  if (productsImagesColumnSupported) cols.push('images');
  if (productsColorVariantsColumnSupported) cols.push('color_variants');
  if (productsOfferZoneColumnSupported) cols.push('offer_zone');
  if (productsSareeLengthColumnSupported) cols.push('saree_length');
  if (productsWithBlouseColumnSupported) cols.push('with_blouse');
  if (productsGstCategoryColumnSupported) cols.push('gst_category_id');
  if (productsHsnCodeColumnSupported) cols.push('hsn_code');
  if (productsCostPriceColumnSupported) cols.push('cost_price');
  if (productsCostGstModeColumnSupported) cols.push('cost_gst_mode');
  return cols.join(', ') as '*';
}

function isMissingColumnNamedError(err: unknown, colName: string): boolean {
  if (!err || typeof err !== 'object') return false;
  const e = err as Record<string, unknown>;
  const code = String(e.code || '').toUpperCase();
  const msg = String(e.message || e.details || e.hint || '').toLowerCase();
  return (
    msg.includes(colName.toLowerCase()) &&
    (code === '42703' ||
      code === 'PGRST204' ||
      msg.includes('does not exist') ||
      msg.includes('schema cache') ||
      msg.includes('could not find'))
  );
}

function isMissingTableNamedError(err: unknown, tableName: string): boolean {
  if (!err || typeof err !== 'object') return false;
  const e = err as Record<string, unknown>;
  const code = String(e.code || '').toUpperCase();
  const msg = String(e.message || e.details || e.hint || '').toLowerCase();
  return (
    msg.includes(tableName.toLowerCase()) &&
    (code === '42P01' ||
      code === 'PGRST205' ||
      msg.includes('does not exist') ||
      msg.includes('schema cache') ||
      msg.includes('could not find'))
  );
}

function isMissingFunctionNamedError(err: unknown, fnName: string): boolean {
  if (!err || typeof err !== 'object') return false;
  const e = err as Record<string, unknown>;
  const code = String(e.code || '').toUpperCase();
  const msg = String(e.message || e.details || e.hint || '').toLowerCase();
  return (
    msg.includes(fnName.toLowerCase()) &&
    (code === '42883' ||
      code === 'PGRST202' ||
      msg.includes('does not exist') ||
      msg.includes('could not find the function'))
  );
}

function isMissingImagesColumnError(err: unknown): boolean {
  return isMissingColumnNamedError(err, 'images');
}

function isMissingColorVariantsColumnError(err: unknown): boolean {
  return isMissingColumnNamedError(err, 'color_variants');
}

function isMissingOfferZoneColumnError(err: unknown): boolean {
  return isMissingColumnNamedError(err, 'offer_zone');
}

function isMissingSareeLengthColumnError(err: unknown): boolean {
  return isMissingColumnNamedError(err, 'saree_length');
}

function isMissingWithBlouseColumnError(err: unknown): boolean {
  return isMissingColumnNamedError(err, 'with_blouse');
}

function detectAndDisableUnsupportedProductColumn(err: unknown): boolean {
  let changed = false;
  if (productsImagesColumnSupported && isMissingImagesColumnError(err)) {
    productsImagesColumnSupported = false;
    changed = true;
  }
  if (productsColorVariantsColumnSupported && isMissingColorVariantsColumnError(err)) {
    productsColorVariantsColumnSupported = false;
    changed = true;
  }
  if (productsOfferZoneColumnSupported && isMissingOfferZoneColumnError(err)) {
    productsOfferZoneColumnSupported = false;
    changed = true;
  }
  if (productsSareeLengthColumnSupported && isMissingSareeLengthColumnError(err)) {
    productsSareeLengthColumnSupported = false;
    changed = true;
  }
  if (productsWithBlouseColumnSupported && isMissingWithBlouseColumnError(err)) {
    productsWithBlouseColumnSupported = false;
    changed = true;
  }
  if (productsGstCategoryColumnSupported && isMissingColumnNamedError(err, 'gst_category_id')) {
    productsGstCategoryColumnSupported = false;
    changed = true;
  }
  if (productsHsnCodeColumnSupported && isMissingColumnNamedError(err, 'hsn_code')) {
    productsHsnCodeColumnSupported = false;
    changed = true;
  }
  if (productsCostPriceColumnSupported && isMissingColumnNamedError(err, 'cost_price')) {
    productsCostPriceColumnSupported = false;
    changed = true;
  }
  if (productsCostGstModeColumnSupported && isMissingColumnNamedError(err, 'cost_gst_mode')) {
    productsCostGstModeColumnSupported = false;
    changed = true;
  }
  return changed;
}

function stripUnsupportedProductFields<T extends Record<string, unknown>>(row: T): Record<string, unknown> {
  const next: Record<string, unknown> = { ...row };
  delete next.review_average;
  delete next.review_count;
  if ('createdAt' in next) {
    if (!next.created_at && next.createdAt) {
      next.created_at = next.createdAt;
    }
    delete next.createdAt;
  }
  if (!productsImagesColumnSupported) {
    delete next.images;
  }
  if (!productsColorVariantsColumnSupported) {
    delete next.color_variants;
  }
  if (!productsOfferZoneColumnSupported) {
    delete next.offer_zone;
  }
  if (!productsSareeLengthColumnSupported) {
    delete next.saree_length;
  }
  if (!productsWithBlouseColumnSupported) {
    delete next.with_blouse;
  }
  if (!productsGstCategoryColumnSupported) {
    delete next.gst_category_id;
  }
  if (!productsHsnCodeColumnSupported) {
    delete next.hsn_code;
  }
  if (!productsCostPriceColumnSupported) {
    delete next.cost_price;
  }
  if (!productsCostGstModeColumnSupported) {
    delete next.cost_gst_mode;
  }
  return next;
}

function extractFallbackProductImagesMap(settingsRow: Record<string, unknown> | null | undefined): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  const stateMap =
    settingsRow && settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
      ? (settingsRow.delivery_state_prices as Record<string, unknown>)
      : {};
  const rawMap = stateMap.__productImages;
  if (!rawMap || typeof rawMap !== 'object' || Array.isArray(rawMap)) return out;
  Object.entries(rawMap as Record<string, unknown>).forEach(([pid, arr]) => {
    if (!pid || !Array.isArray(arr)) return;
    const clean = Array.from(new Set(arr.map((u) => String(u || '').trim()).filter(Boolean))).slice(0, 12);
    if (clean.length > 0) out[pid] = clean;
  });
  return out;
}

function extractFallbackProductColorVariantsMap(
  settingsRow: Record<string, unknown> | null | undefined
): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  const stateMap =
    settingsRow && settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
      ? (settingsRow.delivery_state_prices as Record<string, unknown>)
      : {};
  const rawMap = stateMap.__productColorVariants;
  if (!rawMap || typeof rawMap !== 'object' || Array.isArray(rawMap)) return out;
  Object.entries(rawMap as Record<string, unknown>).forEach(([pid, arr]) => {
    if (!pid || !Array.isArray(arr)) return;
    const clean = sanitizeColorVariantsList(arr, pid);
    if (clean.length > 0) out[pid] = clean;
  });
  return out;
}

function extractFallbackOfferZoneSet(settingsRow: Record<string, unknown> | null | undefined): Set<string> {
  const out = new Set<string>();
  const stateMap =
    settingsRow && settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
      ? (settingsRow.delivery_state_prices as Record<string, unknown>)
      : {};
  const rawArr = stateMap.__offerZoneIds;
  if (!Array.isArray(rawArr)) return out;
  rawArr.forEach((pid) => {
    const clean = String(pid || '').trim();
    if (clean) out.add(clean);
  });
  return out;
}

function extractFallbackSareeAttrsMap(
  settingsRow: Record<string, unknown> | null | undefined
): Record<string, { saree_length?: string; with_blouse?: boolean }> {
  const out: Record<string, { saree_length?: string; with_blouse?: boolean }> = {};
  const stateMap =
    settingsRow && settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
      ? (settingsRow.delivery_state_prices as Record<string, unknown>)
      : {};
  const rawMap = stateMap.__sareeAttrs;
  if (!rawMap || typeof rawMap !== 'object' || Array.isArray(rawMap)) return out;
  Object.entries(rawMap as Record<string, unknown>).forEach(([pid, val]) => {
    if (!pid || !val || typeof val !== 'object' || Array.isArray(val)) return;
    const rec = val as Record<string, unknown>;
    const len = typeof rec.saree_length === 'string' ? rec.saree_length.trim().slice(0, 40) : '';
    const wb = typeof rec.with_blouse === 'boolean' ? rec.with_blouse : undefined;
    if (len || wb !== undefined) {
      out[pid] = {
        ...(len ? { saree_length: len } : {}),
        ...(wb !== undefined ? { with_blouse: wb } : {}),
      };
    }
  });
  return out;
}

let latestFallbackProductGstMap: Record<string, { gst_category_id?: string; hsn_code?: string }> = {};

function extractFallbackProductGstMap(
  settingsRow: Record<string, unknown> | null | undefined
): Record<string, { gst_category_id?: string; hsn_code?: string }> {
  const out: Record<string, { gst_category_id?: string; hsn_code?: string }> = {};
  const stateMap =
    settingsRow && settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
      ? (settingsRow.delivery_state_prices as Record<string, unknown>)
      : {};
  const rawMap = stateMap.__productGstMap;
  if (!rawMap || typeof rawMap !== 'object' || Array.isArray(rawMap)) {
    latestFallbackProductGstMap = out;
    return out;
  }
  Object.entries(rawMap as Record<string, unknown>).forEach(([pid, val]) => {
    if (!pid || !val || typeof val !== 'object' || Array.isArray(val)) return;
    const rec = val as Record<string, unknown>;
    const gstId = String(rec.gst_category_id || '').trim();
    const hsn = String(rec.hsn_code || '').trim().toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 16);
    if (gstId || hsn) {
      out[pid] = {
        ...(gstId ? { gst_category_id: gstId } : {}),
        ...(hsn ? { hsn_code: hsn } : {}),
      };
    }
  });
  latestFallbackProductGstMap = out;
  return out;
}

async function persistFallbackProductGstUpdates(
  updates: Record<string, { gst_category_id?: string; hsn_code?: string } | null>
): Promise<void> {
  if (!supabaseAdmin) return;
  const entries = Object.entries(updates);
  if (entries.length === 0) return;
  try {
    const settingsRow = await fetchStoreSettingsRow(supabaseAdmin, 'admin');
    const existingMap =
      settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
        ? { ...(settingsRow.delivery_state_prices as Record<string, unknown>) }
        : {};
    const nextFb = { ...extractFallbackProductGstMap(settingsRow) };
    let changed = false;
    for (const [pid, gstMeta] of entries) {
      const cleanPid = String(pid || '').trim();
      if (!cleanPid) continue;
      if (gstMeta && (gstMeta.gst_category_id || gstMeta.hsn_code)) {
        const nextVal = {
          ...(gstMeta.gst_category_id ? { gst_category_id: String(gstMeta.gst_category_id).trim() } : {}),
          ...(gstMeta.hsn_code
            ? { hsn_code: String(gstMeta.hsn_code).trim().toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 16) }
            : {}),
        };
        const prev = nextFb[cleanPid];
        if (!prev || prev.gst_category_id !== nextVal.gst_category_id || prev.hsn_code !== nextVal.hsn_code) {
          nextFb[cleanPid] = nextVal;
          changed = true;
        }
      } else if (nextFb[cleanPid]) {
        delete nextFb[cleanPid];
        changed = true;
      }
    }
    if (!changed) return;
    if (Object.keys(nextFb).length > 0) {
      existingMap.__productGstMap = nextFb;
    } else {
      delete existingMap.__productGstMap;
    }
    latestFallbackProductGstMap = nextFb;
    const { error: fbUpdateErr } = await supabaseAdmin
      .from('store_settings')
      .update({ delivery_state_prices: existingMap, updated_at: new Date().toISOString() })
      .eq('id', 'default');
    if (fbUpdateErr) {
      console.warn('[Products] Fallback GST map update skipped:', fbUpdateErr.message);
    }
  } catch (err) {
    console.warn('[Products] Fallback GST map update skipped:', err instanceof Error ? err.message : err);
  }
}

function mergeFallbackProductImagesRow(
  row: Record<string, unknown>,
  fallbackMap: Record<string, string[]>,
  fallbackColorVariantsMap?: Record<string, string[]>,
  fallbackOfferZoneSet?: Set<string>,
  fallbackSareeAttrsMap?: Record<string, { saree_length?: string; with_blouse?: boolean }>,
  fallbackGstMap?: Record<string, { gst_category_id?: string; hsn_code?: string }>
): Record<string, unknown> {
  const pid = String(row.id || '').trim();
  const primary = String(row.image_url || '').trim();
  const rowImgs = Array.isArray(row.images) ? row.images.map((u) => String(u || '').trim()).filter(Boolean) : [];
  let nextRow: Record<string, unknown> = row;
  if (!(rowImgs.length > 1 || (rowImgs.length === 1 && rowImgs[0]))) {
    const fb = pid ? fallbackMap[pid] : undefined;
    if (fb && fb.length > 0) {
      const merged: string[] = [];
      const seen = new Set<string>();
      if (primary) {
        seen.add(primary);
        merged.push(primary);
      }
      fb.forEach((u) => {
        if (u && !seen.has(u)) {
          seen.add(u);
          merged.push(u);
        }
      });
      nextRow = { ...nextRow, image_url: merged[0] || primary, images: merged };
    }
  }
  if (fallbackColorVariantsMap && pid) {
    const rowVariants = sanitizeColorVariantsList(nextRow.color_variants, pid);
    const fbVariants = fallbackColorVariantsMap[pid];
    if (rowVariants.length === 0 && Array.isArray(fbVariants) && fbVariants.length > 0) {
      nextRow = { ...nextRow, color_variants: fbVariants };
    }
  }
  if (fallbackOfferZoneSet && pid && nextRow.offer_zone === undefined && fallbackOfferZoneSet.has(pid)) {
    nextRow = { ...nextRow, offer_zone: true };
  }
  if (fallbackSareeAttrsMap && pid && fallbackSareeAttrsMap[pid]) {
    const fbAttrs = fallbackSareeAttrsMap[pid];
    if ((!nextRow.saree_length || String(nextRow.saree_length).trim() === '') && fbAttrs.saree_length) {
      nextRow = { ...nextRow, saree_length: fbAttrs.saree_length };
    }
    if (nextRow.with_blouse === undefined && fbAttrs.with_blouse !== undefined) {
      nextRow = { ...nextRow, with_blouse: fbAttrs.with_blouse };
    }
  }
  const activeGstMap = fallbackGstMap || latestFallbackProductGstMap;
  if (activeGstMap && pid && activeGstMap[pid]) {
    const fbGst = activeGstMap[pid];
    if ((!nextRow.gst_category_id || String(nextRow.gst_category_id).trim() === '') && fbGst.gst_category_id) {
      nextRow = { ...nextRow, gst_category_id: fbGst.gst_category_id };
    }
    if ((!nextRow.hsn_code || String(nextRow.hsn_code).trim() === '') && fbGst.hsn_code) {
      nextRow = { ...nextRow, hsn_code: fbGst.hsn_code };
    }
  }
  return nextRow;
}

async function persistFallbackProductImagesUpdates(
  updates: Record<string, string[] | null>
): Promise<void> {
  if (!supabaseAdmin) return;
  const entries = Object.entries(updates);
  if (entries.length === 0) return;
  try {
    const settingsRow = await fetchStoreSettingsRow(supabaseAdmin, 'admin');
    const existingMap =
      settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
        ? { ...(settingsRow.delivery_state_prices as Record<string, unknown>) }
        : {};
    const nextFb = { ...extractFallbackProductImagesMap(settingsRow) };
    let changed = false;
    for (const [pid, imgs] of entries) {
      const clean = Array.isArray(imgs)
        ? Array.from(new Set(imgs.map((u) => String(u || '').trim()).filter(Boolean))).slice(0, 12)
        : [];
      if (clean.length > 1) {
        const prev = nextFb[pid] || [];
        if (prev.length !== clean.length || prev.some((v, i) => v !== clean[i])) {
          nextFb[pid] = clean;
          changed = true;
        }
      } else if (nextFb[pid]) {
        delete nextFb[pid];
        changed = true;
      }
    }
    if (!changed) return;
    if (Object.keys(nextFb).length > 0) {
      existingMap.__productImages = nextFb;
    } else {
      delete existingMap.__productImages;
    }
    const { error: fbUpdateErr } = await supabaseAdmin
      .from('store_settings')
      .update({ delivery_state_prices: existingMap, updated_at: new Date().toISOString() })
      .eq('id', 'default');
    if (fbUpdateErr) {
      console.warn('[Products] Fallback image map update skipped:', fbUpdateErr.message);
    }
  } catch (err) {
    console.warn('[Products] Fallback image map update skipped:', err instanceof Error ? err.message : err);
  }
}

async function persistFallbackProductColorVariantsUpdates(
  updates: Record<string, string[] | null>
): Promise<void> {
  if (!supabaseAdmin) return;
  const entries = Object.entries(updates);
  if (entries.length === 0) return;
  try {
    const settingsRow = await fetchStoreSettingsRow(supabaseAdmin, 'admin');
    const existingMap =
      settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
        ? { ...(settingsRow.delivery_state_prices as Record<string, unknown>) }
        : {};
    const nextFb = { ...extractFallbackProductColorVariantsMap(settingsRow) };
    let changed = false;
    for (const [pid, ids] of entries) {
      const clean = Array.isArray(ids) ? sanitizeColorVariantsList(ids, pid) : [];
      if (clean.length > 0) {
        const prev = nextFb[pid] || [];
        if (prev.length !== clean.length || prev.some((v, i) => v !== clean[i])) {
          nextFb[pid] = clean;
          changed = true;
        }
      } else if (nextFb[pid]) {
        delete nextFb[pid];
        changed = true;
      }
    }
    if (!changed) return;
    if (Object.keys(nextFb).length > 0) {
      existingMap.__productColorVariants = nextFb;
    } else {
      delete existingMap.__productColorVariants;
    }
    const { error: fbUpdateErr } = await supabaseAdmin
      .from('store_settings')
      .update({ delivery_state_prices: existingMap, updated_at: new Date().toISOString() })
      .eq('id', 'default');
    if (fbUpdateErr) {
      console.warn('[Products] Fallback colour variants map update skipped:', fbUpdateErr.message);
    }
  } catch (err) {
    console.warn('[Products] Fallback colour variants map update skipped:', err instanceof Error ? err.message : err);
  }
}

async function persistFallbackOfferZoneUpdates(updates: Record<string, boolean>): Promise<void> {
  if (!supabaseAdmin) return;
  const entries = Object.entries(updates);
  if (entries.length === 0) return;
  try {
    const settingsRow = await fetchStoreSettingsRow(supabaseAdmin, 'admin');
    const existingMap =
      settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
        ? { ...(settingsRow.delivery_state_prices as Record<string, unknown>) }
        : {};
    const nextSet = new Set(extractFallbackOfferZoneSet(settingsRow));
    let changed = false;
    for (const [pid, inOffer] of entries) {
      const cleanPid = String(pid || '').trim();
      if (!cleanPid) continue;
      if (inOffer) {
        if (!nextSet.has(cleanPid)) {
          nextSet.add(cleanPid);
          changed = true;
        }
      } else if (nextSet.has(cleanPid)) {
        nextSet.delete(cleanPid);
        changed = true;
      }
    }
    if (!changed) return;
    if (nextSet.size > 0) {
      existingMap.__offerZoneIds = Array.from(nextSet);
    } else {
      delete existingMap.__offerZoneIds;
    }
    const { error: fbUpdateErr } = await supabaseAdmin
      .from('store_settings')
      .update({ delivery_state_prices: existingMap, updated_at: new Date().toISOString() })
      .eq('id', 'default');
    if (fbUpdateErr) {
      console.warn('[Products] Fallback offer zone list update skipped:', fbUpdateErr.message);
    }
  } catch (err) {
    console.warn('[Products] Fallback offer zone list update skipped:', err instanceof Error ? err.message : err);
  }
}

async function persistFallbackSareeAttrsUpdates(
  updates: Record<string, { saree_length?: string; with_blouse?: boolean } | null>
): Promise<void> {
  if (!supabaseAdmin) return;
  const entries = Object.entries(updates);
  if (entries.length === 0) return;
  try {
    const settingsRow = await fetchStoreSettingsRow(supabaseAdmin, 'admin');
    const existingMap =
      settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
        ? { ...(settingsRow.delivery_state_prices as Record<string, unknown>) }
        : {};
    const nextFb = { ...extractFallbackSareeAttrsMap(settingsRow) };
    let changed = false;
    for (const [pid, attrs] of entries) {
      const cleanPid = String(pid || '').trim();
      if (!cleanPid) continue;
      if (attrs && (attrs.saree_length || attrs.with_blouse !== undefined)) {
        const nextVal = {
          ...(attrs.saree_length ? { saree_length: String(attrs.saree_length).trim().slice(0, 40) } : {}),
          ...(attrs.with_blouse !== undefined ? { with_blouse: Boolean(attrs.with_blouse) } : {}),
        };
        const prev = nextFb[cleanPid];
        if (
          !prev ||
          prev.saree_length !== nextVal.saree_length ||
          prev.with_blouse !== nextVal.with_blouse
        ) {
          nextFb[cleanPid] = nextVal;
          changed = true;
        }
      } else if (nextFb[cleanPid]) {
        delete nextFb[cleanPid];
        changed = true;
      }
    }
    if (!changed) return;
    if (Object.keys(nextFb).length > 0) {
      existingMap.__sareeAttrs = nextFb;
    } else {
      delete existingMap.__sareeAttrs;
    }
    const { error: fbUpdateErr } = await supabaseAdmin
      .from('store_settings')
      .update({ delivery_state_prices: existingMap, updated_at: new Date().toISOString() })
      .eq('id', 'default');
    if (fbUpdateErr) {
      console.warn('[Products] Fallback saree attrs update skipped:', fbUpdateErr.message);
    }
  } catch (err) {
    console.warn('[Products] Fallback saree attrs update skipped:', err instanceof Error ? err.message : err);
  }
}

function extractFallbackProductCostPricesMap(
  settingsRow: Record<string, unknown> | null | undefined
): Record<string, number> {
  const out: Record<string, number> = {};
  const stateMap =
    settingsRow && settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
      ? (settingsRow.delivery_state_prices as Record<string, unknown>)
      : {};
  const rawMap = stateMap.__productCostPrices;
  if (!rawMap || typeof rawMap !== 'object' || Array.isArray(rawMap)) return out;
  Object.entries(rawMap as Record<string, unknown>).forEach(([pid, val]) => {
    const cleanPid = String(pid || '').trim();
    const num = Number(val);
    if (cleanPid && Number.isFinite(num) && num >= 0) {
      out[cleanPid] = Number(num.toFixed(2));
    }
  });
  return out;
}

function extractFallbackProductCostGstModeMap(
  settingsRow: Record<string, unknown> | null | undefined
): Record<string, 'inclusive' | 'exclusive'> {
  const out: Record<string, 'inclusive' | 'exclusive'> = {};
  const stateMap =
    settingsRow && settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
      ? (settingsRow.delivery_state_prices as Record<string, unknown>)
      : {};
  const rawMap = stateMap.__productCostGstModes;
  if (!rawMap || typeof rawMap !== 'object' || Array.isArray(rawMap)) return out;
  Object.entries(rawMap as Record<string, unknown>).forEach(([pid, val]) => {
    const cleanPid = String(pid || '').trim();
    const mode = String(val || '').trim().toLowerCase();
    if (cleanPid && (mode === 'inclusive' || mode === 'exclusive')) {
      out[cleanPid] = mode;
    }
  });
  return out;
}

function mergeFallbackProductCostPriceRow(
  row: Record<string, unknown>,
  fallbackCostPricesMap: Record<string, number>,
  fallbackCostGstModesMap?: Record<string, 'inclusive' | 'exclusive'>
): Record<string, unknown> {
  const pid = String(row.id || '').trim();
  let nextRow = row;
  if (
    pid &&
    (row.cost_price === undefined || row.cost_price === null || String(row.cost_price).trim() === '') &&
    Object.prototype.hasOwnProperty.call(fallbackCostPricesMap, pid)
  ) {
    nextRow = { ...nextRow, cost_price: fallbackCostPricesMap[pid] };
  }
  if (
    pid &&
    fallbackCostGstModesMap &&
    (row.cost_gst_mode === undefined || row.cost_gst_mode === null || String(row.cost_gst_mode).trim() === '') &&
    Object.prototype.hasOwnProperty.call(fallbackCostGstModesMap, pid)
  ) {
    nextRow = { ...nextRow, cost_gst_mode: fallbackCostGstModesMap[pid] };
  }
  return nextRow;
}

async function persistFallbackProductCostPricesUpdates(
  updates: Record<string, number | null>,
  gstModeUpdates?: Record<string, 'inclusive' | 'exclusive' | null>
): Promise<void> {
  if (!supabaseAdmin) return;
  const entries = Object.entries(updates);
  const modeEntries = Object.entries(gstModeUpdates || {});
  if (entries.length === 0 && modeEntries.length === 0) return;
  try {
    const settingsRow = await fetchStoreSettingsRow(supabaseAdmin, 'admin');
    const existingMap =
      settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
        ? { ...(settingsRow.delivery_state_prices as Record<string, unknown>) }
        : {};
    const nextFb = { ...extractFallbackProductCostPricesMap(settingsRow) };
    const nextModeFb = { ...extractFallbackProductCostGstModeMap(settingsRow) };
    let changed = false;
    for (const [pid, costVal] of entries) {
      const cleanPid = String(pid || '').trim();
      if (!cleanPid) continue;
      if (costVal !== null && costVal !== undefined && Number.isFinite(Number(costVal)) && Number(costVal) >= 0) {
        const rounded = Number(Number(costVal).toFixed(2));
        if (nextFb[cleanPid] !== rounded) {
          nextFb[cleanPid] = rounded;
          changed = true;
        }
      } else if (Object.prototype.hasOwnProperty.call(nextFb, cleanPid)) {
        delete nextFb[cleanPid];
        changed = true;
      }
    }
    for (const [pid, modeVal] of modeEntries) {
      const cleanPid = String(pid || '').trim();
      if (!cleanPid) continue;
      if (modeVal === 'inclusive' || modeVal === 'exclusive') {
        if (nextModeFb[cleanPid] !== modeVal) {
          nextModeFb[cleanPid] = modeVal;
          changed = true;
        }
      } else if (Object.prototype.hasOwnProperty.call(nextModeFb, cleanPid)) {
        delete nextModeFb[cleanPid];
        changed = true;
      }
    }
    if (!changed) return;
    if (Object.keys(nextFb).length > 0) {
      existingMap.__productCostPrices = nextFb;
    } else {
      delete existingMap.__productCostPrices;
    }
    if (Object.keys(nextModeFb).length > 0) {
      existingMap.__productCostGstModes = nextModeFb;
    } else {
      delete existingMap.__productCostGstModes;
    }
    const { error: fbUpdateErr } = await supabaseAdmin
      .from('store_settings')
      .update({ delivery_state_prices: existingMap, updated_at: new Date().toISOString() })
      .eq('id', 'default');
    if (fbUpdateErr) {
      console.warn('[Products] Fallback cost price map update skipped:', fbUpdateErr.message);
    }
  } catch (err) {
    console.warn('[Products] Fallback cost price map update skipped:', err instanceof Error ? err.message : err);
  }
}

let productImagesTableSupported = true;

function isMissingProductImagesTableError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const e = err as Record<string, unknown>;
  const code = String(e.code || '').toUpperCase();
  const msg = String(e.message || e.details || e.hint || '').toLowerCase();
  return (
    msg.includes('product_images') &&
    (code === '42P01' ||
      code === 'PGRST205' ||
      msg.includes('does not exist') ||
      msg.includes('schema cache') ||
      msg.includes('could not find'))
  );
}

async function syncProductImagesTable(productId: string, images: string[]): Promise<void> {
  if (!supabaseAdmin || !productImagesTableSupported) return;
  const pid = String(productId || '').trim();
  if (!pid) return;
  const cleanUrls = Array.from(
    new Set((Array.isArray(images) ? images : []).map((u) => String(u || '').trim()).filter(Boolean))
  ).slice(0, 12);
  try {
    const { error: delErr } = await supabaseAdmin.from('product_images').delete().eq('product_id', pid);
    if (delErr) {
      if (isMissingProductImagesTableError(delErr)) {
        productImagesTableSupported = false;
        return;
      }
      console.warn('[Products] Clear product_images skipped:', delErr.message);
      return;
    }
    if (cleanUrls.length === 0) return;
    const rows = cleanUrls.map((url, idx) => ({
      id: `${pid}-img-${idx + 1}`,
      product_id: pid,
      image_url: url,
      sort_order: idx,
      is_primary: idx === 0,
    }));
    const { error: insErr } = await supabaseAdmin
      .from('product_images')
      .upsert(rows, { onConflict: 'id' });
    if (insErr) {
      if (isMissingProductImagesTableError(insErr)) {
        productImagesTableSupported = false;
        return;
      }
      console.warn('[Products] Upsert product_images skipped:', insErr.message);
    }
  } catch (err) {
    if (isMissingProductImagesTableError(err)) {
      productImagesTableSupported = false;
      return;
    }
    console.warn('[Products] syncProductImagesTable skipped:', err instanceof Error ? err.message : err);
  }
}

interface StoredProductReview {
  id: string;
  product_id: string;
  reviewer_name: string;
  rating: number;
  title: string;
  comment: string;
  verified_purchase: boolean;
  created_at: string;
}

interface ProductReviewSummary {
  average: number;
  count: number;
  distribution: Record<1 | 2 | 3 | 4 | 5, number>;
}

const PRODUCT_REVIEWS_STORE_FILE = path.resolve(DATA_DIR, 'product-reviews.json');
const PRODUCT_REVIEWS_RETRY_MS = 15_000;
let productReviewsTableSupported = true;
let productReviewsTableMissingAt = 0;
let hasPendingFallbackProductReviews = true;
let productReviewsSyncInFlight: Promise<boolean> | null = null;

function canAttemptProductReviewsTable(): boolean {
  if (productReviewsTableSupported) return true;
  if (Date.now() - productReviewsTableMissingAt >= PRODUCT_REVIEWS_RETRY_MS) {
    productReviewsTableSupported = true;
    return true;
  }
  return false;
}

function markProductReviewsTableMissing(): void {
  productReviewsTableSupported = false;
  productReviewsTableMissingAt = Date.now();
}

function isMissingProductReviewsTableError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const e = err as Record<string, unknown>;
  const code = String(e.code || '').toUpperCase();
  const msg = String(e.message || e.details || e.hint || '').toLowerCase();
  return (
    msg.includes('product_reviews') &&
    (code === '42P01' ||
      code === 'PGRST205' ||
      msg.includes('does not exist') ||
      msg.includes('schema cache') ||
      msg.includes('could not find'))
  );
}

function sanitizeProductReviewRecord(
  raw: unknown,
  fallbackProductId = ''
): StoredProductReview | null {
  if (!raw || typeof raw !== 'object') return null;
  const rec = raw as Record<string, unknown>;
  const product_id = String(rec.product_id || rec.productId || fallbackProductId || '').trim().slice(0, 100);
  const reviewer_name = String(rec.reviewer_name || rec.reviewerName || '').trim().replace(/\s+/g, ' ').slice(0, 80);
  const comment = String(rec.comment || '').trim().slice(0, 1200);
  const title = String(rec.title || '').trim().replace(/\s+/g, ' ').slice(0, 120);
  const ratingNum = Math.round(Number(rec.rating));
  if (!product_id || !reviewer_name || !comment || !Number.isFinite(ratingNum) || ratingNum < 1 || ratingNum > 5) {
    return null;
  }
  const id = String(rec.id || '').trim().slice(0, 100) || `rev-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
  const rawDate = String(rec.created_at || rec.createdAt || '').trim();
  const parsedTime = rawDate ? new Date(rawDate).getTime() : NaN;
  const created_at = Number.isFinite(parsedTime) ? new Date(parsedTime).toISOString() : new Date().toISOString();
  return {
    id,
    product_id,
    reviewer_name,
    rating: ratingNum,
    title,
    comment,
    verified_purchase: Boolean(rec.verified_purchase ?? rec.verifiedPurchase),
    created_at,
  };
}

function computeProductReviewSummary(reviews: StoredProductReview[]): ProductReviewSummary {
  const distribution: Record<1 | 2 | 3 | 4 | 5, number> = { 5: 0, 4: 0, 3: 0, 2: 0, 1: 0 };
  if (!Array.isArray(reviews) || reviews.length === 0) {
    return { average: 0, count: 0, distribution };
  }
  let sum = 0;
  let validCount = 0;
  for (const rev of reviews) {
    const r = Math.round(Number(rev?.rating));
    if (r >= 1 && r <= 5) {
      sum += r;
      validCount += 1;
      distribution[r as 1 | 2 | 3 | 4 | 5] += 1;
    }
  }
  const average = validCount > 0 ? Math.round((sum / validCount) * 10) / 10 : 0;
  return { average, count: validCount, distribution };
}

function readLocalProductReviewsMap(): Record<string, StoredProductReview[]> {
  try {
    if (!fs.existsSync(PRODUCT_REVIEWS_STORE_FILE)) return {};
    const parsed = JSON.parse(fs.readFileSync(PRODUCT_REVIEWS_STORE_FILE, 'utf8')) as Record<string, unknown>;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    const out: Record<string, StoredProductReview[]> = {};
    for (const [pid, arr] of Object.entries(parsed)) {
      if (!Array.isArray(arr)) continue;
      const clean = arr
        .map((item) => sanitizeProductReviewRecord(item, pid))
        .filter((x): x is StoredProductReview => Boolean(x))
        .sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime())
        .slice(0, 200);
      if (clean.length > 0) out[pid] = clean;
    }
    return out;
  } catch {
    return {};
  }
}

function writeLocalProductReviewsMap(map: Record<string, StoredProductReview[]>): void {
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    const tmp = `${PRODUCT_REVIEWS_STORE_FILE}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(map, null, 2), { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmp, PRODUCT_REVIEWS_STORE_FILE);
  } catch {
    // ignore local write failure in read-only environments
  }
}

function extractFallbackProductReviewsMap(
  settingsRow?: Record<string, unknown> | null
): Record<string, StoredProductReview[]> {
  const out: Record<string, StoredProductReview[]> = {};
  if (!settingsRow || typeof settingsRow !== 'object') return out;
  const rawMap =
    settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
      ? (settingsRow.delivery_state_prices as Record<string, unknown>).__productReviews
      : null;
  if (!rawMap || typeof rawMap !== 'object' || Array.isArray(rawMap)) return out;
  for (const [pid, arr] of Object.entries(rawMap as Record<string, unknown>)) {
    const cleanPid = String(pid || '').trim();
    if (!cleanPid || !Array.isArray(arr)) continue;
    const cleanList = arr
      .map((item) => sanitizeProductReviewRecord(item, cleanPid))
      .filter((x): x is StoredProductReview => Boolean(x))
      .sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime())
      .slice(0, 200);
    if (cleanList.length > 0) out[cleanPid] = cleanList;
  }
  return out;
}

async function syncFallbackProductReviewsToTable(
  settingsRowInput?: Record<string, unknown> | null
): Promise<boolean> {
  if (!supabaseAdmin || !canAttemptProductReviewsTable()) return false;
  if (productReviewsSyncInFlight) return productReviewsSyncInFlight;

  productReviewsSyncInFlight = (async () => {
    try {
      const settingsRow =
        settingsRowInput &&
        settingsRowInput.delivery_state_prices &&
        typeof settingsRowInput.delivery_state_prices === 'object'
          ? settingsRowInput
          : await fetchStoreSettingsRow(supabaseAdmin!, 'admin').catch(() => null);
      if (!settingsRow || typeof settingsRow !== 'object') return false;

      const fbMap = extractFallbackProductReviewsMap(settingsRow);
      const fbEntries = Object.entries(fbMap);
      if (fbEntries.length === 0) {
        hasPendingFallbackProductReviews = false;
        return true;
      }

      const candidatePids = fbEntries.map(([pid]) => pid).filter(Boolean);
      const { data: validProdRows, error: prodErr } = await supabaseAdmin!
        .from('products')
        .select('id')
        .in('id', candidatePids);
      if (prodErr) {
        console.warn('[Reviews] Fallback migration product lookup skipped:', prodErr.message);
        return false;
      }
      const validPidSet = new Set(
        (validProdRows || []).map((r) => String((r as Record<string, unknown>).id || '').trim()).filter(Boolean)
      );

      const rowsToUpsert: Array<Record<string, unknown>> = [];
      for (const [pid, list] of fbEntries) {
        if (!validPidSet.has(pid)) continue;
        for (const rev of list) {
          rowsToUpsert.push({
            id: rev.id,
            product_id: rev.product_id,
            customer_id: '',
            reviewer_name: rev.reviewer_name,
            rating: rev.rating,
            title: rev.title,
            comment: rev.comment,
            verified_purchase: rev.verified_purchase,
            created_at: rev.created_at,
          });
        }
      }

      if (rowsToUpsert.length > 0) {
        const { error: upsertErr } = await supabaseAdmin!
          .from('product_reviews')
          .upsert(rowsToUpsert, { onConflict: 'id' });
        if (upsertErr) {
          if (isMissingProductReviewsTableError(upsertErr)) {
            markProductReviewsTableMissing();
          } else {
            console.warn('[Reviews] Fallback migration into product_reviews failed:', upsertErr.message);
          }
          return false;
        }
        console.info(`[Reviews] Migrated ${rowsToUpsert.length} fallback review(s) into public.product_reviews.`);
      }

      // Clean up __productReviews inside store_settings once migrated
      const latestSettings = await fetchStoreSettingsRow(supabaseAdmin!, 'admin').catch(() => settingsRow);
      const existingMap =
        latestSettings?.delivery_state_prices && typeof latestSettings.delivery_state_prices === 'object'
          ? { ...(latestSettings.delivery_state_prices as Record<string, unknown>) }
          : {};
      if ('__productReviews' in existingMap) {
        delete existingMap.__productReviews;
        const { error: cleanErr } = await supabaseAdmin!
          .from('store_settings')
          .update({ delivery_state_prices: existingMap, updated_at: new Date().toISOString() })
          .eq('id', 'default');
        if (cleanErr) {
          console.warn('[Reviews] Cleanup of fallback __productReviews skipped:', cleanErr.message);
        }
      }
      if (
        settingsRow.delivery_state_prices &&
        typeof settingsRow.delivery_state_prices === 'object' &&
        '__productReviews' in (settingsRow.delivery_state_prices as Record<string, unknown>)
      ) {
        delete (settingsRow.delivery_state_prices as Record<string, unknown>).__productReviews;
      }
      hasPendingFallbackProductReviews = false;
      return true;
    } catch (err) {
      if (isMissingProductReviewsTableError(err)) {
        markProductReviewsTableMissing();
      } else {
        console.warn('[Reviews] Fallback migration skipped:', err instanceof Error ? err.message : err);
      }
      return false;
    } finally {
      productReviewsSyncInFlight = null;
    }
  })();

  return productReviewsSyncInFlight;
}

async function readAllProductReviewStatsMap(
  settingsRow?: Record<string, unknown> | null
): Promise<Map<string, { average: number; count: number }>> {
  const stats = new Map<string, { average: number; count: number }>();
  const addFromMap = (revMap: Record<string, StoredProductReview[]>) => {
    for (const [pid, list] of Object.entries(revMap)) {
      const summary = computeProductReviewSummary(list);
      if (summary.count > 0) {
        stats.set(pid, { average: summary.average, count: summary.count });
      }
    }
  };

  if (!supabaseAdmin) {
    addFromMap(readLocalProductReviewsMap());
    return stats;
  }

  if (canAttemptProductReviewsTable()) {
    const fbBefore = extractFallbackProductReviewsMap(settingsRow);
    if (Object.keys(fbBefore).length > 0) {
      await syncFallbackProductReviewsToTable(settingsRow);
    }

    try {
      const { data, error } = await supabaseAdmin
        .from('product_reviews')
        .select('product_id, rating')
        .limit(10000);
      if (!error && Array.isArray(data)) {
        const agg = new Map<string, { sum: number; count: number }>();
        for (const row of data as Array<Record<string, unknown>>) {
          const pid = String(row.product_id || '').trim();
          const rating = Math.round(Number(row.rating));
          if (!pid || !Number.isFinite(rating) || rating < 1 || rating > 5) continue;
          const prev = agg.get(pid) || { sum: 0, count: 0 };
          prev.sum += rating;
          prev.count += 1;
          agg.set(pid, prev);
        }
        agg.forEach((v, pid) => {
          stats.set(pid, {
            average: v.count > 0 ? Math.round((v.sum / v.count) * 10) / 10 : 0,
            count: v.count,
          });
        });
      } else if (error) {
        if (isMissingProductReviewsTableError(error)) {
          markProductReviewsTableMissing();
        } else {
          console.warn('[Reviews] Stats read skipped:', error.message);
        }
      }
    } catch (err) {
      if (isMissingProductReviewsTableError(err)) {
        markProductReviewsTableMissing();
      }
    }
  }

  // Merge any unmigrated fallback reviews stored inside store_settings when table is absent
  const fbMap = extractFallbackProductReviewsMap(settingsRow);
  for (const [pid, list] of Object.entries(fbMap)) {
    if (!stats.has(pid)) {
      const summary = computeProductReviewSummary(list);
      if (summary.count > 0) {
        stats.set(pid, { average: summary.average, count: summary.count });
      }
    }
  }
  return stats;
}

async function fetchReviewsForProduct(
  productId: string,
  settingsRowInput?: Record<string, unknown> | null
): Promise<{ reviews: StoredProductReview[]; summary: ProductReviewSummary }> {
  const cleanPid = String(productId || '').trim();
  if (!cleanPid) {
    return { reviews: [], summary: computeProductReviewSummary([]) };
  }
  if (!supabaseAdmin) {
    const localMap = readLocalProductReviewsMap();
    const list = localMap[cleanPid] || [];
    return { reviews: list, summary: computeProductReviewSummary(list) };
  }

  if (canAttemptProductReviewsTable() && hasPendingFallbackProductReviews) {
    await syncFallbackProductReviewsToTable(settingsRowInput);
  }

  let tableList: StoredProductReview[] = [];
  if (canAttemptProductReviewsTable()) {
    try {
      const { data, error } = await supabaseAdmin
        .from('product_reviews')
        .select('id, product_id, reviewer_name, rating, title, comment, verified_purchase, created_at')
        .eq('product_id', cleanPid)
        .order('created_at', { ascending: false })
        .limit(200);
      if (!error && Array.isArray(data)) {
        tableList = data
          .map((row) => sanitizeProductReviewRecord(row, cleanPid))
          .filter((x): x is StoredProductReview => Boolean(x));
      } else if (error && isMissingProductReviewsTableError(error)) {
        markProductReviewsTableMissing();
      } else if (error) {
        console.warn('[Reviews] Product review read skipped:', error.message);
      }
    } catch (err) {
      if (isMissingProductReviewsTableError(err)) {
        markProductReviewsTableMissing();
      }
    }
  }

  if (!hasPendingFallbackProductReviews && tableList.length > 0) {
    return { reviews: tableList, summary: computeProductReviewSummary(tableList) };
  }

  const settingsRow = settingsRowInput || (await fetchStoreSettingsRow(supabaseAdmin, 'public').catch(() => null));
  const fbMap = extractFallbackProductReviewsMap(settingsRow);
  const fbList = fbMap[cleanPid] || [];
  if (fbList.length === 0) {
    return { reviews: tableList, summary: computeProductReviewSummary(tableList) };
  }
  const mergedById = new Map<string, StoredProductReview>();
  for (const rev of [...tableList, ...fbList]) {
    if (!mergedById.has(rev.id)) mergedById.set(rev.id, rev);
  }
  const mergedList = Array.from(mergedById.values())
    .sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime())
    .slice(0, 200);
  return { reviews: mergedList, summary: computeProductReviewSummary(mergedList) };
}

async function checkCustomerVerifiedPurchaseForProduct(
  customer: CustomerUserRecord | null,
  productId: string
): Promise<boolean> {
  if (!customer || !supabaseAdmin || !productId) return false;
  try {
    const orFilters: string[] = [];
    if (customer.id && ordersCustomerColumnsSupported) {
      orFilters.push(`customer_id.eq."${customer.id.replace(/"/g, '')}"`);
    }
    if (customer.whatsappNumber) {
      orFilters.push(`customer_phone_wa.eq."${customer.whatsappNumber.replace(/"/g, '')}"`);
    }
    if (customer.email && ordersCustomerColumnsSupported) {
      orFilters.push(`customer_email.ilike."${customer.email.replace(/"/g, '')}"`);
    }
    if (orFilters.length === 0) return false;
    const { data, error } = await supabaseAdmin
      .from('orders')
      .select('items, order_status')
      .or(orFilters.join(','))
      .limit(50);
    if (error || !Array.isArray(data)) return false;
    for (const orderRow of data as Array<Record<string, unknown>>) {
      const status = String(orderRow.order_status || '');
      if (status === 'Cancelled' || status === 'Refunded') continue;
      const items = Array.isArray(orderRow.items) ? orderRow.items : [];
      for (const item of items) {
        if (!item || typeof item !== 'object') continue;
        const rec = item as Record<string, unknown>;
        const pid = String(rec.productId || rec.id || '').trim();
        if (pid === productId) return true;
      }
    }
    return false;
  } catch {
    return false;
  }
}

async function insertProductReviewRecord(
  review: StoredProductReview,
  customerId = ''
): Promise<{ reviews: StoredProductReview[]; summary: ProductReviewSummary; updatedSettingsRow?: Record<string, unknown> }> {
  if (!supabaseAdmin) {
    const localMap = readLocalProductReviewsMap();
    const existing = localMap[review.product_id] || [];
    const nextList = [review, ...existing].slice(0, 200);
    localMap[review.product_id] = nextList;
    writeLocalProductReviewsMap(localMap);
    return { reviews: nextList, summary: computeProductReviewSummary(nextList) };
  }

  let savedToTable = false;
  if (canAttemptProductReviewsTable()) {
    try {
      const { error } = await supabaseAdmin.from('product_reviews').insert({
        id: review.id,
        product_id: review.product_id,
        customer_id: String(customerId || '').trim().slice(0, 100),
        reviewer_name: review.reviewer_name,
        rating: review.rating,
        title: review.title,
        comment: review.comment,
        verified_purchase: review.verified_purchase,
        created_at: review.created_at,
      });
      if (!error) {
        savedToTable = true;
      } else if (isMissingProductReviewsTableError(error)) {
        markProductReviewsTableMissing();
      } else {
        console.error('[Reviews] Insert into public.product_reviews failed:', error.message);
        throw error;
      }
    } catch (err) {
      if (isMissingProductReviewsTableError(err)) {
        markProductReviewsTableMissing();
      } else {
        throw err;
      }
    }
  }

  if (!savedToTable) {
    const settingsRow = await fetchStoreSettingsRow(supabaseAdmin, 'admin');
    const existingMap =
      settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
        ? { ...(settingsRow.delivery_state_prices as Record<string, unknown>) }
        : {};
    const fbReviews = extractFallbackProductReviewsMap(settingsRow);
    const prevList = fbReviews[review.product_id] || [];
    const nextList = [review, ...prevList].slice(0, 200);
    fbReviews[review.product_id] = nextList;
    existingMap.__productReviews = fbReviews;
    const { error: fbErr } = await supabaseAdmin
      .from('store_settings')
      .update({ delivery_state_prices: existingMap, updated_at: new Date().toISOString() })
      .eq('id', 'default');
    if (fbErr) throw fbErr;
    hasPendingFallbackProductReviews = true;
    return {
      reviews: nextList,
      summary: computeProductReviewSummary(nextList),
      updatedSettingsRow: { ...settingsRow, delivery_state_prices: existingMap },
    };
  }

  if (hasPendingFallbackProductReviews) {
    await syncFallbackProductReviewsToTable();
  }
  return fetchReviewsForProduct(review.product_id);
}
const NOTICE_COLUMNS = 'id, message, sort_order, is_active';
const STORE_SETTINGS_PUBLIC_COLUMNS_BASE =
  'id, whatsapp_number, delivery_default_price, delivery_state_prices, social_links, updated_at';
const STORE_SETTINGS_ADMIN_COLUMNS_BASE =
  'id, whatsapp_number, delivery_default_price, delivery_state_prices, social_links, order_deletion_locked, updated_at';
let storeSettingsYoutubeShortsColumnSupported = true;
let storeSettingsHomeBannersColumnSupported = true;
let storeSettingsStaffPermissionsColumnSupported = true;
function isMissingYoutubeShortsColumnError(err: unknown): boolean {
  return isMissingColumnNamedError(err, 'youtube_shorts');
}
function isMissingHomeBannersColumnError(err: unknown): boolean {
  return isMissingColumnNamedError(err, 'home_banners');
}
function isMissingStaffPermissionsColumnError(err: unknown): boolean {
  return isMissingColumnNamedError(err, 'staff_permissions');
}
function getStoreSettingsColumns(scope: 'public' | 'admin'): string {
  const cols = [
    scope === 'public' ? STORE_SETTINGS_PUBLIC_COLUMNS_BASE : STORE_SETTINGS_ADMIN_COLUMNS_BASE,
  ];
  if (storeSettingsYoutubeShortsColumnSupported) cols.push('youtube_shorts');
  if (storeSettingsHomeBannersColumnSupported) cols.push('home_banners');
  if (scope === 'admin' && storeSettingsStaffPermissionsColumnSupported) {
    cols.push('staff_permissions');
  }
  return cols.join(', ');
}
function detectAndDisableUnsupportedSettingsColumn(err: unknown): boolean {
  let changed = false;
  if (storeSettingsYoutubeShortsColumnSupported && isMissingYoutubeShortsColumnError(err)) {
    storeSettingsYoutubeShortsColumnSupported = false;
    changed = true;
  }
  if (storeSettingsHomeBannersColumnSupported && isMissingHomeBannersColumnError(err)) {
    storeSettingsHomeBannersColumnSupported = false;
    changed = true;
  }
  if (storeSettingsStaffPermissionsColumnSupported && isMissingStaffPermissionsColumnError(err)) {
    storeSettingsStaffPermissionsColumnSupported = false;
    changed = true;
  }
  return changed;
}
const ORDER_ADMIN_COLUMNS_BASE =
  'id, order_number, created_at, updated_at, customer_name, customer_phone, customer_phone_wa, door_number, street_name, town_village, city_name, delivery_state, pincode, delivery_notes, delivery_address, items, total_units, items_subtotal, delivery_charge, subtotal, total_savings, order_status, payment_status, payment_mode, payment_utr, payment_send_count, last_payment_requested_at, paid_at, dispatch_details, dispatched_at, cancellation_reason, cancelled_at, refund_details, refunded_at, activity_log';
let ordersCustomerColumnsSupported = true;
let ordersRazorpayColumnsSupported = true;
let ordersAssignmentColumnsSupported = true;
let ordersGstColumnsSupported = true;
let ordersCreditNoteColumnsSupported = true;
let ordersPackingColumnsSupported = true;
let ordersPackedReadyColumnsSupported = true;
function getOrderAdminColumns(): string {
  const cols = [ORDER_ADMIN_COLUMNS_BASE];
  if (ordersCustomerColumnsSupported) {
    cols.push('customer_id, customer_email');
  }
  if (ordersRazorpayColumnsSupported) {
    cols.push('razorpay_order_id, razorpay_payment_id');
  }
  if (ordersAssignmentColumnsSupported) {
    cols.push('assigned_staff_id, assigned_staff_username, assigned_at');
  }
  if (ordersGstColumnsSupported) {
    cols.push(
      'customer_gstin, seller_state, taxable_subtotal, cgst_total, sgst_total, igst_total, total_gst, gst_breakdown, invoice_number'
    );
  }
  if (ordersCreditNoteColumnsSupported) {
    cols.push(
      'customer_business_name, credit_note_number, credit_note_date, credit_note_reason, credit_note_breakdown'
    );
  }
  if (ordersPackingColumnsSupported) {
    cols.push('to_be_packed, to_be_packed_at');
  }
  if (ordersPackedReadyColumnsSupported) {
    cols.push('packed_ready, packed_ready_at');
  }
  return cols.join(', ');
}
function detectAndDisableUnsupportedOrderColumn(err: unknown): boolean {
  let changed = false;
  if (
    ordersCustomerColumnsSupported &&
    (isMissingColumnNamedError(err, 'customer_id') ||
      isMissingColumnNamedError(err, 'customer_email'))
  ) {
    ordersCustomerColumnsSupported = false;
    changed = true;
  }
  if (
    ordersRazorpayColumnsSupported &&
    (isMissingColumnNamedError(err, 'razorpay_order_id') ||
      isMissingColumnNamedError(err, 'razorpay_payment_id'))
  ) {
    ordersRazorpayColumnsSupported = false;
    changed = true;
  }
  if (
    ordersAssignmentColumnsSupported &&
    (isMissingColumnNamedError(err, 'assigned_staff_id') ||
      isMissingColumnNamedError(err, 'assigned_staff_username') ||
      isMissingColumnNamedError(err, 'assigned_at'))
  ) {
    ordersAssignmentColumnsSupported = false;
    changed = true;
  }
  if (
    ordersGstColumnsSupported &&
    (isMissingColumnNamedError(err, 'customer_gstin') ||
      isMissingColumnNamedError(err, 'seller_state') ||
      isMissingColumnNamedError(err, 'taxable_subtotal') ||
      isMissingColumnNamedError(err, 'cgst_total') ||
      isMissingColumnNamedError(err, 'sgst_total') ||
      isMissingColumnNamedError(err, 'igst_total') ||
      isMissingColumnNamedError(err, 'total_gst') ||
      isMissingColumnNamedError(err, 'gst_breakdown') ||
      isMissingColumnNamedError(err, 'invoice_number'))
  ) {
    ordersGstColumnsSupported = false;
    changed = true;
  }
  if (
    ordersCreditNoteColumnsSupported &&
    (isMissingColumnNamedError(err, 'customer_business_name') ||
      isMissingColumnNamedError(err, 'credit_note_number') ||
      isMissingColumnNamedError(err, 'credit_note_date') ||
      isMissingColumnNamedError(err, 'credit_note_reason') ||
      isMissingColumnNamedError(err, 'credit_note_breakdown'))
  ) {
    ordersCreditNoteColumnsSupported = false;
    changed = true;
  }
  if (
    ordersPackingColumnsSupported &&
    (isMissingColumnNamedError(err, 'to_be_packed') ||
      isMissingColumnNamedError(err, 'to_be_packed_at'))
  ) {
    ordersPackingColumnsSupported = false;
    changed = true;
  }
  if (
    ordersPackedReadyColumnsSupported &&
    (isMissingColumnNamedError(err, 'packed_ready') ||
      isMissingColumnNamedError(err, 'packed_ready_at'))
  ) {
    ordersPackedReadyColumnsSupported = false;
    changed = true;
  }
  return changed;
}
function getCourierColumns(): string {
  return 'id, name, tracking_url_template, address, customer_care_phone, created_at, updated_at';
}
const ADMIN_NOTIFICATION_COLUMNS =
  'id, order_id, category, severity, badge, title, message, is_read, created_at';

const DEFAULT_PAGE_LIMIT = 24;
const MAX_PAGE_LIMIT = 24;

function parsePaginationParams(
  query: Record<string, unknown>,
  defaultLimit = DEFAULT_PAGE_LIMIT,
  maxLimit = MAX_PAGE_LIMIT
): { page: number; limit: number; from: number; to: number } {
  const rawPage = Number(query?.page);
  const page = Number.isFinite(rawPage) && rawPage >= 1 ? Math.floor(rawPage) : 1;
  const rawLimit = Number(query?.limit);
  const safeDefault = Math.min(maxLimit, Math.max(1, defaultLimit));
  const limit =
    Number.isFinite(rawLimit) && rawLimit >= 1 ? Math.min(maxLimit, Math.floor(rawLimit)) : safeDefault;
  const from = (page - 1) * limit;
  const to = from + limit - 1;
  return { page, limit, from, to };
}

function toStoreListProduct(row: Record<string, unknown>) {
  const norm = normalizeServerProduct(row);
  const {
    description: _omittedDescription,
    cost_price: _omittedCostPrice,
    cost_gst_mode: _omittedCostGstMode,
    ...rest
  } = norm;
  return rest;
}

function toAdminListProduct(row: Record<string, unknown>) {
  const norm = normalizeServerProduct(row);
  const { description: _omittedDescription, ...rest } = norm;
  return rest;
}

async function fetchStoreSettingsRow(
  client: SupabaseClient,
  scope: 'public' | 'admin' = 'admin'
): Promise<Record<string, unknown>> {
  let { data, error } = await client
    .from('store_settings')
    .select(getStoreSettingsColumns(scope))
    .eq('id', 'default')
    .maybeSingle();

  for (let attempt = 0; attempt < 2 && error && detectAndDisableUnsupportedSettingsColumn(error); attempt++) {
    const retry = await client
      .from('store_settings')
      .select(getStoreSettingsColumns(scope))
      .eq('id', 'default')
      .maybeSingle();
    data = retry.data;
    error = retry.error;
  }

  if (error) throw error;
  if (data) return data as unknown as Record<string, unknown>;

  const fallback: Record<string, unknown> = {
    id: 'default',
    whatsapp_number: '919876543210',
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
    .select(CATEGORY_COLUMNS)
    .order('sort_order', { ascending: true })
    .order('name', { ascending: true })
    .limit(100);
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

function sanitizeGstRuleRecord(r: Record<string, unknown>, fallbackSortOrder = 0): GstCategoryRule {
  const ruleType: 'fixed' | 'threshold' =
    String(r.rule_type || '').toLowerCase() === 'threshold' ? 'threshold' : 'fixed';
  const cleanFixed =
    ruleType === 'fixed'
      ? Math.min(100, Math.max(0, Number((Number(r.fixed_rate ?? r.low_rate ?? 5) || 0).toFixed(2))))
      : null;
  const thresholdAmt = Math.max(0, Math.round(Number(r.threshold_amount ?? 2500) || 0));
  const lowRate =
    ruleType === 'fixed'
      ? (cleanFixed ?? 5)
      : Math.min(100, Math.max(0, Number((Number(r.low_rate ?? 5) || 0).toFixed(2))));
  const highRate =
    ruleType === 'fixed'
      ? (cleanFixed ?? 5)
      : Math.min(100, Math.max(0, Number((Number(r.high_rate ?? 18) || 0).toFixed(2))));
  const cleanHsn = String(r.hsn_code || '')
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, '')
    .slice(0, 16);
  return {
    id: String(r.id || '').trim(),
    name: String(r.name || '').trim().slice(0, 100) || 'GST Rule',
    rule_type: ruleType,
    hsn_code: cleanHsn,
    fixed_rate: cleanFixed,
    threshold_amount: thresholdAmt,
    low_rate: lowRate,
    high_rate: highRate,
    sort_order: Number.isFinite(Number(r.sort_order)) ? Math.round(Number(r.sort_order)) : fallbackSortOrder,
  };
}

function sortGstCategoryRules(rules: GstCategoryRule[]): GstCategoryRule[] {
  return [...rules].sort((a, b) => {
    const orderDiff = (Number(a.sort_order) || 0) - (Number(b.sort_order) || 0);
    if (orderDiff !== 0) return orderDiff;
    return String(a.name || '').localeCompare(String(b.name || ''));
  });
}

function extractFallbackGstCategoriesFromSettingsRow(
  settingsRow: Record<string, unknown> | null | undefined
): GstCategoryRule[] {
  const stateMap =
    settingsRow && settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
      ? (settingsRow.delivery_state_prices as Record<string, unknown>)
      : {};
  const rawArr = stateMap.__gstCategories;
  if (!Array.isArray(rawArr) || rawArr.length === 0) return [];
  const mapped = rawArr
    .filter((r) => r && typeof r === 'object')
    .map((r, idx) => sanitizeGstRuleRecord(r as Record<string, unknown>, idx + 1))
    .filter((r) => Boolean(r.id));
  return mapped.length > 0 ? sortGstCategoryRules(mapped) : [];
}

async function persistFallbackGstCategories(rules: GstCategoryRule[]): Promise<void> {
  if (!supabaseAdmin) return;
  const settingsRow = await fetchStoreSettingsRow(supabaseAdmin, 'admin');
  const existingMap =
    settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
      ? { ...(settingsRow.delivery_state_prices as Record<string, unknown>) }
      : {};
  existingMap.__gstCategories = sortGstCategoryRules(rules);
  const { error } = await supabaseAdmin
    .from('store_settings')
    .update({ delivery_state_prices: existingMap, updated_at: new Date().toISOString() })
    .eq('id', 'default');
  if (error) throw error;
}

async function fetchGstCategories(
  client: SupabaseClient | null,
  cachedSettingsRow?: Record<string, unknown> | null
): Promise<GstCategoryRule[]> {
  if (!client) {
    latestKnownGstCategories = [...DEFAULT_GST_CATEGORIES];
    return [...DEFAULT_GST_CATEGORIES];
  }
  if (!gstCategoriesTableSupported) {
    try {
      const settingsRow = cachedSettingsRow || (await fetchStoreSettingsRow(client, 'public'));
      const fbRules = extractFallbackGstCategoriesFromSettingsRow(settingsRow as Record<string, unknown>);
      const resolved = fbRules.length > 0 ? fbRules : [...DEFAULT_GST_CATEGORIES];
      latestKnownGstCategories = resolved;
      return resolved;
    } catch {
      latestKnownGstCategories = [...DEFAULT_GST_CATEGORIES];
      return [...DEFAULT_GST_CATEGORIES];
    }
  }
  try {
    const { data, error } = await client
      .from('gst_categories')
      .select('id, name, rule_type, hsn_code, fixed_rate, threshold_amount, low_rate, high_rate, sort_order')
      .order('sort_order', { ascending: true })
      .order('name', { ascending: true })
      .limit(100);
    if (error) {
      if (isMissingTableNamedError(error, 'gst_categories')) {
        gstCategoriesTableSupported = false;
        const settingsRow = await fetchStoreSettingsRow(client, 'public').catch(() => null);
        const fbRules = extractFallbackGstCategoriesFromSettingsRow(settingsRow as Record<string, unknown> | null);
        const resolved = fbRules.length > 0 ? fbRules : [...DEFAULT_GST_CATEGORIES];
        latestKnownGstCategories = resolved;
        return resolved;
      }
      return [...latestKnownGstCategories];
    }
    const rows = Array.isArray(data) ? (data as Array<Record<string, unknown>>) : [];
    if (rows.length === 0) {
      latestKnownGstCategories = [...DEFAULT_GST_CATEGORIES];
      return [...DEFAULT_GST_CATEGORIES];
    }
    const mapped = sortGstCategoryRules(
      rows
        .map((r, idx) => sanitizeGstRuleRecord(r, idx + 1))
        .filter((r) => Boolean(r.id))
    );
    const resolved = mapped.length > 0 ? mapped : [...DEFAULT_GST_CATEGORIES];
    latestKnownGstCategories = resolved;
    return resolved;
  } catch {
    return [...latestKnownGstCategories];
  }
}

const stTrackingMemoryCache = new Map<string, StCourierTrackingResult>();
const stTrackingInFlight = new Map<string, Promise<StCourierTrackingResult>>();
let stTrackingTableSupported = true;
let stPeriodicRefreshRunning = false;

function normalizeStAwb(raw: unknown): string {
  return String(raw || '').trim();
}

function isStCourierOrderDispatch(dispatchDetails: unknown): boolean {
  if (!dispatchDetails || typeof dispatchDetails !== 'object') return false;
  const d = dispatchDetails as Record<string, unknown>;
  return isStCourierPartnerInfo(
    String(d.courierName || ''),
    String(d.trackingLink || ''),
    d.courierCode,
    d.trackingMode
  );
}

function readLocalStTrackingMap(): Record<string, StCourierTrackingResult> {
  if (isVercel) return {};
  try {
    if (!fs.existsSync(ST_TRACKING_STORE_FILE)) return {};
    const parsed = JSON.parse(fs.readFileSync(ST_TRACKING_STORE_FILE, 'utf8'));
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, StCourierTrackingResult>;
    }
  } catch {
    // ignore corrupt local cache file
  }
  return {};
}

function writeLocalStTrackingRecord(record: StCourierTrackingResult): void {
  stTrackingMemoryCache.set(record.awb, record);
  if (isVercel) return;
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    const store = readLocalStTrackingMap();
    store[record.awb] = record;
    const tmp = `${ST_TRACKING_STORE_FILE}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(store, null, 2), { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmp, ST_TRACKING_STORE_FILE);
  } catch {
    // non-fatal local disk write failure
  }
}

function mapTrackingRowToResult(row: Record<string, unknown>): StCourierTrackingResult {
  const rawTimeline = Array.isArray(row.timeline) ? row.timeline : [];
  const timeline = rawTimeline
    .filter((ev): ev is Record<string, unknown> => Boolean(ev && typeof ev === 'object'))
    .map((ev) => ({
      date: String(ev.date || ''),
      time: String(ev.time || ''),
      status: String(ev.status || ''),
      location: String(ev.location || ''),
      notes: String(ev.notes || ''),
    }));

  return {
    awb: String(row.awb || ''),
    headingText: String(row.heading_text ?? row.headingText ?? ''),
    currentStatus: String(row.current_status ?? row.currentStatus ?? 'Unknown'),
    currentLocation: String(row.current_location ?? row.currentLocation ?? ''),
    isDelivered: Boolean(row.is_delivered ?? row.isDelivered),
    timeline,
    checkedAt: String(row.checked_at ?? row.checkedAt ?? ''),
  };
}

function isStTrackingCacheFresh(record: StCourierTrackingResult | null): boolean {
  if (!record) return false;
  if (record.isDelivered) return true;
  const checkedMs = Date.parse(record.checkedAt || '');
  if (!Number.isFinite(checkedMs)) return false;
  return Date.now() - checkedMs < ST_TRACKING_CACHE_TTL_MS;
}

async function getStoredStTracking(awb: string): Promise<StCourierTrackingResult | null> {
  const cleanAwb = normalizeStAwb(awb);
  if (!ST_AWB_REGEX.test(cleanAwb)) return null;

  if (supabaseAdmin && stTrackingTableSupported) {
    try {
      const { data, error } = await supabaseAdmin
        .from('shipment_tracking')
        .select(
          'awb, courier, heading_text, current_status, current_location, is_delivered, timeline, checked_at'
        )
        .eq('awb', cleanAwb)
        .maybeSingle();

      if (error) {
        const diag = getSupabaseDiagnostic(error);
        if (diag.schemaMissing) {
          stTrackingTableSupported = false;
        } else {
          console.warn(`[ST Courier DB] Read failed for ${cleanAwb}: ${diag.friendlyMessage}`);
        }
      } else if (data) {
        const mapped = mapTrackingRowToResult(data as Record<string, unknown>);
        stTrackingMemoryCache.set(cleanAwb, mapped);
        return mapped;
      }
    } catch (err) {
      console.warn('[ST Courier DB] Unexpected read error:', err);
    }
  }

  // Fallback check inside orders.dispatch_details if shipment_tracking table is not created yet
  if (supabaseAdmin) {
    try {
      const { data } = await supabaseAdmin
        .from('orders')
        .select('id, dispatch_details')
        .eq('dispatch_details->>awbNumber', cleanAwb)
        .limit(1)
        .maybeSingle();

      const rawDispatch = (data as Record<string, unknown> | null)?.dispatch_details;
      if (rawDispatch && typeof rawDispatch === 'object') {
        const stTracking = (rawDispatch as Record<string, unknown>).stTracking;
        if (stTracking && typeof stTracking === 'object') {
          const mapped = mapTrackingRowToResult({
            awb: cleanAwb,
            ...(stTracking as Record<string, unknown>),
          });
          if (mapped.checkedAt) {
            stTrackingMemoryCache.set(cleanAwb, mapped);
            return mapped;
          }
        }
      }
    } catch {
      // ignore fallback query failure
    }
  }

  const memHit = stTrackingMemoryCache.get(cleanAwb);
  if (memHit) return memHit;

  const diskMap = readLocalStTrackingMap();
  const diskHit = diskMap[cleanAwb] || null;
  if (diskHit) {
    stTrackingMemoryCache.set(cleanAwb, diskHit);
  }
  return diskHit;
}

async function syncOrderDispatchWithStTracking(result: StCourierTrackingResult): Promise<void> {
  if (!supabaseAdmin) return;
  try {
    const { data, error } = await supabaseAdmin
      .from('orders')
      .select('id, dispatch_details')
      .eq('dispatch_details->>awbNumber', result.awb)
      .limit(20);

    if (error || !Array.isArray(data) || data.length === 0) return;

    for (const row of data) {
      const rec = row as Record<string, unknown>;
      const orderId = String(rec.id || '').trim();
      const dispatch =
        rec.dispatch_details && typeof rec.dispatch_details === 'object'
          ? (rec.dispatch_details as Record<string, unknown>)
          : null;
      if (!orderId || !dispatch) continue;

      const updatedDispatch = {
        ...dispatch,
        stTracking: {
          awb: result.awb,
          headingText: result.headingText,
          currentStatus: result.currentStatus,
          currentLocation: result.currentLocation,
          isDelivered: result.isDelivered,
          timeline: result.timeline,
          checkedAt: result.checkedAt,
        },
      };

      await supabaseAdmin.from('orders').update({ dispatch_details: updatedDispatch }).eq('id', orderId);
    }
  } catch {
    // non-fatal sync
  }
}

async function saveStoredStTracking(result: StCourierTrackingResult): Promise<void> {
  writeLocalStTrackingRecord(result);

  if (supabaseAdmin && stTrackingTableSupported) {
    try {
      const { error } = await supabaseAdmin.from('shipment_tracking').upsert(
        {
          awb: result.awb,
          courier: 'stcourier',
          heading_text: result.headingText,
          current_status: result.currentStatus,
          current_location: result.currentLocation,
          is_delivered: result.isDelivered,
          timeline: result.timeline,
          checked_at: result.checkedAt,
        },
        { onConflict: 'awb' }
      );

      if (error) {
        const diag = getSupabaseDiagnostic(error);
        if (diag.schemaMissing) {
          stTrackingTableSupported = false;
        } else {
          console.warn(`[ST Courier DB] Upsert failed for ${result.awb}: ${diag.friendlyMessage}`);
        }
      }
    } catch (err) {
      console.warn('[ST Courier DB] Unexpected upsert error:', err);
    }
  }

  await syncOrderDispatchWithStTracking(result);
}

async function fetchAndPersistStTracking(awb: string): Promise<StCourierTrackingResult> {
  const cleanAwb = normalizeStAwb(awb);
  const existingPromise = stTrackingInFlight.get(cleanAwb);
  if (existingPromise) {
    return existingPromise;
  }

  const job = (async () => {
    const result = await trackStCourierAwb(cleanAwb);
    await saveStoredStTracking(result);
    return result;
  })();

  stTrackingInFlight.set(cleanAwb, job);
  try {
    return await job;
  } finally {
    stTrackingInFlight.delete(cleanAwb);
  }
}

async function refreshActiveStCourierShipments(): Promise<{
  refreshedCount: number;
  updatedAwbs: string[];
}> {
  const awbSet = new Set<string>();
  const deliveredSet = new Set<string>();

  if (supabaseAdmin && stTrackingTableSupported) {
    try {
      const { data: activeRows, error: activeErr } = await supabaseAdmin
        .from('shipment_tracking')
        .select('awb, is_delivered')
        .eq('is_delivered', false)
        .order('checked_at', { ascending: true })
        .limit(100);

      if (activeErr) {
        const diag = getSupabaseDiagnostic(activeErr);
        if (diag.schemaMissing) stTrackingTableSupported = false;
      } else {
        (activeRows || []).forEach((row) => {
          const awb = normalizeStAwb((row as Record<string, unknown>).awb);
          if (ST_AWB_REGEX.test(awb)) awbSet.add(awb);
        });
      }

      const { data: deliveredRows, error: deliveredErr } = await supabaseAdmin
        .from('shipment_tracking')
        .select('awb')
        .eq('is_delivered', true)
        .limit(500);

      if (!deliveredErr && Array.isArray(deliveredRows)) {
        deliveredRows.forEach((row) => {
          const awb = normalizeStAwb((row as Record<string, unknown>).awb);
          if (ST_AWB_REGEX.test(awb)) deliveredSet.add(awb);
        });
      }
    } catch (err) {
      console.warn('[ST Courier Refresh] Error listing shipment_tracking:', err);
    }
  }

  const nonStOrderAwbs = new Set<string>();

  if (supabaseAdmin) {
    try {
      const { data: orderRows } = await supabaseAdmin
        .from('orders')
        .select('dispatch_details')
        .eq('order_status', 'Dispatched')
        .limit(250);

      (orderRows || []).forEach((row) => {
        const dispatch = (row as Record<string, unknown>).dispatch_details as
          | Record<string, unknown>
          | null
          | undefined;
        if (!dispatch || typeof dispatch !== 'object') return;
        const awb = normalizeStAwb(dispatch.awbNumber);
        if (!ST_AWB_REGEX.test(awb)) return;
        if (!isStCourierOrderDispatch(dispatch)) {
          nonStOrderAwbs.add(awb);
          awbSet.delete(awb);
          return;
        }
        const stMeta =
          dispatch.stTracking && typeof dispatch.stTracking === 'object'
            ? (dispatch.stTracking as Record<string, unknown>)
            : null;
        if (stMeta?.isDelivered === true) {
          deliveredSet.add(awb);
          return;
        }
        awbSet.add(awb);
      });
    } catch (err) {
      console.warn('[ST Courier Refresh] Error listing dispatched orders:', err);
    }
  }

  // Include non-delivered local cache entries if any (unless switched to another courier)
  const localMap = readLocalStTrackingMap();
  Object.values(localMap).forEach((entry) => {
    const awb = normalizeStAwb(entry?.awb);
    if (!ST_AWB_REGEX.test(awb)) return;
    if (nonStOrderAwbs.has(awb)) return;
    if (entry.isDelivered) {
      deliveredSet.add(awb);
    } else {
      awbSet.add(awb);
    }
  });

  const activeAwbs = Array.from(awbSet).filter((awb) => !deliveredSet.has(awb) && !nonStOrderAwbs.has(awb));
  const updatedAwbs: string[] = [];

  for (let i = 0; i < activeAwbs.length; i += 1) {
    if (i > 0) {
      await new Promise((resolve) => setTimeout(resolve, 600));
    }
    const awb = activeAwbs[i];
    try {
      await fetchAndPersistStTracking(awb);
      updatedAwbs.push(awb);
    } catch (err) {
      console.warn(
        `[ST Courier Refresh] Failed refreshing AWB ${awb}:`,
        err instanceof Error ? err.message : err
      );
    }
  }

  return {
    refreshedCount: updatedAwbs.length,
    updatedAwbs,
  };
}

function isValidCronBearerToken(authHeader: unknown): boolean {
  const expectedSecret = stripWrappingQuotes(process.env.CRON_SECRET || '');
  if (!expectedSecret) return false;
  const raw = String(authHeader || '').trim();
  if (!raw.startsWith('Bearer ')) return false;
  const providedSecret = raw.slice('Bearer '.length).trim();
  if (!providedSecret) return false;
  const expectedBuf = Buffer.from(expectedSecret, 'utf8');
  const providedBuf = Buffer.from(providedSecret, 'utf8');
  if (expectedBuf.length !== providedBuf.length) return false;
  return crypto.timingSafeEqual(expectedBuf, providedBuf);
}

export function createApiApp(): express.Express {
  const app = express();
  app.set('trust proxy', 1);
  app.use(
    express.json({
      limit: '8mb',
      verify: (req, _res, buf) => {
        (req as express.Request & { rawBody?: Buffer }).rawBody = Buffer.from(buf);
      },
    })
  );

  // CSRF / Origin check for state-changing API requests
  app.use(['/api/admin', '/api/staff', '/api/customer'], (req, res, next) => {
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
  const STORE_BOOTSTRAP_CACHE_TTL_MS = 15 * 1000;
  const ADMIN_BOOTSTRAP_CACHE_TTL_MS = 15 * 1000;
  const ORDER_LOOKUP_CACHE_TTL_MS = 5 * 60 * 1000;
  const STORE_PROBE_COOLDOWN_MS = 5 * 1000;
  const ADMIN_PROBE_COOLDOWN_MS = 5 * 1000;
  const PUBLIC_FRESH_MIN_INTERVAL_MS = 1500;
  const PUBLIC_CDN_CACHE_CONTROL =
    'public, max-age=0, must-revalidate, s-maxage=3, stale-if-error=86400';
  const PUBLIC_EDGE_ONLY_CACHE_CONTROL =
    'public, s-maxage=3, stale-if-error=86400';
  const PRIVATE_ADMIN_CACHE_CONTROL = 'private, no-cache';

  type StoreListProduct = ReturnType<typeof toStoreListProduct> & {
    hidden?: boolean;
    restocked_at?: string | null;
  };
  type AdminListProduct = ReturnType<typeof toAdminListProduct> & {
    hidden?: boolean;
    restocked_at?: string | null;
  };

  interface PaginationMeta {
    page: number;
    limit: number;
    total: number;
    hasMore: boolean;
  }

  interface StoreDbFp {
    pCount: number;
    pMs: number;
    sMs: number;
    nCount: number;
    catHash: string;
  }
  interface AdminDbFp {
    oCount: number;
    oMs: number;
    pCount: number;
    pMs: number;
    sMs: number;
    catHash: string;
  }

  interface StoreBootstrapData {
    supabaseConfigured: true;
    version: number;
    dbFp?: StoreDbFp;
    products: StoreListProduct[];
    pagination: {
      products: PaginationMeta;
    };
    categories: { saree: string[]; blouse: string[] };
    gstCategories?: GstCategoryRule[];
    categoryImages: Record<string, string>;
    hiddenCategories: string[];
    bestSellerIds?: string[];
    notices: string[];
    customerNotifications?: CustomerNotificationItem[];
    settings: {
      whatsappNumber: string;
      socialLinks: StoreSocialLinks;
      youtubeShorts: StoreYoutubeShort[];
      homeBanners: StoreHomeBanner[];
      hiddenCategories: string[];
      sellerTaxProfile?: SellerTaxProfile;
      shippingGstRule?: ShippingGstRule;
      deliveryCharges: {
        defaultPrice: number;
        statePrices: Record<string, unknown>;
      };
    };
  }

  interface AdminBootstrapData extends Omit<StoreBootstrapData, 'settings' | 'pagination' | 'products'> {
    dbToken?: string | null;
    r2Configured?: boolean;
    products: AdminListProduct[];
    pagination: {
      products: PaginationMeta;
      orders: PaginationMeta;
    };
    orders: Array<ReturnType<typeof mapOrderRowToClient>>;
    couriers: Array<ReturnType<typeof mapCourierRowToClient>>;
    notifications: Array<{
      id: string;
      dedupeKey?: string;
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

  let storeBootstrapCache: StoreBootstrapCacheEntry | null = null;
  let lastGoodStoreBootstrapCache: StoreBootstrapCacheEntry | null = null;
  let adminBootstrapCache: AdminBootstrapCacheEntry | null = null;
  let rawSettingsCache: { row: Record<string, unknown>; cachedAt: number } | null = null;
  const storeQueryCache = new Map<string, { expiresAt: number; payloadJson: string; etag: string }>();
  const storeProductDetailCache = new Map<string, { expiresAt: number; payloadJson: string; etag: string }>();

  let storeFetchInFlight: Promise<StoreBootstrapCacheEntry> | null = null;
  let adminFetchInFlight: Promise<AdminBootstrapCacheEntry> | null = null;

  let lastStoreDbFp: StoreDbFp | null = null;
  let lastAdminDbFp: AdminDbFp | null = null;
  let storeFpNeedsReseed = false;
  let adminFpNeedsReseed = false;
  let lastStoreProbeAt = 0;
  let lastAdminProbeAt = 0;
  let lastStoreSupabaseBuiltAt = 0;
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

  function computeCategoriesFingerprintHash(
    categories: { saree: string[]; blouse: string[] },
    categoryImages: Record<string, string>
  ): string {
    const entries: string[] = [];
    const sarees = Array.isArray(categories?.saree) ? [...categories.saree].sort() : [];
    const blouses = Array.isArray(categories?.blouse) ? [...categories.blouse].sort() : [];
    for (const name of sarees) {
      const key = `saree::${name}`;
      entries.push(`${key}=${String(categoryImages?.[key] || '')}`);
    }
    for (const name of blouses) {
      const key = `blouse::${name}`;
      entries.push(`${key}=${String(categoryImages?.[key] || '')}`);
    }
    return crypto.createHash('md5').update(entries.join('|')).digest('hex').slice(0, 12);
  }

  function storeFpEqual(a: StoreDbFp, b: StoreDbFp): boolean {
    return (
      a.pCount === b.pCount &&
      a.pMs === b.pMs &&
      a.sMs === b.sMs &&
      a.nCount === b.nCount &&
      a.catHash === b.catHash
    );
  }

  function adminFpEqual(a: AdminDbFp, b: AdminDbFp): boolean {
    return (
      a.oCount === b.oCount &&
      a.oMs === b.oMs &&
      a.pCount === b.pCount &&
      a.pMs === b.pMs &&
      a.sMs === b.sMs &&
      a.catHash === b.catHash
    );
  }

  let lastR2BootstrapPublishedAt = '';

  function computeShortPayloadHash(payloadJson: string): string {
    return crypto.createHash('md5').update(payloadJson).digest('hex').slice(0, 10);
  }

  function rebuildStoreCacheFromData(data: StoreBootstrapData): void {
    const resolvedDbFp = data.dbFp || lastStoreDbFp || undefined;
    const nextData: StoreBootstrapData = {
      ...data,
      version: storeVersion,
      gstCategories:
        Array.isArray(data.gstCategories) && data.gstCategories.length > 0
          ? data.gstCategories
          : [...DEFAULT_GST_CATEGORIES],
      settings: {
        ...(data.settings || {}),
        sellerTaxProfile:
          data.settings && data.settings.sellerTaxProfile
            ? data.settings.sellerTaxProfile
            : { ...DEFAULT_SELLER_TAX_PROFILE },
        shippingGstRule: normalizeShippingGstRule(
          data.settings && data.settings.shippingGstRule
        ),
      },
      ...(resolvedDbFp ? { dbFp: resolvedDbFp } : {}),
    };
    const payloadJson = JSON.stringify(nextData);
    const now = Date.now();
    storeBootstrapCache = {
      version: storeVersion,
      expiresAt: now + STORE_BOOTSTRAP_CACHE_TTL_MS,
      cachedAt: now,
      payloadJson,
      etag: `W/"store-${storeVersion}-${computeShortPayloadHash(payloadJson)}"`,
      data: nextData,
    };
    lastGoodStoreBootstrapCache = storeBootstrapCache;
  }

  function formatAdminDbToken(fp: AdminDbFp | null): string | null {
    if (!fp) return null;
    return `${fp.oCount}:${fp.oMs}:${fp.pCount}:${fp.pMs}:${fp.sMs}:${fp.catHash}`;
  }

  function rebuildAdminCacheFromData(data: AdminBootstrapData): void {
    const resolvedDbToken = formatAdminDbToken(lastAdminDbFp) ?? data.dbToken ?? null;
    const nextData: AdminBootstrapData = {
      ...data,
      version: adminVersion,
      dbToken: resolvedDbToken,
      r2Configured: isR2Configured(),
    };
    const payloadJson = JSON.stringify(nextData);
    const now = Date.now();
    adminBootstrapCache = {
      version: adminVersion,
      expiresAt: now + ADMIN_BOOTSTRAP_CACHE_TTL_MS,
      cachedAt: now,
      payloadJson,
      etag: `W/"admin-${adminVersion}-${resolvedDbToken || '0'}"`,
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

  let r2CatalogSyncInFlight: Promise<void> | null = null;
  let r2CatalogSyncPending = false;
  let r2CatalogSyncPendingData: StoreBootstrapData | undefined;
  let r2CatalogDirty = false;

  async function publishStoreBootstrapToR2(data: StoreBootstrapData): Promise<void> {
    if (!isR2Configured()) return;
    const publishedAt = new Date().toISOString();
    const resolvedDbFp = data.dbFp || lastStoreDbFp || undefined;
    const payload = JSON.stringify({
      ...data,
      ...(resolvedDbFp ? { dbFp: resolvedDbFp } : {}),
      publishedAt,
    });
    await r2PutObject(
      R2_CATALOG_KEY,
      Buffer.from(payload, 'utf8'),
      'application/json; charset=utf-8',
      'no-store, max-age=0'
    );
    lastR2BootstrapPublishedAt = publishedAt;
    r2CatalogDirty = false;
  }

  function scheduleR2CatalogRefresh(existingData?: StoreBootstrapData): Promise<void> {
    if (!isR2Configured() || !supabaseAdmin) {
      return Promise.resolve();
    }
    r2CatalogDirty = true;
    if (r2CatalogSyncInFlight) {
      r2CatalogSyncPending = true;
      r2CatalogSyncPendingData = existingData;
      return r2CatalogSyncInFlight;
    }

    let currentData = existingData;
    const run = (async () => {
      while (true) {
        r2CatalogSyncPending = false;
        r2CatalogSyncPendingData = undefined;
        try {
          if (currentData) {
            await publishStoreBootstrapToR2(currentData);
          } else {
            const built = await fetchAndBuildStoreBootstrap(true, { skipR2Publish: true });
            await publishStoreBootstrapToR2(built.data);
          }
        } catch (err) {
          r2CatalogDirty = true;
          console.warn('[R2] Catalog snapshot refresh skipped:', err instanceof Error ? err.message : err);
        }
        if (!r2CatalogSyncPending) break;
        currentData = r2CatalogSyncPendingData;
      }
    })().finally(() => {
      if (r2CatalogSyncInFlight === run) {
        r2CatalogSyncInFlight = null;
      }
    });
    r2CatalogSyncInFlight = run;
    return run;
  }

  async function flushR2CatalogSync(maxWaitMs = 8000): Promise<void> {
    if (!r2CatalogSyncInFlight) return;
    await Promise.race([
      r2CatalogSyncInFlight.catch(() => {}),
      new Promise<void>((resolve) => setTimeout(resolve, maxWaitMs)),
    ]);
  }

  function notifyStoreDataChanged(
    eventType = 'catalog-updated',
    extraPayload?: Record<string, unknown>,
    options?: { keepCaches?: boolean; reseedFp?: boolean; skipR2Publish?: boolean }
  ): void {
    storeVersion += 1;
    adminVersion += 1;
    if (isR2Configured()) {
      r2CatalogDirty = true;
    }
    if (!options?.keepCaches) {
      storeBootstrapCache = null;
      adminBootstrapCache = null;
      rawSettingsCache = null;
      storeQueryCache.clear();
      storeProductDetailCache.clear();
    }
    if (options?.reseedFp !== false) {
      storeFpNeedsReseed = true;
      adminFpNeedsReseed = true;
    }
    const ssePayload = { type: eventType, storeVersion, adminVersion, ...(extraPayload || {}) };
    broadcastSse(storeSseClients, ssePayload);
    broadcastSse(adminSseClients, ssePayload);
    if (!options?.skipR2Publish && isR2Configured() && supabaseAdmin) {
      void scheduleR2CatalogRefresh();
    }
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

  async function removeCustomerStockNotificationsForProduct(
    productId: string,
    categories: CustomerNotificationCategory[] = ['new_stock', 'restock', 'out_of_stock']
  ): Promise<void> {
    const cleanProdId = String(productId || '').trim();
    if (!cleanProdId || categories.length === 0) return;
    await deleteCustomerStockNotificationsInDb(supabaseAdmin, cleanProdId, categories);
    const catSet = new Set<CustomerNotificationCategory>(categories);
    if (storeBootstrapCache && Array.isArray(storeBootstrapCache.data.customerNotifications)) {
      const nextNotifs = storeBootstrapCache.data.customerNotifications.filter(
        (n) => !(n.productId === cleanProdId && catSet.has(n.category))
      );
      if (nextNotifs.length !== storeBootstrapCache.data.customerNotifications.length) {
        storeVersion += 1;
        storeQueryCache.clear();
        const nextRestockLookup = buildActiveRestockLookup(nextNotifs);
        rebuildStoreCacheFromData({
          ...storeBootstrapCache.data,
          products: storeBootstrapCache.data.products.map((p) => attachRestockedAtToProduct(p, nextRestockLookup)),
          customerNotifications: nextNotifs,
        });
        if (isR2Configured() && supabaseAdmin) {
          void scheduleR2CatalogRefresh(storeBootstrapCache.data);
        }
      }
    }
  }

  async function emitCustomerStoreNotification(
    input: Omit<CustomerNotificationItem, 'id' | 'createdAt'> & { tag?: string; badge?: string }
  ): Promise<CustomerNotificationItem> {
    const saved = await appendCustomerNotification(supabaseAdmin, {
      category: input.category,
      title: input.title,
      message: input.message,
      productId: input.productId,
      productSku: input.productSku,
      productImage: input.productImage,
      targetUrl: input.targetUrl,
    });

    storeVersion += 1;
    storeQueryCache.clear();
    if (storeBootstrapCache) {
      const prevNotifs = Array.isArray(storeBootstrapCache.data.customerNotifications)
        ? storeBootstrapCache.data.customerNotifications
        : [];
      const isStockAlert = saved.category !== 'notice' && Boolean(saved.productId);
      const nextNotifs = [
        saved,
        ...prevNotifs.filter((n) => {
          if (n.id === saved.id) return false;
          if (isStockAlert && n.category !== 'notice' && n.productId === saved.productId) {
            return false;
          }
          return true;
        }),
      ].slice(0, 50);
      const nextRestockLookup = buildActiveRestockLookup(nextNotifs);
      rebuildStoreCacheFromData({
        ...storeBootstrapCache.data,
        products: storeBootstrapCache.data.products.map((p) => attachRestockedAtToProduct(p, nextRestockLookup)),
        customerNotifications: nextNotifs,
      });
    }

    broadcastSse(storeSseClients, {
      type: 'customer-notification',
      storeVersion,
      notification: saved,
    });

    if (isR2Configured() && supabaseAdmin) {
      void scheduleR2CatalogRefresh(storeBootstrapCache?.data);
    }

    const badgeText =
      input.badge ||
      (saved.category === 'new_stock'
        ? 'New Stock'
        : saved.category === 'restock'
          ? 'Restock'
          : saved.category === 'out_of_stock'
            ? 'Out of Stock'
            : 'Notice Board');

    void sendCustomerWebPush({
      id: saved.id,
      category: saved.category,
      badge: badgeText,
      title: saved.title,
      body: saved.message,
      image: saved.productImage || undefined,
      tag: input.tag || `nc-cust-${saved.category}-${saved.id}`,
      url: saved.targetUrl,
      notification: saved,
    }).catch(() => {});

    return saved;
  }

  type WriteThroughProduct = Omit<ReturnType<typeof normalizeServerProduct>, 'cost_price' | 'cost_gst_mode'> & {
    cost_price?: number | null;
    cost_gst_mode?: 'inclusive' | 'exclusive';
  };

  function applyProductWriteThrough(
    action: 'upsert' | 'delete',
    productOrId: WriteThroughProduct | string,
    updatedAtMs?: number,
    options?: { isNewProduct?: boolean }
  ): void {
    storeVersion += 1;
    adminVersion += 1;
    storeQueryCache.clear();
    storeProductDetailCache.clear();

    const stripForStore = (prod: WriteThroughProduct): StoreListProduct => {
      const { description: _omitDesc, cost_price: _omitCost, cost_gst_mode: _omitCostMode, ...rest } = prod;
      return rest;
    };
    const stripForAdmin = (prod: WriteThroughProduct, prevList?: AdminListProduct[]): AdminListProduct => {
      const { description: _omitDesc, cost_price, cost_gst_mode, ...rest } = prod;
      const prevMatch = prevList?.find((p) => p.id === prod.id);
      const resolvedCost =
        cost_price !== undefined
          ? cost_price
          : (prevMatch?.cost_price ?? null);
      const resolvedCostGstMode =
        cost_gst_mode !== undefined
          ? cost_gst_mode
          : (prevMatch?.cost_gst_mode ?? 'inclusive');
      return { ...rest, cost_price: resolvedCost, cost_gst_mode: resolvedCostGstMode };
    };

    const patchList = <T extends { id: string; offer_zone?: boolean }>(
      list: T[],
      allowPrepend: boolean,
      mapper: (prod: WriteThroughProduct) => T
    ): T[] => {
      if (action === 'delete') {
        const targetId = String(productOrId);
        return list.filter((p) => p.id !== targetId);
      }
      const listProd = mapper(productOrId as WriteThroughProduct);
      const idx = list.findIndex((p) => p.id === listProd.id);
      if (idx >= 0) {
        const next = list.slice();
        next[idx] = listProd;
        return next;
      }
      if (allowPrepend || list.length < MAX_PAGE_LIMIT) {
        const merged = [listProd, ...list];
        if (merged.length <= MAX_PAGE_LIMIT) return merged;
        const head = merged.slice(0, MAX_PAGE_LIMIT);
        const headIds = new Set(head.map((p) => p.id));
        const pinnedTail = merged.slice(MAX_PAGE_LIMIT).filter((p) => p.offer_zone && !headIds.has(p.id));
        return [...head, ...pinnedTail];
      }
      if (listProd.offer_zone) {
        return [...list, listProd];
      }
      return list;
    };

    if (isR2Configured()) {
      r2CatalogDirty = true;
    }

    let nextStoreTotalProducts = lastStoreDbFp?.pCount ?? 0;
    let nextAdminTotalProducts = lastAdminDbFp?.pCount ?? 0;
    let needFullBootstrapRebuildForR2 = false;

    if (storeBootstrapCache) {
      const prevTotal = Number(storeBootstrapCache.data.pagination?.products?.total ?? storeBootstrapCache.data.products.length);
      const nextProducts = patchList(storeBootstrapCache.data.products, Boolean(options?.isNewProduct), stripForStore);
      let nextTotal = prevTotal;
      if (action === 'upsert' && options?.isNewProduct) {
        nextTotal = Math.max(nextProducts.length, prevTotal + 1);
      } else if (action === 'delete') {
        nextTotal = Math.max(nextProducts.length, prevTotal - 1);
        if (nextTotal > nextProducts.length && nextProducts.length < MAX_PAGE_LIMIT) {
          needFullBootstrapRebuildForR2 = true;
        }
      }
      nextStoreTotalProducts = nextTotal;

      if (action === 'upsert' && updatedAtMs && lastStoreDbFp) {
        lastStoreDbFp = {
          ...lastStoreDbFp,
          pCount: nextTotal,
          pMs: Math.max(lastStoreDbFp.pMs, updatedAtMs),
        };
      } else {
        storeFpNeedsReseed = true;
      }

      rebuildStoreCacheFromData({
        ...storeBootstrapCache.data,
        ...(lastStoreDbFp ? { dbFp: lastStoreDbFp } : {}),
        products: nextProducts,
        pagination: {
          products: {
            page: 1,
            limit: MAX_PAGE_LIMIT,
            total: nextTotal,
            hasMore: nextTotal > nextProducts.length,
          },
        },
      });
      if (needFullBootstrapRebuildForR2) {
        storeBootstrapCache = null;
      }
    } else if (action === 'upsert' && updatedAtMs && lastStoreDbFp) {
      nextStoreTotalProducts = options?.isNewProduct ? lastStoreDbFp.pCount + 1 : lastStoreDbFp.pCount;
      lastStoreDbFp = {
        ...lastStoreDbFp,
        pCount: nextStoreTotalProducts,
        pMs: Math.max(lastStoreDbFp.pMs, updatedAtMs),
      };
    } else {
      storeFpNeedsReseed = true;
    }

    if (adminBootstrapCache) {
      const prevAdminList = adminBootstrapCache.data.products;
      const prevAdminTotal = Number(adminBootstrapCache.data.pagination?.products?.total ?? prevAdminList.length);
      const nextProducts = patchList(prevAdminList, Boolean(options?.isNewProduct), (p) =>
        stripForAdmin(p, prevAdminList)
      );
      const nextAdminTotal =
        action === 'upsert' && options?.isNewProduct
          ? Math.max(nextProducts.length, prevAdminTotal + 1)
          : action === 'delete'
            ? Math.max(nextProducts.length, prevAdminTotal - 1)
            : prevAdminTotal;
      nextAdminTotalProducts = nextAdminTotal;

      if (action === 'upsert' && updatedAtMs && lastAdminDbFp) {
        lastAdminDbFp = {
          ...lastAdminDbFp,
          pCount: nextAdminTotal,
          pMs: Math.max(lastAdminDbFp.pMs, updatedAtMs),
        };
      } else {
        adminFpNeedsReseed = true;
      }

      rebuildAdminCacheFromData({
        ...adminBootstrapCache.data,
        products: nextProducts,
        pagination: {
          ...adminBootstrapCache.data.pagination,
          products: {
            page: 1,
            limit: MAX_PAGE_LIMIT,
            total: nextAdminTotal,
            hasMore: nextAdminTotal > nextProducts.length,
          },
        },
      });
    } else if (action === 'upsert' && updatedAtMs && lastAdminDbFp) {
      nextAdminTotalProducts = options?.isNewProduct ? lastAdminDbFp.pCount + 1 : lastAdminDbFp.pCount;
      lastAdminDbFp = {
        ...lastAdminDbFp,
        pCount: nextAdminTotalProducts,
        pMs: Math.max(lastAdminDbFp.pMs, updatedAtMs),
      };
    } else {
      adminFpNeedsReseed = true;
    }

    const storeSsePayload: Record<string, unknown> =
      action === 'upsert'
        ? {
            type: 'product-updated',
            storeVersion,
            adminVersion,
            product: stripForStore(productOrId as WriteThroughProduct),
          }
        : {
            type: 'product-deleted',
            storeVersion,
            adminVersion,
            productId: String(productOrId),
          };
    const adminSsePayload: Record<string, unknown> =
      action === 'upsert'
        ? {
            type: 'product-updated',
            storeVersion,
            adminVersion,
            product:
              (productOrId as WriteThroughProduct).cost_price !== undefined
                ? productOrId
                : {
                    ...(productOrId as WriteThroughProduct),
                    cost_price:
                      adminBootstrapCache?.data.products.find(
                        (p) => p.id === (productOrId as WriteThroughProduct).id
                      )?.cost_price ?? null,
                    cost_gst_mode:
                      (productOrId as WriteThroughProduct).cost_gst_mode ??
                      adminBootstrapCache?.data.products.find(
                        (p) => p.id === (productOrId as WriteThroughProduct).id
                      )?.cost_gst_mode ??
                      'inclusive',
                  },
          }
        : storeSsePayload;
    broadcastSse(storeSseClients, storeSsePayload);
    broadcastSse(adminSseClients, adminSsePayload);
    if (isR2Configured() && supabaseAdmin) {
      void scheduleR2CatalogRefresh(storeBootstrapCache?.data);
    }
  }

  async function getCachedAdminSettingsRow(
    maxAgeMs = STORE_BOOTSTRAP_CACHE_TTL_MS
  ): Promise<Record<string, unknown>> {
    if (!supabaseAdmin) throw new Error('Supabase not configured');
    if (
      rawSettingsCache &&
      Date.now() - rawSettingsCache.cachedAt < maxAgeMs &&
      rawSettingsCache.row.delivery_state_prices !== undefined
    ) {
      return rawSettingsCache.row;
    }
    const row = (await fetchStoreSettingsRow(supabaseAdmin, 'admin')) as Record<string, unknown>;
    rawSettingsCache = { row, cachedAt: Date.now() };
    return row;
  }

  async function enrichOrdersWithProductImages<T extends { items?: unknown }>(
    orders: T[],
    preloadedProducts?: Array<{ id?: unknown; sku?: unknown; title?: unknown; image_url?: unknown; images?: unknown }>
  ): Promise<T[]> {
    if (!Array.isArray(orders) || orders.length === 0) return orders;

    const candidateProducts: Array<{ id?: unknown; sku?: unknown; title?: unknown; image_url?: unknown; images?: unknown }> = [];
    if (Array.isArray(preloadedProducts) && preloadedProducts.length > 0) {
      candidateProducts.push(...preloadedProducts);
    }
    if (adminBootstrapCache?.data?.products?.length) {
      candidateProducts.push(...adminBootstrapCache.data.products);
    }
    if (storeBootstrapCache?.data?.products?.length) {
      candidateProducts.push(...storeBootstrapCache.data.products);
    }

    let lookup = buildProductOrderImageLookup(candidateProducts);
    const hasUnresolvedImage = orders.some((order) =>
      (Array.isArray(order.items) ? order.items : []).some((entry) => {
        if (!entry || typeof entry !== 'object') return false;
        const rec = entry as Record<string, unknown>;
        const existingImg = String(rec.image_url || rec.imageUrl || rec.image || '').trim();
        if (existingImg) return false;
        const pid = String(rec.productId || rec.id || '').trim();
        const sku = String(rec.sku || '').trim().toUpperCase();
        const title = String(rec.title || '').trim().toLowerCase();
        const matched =
          (pid && lookup.byId.get(pid)) ||
          (sku && lookup.bySku.get(sku)) ||
          (title && lookup.byTitle.get(title)) ||
          null;
        return !matched || !matched.image_url;
      })
    );

    if (hasUnresolvedImage && supabaseAdmin) {
      try {
        const missingIds = new Set<string>();
        const missingSkus = new Set<string>();
        for (const order of orders) {
          const rawItems = Array.isArray(order.items) ? order.items : [];
          for (const entry of rawItems) {
            if (!entry || typeof entry !== 'object') continue;
            const rec = entry as Record<string, unknown>;
            const existingImg = String(rec.image_url || rec.imageUrl || rec.image || '').trim();
            if (existingImg) continue;
            const pid = String(rec.productId || rec.id || '').trim();
            const sku = String(rec.sku || '').trim().toUpperCase();
            if (pid && !lookup.byId.has(pid)) missingIds.add(pid);
            if (sku && !lookup.bySku.has(sku)) missingSkus.add(sku);
          }
        }

        if (missingIds.size > 0 || missingSkus.size > 0) {
          const selectCols = (productsImagesColumnSupported ? 'id, sku, title, image_url, images' : 'id, sku, title, image_url') as '*';
          const queries: Array<PromiseLike<{ data: unknown[] | null; error: unknown }>> = [];
          if (missingIds.size > 0) {
            queries.push(
              supabaseAdmin
                .from('products')
                .select(selectCols)
                .in('id', Array.from(missingIds).slice(0, 100))
            );
          }
          if (missingSkus.size > 0) {
            queries.push(
              supabaseAdmin
                .from('products')
                .select(selectCols)
                .in('sku', Array.from(missingSkus).slice(0, 100))
            );
          }
          const [results, settingsForFb] = await Promise.all([
            Promise.all(queries),
            getCachedAdminSettingsRow().catch(() => null),
          ]);
          const fallbackMap = settingsForFb
            ? extractFallbackProductImagesMap(settingsForFb)
            : ({} as Record<string, string[]>);
          const fetchedProducts: Array<Record<string, unknown>> = [];
          for (const r of results) {
            if (r.error) continue;
            (r.data || []).forEach((row) => {
              const rec = row as Record<string, unknown>;
              const id = String(rec.id || '').trim();
              const fbImgs = id && Array.isArray(fallbackMap[id]) ? fallbackMap[id] : [];
              const rowImgs = Array.isArray(rec.images) ? rec.images : [];
              const mergedImgs = rowImgs.length > 0 ? rowImgs : fbImgs;
              const mergedPrimary = String(rec.image_url || (mergedImgs[0] ?? '') || '').trim();
              fetchedProducts.push({
                ...rec,
                image_url: mergedPrimary,
                images: mergedImgs,
              });
            });
          }
          if (fetchedProducts.length > 0) {
            candidateProducts.push(...fetchedProducts);
            lookup = buildProductOrderImageLookup(candidateProducts);
          }
        }
      } catch {
        // Keep best-effort product image lookup
      }
    }

    return enrichOrdersItemsWithLookup(orders, lookup);
  }

  async function enrichOrdersWithCustomerAccounts<
    T extends {
      customerId?: unknown;
      customerPhone?: unknown;
      customerPhoneWa?: unknown;
      customerEmail?: unknown;
    },
  >(orders: T[]): Promise<T[]> {
    if (!Array.isArray(orders) || orders.length === 0) return orders;
    try {
      const store = await readCustomerAuthStore();
      if (!store.customers || store.customers.length === 0) return orders;
      const byCustomerId = new Map<string, CustomerUserRecord>();
      for (const cust of store.customers) {
        if (cust.id) byCustomerId.set(cust.id, cust);
      }
      return orders.map((order) => {
        const cid = String(order.customerId || '').trim();
        if (!cid) return order;
        const cust = byCustomerId.get(cid);
        if (!cust) return order;
        const custPhone = normalizePhoneDigits(cust.whatsappNumber);
        if (!custPhone) return order;
        const custPhoneWa = custPhone.length === 10 ? `91${custPhone}` : custPhone;
        const custEmail = String(cust.email || cust.googleEmail || '').trim().toLowerCase();
        const curPhone = String(order.customerPhone || '').trim();
        const curPhoneWa = String(order.customerPhoneWa || '').trim();
        const curEmail = String(order.customerEmail || '').trim().toLowerCase();
        if (curPhone === custPhone && curPhoneWa === custPhoneWa && (!custEmail || curEmail === custEmail)) {
          return order;
        }
        return {
          ...order,
          customerPhone: custPhone,
          customerPhoneWa: custPhoneWa,
          ...(custEmail ? { customerEmail: custEmail } : {}),
        };
      });
    } catch {
      return orders;
    }
  }

  async function persistVisibilityUpdate(
    currentSettings: Record<string, unknown>,
    nextVis: StoreVisibilityState
  ): Promise<void> {
    if (!supabaseAdmin) return;
    writeVisibilityFallbackFile(nextVis);
    let freshSettings = currentSettings;
    try {
      freshSettings = (await fetchStoreSettingsRow(supabaseAdmin, 'admin')) as Record<string, unknown>;
    } catch {
      // fall back to passed settings row if transient read fails
    }
    const existingMap =
      freshSettings.delivery_state_prices && typeof freshSettings.delivery_state_prices === 'object'
        ? (freshSettings.delivery_state_prices as Record<string, unknown>)
        : {};
    const nextMap = { ...existingMap, __visibility: nextVis };
    rawSettingsCache = {
      row: { ...freshSettings, delivery_state_prices: nextMap },
      cachedAt: Date.now(),
    };
    const { error } = await supabaseAdmin
      .from('store_settings')
      .update({ delivery_state_prices: nextMap })
      .eq('id', 'default');
    if (error) throw error;
  }

  function applyCategoryWriteThrough(
    action: 'upsert' | 'rename' | 'delete' | 'visibility',
    payload: {
      type?: 'saree' | 'blouse';
      name?: string;
      imageUrl?: string;
      oldName?: string;
      newName?: string;
      fallbackName?: string;
      deleteProducts?: boolean;
      hiddenCategories?: string[];
    }
  ): void {
    storeVersion += 1;
    adminVersion += 1;
    storeQueryCache.clear();
    storeProductDetailCache.clear();

    const patchData = <T extends StoreBootstrapData>(data: T): T => {
      const catType = payload.type === 'saree' ? 'saree' : 'blouse';
      const nextCategories = {
        saree: data.categories.saree.slice(),
        blouse: data.categories.blouse.slice(),
      };
      const nextCategoryImages = { ...data.categoryImages };
      let nextHiddenCategories = Array.isArray(payload.hiddenCategories)
        ? payload.hiddenCategories.slice()
        : data.hiddenCategories.slice();
      let nextProducts = data.products;

      if (action === 'upsert' && payload.name) {
        const list = nextCategories[catType];
        if (!list.some((c) => c.toLowerCase() === payload.name!.toLowerCase())) {
          list.push(payload.name);
        }
        const key = `${catType}::${payload.name}`;
        if (payload.imageUrl) {
          nextCategoryImages[key] = payload.imageUrl;
        } else if (payload.imageUrl === '') {
          delete nextCategoryImages[key];
        }
      } else if (action === 'rename' && payload.oldName && payload.newName) {
        nextCategories[catType] = nextCategories[catType].map((c) =>
          c === payload.oldName ? payload.newName! : c
        );
        const oldKey = `${catType}::${payload.oldName}`;
        const newKey = `${catType}::${payload.newName}`;
        if (nextCategoryImages[oldKey]) {
          nextCategoryImages[newKey] = nextCategoryImages[oldKey];
          delete nextCategoryImages[oldKey];
        }
        if (!Array.isArray(payload.hiddenCategories)) {
          nextHiddenCategories = nextHiddenCategories.map((k) => (k === oldKey ? newKey : k));
        }
        nextProducts = data.products.map((p) =>
          p.category === catType && p.subcategory === payload.oldName
            ? { ...p, subcategory: payload.newName! }
            : p
        );
      } else if (action === 'delete' && payload.name) {
        nextCategories[catType] = nextCategories[catType].filter((c) => c !== payload.name);
        const catKey = `${catType}::${payload.name}`;
        delete nextCategoryImages[catKey];
        if (!Array.isArray(payload.hiddenCategories)) {
          nextHiddenCategories = nextHiddenCategories.filter((k) => k !== catKey);
        }
        if (payload.deleteProducts) {
          nextProducts = data.products.filter(
            (p) => !(p.category === catType && p.subcategory === payload.name)
          );
        } else if (payload.fallbackName && payload.fallbackName !== payload.name) {
          nextProducts = data.products.map((p) =>
            p.category === catType && p.subcategory === payload.name
              ? { ...p, subcategory: payload.fallbackName! }
              : p
          );
        }
      }

      return {
        ...data,
        categories: nextCategories,
        categoryImages: nextCategoryImages,
        hiddenCategories: nextHiddenCategories,
        products: nextProducts,
        settings: {
          ...data.settings,
          hiddenCategories: nextHiddenCategories,
        },
      };
    };

    if (storeBootstrapCache) {
      rebuildStoreCacheFromData(patchData(storeBootstrapCache.data));
    }
    if (adminBootstrapCache) {
      rebuildAdminCacheFromData(patchData(adminBootstrapCache.data));
    }

    if (isR2Configured()) {
      r2CatalogDirty = true;
    }

    if (storeBootstrapCache) {
      const patchedStore = patchData(storeBootstrapCache.data);
      const nextCatHash = computeCategoriesFingerprintHash(patchedStore.categories, patchedStore.categoryImages);
      if (lastStoreDbFp) {
        lastStoreDbFp = {
          ...lastStoreDbFp,
          catHash: nextCatHash,
        };
      } else {
        storeFpNeedsReseed = true;
      }
      rebuildStoreCacheFromData({
        ...patchedStore,
        ...(lastStoreDbFp ? { dbFp: lastStoreDbFp } : {}),
      });
    } else {
      storeFpNeedsReseed = true;
    }

    if (adminBootstrapCache) {
      const patchedAdmin = patchData(adminBootstrapCache.data);
      const nextCatHash = computeCategoriesFingerprintHash(patchedAdmin.categories, patchedAdmin.categoryImages);
      if (lastAdminDbFp) {
        lastAdminDbFp = {
          ...lastAdminDbFp,
          catHash: nextCatHash,
        };
      } else {
        adminFpNeedsReseed = true;
      }
      rebuildAdminCacheFromData(patchedAdmin);
    } else {
      adminFpNeedsReseed = true;
    }

    const ssePayload = { type: 'catalog-updated', storeVersion, adminVersion };
    broadcastSse(storeSseClients, ssePayload);
    broadcastSse(adminSseClients, ssePayload);
    if (isR2Configured() && supabaseAdmin) {
      void scheduleR2CatalogRefresh(storeBootstrapCache?.data);
    }
  }

  async function fetchLiveStoreDbFingerprint(): Promise<StoreDbFp | null> {
    if (!supabaseAdmin) return null;
    try {
      const [pRes, catRes, sRes, nRes] = await Promise.all([
        supabaseAdmin
          .from('products')
          .select('updated_at', { count: 'exact' })
          .order('updated_at', { ascending: false })
          .limit(1),
        fetchCategoriesAndImages(supabaseAdmin),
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
      if (pRes.error || sRes.error || nRes.error) return null;
      return {
        pCount: pRes.count ?? 0,
        pMs: toTsMs((pRes.data?.[0] as Record<string, unknown> | undefined)?.updated_at),
        sMs: toTsMs((sRes.data as Record<string, unknown> | null)?.updated_at),
        nCount: nRes.count ?? 0,
        catHash: computeCategoriesFingerprintHash(catRes.categories, catRes.categoryImages),
      };
    } catch {
      return null;
    }
  }

  async function tryLoadStoreBootstrapFromR2(): Promise<StoreBootstrapCacheEntry | null> {
    if (!isR2Configured() || r2CatalogDirty || r2CatalogSyncInFlight) return null;
    try {
      const [buf, liveFp] = await Promise.all([
        r2GetObject(R2_CATALOG_KEY),
        fetchLiveStoreDbFingerprint(),
      ]);
      if (!buf) return null;
      const parsed = JSON.parse(buf.toString('utf8')) as
        | (Partial<StoreBootstrapData> & { publishedAt?: string; dbFp?: StoreDbFp })
        | null;
      if (
        !parsed ||
        parsed.supabaseConfigured !== true ||
        !Array.isArray(parsed.products) ||
        !parsed.categories ||
        !parsed.settings
      ) {
        return null;
      }

      // Never serve an R2 snapshot if Supabase fingerprint is missing or differs from live Supabase state
      if (liveFp) {
        if (!parsed.dbFp || !storeFpEqual(parsed.dbFp, liveFp)) {
          r2CatalogDirty = true;
          return null;
        }
        lastStoreDbFp = liveFp;
        storeFpNeedsReseed = false;
      }

      const incomingPublishedAt = String(parsed.publishedAt || '');
      if (incomingPublishedAt && incomingPublishedAt !== lastR2BootstrapPublishedAt) {
        lastR2BootstrapPublishedAt = incomingPublishedAt;
        storeVersion += 1;
        storeQueryCache.clear();
        storeProductDetailCache.clear();
        rawSettingsCache = null;
      }
      const cleanNotices = Array.isArray(parsed.notices)
        ? parsed.notices.map((n) => String(n || '').trim()).filter(Boolean)
        : [];
      const cleanData: StoreBootstrapData = {
        supabaseConfigured: true,
        version: storeVersion,
        ...(parsed.dbFp ? { dbFp: parsed.dbFp } : {}),
        products: parsed.products,
        pagination: parsed.pagination || {
          products: {
            page: 1,
            limit: MAX_PAGE_LIMIT,
            total: parsed.products.length,
            hasMore: false,
          },
        },
        categories: parsed.categories,
        gstCategories:
          Array.isArray(parsed.gstCategories) && parsed.gstCategories.length > 0
            ? parsed.gstCategories
            : [...DEFAULT_GST_CATEGORIES],
        categoryImages: parsed.categoryImages || {},
        hiddenCategories: Array.isArray(parsed.hiddenCategories) ? parsed.hiddenCategories : [],
        bestSellerIds: Array.isArray(parsed.bestSellerIds)
          ? parsed.bestSellerIds.map((id) => String(id || '').trim()).filter(Boolean)
          : [],
        notices: cleanNotices,
        customerNotifications: reconcileCustomerStockNotifications(
          syncNoticeBoardCustomerNotifications(
            cleanNotices,
            sanitizeCustomerNotifications(parsed.customerNotifications)
          ),
          parsed.products
        ),
        settings: {
          ...parsed.settings,
          sellerTaxProfile:
            parsed.settings &&
            typeof parsed.settings === 'object' &&
            (parsed.settings as Record<string, unknown>).sellerTaxProfile
              ? ((parsed.settings as Record<string, unknown>).sellerTaxProfile as SellerTaxProfile)
              : { ...DEFAULT_SELLER_TAX_PROFILE },
          shippingGstRule: normalizeShippingGstRule(
            parsed.settings && typeof parsed.settings === 'object'
              ? (parsed.settings as Record<string, unknown>).shippingGstRule
              : undefined
          ),
          youtubeShorts: sanitizeYoutubeShorts(
            (parsed.settings as Record<string, unknown>)?.youtubeShorts
          ),
          homeBanners: sanitizeHomeBanners(
            (parsed.settings as Record<string, unknown>)?.homeBanners
          ),
        },
      };
      rebuildStoreCacheFromData(cleanData);
      return storeBootstrapCache;
    } catch {
      return null;
    }
  }

  async function fetchAndBuildStoreBootstrap(
    forceFresh = false,
    options?: { skipR2Publish?: boolean }
  ): Promise<StoreBootstrapCacheEntry> {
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
      if (!forceFresh && isR2Configured()) {
        const fromR2 = await tryLoadStoreBootstrapFromR2();
        if (fromR2) {
          return fromR2;
        }
      }

      const fetchStoreProductsInitial = async () => {
        let res = await supabaseAdmin!
          .from('products')
          .select(getProductColumns('list'), { count: 'exact' })
          .order('created_at', { ascending: false })
          .range(0, MAX_PAGE_LIMIT - 1);
        for (let attempt = 0; attempt < 5 && res.error && detectAndDisableUnsupportedProductColumn(res.error); attempt++) {
          res = await supabaseAdmin!
            .from('products')
            .select(getProductColumns('list'), { count: 'exact' })
            .order('created_at', { ascending: false })
            .range(0, MAX_PAGE_LIMIT - 1);
        }
        return res;
      };

      const fetchBestSellerSalesSummary = async (): Promise<Array<{ items?: unknown; order_status?: string }>> => {
        try {
          const { data, error } = await supabaseAdmin!
            .from('orders')
            .select('items, order_status')
            .neq('order_status', 'Cancelled')
            .neq('order_status', 'Refunded')
            .order('created_at', { ascending: false })
            .limit(250);
          if (error || !Array.isArray(data)) return [];
          return data as Array<{ items?: unknown; order_status?: string }>;
        } catch {
          return [];
        }
      };

      const [productsRes, catData, gstCategories, noticesRes, settingsRow, tableCustomerNotifs, salesOrderRows] = await Promise.all([
        fetchStoreProductsInitial(),
        fetchCategoriesAndImages(supabaseAdmin),
        fetchGstCategories(supabaseAdmin),
        supabaseAdmin
          .from('notices')
          .select(NOTICE_COLUMNS)
          .eq('is_active', true)
          .order('sort_order', { ascending: true })
          .limit(20),
        fetchStoreSettingsRow(supabaseAdmin, 'public'),
        readCustomerNotifications(supabaseAdmin),
        fetchBestSellerSalesSummary(),
      ]);

      if (productsRes.error) throw productsRes.error;
      if (noticesRes.error) throw noticesRes.error;

      rawSettingsCache = { row: settingsRow as Record<string, unknown>, cachedAt: Date.now() };
      const visibility = extractVisibilityFromSettingsRow(settingsRow as Record<string, unknown>);
      const hiddenProdSet = new Set(visibility.hiddenProducts);
      const fallbackImagesMap = extractFallbackProductImagesMap(settingsRow as Record<string, unknown>);
      const fallbackColorVariantsMap = extractFallbackProductColorVariantsMap(settingsRow as Record<string, unknown>);
      const fallbackOfferZoneSet = extractFallbackOfferZoneSet(settingsRow as Record<string, unknown>);
      const fallbackSareeAttrsMap = extractFallbackSareeAttrsMap(settingsRow as Record<string, unknown>);
      const fallbackGstMap = extractFallbackProductGstMap(settingsRow as Record<string, unknown>);
      const youtubeShorts = extractYoutubeShortsFromSettingsRow(settingsRow as Record<string, unknown>);
      const homeBanners = extractHomeBannersFromSettingsRow(settingsRow as Record<string, unknown>);
      const prodRows = (productsRes.data || []) as Array<Record<string, unknown>>;
      const productsTotal = productsRes.count ?? prodRows.length;

      // Aggregate anonymized unit sales count per productId for Best Selling Products
      const salesCountByProductId = new Map<string, number>();
      salesOrderRows.forEach((orderRow) => {
        const status = String(orderRow?.order_status || '');
        if (status === 'Cancelled' || status === 'Refunded') return;
        const items = Array.isArray(orderRow?.items) ? orderRow.items : [];
        items.forEach((item) => {
          if (!item || typeof item !== 'object') return;
          const rec = item as Record<string, unknown>;
          const pid = String(rec.productId || rec.id || '').trim();
          const qty = Math.max(1, Math.round(Number(rec.quantity ?? rec.qty) || 1));
          if (pid) {
            salesCountByProductId.set(pid, (salesCountByProductId.get(pid) || 0) + qty);
          }
        });
      });
      const bestSellerIds = Array.from(salesCountByProductId.entries())
        .sort((a, b) => b[1] - a[1])
        .slice(0, 24)
        .map(([pid]) => pid);

      // Ensure products tagged inside YouTube Shorts, Home Banners, Colour Variants, Offer Zone, or top Best Sellers are always hydrated even if beyond initial page
      const loadedIds = new Set(prodRows.map((r) => String(r.id || '').trim()).filter(Boolean));
      const rowVariantIds = prodRows.flatMap((r) => {
        const pid = String(r.id || '').trim();
        return sanitizeColorVariantsList(r.color_variants ?? (pid ? fallbackColorVariantsMap[pid] : undefined), pid);
      });
      const referencedIds = Array.from(
        new Set([
          ...youtubeShorts.flatMap((s) => s.productIds),
          ...homeBanners.flatMap((b) => b.productIds),
          ...bestSellerIds.slice(0, 24),
          ...rowVariantIds,
          ...Array.from(fallbackOfferZoneSet),
        ])
      ).filter((id) => id && !loadedIds.has(id));

      let extraProdRows: Array<Record<string, unknown>> = [];
      let offerZoneRows: Array<Record<string, unknown>> = [];
      const [extraResSettled, offerZoneResSettled] = await Promise.allSettled([
        referencedIds.length > 0
          ? (async () => {
              let extraRes = await supabaseAdmin!
                .from('products')
                .select(getProductColumns('list'))
                .in('id', referencedIds.slice(0, 80));
              for (
                let attempt = 0;
                attempt < 5 && extraRes.error && detectAndDisableUnsupportedProductColumn(extraRes.error);
                attempt++
              ) {
                extraRes = await supabaseAdmin!
                  .from('products')
                  .select(getProductColumns('list'))
                  .in('id', referencedIds.slice(0, 80));
              }
              return !extraRes.error && Array.isArray(extraRes.data)
                ? (extraRes.data as Array<Record<string, unknown>>)
                : [];
            })()
          : Promise.resolve([] as Array<Record<string, unknown>>),
        productsOfferZoneColumnSupported
          ? (async () => {
              let ozRes = await supabaseAdmin!
                .from('products')
                .select(getProductColumns('list'))
                .eq('offer_zone', true)
                .order('updated_at', { ascending: false })
                .limit(60);
              for (
                let attempt = 0;
                attempt < 5 && ozRes.error && detectAndDisableUnsupportedProductColumn(ozRes.error);
                attempt++
              ) {
                if (!productsOfferZoneColumnSupported) return [] as Array<Record<string, unknown>>;
                ozRes = await supabaseAdmin!
                  .from('products')
                  .select(getProductColumns('list'))
                  .eq('offer_zone', true)
                  .order('updated_at', { ascending: false })
                  .limit(60);
              }
              return !ozRes.error && Array.isArray(ozRes.data)
                ? (ozRes.data as Array<Record<string, unknown>>)
                : [];
            })()
          : Promise.resolve([] as Array<Record<string, unknown>>),
      ]);
      if (extraResSettled.status === 'fulfilled') extraProdRows = extraResSettled.value;
      if (offerZoneResSettled.status === 'fulfilled') offerZoneRows = offerZoneResSettled.value;

      const mergedRowMap = new Map<string, Record<string, unknown>>();
      [...prodRows, ...extraProdRows, ...offerZoneRows].forEach((row) => {
        const rid = String(row?.id || '').trim();
        if (rid && !mergedRowMap.has(rid)) {
          mergedRowMap.set(rid, row);
        }
      });

      const reviewStatsMap = await readAllProductReviewStatsMap(settingsRow as Record<string, unknown>);
      const products: StoreListProduct[] = Array.from(mergedRowMap.values()).map((row) => {
        const mergedRow = mergeFallbackProductImagesRow(row, fallbackImagesMap, fallbackColorVariantsMap, fallbackOfferZoneSet, fallbackSareeAttrsMap, fallbackGstMap);
        const norm = toStoreListProduct(mergedRow);
        const rStats = reviewStatsMap.get(norm.id);
        return {
          ...norm,
          review_average: rStats ? rStats.average : 0,
          review_count: rStats ? rStats.count : 0,
          hidden: hiddenProdSet.has(norm.id),
        };
      });
      const notices = (noticesRes.data || [])
        .map((n) => String(n.message || '').trim())
        .filter(Boolean);

      const settingsMap =
        settingsRow &&
        typeof (settingsRow as Record<string, unknown>).delivery_state_prices === 'object' &&
        (settingsRow as Record<string, unknown>).delivery_state_prices !== null
          ? ((settingsRow as Record<string, unknown>).delivery_state_prices as Record<string, unknown>)
          : {};
      const rawCustomerNotifications =
        tableCustomerNotifs.length > 0
          ? tableCustomerNotifs
          : sanitizeCustomerNotifications(settingsMap.__customerNotifications);
      const customerNotifications = reconcileCustomerStockNotifications(
        syncNoticeBoardCustomerNotifications(notices, rawCustomerNotifications),
        products
      );
      const activeRestockLookup = buildActiveRestockLookup(customerNotifications);
      const productsWithRestock = products.map((p) => attachRestockedAtToProduct(p, activeRestockLookup));

      const catHash = computeCategoriesFingerprintHash(catData.categories, catData.categoryImages);
      lastStoreDbFp = {
        pCount: productsTotal,
        pMs: maxUpdatedMsFromRows(prodRows),
        sMs: toTsMs((settingsRow as Record<string, unknown>)?.updated_at),
        nCount: (noticesRes.data || []).length,
        catHash,
      };
      storeFpNeedsReseed = false;
      lastStoreSupabaseBuiltAt = Date.now();

      const dataObj: StoreBootstrapData = {
        supabaseConfigured: true,
        version: storeVersion,
        dbFp: lastStoreDbFp,
        products: productsWithRestock,
        pagination: {
          products: {
            page: 1,
            limit: MAX_PAGE_LIMIT,
            total: productsTotal,
            hasMore: productsTotal > prodRows.length,
          },
        },
        categories: catData.categories,
        gstCategories,
        categoryImages: catData.categoryImages,
        hiddenCategories: visibility.hiddenCategories,
        bestSellerIds,
        notices,
        customerNotifications,
        settings: {
          whatsappNumber: String(settingsRow.whatsapp_number || '919876543210'),
          socialLinks: extractSocialLinksFromSettingsRow(settingsRow as Record<string, unknown>),
          youtubeShorts,
          homeBanners,
          hiddenCategories: visibility.hiddenCategories,
          sellerTaxProfile: extractSellerTaxProfileFromSettingsRow(settingsRow as Record<string, unknown>),
          shippingGstRule: extractShippingGstRuleFromSettingsRow(settingsRow as Record<string, unknown>),
          deliveryCharges: {
            defaultPrice: Math.max(0, Number(settingsRow.delivery_default_price) || 0),
            statePrices: extractCleanStatePrices(settingsRow.delivery_state_prices),
          },
        },
      };

      rebuildStoreCacheFromData(dataObj);
      if (!options?.skipR2Publish && isR2Configured()) {
        void scheduleR2CatalogRefresh(storeBootstrapCache!.data);
      }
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
      const fetchAdminProductsInitial = async () => {
        let res = await supabaseAdmin!
          .from('products')
          .select(getProductColumns('list'), { count: 'exact' })
          .order('created_at', { ascending: false })
          .range(0, MAX_PAGE_LIMIT - 1);
        for (let attempt = 0; attempt < 5 && res.error && detectAndDisableUnsupportedProductColumn(res.error); attempt++) {
          res = await supabaseAdmin!
            .from('products')
            .select(getProductColumns('list'), { count: 'exact' })
            .order('created_at', { ascending: false })
            .range(0, MAX_PAGE_LIMIT - 1);
        }
        return res;
      };

      const fetchAdminOrdersInitial = async () => {
        let res = await supabaseAdmin!
          .from('orders')
          .select(getOrderAdminColumns() as '*', { count: 'exact' })
          .order('created_at', { ascending: false })
          .range(0, MAX_PAGE_LIMIT - 1);
        if (res.error && detectAndDisableUnsupportedOrderColumn(res.error)) {
          res = await supabaseAdmin!
            .from('orders')
            .select(getOrderAdminColumns() as '*', { count: 'exact' })
            .order('created_at', { ascending: false })
            .range(0, MAX_PAGE_LIMIT - 1);
        }
        return res;
      };

      const [productsRes, catData, gstCategories, noticesRes, ordersRes, couriersRes, notifsRes, settingsRow] =
        await Promise.all([
          fetchAdminProductsInitial(),
          fetchCategoriesAndImages(supabaseAdmin),
          fetchGstCategories(supabaseAdmin),
          supabaseAdmin
            .from('notices')
            .select(NOTICE_COLUMNS)
            .order('sort_order', { ascending: true })
            .limit(25),
          fetchAdminOrdersInitial(),
          supabaseAdmin
            .from('couriers')
            .select(getCourierColumns())
            .order('name', { ascending: true })
            .limit(50),
          supabaseAdmin
            .from('admin_notifications')
            .select(ADMIN_NOTIFICATION_COLUMNS)
            .order('created_at', { ascending: false })
            .limit(MAX_PAGE_LIMIT),
          fetchStoreSettingsRow(supabaseAdmin, 'admin'),
        ]);

      if (productsRes.error) throw productsRes.error;
      if (noticesRes.error) throw noticesRes.error;
      if (ordersRes.error) throw ordersRes.error;
      if (couriersRes.error) throw couriersRes.error;
      if (notifsRes.error) throw notifsRes.error;

      rawSettingsCache = { row: settingsRow as Record<string, unknown>, cachedAt: Date.now() };
      extractStaffPermissionsFromSettingsRow(settingsRow as Record<string, unknown>);
      syncOrderAssignmentsCacheFromSettingsRow(settingsRow as Record<string, unknown>);
      const visibility = extractVisibilityFromSettingsRow(settingsRow as Record<string, unknown>);
      const hiddenProdSet = new Set(visibility.hiddenProducts);
      const fallbackImagesMap = extractFallbackProductImagesMap(settingsRow as Record<string, unknown>);
      const fallbackColorVariantsMap = extractFallbackProductColorVariantsMap(settingsRow as Record<string, unknown>);
      const fallbackOfferZoneSet = extractFallbackOfferZoneSet(settingsRow as Record<string, unknown>);
      const fallbackSareeAttrsMap = extractFallbackSareeAttrsMap(settingsRow as Record<string, unknown>);
      const fallbackCostPricesMap = extractFallbackProductCostPricesMap(settingsRow as Record<string, unknown>);
      const fallbackCostGstModesMap = extractFallbackProductCostGstModeMap(settingsRow as Record<string, unknown>);
      const fallbackGstMap = extractFallbackProductGstMap(settingsRow as Record<string, unknown>);
      const prodRows = (productsRes.data || []) as Array<Record<string, unknown>>;
      const orderRows = (ordersRes.data || []) as Array<Record<string, unknown>>;
      const prodTotal = productsRes.count ?? prodRows.length;
      const orderTotal = ordersRes.count ?? orderRows.length;
      const catHash = computeCategoriesFingerprintHash(catData.categories, catData.categoryImages);

      lastAdminDbFp = {
        oCount: orderTotal,
        oMs: maxUpdatedMsFromRows(orderRows),
        pCount: prodTotal,
        pMs: maxUpdatedMsFromRows(prodRows),
        sMs: toTsMs((settingsRow as Record<string, unknown>)?.updated_at),
        catHash,
      };
      adminFpNeedsReseed = false;

      const reviewStatsMap = await readAllProductReviewStatsMap(settingsRow as Record<string, unknown>);
      const mappedProductsList = prodRows.map((row) => {
        const mergedRow = mergeFallbackProductCostPriceRow(
          mergeFallbackProductImagesRow(row, fallbackImagesMap, fallbackColorVariantsMap, fallbackOfferZoneSet, fallbackSareeAttrsMap, fallbackGstMap),
          fallbackCostPricesMap,
          fallbackCostGstModesMap
        );
        const norm = toAdminListProduct(mergedRow);
        const rStats = reviewStatsMap.get(norm.id);
        return {
          ...norm,
          review_average: rStats ? rStats.average : 0,
          review_count: rStats ? rStats.count : 0,
          hidden: hiddenProdSet.has(norm.id),
        };
      });
      const enrichedAdminOrders = await enrichOrdersWithCustomerAccounts(
        await enrichOrdersWithProductImages(orderRows.map(mapOrderRowToClient), mappedProductsList)
      );
      const dataObj: AdminBootstrapData = {
        supabaseConfigured: true,
        r2Configured: isR2Configured(),
        version: adminVersion,
        dbToken: formatAdminDbToken(lastAdminDbFp),
        products: mappedProductsList,
        pagination: {
          products: {
            page: 1,
            limit: MAX_PAGE_LIMIT,
            total: prodTotal,
            hasMore: prodTotal > prodRows.length,
          },
          orders: {
            page: 1,
            limit: MAX_PAGE_LIMIT,
            total: orderTotal,
            hasMore: orderTotal > orderRows.length,
          },
        },
        categories: catData.categories,
        gstCategories,
        categoryImages: catData.categoryImages,
        hiddenCategories: visibility.hiddenCategories,
        notices: (noticesRes.data || [])
          .filter((n) => n.is_active !== false)
          .map((n) => String(n.message || '').trim())
          .filter(Boolean),
        orders: enrichedAdminOrders,
        couriers: ((couriersRes.data || []) as unknown as Array<Record<string, unknown>>).map((c) =>
          mapCourierRowToClient(c)
        ),
        notifications: (notifsRes.data || []).map((n) => {
          const orderIdVal = n.order_id ? String(n.order_id) : null;
          const catVal = String(n.category || 'order');
          const badgeVal = String(n.badge || 'Notification');
          const titleVal = String(n.title || '');
          const isNewOrderNotif =
            Boolean(orderIdVal) &&
            catVal === 'order' &&
            (/new order/i.test(badgeVal) || /new order/i.test(titleVal));
          return {
            id: String(n.id),
            ...(isNewOrderNotif ? { dedupeKey: `new-order:${orderIdVal}` } : {}),
            orderId: orderIdVal,
            category: catVal,
            severity: String(n.severity || 'primary'),
            badge: badgeVal,
            title: titleVal,
            message: String(n.message || ''),
            read: Boolean(n.is_read),
            createdAt: String(n.created_at || ''),
          };
        }),
        settings: {
          whatsappNumber: String(settingsRow.whatsapp_number || '919876543210'),
          socialLinks: extractSocialLinksFromSettingsRow(settingsRow as Record<string, unknown>),
          youtubeShorts: extractYoutubeShortsFromSettingsRow(settingsRow as Record<string, unknown>),
          homeBanners: extractHomeBannersFromSettingsRow(settingsRow as Record<string, unknown>),
          hiddenCategories: visibility.hiddenCategories,
          orderDeletionLocked: settingsRow.order_deletion_locked !== false,
          sellerTaxProfile: extractSellerTaxProfileFromSettingsRow(settingsRow as Record<string, unknown>),
          shippingGstRule: extractShippingGstRuleFromSettingsRow(settingsRow as Record<string, unknown>),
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

  async function probeStoreDbForChanges(bypassCooldown = false): Promise<void> {
    if (!supabaseAdmin) return;
    const now = Date.now();
    if (!bypassCooldown && now - lastStoreProbeAt < STORE_PROBE_COOLDOWN_MS) return;
    if (storeProbeInFlight) return storeProbeInFlight;

    storeProbeInFlight = (async () => {
      lastStoreProbeAt = Date.now();
      try {
        const nextFp = await fetchLiveStoreDbFingerprint();
        if (!nextFp) return;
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
    if (now - lastAdminProbeAt < ADMIN_PROBE_COOLDOWN_MS) return;
    if (adminProbeInFlight) return adminProbeInFlight;

    adminProbeInFlight = (async () => {
      lastAdminProbeAt = Date.now();
      try {
        const [oRes, pRes, catRes, sRes] = await Promise.all([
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
          fetchCategoriesAndImages(supabaseAdmin),
          supabaseAdmin
            .from('store_settings')
            .select('updated_at')
            .eq('id', 'default')
            .maybeSingle(),
        ]);
        if (oRes.error || pRes.error || sRes.error) return;
        const nextFp: AdminDbFp = {
          oCount: oRes.count ?? 0,
          oMs: toTsMs((oRes.data?.[0] as Record<string, unknown> | undefined)?.updated_at),
          pCount: pRes.count ?? 0,
          pMs: toTsMs((pRes.data?.[0] as Record<string, unknown> | undefined)?.updated_at),
          sMs: toTsMs((sRes.data as Record<string, unknown> | null)?.updated_at),
          catHash: computeCategoriesFingerprintHash(catRes.categories, catRes.categoryImages),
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
            lastAdminDbFp.sMs !== nextFp.sMs ||
            lastAdminDbFp.catHash !== nextFp.catHash;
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

  function sendCachedJsonWithEtag(
    req: express.Request,
    res: express.Response,
    etag: string,
    payloadJson: string,
    cacheControl = PUBLIC_CDN_CACHE_CONTROL,
    bypassEtag304 = false
  ): void {
    res.setHeader('Cache-Control', cacheControl);
    if (cacheControl.startsWith('public')) {
      res.setHeader('CDN-Cache-Control', PUBLIC_EDGE_ONLY_CACHE_CONTROL);
      res.setHeader('Vercel-CDN-Cache-Control', PUBLIC_EDGE_ONLY_CACHE_CONTROL);
    } else if (bypassEtag304 || cacheControl.includes('no-store') || cacheControl.includes('no-cache')) {
      res.setHeader('CDN-Cache-Control', 'no-store');
      res.setHeader('Vercel-CDN-Cache-Control', 'no-store');
    }
    if (!bypassEtag304) {
      res.setHeader('ETag', etag);
      const ifNoneMatch = req.get('if-none-match');
      if (ifNoneMatch && ifNoneMatch === etag) {
        res.status(304).end();
        return;
      }
    }
    res.status(200);
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.end(payloadJson);
  }

  // =========================================================================
  // PUBLIC STOREFRONT API ROUTES
  // =========================================================================
  app.get('/api/store/version', async (req, res) => {
    try {
      const wantsProbe = req.query.probe === '1';
      if (wantsProbe) {
        res.setHeader('Cache-Control', 'no-store');
        res.setHeader('CDN-Cache-Control', 'no-store');
        res.setHeader('Vercel-CDN-Cache-Control', 'no-store');
        if (supabaseAdmin) {
          const isAdmin = Boolean(await getAuthenticatedAdmin(req));
          await probeStoreDbForChanges(isAdmin);
        }
      } else {
        res.setHeader('Cache-Control', 'public, max-age=0, must-revalidate, s-maxage=2');
      }
      res.json({
        version: storeVersion,
        supabaseConfigured: isSupabaseEnabled(),
      });
    } catch (err) {
      console.warn('[Store Version] Probe failed:', err);
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        version: storeVersion,
        supabaseConfigured: isSupabaseEnabled(),
      });
    }
  });

  app.get('/api/store/youtube-thumb/:videoId', async (req, res) => {
    const videoId = String(req.params.videoId || '').trim();
    if (!/^[a-zA-Z0-9_-]{11}$/.test(videoId)) {
      res.status(400).send('Invalid YouTube video ID');
      return;
    }
    try {
      const forceRefresh = req.query.refresh === '1';
      const entry = await resolveAndCacheYoutubeThumb(videoId, forceRefresh);
      if (!entry) {
        res.redirect(302, `https://i.ytimg.com/vi/${encodeURIComponent(videoId)}/maxresdefault.jpg`);
        return;
      }
      res.setHeader('Content-Type', entry.contentType);
      res.setHeader('Cache-Control', 'public, max-age=86400, stale-while-revalidate=604800');
      res.setHeader('ETag', entry.etag);
      if (req.headers['if-none-match'] === entry.etag) {
        res.status(304).end();
        return;
      }
      res.status(200).end(entry.buffer);
    } catch {
      res.redirect(302, `https://i.ytimg.com/vi/${encodeURIComponent(videoId)}/maxresdefault.jpg`);
    }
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
        gstCategories: DEFAULT_GST_CATEGORIES,
        settings: {
          sellerTaxProfile: DEFAULT_SELLER_TAX_PROFILE,
          shippingGstRule: latestKnownShippingGstRule,
        },
        ...(supabaseInitIssue ? { supabaseWarning: supabaseInitIssue } : {}),
      });
      return;
    }

    try {
      const wantsFresh = req.query.fresh === '1';
      let entry: StoreBootstrapCacheEntry;
      if (wantsFresh) {
        const isAdmin = Boolean(await getAuthenticatedAdmin(req));
        const recentlyBuiltFresh =
          !isAdmin &&
          storeBootstrapCache &&
          storeBootstrapCache.version === storeVersion &&
          Date.now() - lastStoreSupabaseBuiltAt < PUBLIC_FRESH_MIN_INTERVAL_MS;
        entry = recentlyBuiltFresh
          ? storeBootstrapCache!
          : await fetchAndBuildStoreBootstrap(true);
      } else {
        entry = await fetchAndBuildStoreBootstrap(false);
      }
      sendCachedJsonWithEtag(
        req,
        res,
        entry.etag,
        entry.payloadJson,
        wantsFresh ? 'no-store, no-cache, must-revalidate' : PUBLIC_CDN_CACHE_CONTROL,
        wantsFresh
      );
    } catch (err) {
      if (lastGoodStoreBootstrapCache) {
        sendCachedJsonWithEtag(
          req,
          res,
          lastGoodStoreBootstrapCache.etag,
          lastGoodStoreBootstrapCache.payloadJson,
          PUBLIC_CDN_CACHE_CONTROL
        );
        return;
      }
      const diag = getSupabaseDiagnostic(err);
      console.warn(`[Storefront Bootstrap] Falling back to local catalog: ${diag.friendlyMessage}`);
      res.json({
        supabaseConfigured: false,
        supabaseSchemaMissing: diag.schemaMissing,
        supabaseWarning: diag.friendlyMessage,
        gstCategories: DEFAULT_GST_CATEGORIES,
        settings: {
          sellerTaxProfile: DEFAULT_SELLER_TAX_PROFILE,
          shippingGstRule: latestKnownShippingGstRule,
        },
      });
    }
  });

  app.get('/api/store/notifications', async (req, res) => {
    try {
      const fresh = req.query.fresh === '1';
      let notifications: CustomerNotificationItem[] = [];
      let activeNotices: string[] = Array.isArray(storeBootstrapCache?.data.notices)
        ? storeBootstrapCache!.data.notices
        : [];
      if (!fresh && storeBootstrapCache && Array.isArray(storeBootstrapCache.data.customerNotifications)) {
        notifications = reconcileCustomerStockNotifications(
          syncNoticeBoardCustomerNotifications(
            activeNotices,
            storeBootstrapCache.data.customerNotifications
          ),
          storeBootstrapCache.data.products
        );
      } else {
        const [rawNotifs, noticesRes] = await Promise.all([
          readCustomerNotifications(supabaseAdmin),
          supabaseAdmin
            ? supabaseAdmin
                .from('notices')
                .select(NOTICE_COLUMNS)
                .eq('is_active', true)
                .order('sort_order', { ascending: true })
                .limit(20)
            : Promise.resolve(null),
        ]);
        if (noticesRes && !noticesRes.error && Array.isArray(noticesRes.data)) {
          activeNotices = noticesRes.data
            .map((n) => String((n as Record<string, unknown>).message || '').trim())
            .filter(Boolean);
        }
        let stockSnapshots: NotificationProductStockSnapshot[] | null =
          storeBootstrapCache?.data.products || null;
        if (supabaseAdmin && !stockSnapshots) {
          const notifProductIds = Array.from(
            new Set(
              rawNotifs
                .filter((n) => n.category !== 'notice' && n.productId)
                .map((n) => String(n.productId))
            )
          );
          if (notifProductIds.length > 0) {
            const { data: prodSnapshots } = await supabaseAdmin
              .from('products')
              .select('id, sku, out_of_stock, stock_quantity, size_stock')
              .in('id', notifProductIds)
              .limit(50);
            if (Array.isArray(prodSnapshots)) {
              stockSnapshots = prodSnapshots as NotificationProductStockSnapshot[];
            }
          }
        }
        notifications = reconcileCustomerStockNotifications(
          syncNoticeBoardCustomerNotifications(activeNotices, rawNotifs),
          stockSnapshots
        );
      }
      res.setHeader(
        'Cache-Control',
        fresh ? 'no-store, no-cache, must-revalidate' : 'public, max-age=0, must-revalidate, s-maxage=3'
      );
      if (fresh) {
        res.setHeader('CDN-Cache-Control', 'no-store');
        res.setHeader('Vercel-CDN-Cache-Control', 'no-store');
      }
      res.json({
        ok: true,
        version: storeVersion,
        notices: activeNotices,
        notifications,
      });
    } catch (err) {
      console.warn('[CustomerNotif] GET failed:', err);
      res.json({ ok: true, version: storeVersion, notifications: readLocalCustomerNotificationsFile() });
    }
  });

  app.get('/api/store/push/config', async (req, res) => {
    try {
      const requestedEndpoint =
        typeof req.query?.endpoint === 'string' ? req.query.endpoint.trim() : '';
      const [vapid, subs] = await Promise.all([
        getOrInitVapidConfig(),
        requestedEndpoint ? readAllCustomerPushSubscriptions() : Promise.resolve([]),
      ]);
      const endpointRegistered = requestedEndpoint
        ? subs.some((s) => s.endpoint === requestedEndpoint)
        : undefined;
      res.setHeader('Cache-Control', 'private, no-cache');
      res.json({
        ok: true,
        supported: true,
        configured: Boolean(vapid.publicKey && vapid.privateKey),
        publicKey: vapid.publicKey,
        ...(endpointRegistered !== undefined ? { endpointRegistered } : {}),
      });
    } catch (err) {
      console.error('Customer Web Push config fetch failed:', err);
      res.status(500).json({ error: 'Could not load customer notification push configuration.' });
    }
  });

  app.post('/api/store/push/subscribe', async (req, res) => {
    if (!isSameOriginStateChange(req)) {
      res.status(403).json({ error: 'Invalid request origin or missing request header.' });
      return;
    }
    try {
      const validSub = validateIncomingPushSubscription(req.body?.subscription);
      if (!validSub) {
        res.status(400).json({ error: 'Invalid browser push subscription payload.' });
        return;
      }
      const userAgent = String(req.get('user-agent') || '');
      await upsertCustomerPushSubscription(validSub, userAgent);
      res.json({ ok: true });
    } catch (err) {
      console.error('Customer Web Push subscribe failed:', err);
      res.status(500).json({ error: 'Could not save customer push subscription.' });
    }
  });

  app.post('/api/store/push/unsubscribe', async (req, res) => {
    if (!isSameOriginStateChange(req)) {
      res.status(403).json({ error: 'Invalid request origin or missing request header.' });
      return;
    }
    try {
      const endpoint = typeof req.body?.endpoint === 'string' ? req.body.endpoint.trim() : '';
      if (!endpoint) {
        res.status(400).json({ error: 'Subscription endpoint is required.' });
        return;
      }
      await deleteCustomerPushSubscriptionsByEndpoints([endpoint]);
      res.json({ ok: true });
    } catch (err) {
      console.error('Customer Web Push unsubscribe failed:', err);
      res.status(500).json({ error: 'Could not remove customer push subscription.' });
    }
  });

  app.get('/api/store/products', async (req, res) => {
    if (!supabaseAdmin) {
      res.json({ supabaseConfigured: false, version: storeVersion, products: [], pagination: { page: 1, limit: 18, total: 0, hasMore: false } });
      return;
    }
    try {
      const { page, limit, from, to } = parsePaginationParams(
        req.query as Record<string, unknown>,
        18,
        MAX_PAGE_LIMIT
      );
      const rawCat = String(req.query.category || '').trim().toLowerCase();
      const category = rawCat === 'saree' || rawCat === 'blouse' ? rawCat : '';
      const subcategory = String(req.query.subcategory || '').trim().slice(0, 80);
      const search = String(req.query.search || '').trim().replace(/[,%()]/g, ' ').slice(0, 80);
      const onlyOfferZone = req.query.offer_zone === '1' || req.query.offer === '1';
      const wantsFresh = req.query.fresh === '1';
      if (wantsFresh) {
        const isAdmin = Boolean(await getAuthenticatedAdmin(req));
        await probeStoreDbForChanges(isAdmin);
      }
      const forceFresh = wantsFresh;
      const cacheKey = `${storeVersion}|p=${page}|l=${limit}|c=${category}|s=${subcategory}|q=${search.toLowerCase()}|oz=${onlyOfferZone ? '1' : '0'}`;
      const now = Date.now();
      const cached = !forceFresh ? storeQueryCache.get(cacheKey) : undefined;
      if (cached && cached.expiresAt > now) {
        sendCachedJsonWithEtag(req, res, cached.etag, cached.payloadJson, PUBLIC_CDN_CACHE_CONTROL);
        return;
      }

      const warmSettings =
        !forceFresh &&
        rawSettingsCache &&
        now - rawSettingsCache.cachedAt < STORE_BOOTSTRAP_CACHE_TTL_MS
          ? rawSettingsCache.row
          : null;
      const settingsRow = warmSettings
        ? warmSettings
        : await fetchStoreSettingsRow(supabaseAdmin, 'public');
      if (!warmSettings) {
        rawSettingsCache = { row: settingsRow as Record<string, unknown>, cachedAt: Date.now() };
      }

      const visibility = extractVisibilityFromSettingsRow(settingsRow as Record<string, unknown>);
      const fallbackImagesMap = extractFallbackProductImagesMap(settingsRow as Record<string, unknown>);
      const fallbackColorVariantsMap = extractFallbackProductColorVariantsMap(settingsRow as Record<string, unknown>);
      const fallbackOfferZoneSet = extractFallbackOfferZoneSet(settingsRow as Record<string, unknown>);
      const fallbackSareeAttrsMap = extractFallbackSareeAttrsMap(settingsRow as Record<string, unknown>);
      const fallbackGstMap = extractFallbackProductGstMap(settingsRow as Record<string, unknown>);
      const fallbackOfferIds = Array.from(fallbackOfferZoneSet);
      const hiddenProdSet = new Set(visibility.hiddenProducts);

      const runStoreProductsQuery = async (cols: '*') => {
        if (onlyOfferZone && !productsOfferZoneColumnSupported && fallbackOfferIds.length === 0) {
          return { data: [], count: 0, error: null };
        }
        let q = supabaseAdmin!
          .from('products')
          .select(cols, { count: 'exact' })
          .order('created_at', { ascending: false });
        if (category) q = q.eq('category', category);
        if (subcategory) q = q.eq('subcategory', subcategory);
        if (search) {
          q = q.or(`title.ilike.%${search}%,sku.ilike.%${search}%,fabric.ilike.%${search}%,subcategory.ilike.%${search}%`);
        }
        if (onlyOfferZone) {
          if (productsOfferZoneColumnSupported) {
            if (fallbackOfferIds.length > 0) {
              const safeIds = fallbackOfferIds.slice(0, 60).map((id) => `"${id.replace(/"/g, '')}"`).join(',');
              q = q.or(`offer_zone.eq.true,id.in.(${safeIds})`);
            } else {
              q = q.eq('offer_zone', true);
            }
          } else {
            q = q.in('id', fallbackOfferIds.slice(0, 80));
          }
        }
        return q.range(from, to);
      };

      let prodRes = await runStoreProductsQuery(getProductColumns('list'));
      for (let attempt = 0; attempt < 5 && prodRes.error && detectAndDisableUnsupportedProductColumn(prodRes.error); attempt++) {
        prodRes = await runStoreProductsQuery(getProductColumns('list'));
      }
      if (prodRes.error) throw prodRes.error;

      const rows = (prodRes.data || []) as Array<Record<string, unknown>>;
      const total = prodRes.count ?? rows.length;
      const reviewStatsMap = await readAllProductReviewStatsMap(settingsRow as Record<string, unknown>);
      const notifsForRestock =
        storeBootstrapCache && Array.isArray(storeBootstrapCache.data.customerNotifications)
          ? storeBootstrapCache.data.customerNotifications
          : await readCustomerNotifications(supabaseAdmin).catch(() => []);
      const restockLookup = buildActiveRestockLookup(notifsForRestock);
      const products = rows.map((row) => {
        const norm = toStoreListProduct(mergeFallbackProductImagesRow(row, fallbackImagesMap, fallbackColorVariantsMap, fallbackOfferZoneSet, fallbackSareeAttrsMap, fallbackGstMap));
        const rStats = reviewStatsMap.get(norm.id);
        return attachRestockedAtToProduct(
          {
            ...norm,
            review_average: rStats ? rStats.average : 0,
            review_count: rStats ? rStats.count : 0,
            hidden: hiddenProdSet.has(norm.id),
          },
          restockLookup
        );
      });
      const payloadJson = JSON.stringify({
        supabaseConfigured: true,
        version: storeVersion,
        products,
        pagination: {
          page,
          limit,
          total,
          hasMore: from + rows.length < total,
        },
      });
      const etag = `W/"store-prods-${storeVersion}-${computeShortPayloadHash(payloadJson)}"`;
      if (storeQueryCache.size >= 40) {
        const oldestKey = storeQueryCache.keys().next().value;
        if (oldestKey) storeQueryCache.delete(oldestKey);
      }
      storeQueryCache.set(cacheKey, {
        expiresAt: now + STORE_BOOTSTRAP_CACHE_TTL_MS,
        payloadJson,
        etag,
      });
      sendCachedJsonWithEtag(
        req,
        res,
        etag,
        payloadJson,
        forceFresh ? 'no-store, no-cache, must-revalidate' : PUBLIC_CDN_CACHE_CONTROL,
        forceFresh
      );
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.warn(`[Storefront Products] Query error: ${diag.friendlyMessage}`);
      res.status(500).json({ error: 'Could not load products.' });
    }
  });

  app.get('/api/store/products/:idOrSku', async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const idOrSku = String(req.params.idOrSku || '').trim().slice(0, 100);
      if (!idOrSku) {
        res.status(400).json({ error: 'Product ID or SKU is required.' });
        return;
      }
      const wantsFresh = req.query.fresh === '1';
      if (wantsFresh) {
        const isAdmin = Boolean(await getAuthenticatedAdmin(req));
        await probeStoreDbForChanges(isAdmin);
      }
      const forceFresh = wantsFresh;
      const cacheKey = `${storeVersion}|${idOrSku.toLowerCase()}`;
      const now = Date.now();
      const cached = !forceFresh ? storeProductDetailCache.get(cacheKey) : undefined;
      if (cached && cached.expiresAt > now) {
        sendCachedJsonWithEtag(req, res, cached.etag, cached.payloadJson, PUBLIC_CDN_CACHE_CONTROL);
        return;
      }

      const warmSettings =
        !forceFresh &&
        rawSettingsCache &&
        now - rawSettingsCache.cachedAt < STORE_BOOTSTRAP_CACHE_TTL_MS
          ? rawSettingsCache.row
          : null;
      let [byIdRes, settingsRow] = await Promise.all([
        supabaseAdmin
          .from('products')
          .select(getProductColumns('detail'))
          .eq('id', idOrSku)
          .limit(1),
        warmSettings ? Promise.resolve(warmSettings) : fetchStoreSettingsRow(supabaseAdmin, 'public'),
      ]);
      for (let attempt = 0; attempt < 5 && byIdRes.error && detectAndDisableUnsupportedProductColumn(byIdRes.error); attempt++) {
        byIdRes = await supabaseAdmin
          .from('products')
          .select(getProductColumns('detail'))
          .eq('id', idOrSku)
          .limit(1);
      }
      if (byIdRes.error) throw byIdRes.error;
      if (!warmSettings) {
        rawSettingsCache = { row: settingsRow as Record<string, unknown>, cachedAt: Date.now() };
      }

      let row = (byIdRes.data && byIdRes.data[0]) as Record<string, unknown> | undefined;
      if (!row) {
        let bySkuRes = await supabaseAdmin
          .from('products')
          .select(getProductColumns('detail'))
          .ilike('sku', idOrSku)
          .limit(1);
        for (let attempt = 0; attempt < 5 && bySkuRes.error && detectAndDisableUnsupportedProductColumn(bySkuRes.error); attempt++) {
          bySkuRes = await supabaseAdmin
            .from('products')
            .select(getProductColumns('detail'))
            .ilike('sku', idOrSku)
            .limit(1);
        }
        if (bySkuRes.error) throw bySkuRes.error;
        row = (bySkuRes.data && bySkuRes.data[0]) as Record<string, unknown> | undefined;
      }
      if (!row) {
        res.status(404).json({ error: 'Product not found.' });
        return;
      }

      const visibility = extractVisibilityFromSettingsRow(settingsRow as Record<string, unknown>);
      const fallbackImagesMap = extractFallbackProductImagesMap(settingsRow as Record<string, unknown>);
      const fallbackColorVariantsMap = extractFallbackProductColorVariantsMap(settingsRow as Record<string, unknown>);
      const fallbackOfferZoneSet = extractFallbackOfferZoneSet(settingsRow as Record<string, unknown>);
      const fallbackSareeAttrsMap = extractFallbackSareeAttrsMap(settingsRow as Record<string, unknown>);
      const fallbackGstMap = extractFallbackProductGstMap(settingsRow as Record<string, unknown>);
      const norm = normalizeServerProduct(mergeFallbackProductImagesRow(row, fallbackImagesMap, fallbackColorVariantsMap, fallbackOfferZoneSet, fallbackSareeAttrsMap, fallbackGstMap));
      const { cost_price: _omittedCostPrice, cost_gst_mode: _omittedCostGstMode, ...publicNorm } = norm;
      const { summary: revSummary } = await fetchReviewsForProduct(norm.id, settingsRow as Record<string, unknown>);
      const notifsForRestock =
        storeBootstrapCache && Array.isArray(storeBootstrapCache.data.customerNotifications)
          ? storeBootstrapCache.data.customerNotifications
          : await readCustomerNotifications(supabaseAdmin).catch(() => []);
      const restockLookup = buildActiveRestockLookup(notifsForRestock);
      const product = attachRestockedAtToProduct(
        {
          ...publicNorm,
          review_average: revSummary.average,
          review_count: revSummary.count,
          hidden: visibility.hiddenProducts.includes(norm.id),
        },
        restockLookup
      );
      const payloadJson = JSON.stringify({ supabaseConfigured: true, version: storeVersion, product });
      const etag = `W/"store-prod-${storeVersion}-${norm.id}-${computeShortPayloadHash(payloadJson)}"`;
      if (storeProductDetailCache.size >= 80) {
        const oldestKey = storeProductDetailCache.keys().next().value;
        if (oldestKey) storeProductDetailCache.delete(oldestKey);
      }
      storeProductDetailCache.set(cacheKey, {
        expiresAt: now + STORE_BOOTSTRAP_CACHE_TTL_MS,
        payloadJson,
        etag,
      });
      sendCachedJsonWithEtag(
        req,
        res,
        etag,
        payloadJson,
        forceFresh ? 'no-store, no-cache, must-revalidate' : PUBLIC_CDN_CACHE_CONTROL,
        forceFresh
      );
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.warn(`[Storefront Product Detail] Query error: ${diag.friendlyMessage}`);
      res.status(500).json({ error: 'Could not load product.' });
    }
  });

  async function fetchStoreProductShareSummary(idOrSku: string): Promise<{
    id: string;
    sku: string;
    title: string;
    primaryImage: string;
  } | null> {
    const clean = String(idOrSku || '').trim().slice(0, 100);
    if (!clean) return null;
    const warmMatch = storeBootstrapCache?.data.products.find(
      (p) => p.id === clean || p.sku.toLowerCase() === clean.toLowerCase()
    );
    if (warmMatch) {
      const primaryImage = String(
        warmMatch.image_url || (Array.isArray(warmMatch.images) && warmMatch.images[0]) || ''
      ).trim();
      return {
        id: warmMatch.id,
        sku: warmMatch.sku,
        title: warmMatch.title,
        primaryImage,
      };
    }
    if (!supabaseAdmin) return null;
    const warmSettings =
      rawSettingsCache && Date.now() - rawSettingsCache.cachedAt < STORE_BOOTSTRAP_CACHE_TTL_MS
        ? rawSettingsCache.row
        : await fetchStoreSettingsRow(supabaseAdmin, 'public');
    let byIdRes = await supabaseAdmin
      .from('products')
      .select(getProductColumns('detail'))
      .eq('id', clean)
      .limit(1);
    for (let attempt = 0; attempt < 5 && byIdRes.error && detectAndDisableUnsupportedProductColumn(byIdRes.error); attempt++) {
      byIdRes = await supabaseAdmin
        .from('products')
        .select(getProductColumns('detail'))
        .eq('id', clean)
        .limit(1);
    }
    if (byIdRes.error) throw byIdRes.error;
    let row = (byIdRes.data && byIdRes.data[0]) as Record<string, unknown> | undefined;
    if (!row) {
      let bySkuRes = await supabaseAdmin
        .from('products')
        .select(getProductColumns('detail'))
        .ilike('sku', clean)
        .limit(1);
      for (let attempt = 0; attempt < 5 && bySkuRes.error && detectAndDisableUnsupportedProductColumn(bySkuRes.error); attempt++) {
        bySkuRes = await supabaseAdmin
          .from('products')
          .select(getProductColumns('detail'))
          .ilike('sku', clean)
          .limit(1);
      }
      if (bySkuRes.error) throw bySkuRes.error;
      row = (bySkuRes.data && bySkuRes.data[0]) as Record<string, unknown> | undefined;
    }
    if (!row) return null;
    const fallbackImagesMap = extractFallbackProductImagesMap(warmSettings as Record<string, unknown>);
    const fallbackColorVariantsMap = extractFallbackProductColorVariantsMap(warmSettings as Record<string, unknown>);
    const fallbackOfferZoneSet = extractFallbackOfferZoneSet(warmSettings as Record<string, unknown>);
    const fallbackSareeAttrsMap = extractFallbackSareeAttrsMap(warmSettings as Record<string, unknown>);
    const norm = normalizeServerProduct(
      mergeFallbackProductImagesRow(row, fallbackImagesMap, fallbackColorVariantsMap, fallbackOfferZoneSet, fallbackSareeAttrsMap)
    );
    const primaryImage = String(
      norm.image_url || (Array.isArray(norm.images) && norm.images[0]) || ''
    ).trim();
    return {
      id: norm.id,
      sku: norm.sku,
      title: norm.title,
      primaryImage,
    };
  }

  app.get('/api/store/products/:idOrSku/image', async (req, res) => {
    try {
      const idOrSku = String(req.params.idOrSku || '').trim().slice(0, 100);
      if (!idOrSku) {
        res.status(400).send('Product ID or SKU is required.');
        return;
      }
      const summary = await fetchStoreProductShareSummary(idOrSku);
      const raw = String(summary?.primaryImage || '').trim();
      if (!raw) {
        res.status(404).send('Product image not found.');
        return;
      }
      if (/^https?:\/\//i.test(raw) || raw.startsWith('/')) {
        res.set('Cache-Control', 'public, max-age=3600').redirect(302, raw);
        return;
      }
      const parsed = parseImageDataUri(raw);
      if (parsed) {
        res
          .status(200)
          .set({
            'Content-Type': parsed.contentType,
            'Cache-Control': 'public, max-age=3600',
          })
          .send(parsed.buffer);
        return;
      }
      res.status(404).send('Product image not found.');
    } catch {
      res.status(500).send('Could not load product image.');
    }
  });

  async function resolveStoreProductCanonicalId(idOrSku: string): Promise<string | null> {
    const clean = String(idOrSku || '').trim().slice(0, 100);
    if (!clean) return null;
    if (!supabaseAdmin) {
      return /^[a-zA-Z0-9_-]{1,100}$/.test(clean) ? clean : null;
    }
    const { data: byId, error: idErr } = await supabaseAdmin
      .from('products')
      .select('id')
      .eq('id', clean)
      .limit(1);
    if (idErr) throw idErr;
    if (byId && byId[0]?.id) return String(byId[0].id);
    const { data: bySku, error: skuErr } = await supabaseAdmin
      .from('products')
      .select('id')
      .ilike('sku', clean)
      .limit(1);
    if (skuErr) throw skuErr;
    if (bySku && bySku[0]?.id) return String(bySku[0].id);
    return null;
  }

  function applyReviewStatsToStoreCaches(productId: string, summary: ProductReviewSummary): void {
    storeVersion += 1;
    storeQueryCache.clear();
    storeProductDetailCache.clear();
    if (isR2Configured()) {
      r2CatalogDirty = true;
    }
    if (storeBootstrapCache) {
      const nextProducts = storeBootstrapCache.data.products.map((p) =>
        p.id === productId
          ? { ...p, review_average: summary.average, review_count: summary.count }
          : p
      );
      rebuildStoreCacheFromData({
        ...storeBootstrapCache.data,
        products: nextProducts,
      });
    }
    if (adminBootstrapCache) {
      const nextProducts = adminBootstrapCache.data.products.map((p) =>
        p.id === productId
          ? { ...p, review_average: summary.average, review_count: summary.count }
          : p
      );
      rebuildAdminCacheFromData({
        ...adminBootstrapCache.data,
        products: nextProducts,
      });
    }
    const updatedProduct = storeBootstrapCache?.data.products.find((p) => p.id === productId);
    if (updatedProduct) {
      broadcastSse(storeSseClients, {
        type: 'product-updated',
        storeVersion,
        adminVersion,
        product: updatedProduct,
      });
    } else {
      broadcastSse(storeSseClients, { type: 'catalog-updated', storeVersion, adminVersion });
    }
    if (isR2Configured() && supabaseAdmin) {
      void scheduleR2CatalogRefresh(storeBootstrapCache?.data);
    }
  }

  app.get('/api/store/products/:idOrSku/reviews', async (req, res) => {
    try {
      const idOrSku = String(req.params.idOrSku || '').trim().slice(0, 100);
      if (!idOrSku) {
        res.status(400).json({ error: 'Product ID or SKU is required.' });
        return;
      }
      const productId = await resolveStoreProductCanonicalId(idOrSku);
      if (!productId) {
        res.status(404).json({ error: 'Product not found.' });
        return;
      }
      const { reviews, summary } = await fetchReviewsForProduct(productId);
      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
      res.json({
        ok: true,
        productId,
        reviews,
        summary,
      });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.warn(`[Reviews] GET error: ${diag.friendlyMessage}`);
      res.status(500).json({ error: 'Could not load reviews.' });
    }
  });

  app.post('/api/store/products/:idOrSku/reviews', async (req, res) => {
    try {
      const idOrSku = String(req.params.idOrSku || '').trim().slice(0, 100);
      if (!idOrSku) {
        res.status(400).json({ error: 'Product ID or SKU is required.' });
        return;
      }
      const productId = await resolveStoreProductCanonicalId(idOrSku);
      if (!productId) {
        res.status(404).json({ error: 'Product not found.' });
        return;
      }

      const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
      const rawRating = Number(body.rating);
      const rating = Number.isInteger(rawRating) ? rawRating : Math.round(rawRating);
      if (!Number.isFinite(rawRating) || rating < 1 || rating > 5) {
        res.status(400).json({ error: 'Please select a star rating between 1 and 5.' });
        return;
      }

      const authCustomer = await getAuthenticatedCustomer(req).catch(() => null);
      const rawName = String(body.reviewerName ?? body.reviewer_name ?? body.name ?? '')
        .trim()
        .replace(/\s+/g, ' ');
      const reviewerName = (rawName || (authCustomer ? authCustomer.fullName : '')).trim().slice(0, 80);
      if (reviewerName.length < 1) {
        res.status(400).json({ error: 'Please enter your name.' });
        return;
      }

      const title = String(body.title ?? '').trim().replace(/\s+/g, ' ').slice(0, 120);
      const comment = String(body.comment ?? '').trim().slice(0, 1200);
      if (comment.length < 3) {
        res.status(400).json({ error: 'Please write at least a short review comment.' });
        return;
      }

      const verifiedPurchase = await checkCustomerVerifiedPurchaseForProduct(authCustomer, productId);
      const newReview: StoredProductReview = {
        id: `rev-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
        product_id: productId,
        reviewer_name: reviewerName,
        rating,
        title,
        comment,
        verified_purchase: verifiedPurchase,
        created_at: new Date().toISOString(),
      };

      const { reviews, summary, updatedSettingsRow } = await insertProductReviewRecord(
        newReview,
        authCustomer ? authCustomer.id : ''
      );
      if (updatedSettingsRow) {
        rawSettingsCache = { row: updatedSettingsRow, cachedAt: Date.now() };
      }
      applyReviewStatsToStoreCaches(productId, summary);

      res.status(201).json({
        ok: true,
        productId,
        review: newReview,
        reviews,
        summary,
      });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.warn(`[Reviews] POST error: ${diag.friendlyMessage}`);
      res.status(500).json({ error: 'Could not save your review right now.' });
    }
  });

  type PendingOrderStockPlan = {
    prod: ReturnType<typeof normalizeServerProduct> & { hidden: boolean };
    prevStockQty: number;
    prevOutOfStock: boolean;
    prevSizeStock: Record<string, number>;
    nextSizeStock: Record<string, number>;
    nextStockQty: number;
    nextOutOfStock: boolean;
  };

  async function restoreOrderStockBackToInventory(
    orderItems: Array<Record<string, unknown>>,
    settingsRowInput?: Record<string, unknown>
  ): Promise<Array<ReturnType<typeof normalizeServerProduct> & { hidden: boolean }>> {
    if (!supabaseAdmin || !Array.isArray(orderItems) || orderItems.length === 0) return [];
    const qtyByProdAndSize = new Map<string, { prodId: string; sizeKey: string; qty: number }>();
    for (const rawIt of orderItems) {
      const prodId = String(rawIt?.id || rawIt?.productId || '').trim();
      if (!prodId) continue;
      const qty = Math.max(1, Math.min(99, Math.floor(Number(rawIt?.quantity) || 1)));
      const sizeKey = String(rawIt?.size || 'Standard').trim() || 'Standard';
      const dedupeKey = `${prodId}::${sizeKey}`;
      const prev = qtyByProdAndSize.get(dedupeKey);
      qtyByProdAndSize.set(dedupeKey, {
        prodId,
        sizeKey,
        qty: (prev ? prev.qty : 0) + qty,
      });
    }
    const productIds = Array.from(new Set(Array.from(qtyByProdAndSize.values()).map((x) => x.prodId)));
    if (productIds.length === 0) return [];

    let productsRes = await supabaseAdmin
      .from('products')
      .select(getProductColumns('list'))
      .in('id', productIds)
      .limit(MAX_PAGE_LIMIT);
    for (let attempt = 0; attempt < 5 && productsRes.error && detectAndDisableUnsupportedProductColumn(productsRes.error); attempt++) {
      productsRes = await supabaseAdmin
        .from('products')
        .select(getProductColumns('list'))
        .in('id', productIds)
        .limit(MAX_PAGE_LIMIT);
    }
    if (productsRes.error) throw productsRes.error;

    const settingsRow = settingsRowInput || (await fetchStoreSettingsRow(supabaseAdmin, 'admin'));
    const visibility = extractVisibilityFromSettingsRow(settingsRow);
    const fallbackImagesMap = extractFallbackProductImagesMap(settingsRow);
    const fallbackColorVariantsMap = extractFallbackProductColorVariantsMap(settingsRow);
    const fallbackOfferZoneSet = extractFallbackOfferZoneSet(settingsRow);
    const fallbackSareeAttrsMap = extractFallbackSareeAttrsMap(settingsRow);
    const fallbackGstMap = extractFallbackProductGstMap(settingsRow);

    const byProd = new Map<string, Array<{ sizeKey: string; qty: number }>>();
    for (const item of qtyByProdAndSize.values()) {
      const arr = byProd.get(item.prodId) || [];
      arr.push({ sizeKey: item.sizeKey, qty: item.qty });
      byProd.set(item.prodId, arr);
    }

    const restoredList: Array<ReturnType<typeof normalizeServerProduct> & { hidden: boolean }> = [];
    const nowIso = new Date().toISOString();
    for (const row of (productsRes.data || []) as Record<string, unknown>[]) {
      const merged = mergeFallbackProductImagesRow(row, fallbackImagesMap, fallbackColorVariantsMap, fallbackOfferZoneSet, fallbackSareeAttrsMap, fallbackGstMap);
      const norm = normalizeServerProduct(merged);
      const additions = byProd.get(norm.id);
      if (!additions || additions.length === 0) continue;

      const nextSizeStock: Record<string, number> = { ...(norm.size_stock || {}) };
      for (const add of additions) {
        const key = norm.category === 'saree' ? (norm.sizes[0] || 'Standard') : add.sizeKey;
        const curr = Math.max(0, Math.floor(Number(nextSizeStock[key]) || 0));
        nextSizeStock[key] = curr + add.qty;
      }
      const nextStockQty = norm.sizes.reduce(
        (sum, sz) => sum + Math.max(0, Math.floor(Number(nextSizeStock[sz]) || 0)),
        0
      );
      const nextOutOfStock = nextStockQty <= 0;

      const { data: savedRow, error: updErr } = await supabaseAdmin
        .from('products')
        .update({
          stock_quantity: nextStockQty,
          size_stock: nextSizeStock,
          out_of_stock: nextOutOfStock,
          updated_at: nowIso,
        })
        .eq('id', norm.id)
        .select(getProductColumns('list'))
        .maybeSingle();

      if (!updErr && savedRow) {
        const mergedSaved = mergeFallbackProductImagesRow(
          savedRow as Record<string, unknown>,
          fallbackImagesMap,
          fallbackColorVariantsMap,
          fallbackOfferZoneSet,
          fallbackSareeAttrsMap,
          fallbackGstMap
        );
        const normSaved = normalizeServerProduct(mergedSaved);
        const hidden =
          visibility.hiddenProducts.includes(normSaved.id) ||
          visibility.hiddenCategories.includes(`${normSaved.category}::${normSaved.subcategory}`);
        const withHidden = { ...normSaved, hidden };
        const updatedMs = toTsMs(mergedSaved.updated_at) || toTsMs(mergedSaved.created_at);
        applyProductWriteThrough('upsert', withHidden, updatedMs);
        restoredList.push(withHidden);
      }
    }
    return restoredList;
  }

  async function findOrderRowById(orderId: string): Promise<Record<string, unknown> | null> {
    if (!supabaseAdmin || !orderId) return null;
    let res = await supabaseAdmin
      .from('orders')
      .select(getOrderAdminColumns() as '*')
      .eq('id', orderId)
      .maybeSingle();
    if (res.error && detectAndDisableUnsupportedOrderColumn(res.error)) {
      res = await supabaseAdmin
        .from('orders')
        .select(getOrderAdminColumns() as '*')
        .eq('id', orderId)
        .maybeSingle();
    }
    if (res.error) throw res.error;
    return (res.data as Record<string, unknown> | null) || null;
  }

  async function findOrderRowByRazorpayOrderId(
    razorpayOrderId: string,
    hintOrderId = ''
  ): Promise<Record<string, unknown> | null> {
    if (!supabaseAdmin) return null;
    if (hintOrderId) {
      const direct = await findOrderRowById(hintOrderId);
      if (direct) return direct;
    }
    if (!razorpayOrderId) return null;

    if (ordersRazorpayColumnsSupported) {
      const res = await supabaseAdmin
        .from('orders')
        .select(getOrderAdminColumns() as '*')
        .eq('razorpay_order_id', razorpayOrderId)
        .maybeSingle();
      if (!res.error) {
        return (res.data as Record<string, unknown> | null) || null;
      }
      if (!detectAndDisableUnsupportedOrderColumn(res.error)) {
        throw res.error;
      }
    }

    const recent = await supabaseAdmin
      .from('orders')
      .select(getOrderAdminColumns() as '*')
      .order('created_at', { ascending: false })
      .limit(100);
    if (recent.error) throw recent.error;
    for (const row of (recent.data || []) as Record<string, unknown>[]) {
      const mapped = mapOrderRowToClient(row);
      if (mapped.razorpayOrderId === razorpayOrderId) {
        return row;
      }
    }
    return null;
  }

  async function emitStockTransitionNotificationsForPlans(
    updatedProductsMap: Map<
      string,
      {
        plan: PendingOrderStockPlan;
        savedProduct: ReturnType<typeof normalizeServerProduct> & { hidden: boolean };
        updatedMs: number | undefined;
      }
    >,
    orderNumber: string
  ): Promise<void> {
    for (const { plan, savedProduct } of updatedProductsMap.values()) {
      const nextQty = Number(savedProduct.stock_quantity || 0);
      if (plan.prevStockQty > 0 && nextQty <= 0) {
        void sendAdminWebPush({
          category: 'restock',
          severity: 'rose',
          badge: 'Out of Stock',
          title: `Out of Stock Alert · ${savedProduct.sku} ${savedProduct.title}`,
          body: `${savedProduct.category === 'saree' ? 'Saree' : 'Blouse'} stock reached 0 after order ${orderNumber}. Tap to restock.`,
          tag: `oos-transition:${savedProduct.id}:${nextQty}`,
          productId: savedProduct.id,
          taskType: 'product_restock',
          url: `/admin.html?productId=${encodeURIComponent(savedProduct.id)}#inventory`,
        }).catch(() => {});
      } else if (plan.prevStockQty > 1 && nextQty === 1) {
        void sendAdminWebPush({
          category: 'restock',
          severity: 'amber',
          badge: 'Low Stock',
          title: `Low Stock Alert · ${savedProduct.sku} ${savedProduct.title}`,
          body: `Only 1 unit remaining after order ${orderNumber}. Tap to update inventory.`,
          tag: `low-transition:${savedProduct.id}:${nextQty}`,
          productId: savedProduct.id,
          taskType: 'product_restock',
          url: `/admin.html?productId=${encodeURIComponent(savedProduct.id)}#inventory`,
        }).catch(() => {});
      }

      const nextSizesObj =
        savedProduct.size_stock && typeof savedProduct.size_stock === 'object'
          ? (savedProduct.size_stock as Record<string, number>)
          : {};
      const wasAvailable = !plan.prevOutOfStock && plan.prevStockQty > 0;
      const isNowOutOfStock = Boolean(savedProduct.out_of_stock) || nextQty <= 0;
      const becameOutOfStock = wasAvailable && isNowOutOfStock;
      const outOfStockSizes = Object.keys(plan.prevSizeStock).filter(
        (sz) => Number(plan.prevSizeStock[sz] || 0) > 0 && Number(nextSizesObj[sz] || 0) <= 0
      );

      if (!savedProduct.hidden) {
        if (becameOutOfStock) {
          await emitCustomerStoreNotification({
            category: 'out_of_stock',
            badge: 'Out of Stock',
            title: `Out of Stock · ${savedProduct.title}`,
            message: `${savedProduct.subcategory} (${savedProduct.sku}) is currently out of stock.`,
            productId: savedProduct.id,
            productSku: savedProduct.sku,
            productImage: savedProduct.image_url,
            targetUrl: `/product.html?id=${encodeURIComponent(savedProduct.id)}`,
            tag: `oos:${savedProduct.id}`,
          }).catch(() => {});
        } else if (savedProduct.category === 'blouse' && outOfStockSizes.length > 0 && nextQty > 0) {
          await emitCustomerStoreNotification({
            category: 'out_of_stock',
            badge: 'Size Out of Stock',
            title: `Size Out of Stock · ${savedProduct.title}`,
            message: `${savedProduct.subcategory} (${savedProduct.sku}) — ${outOfStockSizes.join(', ')} ${outOfStockSizes.length === 1 ? 'size is' : 'sizes are'} currently out of stock.`,
            productId: savedProduct.id,
            productSku: savedProduct.sku,
            productImage: savedProduct.image_url,
            targetUrl: `/product.html?id=${encodeURIComponent(savedProduct.id)}`,
            tag: `oos-size:${savedProduct.id}:${outOfStockSizes.join(',')}`,
          }).catch(() => {});
        }
      }
    }
  }

  async function markOrderPaidFromRazorpay(
    orderRow: Record<string, unknown>,
    opts: {
      razorpayOrderId: string;
      razorpayPaymentId: string;
      methodLabel: string;
      source: 'checkout' | 'webhook';
    }
  ): Promise<{ clientOrder: ReturnType<typeof mapOrderRowToClient>; alreadyPaid: boolean }> {
    const existingMapped = mapOrderRowToClient(orderRow);
    const alreadyPaid =
      existingMapped.paymentStatus === 'Paid' &&
      Boolean(existingMapped.paidAt) &&
      (!opts.razorpayPaymentId || existingMapped.razorpayPaymentId === opts.razorpayPaymentId);

    if (alreadyPaid || existingMapped.orderStatus === 'Refunded' || existingMapped.paymentStatus === 'Refunded') {
      const rawDbStatus = String(orderRow.order_status || '');
      if (
        alreadyPaid &&
        supabaseAdmin &&
        rawDbStatus !== 'Confirmed' &&
        rawDbStatus !== 'Dispatched' &&
        rawDbStatus !== 'Refunded' &&
        rawDbStatus !== 'Cancelled'
      ) {
        await supabaseAdmin
          .from('orders')
          .update({ order_status: 'Confirmed', payment_status: 'Paid' })
          .eq('id', existingMapped.id);
      }
      return { clientOrder: existingMapped, alreadyPaid: true };
    }

    const paidNowIso = existingMapped.paidAt || new Date().toISOString();
    const existingLog = Array.isArray(orderRow.activity_log) ? [...orderRow.activity_log] : [];
    const hasVerifiedLog = existingLog.some(
      (entry) =>
        entry &&
        typeof entry === 'object' &&
        String((entry as Record<string, unknown>).details || '').includes(opts.razorpayPaymentId)
    );
    if (!hasVerifiedLog) {
      existingLog.push({
        id: `log-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
        timestamp: paidNowIso,
        action: 'Razorpay Payment Verified',
        details: `${opts.methodLabel} · Payment ID: ${opts.razorpayPaymentId} · Order: ${opts.razorpayOrderId} · Amount: ₹${existingMapped.subtotal.toLocaleString('en-IN')} (${opts.source})`,
      });
    }

    const nextOrderStatus =
      existingMapped.orderStatus === 'Dispatched' ||
      existingMapped.orderStatus === 'Refunded' ||
      existingMapped.orderStatus === 'Cancelled'
        ? existingMapped.orderStatus
        : 'Confirmed';

    const updatePayload: Record<string, unknown> = {
      order_status: nextOrderStatus,
      payment_status: 'Paid',
      payment_mode: opts.methodLabel || 'Razorpay',
      payment_utr: opts.razorpayPaymentId,
      paid_at: paidNowIso,
      activity_log: existingLog,
    };
    if (ordersRazorpayColumnsSupported) {
      if (opts.razorpayOrderId) updatePayload.razorpay_order_id = opts.razorpayOrderId;
      if (opts.razorpayPaymentId) updatePayload.razorpay_payment_id = opts.razorpayPaymentId;
    }

    let updateRes = await supabaseAdmin!
      .from('orders')
      .update(updatePayload)
      .eq('id', existingMapped.id)
      .select(getOrderAdminColumns() as '*')
      .maybeSingle();

    if (updateRes.error && detectAndDisableUnsupportedOrderColumn(updateRes.error)) {
      delete updatePayload.razorpay_order_id;
      delete updatePayload.razorpay_payment_id;
      updateRes = await supabaseAdmin!
        .from('orders')
        .update(updatePayload)
        .eq('id', existingMapped.id)
        .select(getOrderAdminColumns() as '*')
        .maybeSingle();
    }
    if (updateRes.error) throw updateRes.error;

    const updatedRow = ((updateRes.data as Record<string, unknown> | null) || {
      ...orderRow,
      ...updatePayload,
    }) as Record<string, unknown>;
    const clientOrder = mapOrderRowToClient(updatedRow);

    const notifId = `notif-paid-${clientOrder.id}`;
    const notifRow = {
      id: notifId,
      order_id: clientOrder.id,
      category: 'payment',
      severity: 'emerald',
      badge: 'Order Paid',
      title: `Payment Received · ${clientOrder.orderNumber}`,
      message: `${clientOrder.customerName} paid ₹${clientOrder.subtotal.toLocaleString('en-IN')} via ${opts.methodLabel} (${opts.razorpayPaymentId}).`,
      is_read: false,
      created_at: paidNowIso,
    };
    const notifUpsertRes = await supabaseAdmin!
      .from('admin_notifications')
      .upsert([notifRow], { onConflict: 'id' });

    const notifClient: AdminBootstrapData['notifications'][number] | null = !notifUpsertRes.error
      ? {
          id: notifRow.id,
          dedupeKey: `paid-order:${clientOrder.id}`,
          orderId: clientOrder.id,
          category: notifRow.category,
          severity: notifRow.severity,
          badge: notifRow.badge,
          title: notifRow.title,
          message: notifRow.message,
          read: false,
          createdAt: paidNowIso,
        }
      : null;

    adminVersion += 1;
    const updatedMs = toTsMs(updatedRow.updated_at) || toTsMs(paidNowIso);
    if (lastAdminDbFp && updatedMs) {
      lastAdminDbFp = {
        ...lastAdminDbFp,
        oMs: Math.max(lastAdminDbFp.oMs, updatedMs),
      };
    } else {
      adminFpNeedsReseed = true;
    }

    if (adminBootstrapCache) {
      const existsInCache = adminBootstrapCache.data.orders.some((o) => o.id === clientOrder.id);
      const nextOrders = existsInCache
        ? adminBootstrapCache.data.orders.map((o) => (o.id === clientOrder.id ? clientOrder : o))
        : [clientOrder, ...adminBootstrapCache.data.orders];
      const nextNotifs = notifClient
        ? [
            notifClient,
            ...adminBootstrapCache.data.notifications.filter((n) => n.id !== notifClient.id),
          ].slice(0, 80)
        : adminBootstrapCache.data.notifications;
      rebuildAdminCacheFromData({
        ...adminBootstrapCache.data,
        dbToken: formatAdminDbToken(lastAdminDbFp),
        orders: nextOrders,
        notifications: nextNotifs,
      });
    }

    const currentDbToken = formatAdminDbToken(lastAdminDbFp);
    broadcastSse(adminSseClients, {
      type: 'orders-updated',
      storeVersion,
      adminVersion,
      ...(currentDbToken ? { dbToken: currentDbToken } : {}),
      order: clientOrder,
      ...(notifClient ? { notification: notifClient } : {}),
    });

    await Promise.race([
      sendAdminWebPush({
        id: notifClient?.id || notifId,
        category: 'payment',
        severity: 'emerald',
        badge: 'Order Paid',
        title: `Order Paid ${clientOrder.orderNumber} · ₹${clientOrder.subtotal.toLocaleString('en-IN')}`,
        body: `${clientOrder.customerName} completed payment via ${opts.methodLabel}. Ready to pack & dispatch.`,
        tag: `paid-order:${clientOrder.id}`,
        orderId: clientOrder.id,
        taskType: 'order_review',
        url: `/admin.html?orderId=${encodeURIComponent(clientOrder.id)}#orders`,
      }).catch((pushErr) => {
        console.warn('Web push paid notification failed:', pushErr);
      }),
      new Promise<void>((resolve) => setTimeout(resolve, 6000)),
    ]);

    return { clientOrder, alreadyPaid: false };
  }

  app.get('/api/store/payments/razorpay/config', (_req, res) => {
    const status = getRazorpayConfigStatus();
    res.set('Cache-Control', 'no-store');
    res.json({
      ok: true,
      configured: status.configured,
      mode: status.mode,
      keyId: status.keyId,
    });
  });

  app.post('/api/store/gst/calculate', async (req, res) => {
    try {
      const body = (req.body || {}) as Record<string, unknown>;
      const gstinCheck = sanitizeOptionalGstin(body.customerGstin);
      if (!gstinCheck.valid) {
        res.status(400).json({
          error: 'Invalid Business GSTIN format. Expected 15 characters (e.g. 33AABCU9603R1ZM).',
          code: 'INVALID_GSTIN',
        });
        return;
      }

      const rawState = String(body.deliveryState || '').trim();
      const canonicalState = canonicalizeIndianStateName(rawState);
      if (rawState && !canonicalState) {
        res.status(400).json({ error: 'Please select a valid Indian State or Union Territory.' });
        return;
      }

      const rawItems = Array.isArray(body.items) ? body.items : [];
      if (rawItems.length === 0) {
        res.status(400).json({ error: 'Cart is empty.' });
        return;
      }

      const requestedProductIds: string[] = Array.from(
        new Set<string>(
          rawItems
            .map((it: unknown) => {
              const rec = (it && typeof it === 'object' ? it : {}) as Record<string, unknown>;
              return String(rec.id || rec.productId || '').trim();
            })
            .filter(Boolean)
        )
      ).slice(0, MAX_PAGE_LIMIT);

      let settingsRow: Record<string, unknown> = {
        delivery_default_price: 0,
        delivery_state_prices: {},
      };
      let gstCategories: GstCategoryRule[] = [...DEFAULT_GST_CATEGORIES];
      const productMap = new Map<string, ReturnType<typeof normalizeServerProduct>>();

      if (supabaseAdmin) {
        const now = Date.now();
        const warmSettings =
          rawSettingsCache && now - rawSettingsCache.cachedAt < ORDER_LOOKUP_CACHE_TTL_MS
            ? rawSettingsCache.row
            : null;
        const fetchProds = async () => {
          if (requestedProductIds.length === 0) return [] as Record<string, unknown>[];
          let q = await supabaseAdmin!
            .from('products')
            .select(getProductColumns('list'))
            .in('id', requestedProductIds)
            .limit(MAX_PAGE_LIMIT);
          for (let attempt = 0; attempt < 5 && q.error && detectAndDisableUnsupportedProductColumn(q.error); attempt += 1) {
            q = await supabaseAdmin!
              .from('products')
              .select(getProductColumns('list'))
              .in('id', requestedProductIds)
              .limit(MAX_PAGE_LIMIT);
          }
          if (q.error) throw q.error;
          return (q.data || []) as Record<string, unknown>[];
        };

        const [freshRows, fetchedSettings, fetchedGstCats] = await Promise.all([
          fetchProds(),
          warmSettings ? Promise.resolve(warmSettings) : fetchStoreSettingsRow(supabaseAdmin, 'public'),
          fetchGstCategories(supabaseAdmin),
        ]);
        settingsRow = (fetchedSettings || settingsRow) as Record<string, unknown>;
        gstCategories = fetchedGstCats;
        const fallbackImagesMap = extractFallbackProductImagesMap(settingsRow);
        const fallbackColorVariantsMap = extractFallbackProductColorVariantsMap(settingsRow);
        const fallbackOfferZoneSet = extractFallbackOfferZoneSet(settingsRow);
        const fallbackSareeAttrsMap = extractFallbackSareeAttrsMap(settingsRow);
        const fallbackGstMap = extractFallbackProductGstMap(settingsRow);
        freshRows.forEach((row) => {
          const mergedRow = mergeFallbackProductImagesRow(
            row,
            fallbackImagesMap,
            fallbackColorVariantsMap,
            fallbackOfferZoneSet,
            fallbackSareeAttrsMap,
            fallbackGstMap
          );
          const norm = normalizeServerProduct(mergedRow);
          productMap.set(norm.id, norm);
        });
      } else {
        DEFAULT_FALLBACK_PRODUCTS.forEach((raw) => {
          const norm = normalizeServerProduct(raw);
          productMap.set(norm.id, norm);
        });
      }

      const sellerTaxProfile = extractSellerTaxProfileFromSettingsRow(settingsRow);
      const shippingGstRule = supabaseAdmin
        ? extractShippingGstRuleFromSettingsRow(settingsRow)
        : latestKnownShippingGstRule;
      const effectiveShippingState = canonicalState || sellerTaxProfile.state || SELLER_DEFAULT_STATE;
      const isEstimate = !canonicalState;

      const calcItems: Array<{
        productId?: string;
        sku?: string;
        title: string;
        category?: string;
        size?: string;
        quantity: number;
        inclusiveUnitPrice: number;
        originalInclusiveUnitPrice?: number;
        gstCategoryId?: string;
        hsnCode?: string;
      }> = [];

      for (const rawIt of rawItems) {
        const rec = (rawIt && typeof rawIt === 'object' ? rawIt : {}) as Record<string, unknown>;
        const prodId = String(rec.id || rec.productId || '').trim();
        const qty = Math.max(1, Math.min(99, Math.floor(Number(rec.quantity ?? rec.qty) || 1)));
        const prod = prodId ? productMap.get(prodId) : undefined;
        if (prod) {
          const sizeKey = prod.category === 'saree'
            ? prod.sizes[0] || 'Standard'
            : String(rec.size || prod.sizes[0] || 'M').trim().toUpperCase();
          const { unitPrice, originalUnitPrice } = computeProductUnitPrice(prod, sizeKey);
          if (unitPrice <= 0) {
            res.status(400).json({ error: `Product "${prod.title}" has no valid price.` });
            return;
          }
          calcItems.push({
            productId: prod.id,
            sku: prod.sku,
            title: prod.title,
            category: prod.category,
            size: sizeKey,
            quantity: qty,
            inclusiveUnitPrice: unitPrice,
            originalInclusiveUnitPrice: originalUnitPrice,
            gstCategoryId: prod.gst_category_id,
            hsnCode: prod.hsn_code,
          });
        } else if (!supabaseAdmin) {
          const fallbackCategory = String(rec.category || 'blouse').toLowerCase() === 'saree' ? 'saree' : 'blouse';
          const rawUnit = Number(rec.unitPrice ?? rec.inclusiveUnitPrice ?? rec.price ?? 0);
          if (!Number.isFinite(rawUnit) || rawUnit <= 0) {
            res.status(400).json({ error: `Product "${String(rec.title || prodId || 'Item')}" is unavailable.` });
            return;
          }
          const gstCatId =
            String(rec.gstCategoryId || rec.gst_category_id || '').trim() ||
            inferDefaultGstCategoryId(fallbackCategory, prodId);
          const rawOrigUnit = Number(rec.originalUnitPrice ?? rec.originalInclusiveUnitPrice ?? rawUnit);
          calcItems.push({
            productId: prodId,
            sku: String(rec.sku || '').trim(),
            title: String(rec.title || 'Item').trim().slice(0, 140),
            category: fallbackCategory,
            size: String(rec.size || (fallbackCategory === 'saree' ? 'Standard' : 'M')).trim(),
            quantity: qty,
            inclusiveUnitPrice: Math.round(rawUnit * 100) / 100,
            originalInclusiveUnitPrice: Number.isFinite(rawOrigUnit) && rawOrigUnit > rawUnit ? Math.round(rawOrigUnit * 100) / 100 : undefined,
            gstCategoryId: gstCatId,
            hsnCode: String(rec.hsnCode || rec.hsn_code || defaultHsnForGstCategory(gstCatId, fallbackCategory)).trim(),
          });
        } else {
          res.status(400).json({ error: `Product "${String(rec.title || prodId)}" could not be found.` });
          return;
        }
      }

      const statePrices =
        settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
          ? (settingsRow.delivery_state_prices as Record<string, unknown>)
          : {};
      const defaultRate = Math.max(0, Number(settingsRow.delivery_default_price) || 0);
      let deliveryCharge = 0;
      if (canonicalState) {
        const stateRate = Number(statePrices[canonicalState]);
        deliveryCharge = Number.isFinite(stateRate) && stateRate >= 0 ? Math.round(stateRate) : defaultRate;
      } else {
        const estRate = Number(statePrices[effectiveShippingState]);
        deliveryCharge = Number.isFinite(estRate) && estRate >= 0 ? Math.round(estRate) : defaultRate;
      }
      if (!supabaseAdmin && body.deliveryCharge !== undefined) {
        const clientDelivery = Number(body.deliveryCharge);
        if (Number.isFinite(clientDelivery) && clientDelivery >= 0 && clientDelivery <= 50000) {
          deliveryCharge = Math.round(clientDelivery * 100) / 100;
        }
      }

      const customerBusinessName = String(body.customerBusinessName || '').trim().slice(0, 120);
      const customerBillingAddress = String(body.customerBillingAddress || '').trim().slice(0, 300);

      const breakdown = calculateGstOrderBreakdown({
        items: calcItems,
        deliveryCharge,
        shippingState: effectiveShippingState,
        sellerState: sellerTaxProfile.state,
        isEstimate,
        customerGstin: gstinCheck.gstin,
        customerBusinessName,
        customerBillingAddress,
        gstCategories,
        shippingGstRule,
      });

      res.set('Cache-Control', 'no-store');
      res.json({
        ok: true,
        sellerTaxProfile,
        shippingGstRule,
        gstCategories,
        ...breakdown,
      });
    } catch (err) {
      console.error('GST calculation failed:', err);
      res.status(500).json({ error: 'Could not compute GST breakdown right now.' });
    }
  });

  app.get('/api/store/orders/:idOrNumber/invoice', async (req, res) => {
    const rawKey = String(req.params.idOrNumber || '').trim();
    if (!rawKey) {
      res.status(400).json({ error: 'Order ID or order number is required.' });
      return;
    }
    if (!supabaseAdmin) {
      res.status(503).json({
        error: 'Database is not configured on the server; use browser order cache for local preview.',
        localFallback: true,
      });
      return;
    }
    try {
      const fetchOrderRow = async () => {
        let byIdRes = await supabaseAdmin!
          .from('orders')
          .select(getOrderAdminColumns() as '*')
          .eq('id', rawKey)
          .maybeSingle();
        for (let a = 0; a < 3 && byIdRes.error && detectAndDisableUnsupportedOrderColumn(byIdRes.error); a += 1) {
          byIdRes = await supabaseAdmin!
            .from('orders')
            .select(getOrderAdminColumns() as '*')
            .eq('id', rawKey)
            .maybeSingle();
        }
        if (byIdRes.error) throw byIdRes.error;
        if (byIdRes.data) return byIdRes.data as unknown as Record<string, unknown>;

        let byNumRes = await supabaseAdmin!
          .from('orders')
          .select(getOrderAdminColumns() as '*')
          .ilike('order_number', rawKey)
          .maybeSingle();
        for (let a = 0; a < 3 && byNumRes.error && detectAndDisableUnsupportedOrderColumn(byNumRes.error); a += 1) {
          byNumRes = await supabaseAdmin!
            .from('orders')
            .select(getOrderAdminColumns() as '*')
            .ilike('order_number', rawKey)
            .maybeSingle();
        }
        if (byNumRes.error) throw byNumRes.error;
        return (byNumRes.data as unknown as Record<string, unknown>) || null;
      };

      const tokenParam = String(req.query.token || '').trim();
      const [row, actor, authCustomer, settingsRow] = await Promise.all([
        fetchOrderRow(),
        getAuthenticatedConsoleActor(req).catch(() => null),
        getAuthenticatedCustomer(req).catch(() => null),
        fetchStoreSettingsRow(supabaseAdmin, 'public').catch(() => ({})),
      ]);

      if (!row) {
        if (!actor && !authCustomer) {
          res.status(401).json({ error: 'Unauthorized to access order invoice.' });
          return;
        }
        res.status(404).json({ error: 'Order invoice not found.' });
        return;
      }

      const mapped = mapOrderRowToClient(row);
      const hasValidToken = Boolean(tokenParam) && verifyOrderInvoiceToken(tokenParam, mapped.id);
      const isConsoleActor = Boolean(actor);
      let isOwningCustomer = false;
      if (authCustomer) {
        const custEmail = normalizeGoogleEmail(authCustomer.googleEmail || authCustomer.email);
        const ordEmail = normalizeGoogleEmail(mapped.customerEmail);
        const custPhone10 = normalizePhoneDigits(authCustomer.whatsappNumber || authCustomer.upiNumber);
        const ordPhoneA = normalizePhoneDigits(mapped.customerPhone);
        const ordPhoneB = normalizePhoneDigits(mapped.customerPhoneWa);
        isOwningCustomer =
          (Boolean(mapped.customerId) && mapped.customerId === authCustomer.id) ||
          (Boolean(custEmail) && Boolean(ordEmail) && custEmail === ordEmail) ||
          (Boolean(custPhone10) && custPhone10.length >= 10 && (custPhone10 === ordPhoneA || custPhone10 === ordPhoneB));
      }

      if (!isConsoleActor && !hasValidToken && !isOwningCustomer) {
        res.status(actor || authCustomer ? 403 : 401).json({
          error: 'You are not authorized to view this tax invoice.',
        });
        return;
      }

      const sellerProfile = extractSellerTaxProfileFromSettingsRow(settingsRow as Record<string, unknown>);
      const format = String(req.query.format || '').trim().toLowerCase();
      const rawDoc = String(req.query.doc || req.query.type || '').trim().toLowerCase();
      const wantCreditNote = rawDoc === 'credit_note' || rawDoc === 'credit-note' || rawDoc === 'cn';
      if (wantCreditNote && (!mapped.creditNote || mapped.orderStatus !== 'Refunded')) {
        res.status(400).json({
          error: 'GST Credit Note is only available after the order has been refunded.',
        });
        return;
      }
      const docType: 'tax_invoice' | 'credit_note' = wantCreditNote ? 'credit_note' : 'tax_invoice';
      const invoiceNo =
        mapped.invoiceNumber || (mapped.orderNumber ? `INV-${mapped.orderNumber}` : `INV-${mapped.id}`);
      const docNumber = wantCreditNote && mapped.creditNote ? mapped.creditNote.creditNoteNumber : invoiceNo;
      const safePdfFileName = `${docNumber.replace(/[^A-Za-z0-9_-]/g, '_') || (wantCreditNote ? 'GST_Credit_Note' : 'Tax_Invoice')}.pdf`;

      if (format === 'pdf') {
        const pdfBuffer = await renderTaxInvoicePdfBuffer(mapped, sellerProfile, docType);
        const inlinePreview = String(req.query.inline || '').trim() === '1';
        res.setHeader('Content-Type', 'application/pdf');
        res.setHeader(
          'Content-Disposition',
          `${inlinePreview ? 'inline' : 'attachment'}; filename="${safePdfFileName}"`
        );
        res.setHeader('Content-Length', String(pdfBuffer.length));
        res.set('Cache-Control', 'no-store');
        res.send(pdfBuffer);
        return;
      }

      if (format === 'html') {
        res.setHeader('Content-Type', 'text/html; charset=utf-8');
        res.set('Cache-Control', 'no-store');
        res.send(renderTaxInvoiceHtml(mapped, sellerProfile, docType));
        return;
      }

      const encodedId = encodeURIComponent(mapped.id);
      const encodedTok = encodeURIComponent(mapped.invoiceToken);
      res.set('Cache-Control', 'no-store');
      res.json({
        ok: true,
        order: mapped,
        sellerTaxProfile: sellerProfile,
        gstBreakdown: mapped.gstBreakdown,
        creditNote: mapped.creditNote || null,
        pdfUrl: `/api/store/orders/${encodedId}/invoice?format=pdf&token=${encodedTok}`,
        htmlUrl: `/api/store/orders/${encodedId}/invoice?format=html&token=${encodedTok}`,
        ...(mapped.creditNote && mapped.orderStatus === 'Refunded'
          ? {
              creditNotePdfUrl: `/api/store/orders/${encodedId}/invoice?format=pdf&doc=credit_note&token=${encodedTok}`,
              creditNoteHtmlUrl: `/api/store/orders/${encodedId}/invoice?format=html&doc=credit_note&token=${encodedTok}`,
            }
          : {}),
      });
    } catch (err) {
      console.error('Tax invoice fetch failed:', err);
      res.status(500).json({ error: 'Could not generate tax invoice right now.' });
    }
  });

  app.post('/api/store/orders/invoice-pdf', async (req, res) => {
    if (!isSameOriginStateChange(req)) {
      res.status(403).json({ error: 'Cross-origin invoice PDF requests are not allowed.' });
      return;
    }
    try {
      const [actor, authCustomer] = await Promise.all([
        getAuthenticatedConsoleActor(req).catch(() => null),
        getAuthenticatedCustomer(req).catch(() => null),
      ]);
      if (supabaseAdmin && !actor && !authCustomer) {
        res.status(401).json({ error: 'Authentication required to generate tax invoice PDF.' });
        return;
      }

      const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
      const rawOrder =
        body.order && typeof body.order === 'object' ? (body.order as Record<string, unknown>) : body;
      const settingsRow = supabaseAdmin
        ? await fetchStoreSettingsRow(supabaseAdmin, 'public').catch(() => ({}))
        : {};
      const sellerProfile = extractSellerTaxProfileFromSettingsRow(settingsRow as Record<string, unknown>);
      const shippingGstRule = supabaseAdmin
        ? extractShippingGstRuleFromSettingsRow(settingsRow as Record<string, unknown>)
        : latestKnownShippingGstRule;
      if (body.sellerTaxProfile && typeof body.sellerTaxProfile === 'object') {
        const incomingSeller = body.sellerTaxProfile as Record<string, unknown>;
        if (!sellerProfile.gstin && typeof incomingSeller.gstin === 'string') {
          const check = sanitizeOptionalGstin(incomingSeller.gstin);
          if (check.valid) sellerProfile.gstin = check.gstin;
        }
        if (!supabaseAdmin) {
          if (typeof incomingSeller.legalName === 'string' && incomingSeller.legalName.trim()) {
            sellerProfile.legalName = incomingSeller.legalName.trim().slice(0, 120);
          }
          if (typeof incomingSeller.tradeName === 'string' && incomingSeller.tradeName.trim()) {
            sellerProfile.tradeName = incomingSeller.tradeName.trim().slice(0, 120);
          }
          if (typeof incomingSeller.address === 'string' && incomingSeller.address.trim()) {
            sellerProfile.address = incomingSeller.address.trim().slice(0, 240);
          }
          if (typeof incomingSeller.shipFromAddress === 'string') {
            sellerProfile.shipFromAddress = incomingSeller.shipFromAddress.trim().slice(0, 240);
          }
          if (typeof incomingSeller.state === 'string') {
            sellerProfile.state = canonicalizeIndianStateName(incomingSeller.state) || sellerProfile.state;
            sellerProfile.stateCode = getIndianStateGstCode(sellerProfile.state);
          }
          if (typeof incomingSeller.pan === 'string') sellerProfile.pan = incomingSeller.pan.trim().toUpperCase().slice(0, 10);
          if (typeof incomingSeller.phone === 'string') sellerProfile.phone = incomingSeller.phone.trim().slice(0, 40);
          if (typeof incomingSeller.email === 'string') sellerProfile.email = incomingSeller.email.trim().slice(0, 120);
          if (typeof incomingSeller.bankName === 'string') sellerProfile.bankName = incomingSeller.bankName.trim().slice(0, 100);
          if (typeof incomingSeller.bankAccountNo === 'string') sellerProfile.bankAccountNo = incomingSeller.bankAccountNo.trim().slice(0, 50);
          if (typeof incomingSeller.bankIfsc === 'string') sellerProfile.bankIfsc = incomingSeller.bankIfsc.trim().toUpperCase().slice(0, 20);
          if (typeof incomingSeller.bankBranch === 'string') sellerProfile.bankBranch = incomingSeller.bankBranch.trim().slice(0, 100);
          if (typeof incomingSeller.termsAndConditions === 'string' && incomingSeller.termsAndConditions.trim()) {
            sellerProfile.termsAndConditions = incomingSeller.termsAndConditions.trim().slice(0, 1000);
          }
          if (incomingSeller.signatureImageUrl !== undefined) {
            sellerProfile.signatureImageUrl = sanitizeSignatureImageUrl(incomingSeller.signatureImageUrl);
          }
        }
      }

      const rawItems = Array.isArray(rawOrder.items) ? rawOrder.items : [];
      const deliveryState =
        canonicalizeIndianStateName(rawOrder.deliveryState) ||
        String(rawOrder.deliveryState || '').trim() ||
        sellerProfile.state ||
        SELLER_DEFAULT_STATE;
      const customerGstinCheck = sanitizeOptionalGstin(rawOrder.customerGstin);
      const customerBusinessName = String(rawOrder.customerBusinessName || '').trim().slice(0, 120);
      const customerBillingAddress = String(rawOrder.customerBillingAddress || '').trim().slice(0, 300);

      let gstBreakdown =
        (body.gstBreakdown && typeof body.gstBreakdown === 'object'
          ? (body.gstBreakdown as GstOrderBreakdownResult)
          : null) ||
        (rawOrder.gstBreakdown && typeof rawOrder.gstBreakdown === 'object'
          ? (rawOrder.gstBreakdown as GstOrderBreakdownResult)
          : null);

      if (!gstBreakdown || !gstBreakdown.totals || !Array.isArray(gstBreakdown.items)) {
        const categories = await fetchGstCategories(supabaseAdmin, settingsRow as Record<string, unknown>);
        gstBreakdown = calculateGstOrderBreakdown({
          items: rawItems.map((it) => {
            const rec = (it && typeof it === 'object' ? it : {}) as Record<string, unknown>;
            const qty = Math.max(1, Math.floor(Number(rec.quantity ?? rec.qty) || 1));
            const unitIncl = Number(rec.unitPrice ?? rec.inclusiveUnitPrice ?? rec.price ?? 0) || 0;
            const origUnitIncl = Number(rec.originalUnitPrice ?? rec.originalInclusiveUnitPrice ?? unitIncl) || unitIncl;
            const cat = String(rec.category || 'blouse');
            const pid = String(rec.productId || rec.id || '');
            return {
              productId: pid,
              sku: String(rec.sku || ''),
              title: String(rec.title || 'Item'),
              category: cat,
              size: String(rec.size || 'Standard'),
              quantity: qty,
              inclusiveUnitPrice: unitIncl,
              originalInclusiveUnitPrice: origUnitIncl > unitIncl ? origUnitIncl : undefined,
              gstCategoryId: String(rec.gstCategoryId || rec.gst_category_id || inferDefaultGstCategoryId(cat, pid)),
              hsnCode: String(rec.hsnCode || rec.hsn_code || ''),
            };
          }),
          deliveryCharge: Number(rawOrder.deliveryCharge) || 0,
          shippingState: deliveryState,
          sellerState: sellerProfile.state || SELLER_DEFAULT_STATE,
          isEstimate: false,
          customerGstin: customerGstinCheck.valid ? customerGstinCheck.gstin : '',
          customerBusinessName,
          customerBillingAddress,
          gstCategories: categories,
          shippingGstRule,
        });
      }

      const orderNumberStr = String(rawOrder.orderNumber || '').trim();
      const orderIdStr = String(rawOrder.id || orderNumberStr || 'ORDER').trim();
      const invoiceNo =
        String(rawOrder.invoiceNumber || '').trim() ||
        (orderNumberStr ? `INV-${orderNumberStr}` : `INV-${orderIdStr}`);

      const rawDocType = String(body.docType || rawOrder.docType || 'tax_invoice').trim().toLowerCase();
      const wantCreditNote = rawDocType === 'credit_note' || rawDocType === 'credit-note' || rawDocType === 'cn';
      const refundObj =
        rawOrder.refundDetails && typeof rawOrder.refundDetails === 'object'
          ? (rawOrder.refundDetails as Record<string, unknown>)
          : {};
      let creditNote: OrderCreditNoteData | null =
        rawOrder.creditNote && typeof rawOrder.creditNote === 'object'
          ? (rawOrder.creditNote as OrderCreditNoteData)
          : null;

      if (wantCreditNote && !creditNote) {
        const refundAmt = Math.max(0, Number(refundObj.amount ?? rawOrder.subtotal) || gstBreakdown.totals.grandTotal);
        const delivRefunded =
          refundObj.deliveryChargeRefunded !== undefined
            ? Math.max(0, Number(refundObj.deliveryChargeRefunded) || 0)
            : undefined;
        const cnBreakdown = computeGstCreditNoteBreakdown({
          originalBreakdown: gstBreakdown,
          refundAmount: refundAmt,
          deliveryChargeRefunded: delivRefunded,
        });
        const cnReason = String(
          rawOrder.creditNoteReason || refundObj.creditNoteReason || refundObj.notes || 'Damaged / Returned Order Refund'
        ).trim().slice(0, 240);
        creditNote = {
          creditNoteNumber:
            String(rawOrder.creditNoteNumber || refundObj.creditNoteNumber || '').trim() ||
            buildCreditNoteNumber(orderNumberStr, invoiceNo, orderIdStr),
          creditNoteDate: String(
            rawOrder.creditNoteDate || refundObj.creditNoteAt || rawOrder.refundedAt || refundObj.refundedAt || new Date().toISOString()
          ),
          reason: cnReason,
          isDamagedReturn: Boolean(refundObj.isDamagedReturn || /damag/i.test(cnReason)),
          originalInvoiceNumber: invoiceNo,
          originalInvoiceDate: String(rawOrder.paidAt || rawOrder.createdAt || new Date().toISOString()),
          refundAmount: cnBreakdown.totals.grandTotal,
          itemsRefunded: cnBreakdown.totals.itemsInclusive,
          deliveryChargeRefunded: cnBreakdown.totals.deliveryInclusive,
          breakdown: cnBreakdown,
        };
      }

      const docType: 'tax_invoice' | 'credit_note' = wantCreditNote && creditNote ? 'credit_note' : 'tax_invoice';
      const docNumber = docType === 'credit_note' && creditNote ? creditNote.creditNoteNumber : invoiceNo;

      const pdfOrder: InvoicePdfOrderInput = {
        id: orderIdStr,
        orderNumber: orderNumberStr,
        invoiceNumber: invoiceNo,
        createdAt: String(rawOrder.createdAt || new Date().toISOString()),
        paidAt: rawOrder.paidAt ? String(rawOrder.paidAt) : null,
        customerName: String(rawOrder.customerName || 'Valued Customer'),
        customerBusinessName: customerBusinessName || gstBreakdown.customerBusinessName || '',
        customerBillingAddress: customerBillingAddress || gstBreakdown.customerBillingAddress || '',
        customerEmail: String(rawOrder.customerEmail || ''),
        customerPhone: String(rawOrder.customerPhone || ''),
        customerGstin: customerGstinCheck.valid ? customerGstinCheck.gstin : '',
        sellerState: sellerProfile.state || SELLER_DEFAULT_STATE,
        doorNumber: String(rawOrder.doorNumber || ''),
        streetName: String(rawOrder.streetName || ''),
        townVillage: String(rawOrder.townVillage || ''),
        cityName: String(rawOrder.cityName || ''),
        deliveryState,
        pincode: String(rawOrder.pincode || ''),
        deliveryAddress: String(rawOrder.deliveryAddress || ''),
        totalSavings: Number(rawOrder.totalSavings) || 0,
        orderStatus: String(rawOrder.orderStatus || ''),
        paymentStatus: String(rawOrder.paymentStatus || 'Paid'),
        paymentMode: String(rawOrder.paymentMode || 'Razorpay'),
        paymentUtr: String(rawOrder.paymentUtr || ''),
        stockDeducted: Boolean(rawOrder.stockDeducted),
        razorpayPaymentId: String(rawOrder.razorpayPaymentId || ''),
        dispatchDetails: rawOrder.dispatchDetails || null,
        gstBreakdown,
        creditNote,
      };

      const pdfBuffer = await renderTaxInvoicePdfBuffer(pdfOrder, sellerProfile, docType);
      const safePdfFileName = `${docNumber.replace(/[^A-Za-z0-9_-]/g, '_') || (docType === 'credit_note' ? 'GST_Credit_Note' : 'Tax_Invoice')}.pdf`;
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', `attachment; filename="${safePdfFileName}"`);
      res.setHeader('Content-Length', String(pdfBuffer.length));
      res.set('Cache-Control', 'no-store');
      res.send(pdfBuffer);
    } catch (err) {
      console.error('Tax invoice PDF fallback generation failed:', err);
      res.status(500).json({ error: 'Could not generate tax invoice PDF right now.' });
    }
  });

  app.post('/api/store/payments/razorpay/create-order', async (req, res) => {
    if (!isSameOriginStateChange(req)) {
      res.status(403).json({ error: 'Cross-origin checkout requests are not allowed.' });
      return;
    }
    const authCustomer = await getAuthenticatedCustomer(req).catch(() => null);
    if (!authCustomer) {
      res.status(401).json({
        error: 'Please sign in to your account before placing an order.',
        code: 'CUSTOMER_SIGNIN_REQUIRED',
      });
      return;
    }

    const rzpStatus = getRazorpayConfigStatus();
    if (!rzpStatus.configured) {
      res.status(503).json({
        error: 'Online payments via Razorpay are not configured on the server yet.',
        razorpayConfigured: false,
      });
      return;
    }
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }

    try {
      const body = req.body || {};
      const customerName = String(body.customerName || '').trim();
      const rawBodyEmail = typeof body.customerEmail === 'string' ? body.customerEmail.trim().toLowerCase() : '';
      if (rawBodyEmail && !isValidEmailAddress(rawBodyEmail)) {
        res.status(400).json({ error: 'Please enter a valid customer email address.' });
        return;
      }
      const customerPhone = String(body.customerPhone || '').trim();
      const digits = customerPhone.replace(/\D/g, '');
      const doorNumber = String(body.doorNumber || '').trim();
      const streetName = String(body.streetName || '').trim();
      const townVillage = String(body.townVillage || '').trim();
      const cityName = String(body.cityName || '').trim();
      const rawDeliveryState = String(body.deliveryState || '').trim();
      const deliveryState = canonicalizeIndianStateName(rawDeliveryState) || rawDeliveryState;
      const pincode = String(body.pincode || '').replace(/\D/g, '').slice(0, 6);
      const deliveryNotes = String(body.deliveryNotes || '').trim();
      const gstinCheck = sanitizeOptionalGstin(body.customerGstin);
      if (!gstinCheck.valid) {
        res.status(400).json({ error: 'Invalid Business GSTIN format. Must match 15-character GSTIN.' });
        return;
      }
      const customerGstin = gstinCheck.gstin;
      const customerBusinessName = customerGstin
        ? String(body.customerBusinessName || '').trim().slice(0, 120)
        : '';
      const customerBillingAddress = customerGstin
        ? String(body.customerBillingAddress || '').trim().slice(0, 300)
        : '';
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

      const requestedProductIds: string[] = Array.from(
        new Set<string>(
          rawItems
            .map((it: Record<string, unknown>) => String(it?.id || it?.productId || '').trim())
            .filter(Boolean)
        )
      ).slice(0, MAX_PAGE_LIMIT);

      if (requestedProductIds.length === 0) {
        res.status(400).json({ error: 'Please select at least one valid product to order.' });
        return;
      }

      const fetchOrderProductsFresh = async () => {
        let productsRes = await supabaseAdmin!
          .from('products')
          .select(getProductColumns('list'))
          .in('id', requestedProductIds)
          .limit(MAX_PAGE_LIMIT);
        for (let attempt = 0; attempt < 5 && productsRes.error && detectAndDisableUnsupportedProductColumn(productsRes.error); attempt++) {
          productsRes = await supabaseAdmin!
            .from('products')
            .select(getProductColumns('list'))
            .in('id', requestedProductIds)
            .limit(MAX_PAGE_LIMIT);
        }
        if (productsRes.error) throw productsRes.error;
        return (productsRes.data || []) as Record<string, unknown>[];
      };

      const now = Date.now();
      const warmSettings =
        rawSettingsCache && now - rawSettingsCache.cachedAt < ORDER_LOOKUP_CACHE_TTL_MS
          ? rawSettingsCache.row
          : null;

      const [freshProductRows, fetchedSettings, existingOrdersRes, gstCategories] = await Promise.all([
        fetchOrderProductsFresh(),
        warmSettings ? Promise.resolve(warmSettings) : fetchStoreSettingsRow(supabaseAdmin, 'admin'),
        supabaseAdmin
          .from('orders')
          .select('order_number')
          .order('created_at', { ascending: false })
          .limit(20),
        fetchGstCategories(supabaseAdmin),
      ]);
      if (existingOrdersRes.error) throw existingOrdersRes.error;

      const settingsRow = fetchedSettings as Record<string, unknown>;
      if (!warmSettings && settingsRow.delivery_state_prices !== undefined) {
        rawSettingsCache = { row: settingsRow, cachedAt: Date.now() };
      }

      const visibility = extractVisibilityFromSettingsRow(settingsRow);
      const fallbackImagesMap = extractFallbackProductImagesMap(settingsRow);
      const fallbackColorVariantsMap = extractFallbackProductColorVariantsMap(settingsRow);
      const fallbackOfferZoneSet = extractFallbackOfferZoneSet(settingsRow);
      const fallbackSareeAttrsMap = extractFallbackSareeAttrsMap(settingsRow);
      const fallbackGstMap = extractFallbackProductGstMap(settingsRow);
      const cachedProductById = new Map<string, StoreListProduct>();
      (storeBootstrapCache?.data.products || adminBootstrapCache?.data.products || []).forEach((p) => {
        cachedProductById.set(p.id, p);
      });

      const productMap = new Map<string, ReturnType<typeof normalizeServerProduct> & { hidden: boolean }>();
      freshProductRows.forEach((row) => {
        const mergedRow = mergeFallbackProductImagesRow(row, fallbackImagesMap, fallbackColorVariantsMap, fallbackOfferZoneSet, fallbackSareeAttrsMap, fallbackGstMap);
        const norm = normalizeServerProduct(mergedRow);
        const cached = cachedProductById.get(norm.id);
        if (norm.images.length === 0 && cached && Array.isArray(cached.images) && cached.images.length > 0) {
          norm.images = cached.images;
          norm.image_url = cached.image_url || cached.images[0] || '';
        }
        const isHidden =
          visibility.hiddenProducts.includes(norm.id) ||
          visibility.hiddenCategories.includes(`${norm.category}::${norm.subcategory}`);
        productMap.set(norm.id, { ...norm, hidden: isHidden });
      });

      const validatedItems: Array<Record<string, unknown>> = [];
      const requestedQtyByProdAndSize = new Map<string, { prodId: string; sizeKey: string; qty: number }>();
      let itemsSubtotal = 0;
      let totalUnits = 0;
      let totalSavings = 0;

      for (const rawIt of rawItems) {
        const prodId = String(rawIt?.id || rawIt?.productId || '').trim();
        const prod = productMap.get(prodId);
        const qty = Math.max(1, Math.min(99, Math.floor(Number(rawIt?.quantity) || 1)));
        const reqSize = String(rawIt?.size || (prod?.category === 'saree' ? 'Standard' : 'M')).trim();

        if (!prod || prod.hidden) {
          res.status(400).json({ error: `Product "${String(rawIt?.title || prodId)}" is no longer available.` });
          return;
        }
        const sizeKey = prod.category === 'saree' ? (prod.sizes[0] || 'Standard') : reqSize;
        if (prod.category === 'blouse' && !prod.sizes.includes(sizeKey)) {
          res.status(409).json({
            error: `Size "${sizeKey}" is not available for "${prod.title}".`,
          });
          return;
        }
        const { unitPrice, originalUnitPrice } = computeProductUnitPrice(prod, sizeKey);
        if (unitPrice <= 0) {
          res.status(400).json({ error: `Product "${prod.title}" currently has no valid price.` });
          return;
        }

        const dedupeKey = `${prod.id}::${sizeKey}`;
        const prevAgg = requestedQtyByProdAndSize.get(dedupeKey);
        requestedQtyByProdAndSize.set(dedupeKey, {
          prodId: prod.id,
          sizeKey,
          qty: (prevAgg ? prevAgg.qty : 0) + qty,
        });

        const lineTotal = unitPrice * qty;
        const lineSavings = Math.max(0, (originalUnitPrice - unitPrice) * qty);

        itemsSubtotal += lineTotal;
        totalUnits += qty;
        totalSavings += lineSavings;

        const primaryProdImg = String(
          prod.image_url || (Array.isArray(prod.images) && prod.images.length > 0 ? prod.images[0] : '') || ''
        ).trim();
        validatedItems.push({
          id: prod.id,
          productId: prod.id,
          sku: prod.sku,
          title: prod.title,
          category: prod.category,
          subcategory: prod.subcategory,
          size: sizeKey,
          quantity: qty,
          unitPrice,
          originalUnitPrice,
          lineTotal,
          gstCategoryId: prod.gst_category_id,
          hsnCode: prod.hsn_code,
          image_url: primaryProdImg && !primaryProdImg.startsWith('data:') ? primaryProdImg : '',
        });
      }

      const stockPlans = new Map<string, PendingOrderStockPlan>();
      const deductedSummaries: string[] = [];

      for (const { prodId, sizeKey, qty } of requestedQtyByProdAndSize.values()) {
        const prod = productMap.get(prodId)!;
        if (prod.out_of_stock || prod.stock_quantity <= 0) {
          res.status(409).json({
            error: `"${prod.title}" is currently out of stock.`,
          });
          return;
        }
        const plan: PendingOrderStockPlan = stockPlans.get(prodId) || {
          prod,
          prevStockQty: Math.max(0, Math.floor(Number(prod.stock_quantity) || 0)),
          prevOutOfStock: Boolean(prod.out_of_stock),
          prevSizeStock: { ...(prod.size_stock || {}) },
          nextSizeStock: { ...(prod.size_stock || {}) },
          nextStockQty: Math.max(0, Math.floor(Number(prod.stock_quantity) || 0)),
          nextOutOfStock: Boolean(prod.out_of_stock),
        };
        const currentSizeQty = Math.max(0, Math.floor(Number(plan.nextSizeStock[sizeKey]) || 0));
        if (currentSizeQty <= 0) {
          res.status(409).json({
            error:
              prod.category === 'saree'
                ? `"${prod.title}" is currently out of stock.`
                : `"${prod.title}" (Size ${sizeKey}) is currently out of stock.`,
          });
          return;
        }
        if (qty > currentSizeQty) {
          res.status(409).json({
            error:
              prod.category === 'saree'
                ? `Only ${currentSizeQty} unit${currentSizeQty === 1 ? '' : 's'} of "${prod.title}" left in stock.`
                : `Only ${currentSizeQty} unit${currentSizeQty === 1 ? '' : 's'} of "${prod.title}" (Size ${sizeKey}) left in stock.`,
          });
          return;
        }
        const nextSizeQty = Math.max(0, currentSizeQty - qty);
        plan.nextSizeStock[sizeKey] = nextSizeQty;
        plan.nextStockQty = prod.sizes.reduce((sum, sz) => sum + Math.max(0, Number(plan.nextSizeStock[sz]) || 0), 0);
        plan.nextOutOfStock = plan.nextStockQty <= 0;
        stockPlans.set(prodId, plan);
        deductedSummaries.push(
          `${prod.sku}${prod.category === 'saree' ? '' : ` (${sizeKey})`}: ${currentSizeQty} → ${nextSizeQty}`
        );
      }

      const statePrices =
        settingsRow.delivery_state_prices && typeof settingsRow.delivery_state_prices === 'object'
          ? (settingsRow.delivery_state_prices as Record<string, unknown>)
          : {};
      const stateRate = Number(statePrices[deliveryState]);
      const defaultRate = Math.max(0, Number(settingsRow.delivery_default_price) || 0);
      const deliveryCharge = Number.isFinite(stateRate) && stateRate >= 0 ? Math.round(stateRate) : defaultRate;
      const sellerTaxProfile = extractSellerTaxProfileFromSettingsRow(settingsRow);
      const shippingGstRule = extractShippingGstRuleFromSettingsRow(settingsRow);
      const gstBreakdown = calculateGstOrderBreakdown({
        items: validatedItems.map((vi) => ({
          productId: String(vi.productId || ''),
          sku: String(vi.sku || ''),
          title: String(vi.title || ''),
          category: String(vi.category || ''),
          size: String(vi.size || ''),
          quantity: Number(vi.quantity) || 1,
          inclusiveUnitPrice: Number(vi.unitPrice) || 0,
          originalInclusiveUnitPrice: Number(vi.originalUnitPrice) || undefined,
          gstCategoryId: String(vi.gstCategoryId || ''),
          hsnCode: String(vi.hsnCode || ''),
        })),
        deliveryCharge,
        shippingState: deliveryState,
        sellerState: sellerTaxProfile.state,
        isEstimate: false,
        customerGstin,
        customerBusinessName,
        customerBillingAddress,
        gstCategories,
        shippingGstRule,
      });
      validatedItems.forEach((vi, idx) => {
        const gstLine = gstBreakdown.items[idx];
        if (gstLine) {
          vi.gstRate = gstLine.gstRate;
          vi.hsnCode = gstLine.hsnCode;
          vi.gstCategoryId = gstLine.gstCategoryId;
          vi.taxableValue = gstLine.taxableValue;
          vi.cgst = gstLine.cgst;
          vi.sgst = gstLine.sgst;
          vi.igst = gstLine.igst;
          vi.totalTax = gstLine.totalTax;
        }
      });
      const totalPayable = gstBreakdown.totals.grandTotal;
      const amountInPaise = Math.round(totalPayable * 100);
      if (amountInPaise < 100) {
        res.status(400).json({ error: 'Minimum online payment amount is ₹1.' });
        return;
      }

      const nowIso = new Date().toISOString();
      const updatedProductsMap = new Map<
        string,
        {
          plan: PendingOrderStockPlan;
          savedProduct: ReturnType<typeof normalizeServerProduct> & { hidden: boolean };
          updatedMs: number | undefined;
        }
      >();

      const rollbackUpdatedProducts = async () => {
        for (const [pid, entry] of updatedProductsMap.entries()) {
          try {
            await supabaseAdmin!
              .from('products')
              .update({
                stock_quantity: entry.plan.prevStockQty,
                size_stock: entry.plan.prevSizeStock,
                out_of_stock: entry.plan.prevOutOfStock,
                updated_at: new Date().toISOString(),
              })
              .eq('id', pid);
          } catch (rollbackErr) {
            console.error(`Stock rollback failed for product ${pid}:`, rollbackErr);
          }
        }
      };

      for (const [pid, plan] of stockPlans.entries()) {
        const updatePayload = {
          stock_quantity: plan.nextStockQty,
          size_stock: plan.nextSizeStock,
          out_of_stock: plan.nextOutOfStock,
          updated_at: nowIso,
        };
        let stockUpdateRes = await supabaseAdmin
          .from('products')
          .update(updatePayload)
          .eq('id', pid)
          .eq('stock_quantity', plan.prevStockQty)
          .select(getProductColumns('list'))
          .maybeSingle();

        for (let attempt = 0; attempt < 5 && stockUpdateRes.error && detectAndDisableUnsupportedProductColumn(stockUpdateRes.error); attempt++) {
          stockUpdateRes = await supabaseAdmin
            .from('products')
            .update(updatePayload)
            .eq('id', pid)
            .eq('stock_quantity', plan.prevStockQty)
            .select(getProductColumns('list'))
            .maybeSingle();
        }

        if (stockUpdateRes.error) {
          await rollbackUpdatedProducts();
          throw stockUpdateRes.error;
        }

        if (!stockUpdateRes.data) {
          await rollbackUpdatedProducts();
          res.status(409).json({
            error: `Stock for "${plan.prod.title}" just changed. Please review availability and try again.`,
          });
          return;
        }

        const rawSaved = mergeFallbackProductImagesRow(
          stockUpdateRes.data as Record<string, unknown>,
          fallbackImagesMap,
          fallbackColorVariantsMap,
          fallbackOfferZoneSet,
          fallbackSareeAttrsMap,
          fallbackGstMap
        );
        const normSaved = normalizeServerProduct(rawSaved);
        if (normSaved.images.length === 0 && plan.prod.images.length > 0) {
          normSaved.images = plan.prod.images;
          normSaved.image_url = plan.prod.image_url || plan.prod.images[0] || '';
        }
        const savedWithHidden = { ...normSaved, hidden: plan.prod.hidden };
        const updatedMs = toTsMs(rawSaved.updated_at) || toTsMs(rawSaved.created_at);
        updatedProductsMap.set(pid, { plan, savedProduct: savedWithHidden, updatedMs });
      }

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

      const normalizedWa10 = normalizePhoneDigits(customerPhone);
      const customerPhoneWa =
        digits.length === 10
          ? `91${digits}`
          : normalizedWa10.length === 10
            ? `91${normalizedWa10}`
            : digits;

      const matchedAccount = authCustomer;

      const resolvedCustomerId = matchedAccount ? matchedAccount.id : '';
      const resolvedCustomerEmail = normalizeGoogleEmail(
        (authCustomer && (authCustomer.googleEmail || authCustomer.email)) ||
          rawBodyEmail ||
          (matchedAccount && (matchedAccount.googleEmail || matchedAccount.email)) ||
          ''
      );

      const formattedAddress = `Door/Flat: ${doorNumber}, ${streetName}, ${townVillage}, ${cityName}, ${deliveryState} - ${pincode}`;
      const fullAddress = deliveryNotes ? `${formattedAddress} | Notes: ${deliveryNotes}` : formattedAddress;
      const orderId = `ord-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
      const notifId = `notif-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`;
      const stockSummaryNote = deductedSummaries.length > 0 ? ` · Stock reduced (${deductedSummaries.join(', ')})` : '';
      const orderNumber = `NC-ORD-${maxNum + 1}`;

      // Create Razorpay order on server with verified amount
      let razorpayOrder: { id: string; amount: number; currency: string; receipt?: string } | null = null;
      try {
        razorpayOrder = await razorpayApiRequest<{
          id: string;
          amount: number;
          currency: string;
          receipt?: string;
        }>('POST', '/orders', {
          amount: amountInPaise,
          currency: 'INR',
          receipt: orderNumber.slice(0, 40),
          notes: {
            order_id: orderId,
            order_number: orderNumber,
            customer_name: customerName.slice(0, 80),
            customer_phone: customerPhoneWa.slice(0, 20),
            ...(resolvedCustomerEmail ? { customer_email: resolvedCustomerEmail.slice(0, 100) } : {}),
            ...(resolvedCustomerId ? { customer_id: resolvedCustomerId.slice(0, 80) } : {}),
          },
        });
      } catch (rzpErr) {
        await rollbackUpdatedProducts();
        const rzpMsg = rzpErr instanceof Error ? rzpErr.message : 'Razorpay order creation failed.';
        console.error('Razorpay /v1/orders error:', rzpMsg);
        res.status(502).json({ error: rzpMsg });
        return;
      }

      if (!razorpayOrder?.id) {
        await rollbackUpdatedProducts();
        res.status(502).json({ error: 'Razorpay did not return a valid order ID.' });
        return;
      }

      let attemptNum = maxNum + 1;
      let insertedOrder: Record<string, unknown> | null = null;
      let finalOrderNumber = orderNumber;
      let notifRowClient: AdminBootstrapData['notifications'][number] | null = null;

      try {
        for (let attempt = 0; attempt < 3; attempt += 1) {
          finalOrderNumber = `NC-ORD-${attemptNum}`;
          const activityLog = [
            {
              id: `log-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
              timestamp: nowIso,
              action: 'Order Initiated (Razorpay)',
              details: `Initiated by ${customerName} (${totalUnits} pcs · Items ₹${itemsSubtotal.toLocaleString('en-IN')} + Delivery ${deliveryCharge > 0 ? `₹${deliveryCharge.toLocaleString('en-IN')}` : 'Free'} · Total ₹${totalPayable.toLocaleString('en-IN')}, ${formattedAddress}) · Razorpay Order: ${razorpayOrder.id}${stockSummaryNote}`,
            },
          ];

          const rowToInsert: Record<string, unknown> = {
            id: orderId,
            order_number: finalOrderNumber,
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
            payment_mode: 'Razorpay',
            activity_log: activityLog,
            created_at: nowIso,
            ...(ordersCustomerColumnsSupported
              ? { customer_id: resolvedCustomerId, customer_email: resolvedCustomerEmail }
              : {}),
            ...(ordersRazorpayColumnsSupported ? { razorpay_order_id: razorpayOrder.id } : {}),
            ...(ordersGstColumnsSupported
              ? {
                  customer_gstin: customerGstin,
                  seller_state: gstBreakdown.sellerState,
                  taxable_subtotal: gstBreakdown.totals.taxableTotal,
                  cgst_total: gstBreakdown.totals.cgstTotal,
                  sgst_total: gstBreakdown.totals.sgstTotal,
                  igst_total: gstBreakdown.totals.igstTotal,
                  total_gst: gstBreakdown.totals.totalGst,
                  gst_breakdown: gstBreakdown,
                  invoice_number: `INV-${finalOrderNumber}`,
                }
              : {}),
            ...(ordersCreditNoteColumnsSupported && customerBusinessName
              ? { customer_business_name: customerBusinessName }
              : {}),
          };

          const notifRow = {
            id: notifId,
            order_id: orderId,
            category: 'order',
            severity: 'primary',
            badge: 'Checkout Started',
            title: `New Checkout ${finalOrderNumber} · ${customerName}`,
            message: `${totalUnits} item${totalUnits === 1 ? '' : 's'} · ₹${totalPayable.toLocaleString('en-IN')} (${deliveryState}) · Awaiting Razorpay completion`,
            is_read: false,
            created_at: nowIso,
          };

          let orderInsertRes = await supabaseAdmin
            .from('orders')
            .insert([rowToInsert])
            .select(getOrderAdminColumns() as '*')
            .single();

          for (let colAttempt = 0; colAttempt < 4 && orderInsertRes.error && detectAndDisableUnsupportedOrderColumn(orderInsertRes.error); colAttempt += 1) {
            if (!ordersCustomerColumnsSupported) {
              delete rowToInsert.customer_id;
              delete rowToInsert.customer_email;
            }
            if (!ordersRazorpayColumnsSupported) {
              delete rowToInsert.razorpay_order_id;
            }
            if (!ordersGstColumnsSupported) {
              delete rowToInsert.customer_gstin;
              delete rowToInsert.seller_state;
              delete rowToInsert.taxable_subtotal;
              delete rowToInsert.cgst_total;
              delete rowToInsert.sgst_total;
              delete rowToInsert.igst_total;
              delete rowToInsert.total_gst;
              delete rowToInsert.gst_breakdown;
              delete rowToInsert.invoice_number;
            }
            if (!ordersCreditNoteColumnsSupported) {
              delete rowToInsert.customer_business_name;
            }
            orderInsertRes = await supabaseAdmin
              .from('orders')
              .insert([rowToInsert])
              .select(getOrderAdminColumns() as '*')
              .single();
          }

          if (!orderInsertRes.error && orderInsertRes.data) {
            insertedOrder = orderInsertRes.data as Record<string, unknown>;
            const notifInsertRes = await supabaseAdmin
              .from('admin_notifications')
              .upsert([notifRow], { onConflict: 'id' });
            if (!notifInsertRes.error) {
              notifRowClient = {
                id: notifRow.id,
                dedupeKey: `new-order:${orderId}`,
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
      } catch (insertErr) {
        await rollbackUpdatedProducts();
        throw insertErr;
      }

      if (!insertedOrder) {
        await rollbackUpdatedProducts();
        throw new Error('Could not assign a unique order number.');
      }

      const updatedProductsList: Array<ReturnType<typeof normalizeServerProduct> & { hidden: boolean }> = [];
      for (const { savedProduct, updatedMs } of updatedProductsMap.values()) {
        updatedProductsList.push(savedProduct);
        applyProductWriteThrough('upsert', savedProduct, updatedMs);
      }
      await emitStockTransitionNotificationsForPlans(updatedProductsMap, finalOrderNumber);

      const rawClientOrder = mapOrderRowToClient(insertedOrder);
      const [clientOrder] = await enrichOrdersWithProductImages(
        [rawClientOrder],
        Array.from(productMap.values())
      );
      adminVersion += 1;

      const updatedMs = toTsMs(insertedOrder.updated_at) || toTsMs(insertedOrder.created_at);
      if (lastAdminDbFp && updatedMs) {
        lastAdminDbFp = {
          ...lastAdminDbFp,
          oCount: lastAdminDbFp.oCount + 1,
          oMs: Math.max(lastAdminDbFp.oMs, updatedMs),
        };
      } else {
        adminFpNeedsReseed = true;
      }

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
        const prevOrderTotal = Number(adminBootstrapCache.data.pagination?.orders?.total) || 0;
        const nextOrderTotal = Math.max(nextOrders.length, prevOrderTotal + 1);
        rebuildAdminCacheFromData({
          ...adminBootstrapCache.data,
          dbToken: formatAdminDbToken(lastAdminDbFp),
          orders: nextOrders,
          notifications: nextNotifs,
          pagination: {
            ...adminBootstrapCache.data.pagination,
            orders: {
              ...adminBootstrapCache.data.pagination.orders,
              total: nextOrderTotal,
              hasMore: nextOrderTotal > nextOrders.length,
            },
          },
        });
      }

      const currentDbToken = formatAdminDbToken(lastAdminDbFp);
      broadcastSse(adminSseClients, {
        type: 'orders-updated',
        storeVersion,
        adminVersion,
        ...(currentDbToken ? { dbToken: currentDbToken } : {}),
        order: clientOrder,
        ...(notifRowClient ? { notification: notifRowClient } : {}),
      });

      await flushR2CatalogSync();

      res.status(201).json({
        ok: true,
        keyId: rzpStatus.keyId,
        mode: rzpStatus.mode,
        razorpayOrder: {
          id: razorpayOrder.id,
          amount: Number(razorpayOrder.amount) || amountInPaise,
          currency: razorpayOrder.currency || 'INR',
        },
        order: clientOrder,
        updatedProducts: updatedProductsList,
        storeVersion,
        adminVersion,
        ...(currentDbToken ? { dbToken: currentDbToken } : {}),
      });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Razorpay order creation failed: ${diag.rawMessage}`);
      res.status(500).json({ error: diag.friendlyMessage || 'Could not initiate payment. Please try again.' });
    }
  });

  app.post('/api/store/payments/razorpay/verify', async (req, res) => {
    if (!isSameOriginStateChange(req)) {
      res.status(403).json({ error: 'Cross-origin payment verification is not allowed.' });
      return;
    }
    const rzpStatus = getRazorpayConfigStatus();
    if (!rzpStatus.configured) {
      res.status(503).json({ error: 'Razorpay credentials are not configured on the server.' });
      return;
    }
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }

    try {
      const authCustomer = await getAuthenticatedCustomer(req).catch(() => null);
      const body = req.body || {};
      const orderId = String(body.orderId || '').trim();
      const razorpayOrderId = String(body.razorpay_order_id || body.razorpayOrderId || '').trim();
      const razorpayPaymentId = String(body.razorpay_payment_id || body.razorpayPaymentId || '').trim();
      const razorpaySignature = String(body.razorpay_signature || body.razorpaySignature || '').trim();

      if (!orderId || !razorpayOrderId || !razorpayPaymentId || !razorpaySignature) {
        res.status(400).json({ error: 'Incomplete Razorpay payment verification payload.' });
        return;
      }

      if (!verifyRazorpayPaymentSignature(razorpayOrderId, razorpayPaymentId, razorpaySignature)) {
        res.status(400).json({ error: 'Payment signature verification failed. Please contact support if amount was debited.' });
        return;
      }

      const orderRow = await findOrderRowById(orderId);
      if (!orderRow) {
        res.status(404).json({ error: 'Order record not found.' });
        return;
      }

      const mapped = mapOrderRowToClient(orderRow);
      if (mapped.customerId && (!authCustomer || authCustomer.id !== mapped.customerId)) {
        res.status(403).json({ error: 'Please sign in with the account that created this order.' });
        return;
      }
      if (mapped.razorpayOrderId && mapped.razorpayOrderId !== razorpayOrderId) {
        res.status(400).json({ error: 'Razorpay Order ID does not match this order.' });
        return;
      }

      if (mapped.paymentStatus === 'Paid' && mapped.paidAt) {
        const rawDbStatus = String(orderRow.order_status || '');
        if (
          rawDbStatus !== 'Confirmed' &&
          rawDbStatus !== 'Dispatched' &&
          rawDbStatus !== 'Refunded' &&
          rawDbStatus !== 'Cancelled'
        ) {
          await supabaseAdmin
            .from('orders')
            .update({ order_status: 'Confirmed', payment_status: 'Paid' })
            .eq('id', mapped.id);
        }
        res.json({
          ok: true,
          alreadyPaid: true,
          order: mapped,
          adminVersion,
          storeVersion,
        });
        return;
      }

      const expectedPaise = Math.round(Number(mapped.subtotal || 0) * 100);
      let paymentEntity = await razorpayApiRequest<{
        id: string;
        order_id?: string;
        amount?: number;
        currency?: string;
        status?: string;
        method?: string;
      }>('GET', `/payments/${encodeURIComponent(razorpayPaymentId)}`);

      if (paymentEntity.order_id && paymentEntity.order_id !== razorpayOrderId) {
        res.status(400).json({ error: 'Razorpay payment does not belong to this order.' });
        return;
      }
      if (String(paymentEntity.currency || '').toUpperCase() !== 'INR' || Number(paymentEntity.amount) !== expectedPaise) {
        res.status(400).json({ error: 'Verified payment amount mismatch detected.' });
        return;
      }

      if (String(paymentEntity.status || '').toLowerCase() === 'authorized') {
        paymentEntity = await razorpayApiRequest<typeof paymentEntity>(
          'POST',
          `/payments/${encodeURIComponent(razorpayPaymentId)}/capture`,
          { amount: expectedPaise, currency: 'INR' }
        );
      }

      if (String(paymentEntity.status || '').toLowerCase() !== 'captured') {
        res.status(402).json({
          error: `Payment is currently "${String(paymentEntity.status || 'pending')}" and not captured.`,
        });
        return;
      }

      const methodLabel = formatRazorpayMethodLabel(paymentEntity.method);
      const { clientOrder, alreadyPaid } = await markOrderPaidFromRazorpay(orderRow, {
        razorpayOrderId,
        razorpayPaymentId,
        methodLabel,
        source: 'checkout',
      });

      const currentDbToken = formatAdminDbToken(lastAdminDbFp);
      res.json({
        ok: true,
        alreadyPaid,
        order: clientOrder,
        storeVersion,
        adminVersion,
        ...(currentDbToken ? { dbToken: currentDbToken } : {}),
      });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error('Razorpay payment verification failed:', diag.rawMessage || err);
      res.status(500).json({
        error: err instanceof Error ? err.message : diag.friendlyMessage || 'Could not verify payment.',
      });
    }
  });

  app.post('/api/store/payments/razorpay/cancel-pending', async (req, res) => {
    if (!isSameOriginStateChange(req)) {
      res.status(403).json({ error: 'Cross-origin requests are not allowed.' });
      return;
    }
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }

    try {
      const authCustomer = await getAuthenticatedCustomer(req).catch(() => null);
      const body = req.body || {};
      const orderId = String(body.orderId || '').trim();
      const razorpayOrderId = String(body.razorpayOrderId || body.razorpay_order_id || '').trim();
      if (!orderId) {
        res.status(400).json({ error: 'Order ID is required.' });
        return;
      }

      const orderRow = await findOrderRowById(orderId);
      if (!orderRow) {
        res.json({ ok: true, alreadyRemoved: true });
        return;
      }

      const mapped = mapOrderRowToClient(orderRow);
      if (mapped.customerId && (!authCustomer || authCustomer.id !== mapped.customerId)) {
        res.status(403).json({ error: 'Unauthorized checkout cancellation request.' });
        return;
      }
      if (
        mapped.paymentStatus === 'Paid' ||
        Boolean(mapped.paidAt) ||
        mapped.orderStatus === 'Paid' ||
        mapped.orderStatus === 'Dispatched' ||
        mapped.orderStatus === 'Refunded'
      ) {
        res.status(409).json({
          error: 'Payment has already been completed for this order.',
          order: mapped,
        });
        return;
      }

      const targetRzpOrderId = razorpayOrderId || mapped.razorpayOrderId;
      if (targetRzpOrderId && getRazorpayConfigStatus().configured) {
        try {
          const rzpOrder = await razorpayApiRequest<{ id: string; status?: string; amount_paid?: number }>(
            'GET',
            `/orders/${encodeURIComponent(targetRzpOrderId)}`
          );
          if (rzpOrder.status === 'paid' || Number(rzpOrder.amount_paid || 0) > 0) {
            res.status(409).json({
              error: 'Payment was received for this order. Refreshing status...',
              alreadyPaidOnGateway: true,
            });
            return;
          }
        } catch {
          // Proceed with cleanup if gateway check is unavailable
        }
      }

      const restoredProducts = await restoreOrderStockBackToInventory(
        Array.isArray(orderRow.items) ? (orderRow.items as Array<Record<string, unknown>>) : []
      );

      await Promise.all([
        supabaseAdmin.from('admin_notifications').delete().eq('order_id', mapped.id),
        supabaseAdmin.from('orders').delete().eq('id', mapped.id),
      ]);

      adminVersion += 1;
      if (adminBootstrapCache) {
        const nextOrders = adminBootstrapCache.data.orders.filter((o) => o.id !== mapped.id);
        const nextNotifs = adminBootstrapCache.data.notifications.filter((n) => n.orderId !== mapped.id);
        const prevTotal = Number(adminBootstrapCache.data.pagination?.orders?.total) || 0;
        const nextTotal = Math.max(nextOrders.length, Math.max(0, prevTotal - 1));
        rebuildAdminCacheFromData({
          ...adminBootstrapCache.data,
          orders: nextOrders,
          notifications: nextNotifs,
          pagination: {
            ...adminBootstrapCache.data.pagination,
            orders: {
              ...adminBootstrapCache.data.pagination.orders,
              total: nextTotal,
              hasMore: nextTotal > nextOrders.length,
            },
          },
        });
      }
      adminFpNeedsReseed = true;

      broadcastSse(adminSseClients, {
        type: 'orders-updated',
        storeVersion,
        adminVersion,
        deletedOrderId: mapped.id,
      });

      await flushR2CatalogSync();
      res.json({
        ok: true,
        cancelledOrderId: mapped.id,
        restoredProducts,
        storeVersion,
        adminVersion,
      });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error('Cancel pending Razorpay order failed:', diag.rawMessage || err);
      res.status(500).json({ error: 'Could not release pending checkout reservation.' });
    }
  });

  app.post('/api/webhooks/razorpay', async (req, res) => {
    const rzpStatus = getRazorpayConfigStatus();
    if (!rzpStatus.webhookConfigured) {
      res.status(503).json({ error: 'Razorpay webhook secret not configured.' });
      return;
    }
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }

    try {
      const signature = String(req.headers['x-razorpay-signature'] || '').trim();
      const rawBody = (req as express.Request & { rawBody?: Buffer }).rawBody;
      const payloadToVerify = rawBody && rawBody.length > 0 ? rawBody : JSON.stringify(req.body || {});
      if (!verifyRazorpayWebhookSignature(payloadToVerify, signature)) {
        res.status(401).json({ error: 'Invalid Razorpay webhook signature.' });
        return;
      }

      const eventBody = (req.body || {}) as Record<string, unknown>;
      const eventName = String(eventBody.event || '').trim();
      const payloadObj =
        eventBody.payload && typeof eventBody.payload === 'object'
          ? (eventBody.payload as Record<string, unknown>)
          : {};
      const paymentEntity =
        (payloadObj.payment as { entity?: Record<string, unknown> } | undefined)?.entity || null;
      const orderEntity =
        (payloadObj.order as { entity?: Record<string, unknown> } | undefined)?.entity || null;
      const refundEntity =
        (payloadObj.refund as { entity?: Record<string, unknown> } | undefined)?.entity || null;

      if (eventName === 'payment.captured' || eventName === 'order.paid') {
        const rzpOrderId = String(paymentEntity?.order_id || orderEntity?.id || '').trim();
        const rzpPaymentId = String(paymentEntity?.id || '').trim();
        const notes =
          (paymentEntity?.notes && typeof paymentEntity.notes === 'object'
            ? (paymentEntity.notes as Record<string, unknown>)
            : null) ||
          (orderEntity?.notes && typeof orderEntity.notes === 'object'
            ? (orderEntity.notes as Record<string, unknown>)
            : null) ||
          {};
        const hintOrderId = String(notes.order_id || '').trim();
        const orderRow = await findOrderRowByRazorpayOrderId(rzpOrderId, hintOrderId);
        if (orderRow) {
          const mapped = mapOrderRowToClient(orderRow);
          const expectedPaise = Math.round(Number(mapped.subtotal || 0) * 100);
          const paidPaise = Number(paymentEntity?.amount ?? orderEntity?.amount_paid ?? expectedPaise);
          const currency = String(paymentEntity?.currency || orderEntity?.currency || 'INR').toUpperCase();
          if (currency === 'INR' && paidPaise === expectedPaise && rzpPaymentId) {
            await markOrderPaidFromRazorpay(orderRow, {
              razorpayOrderId: rzpOrderId || mapped.razorpayOrderId,
              razorpayPaymentId: rzpPaymentId,
              methodLabel: formatRazorpayMethodLabel(paymentEntity?.method),
              source: 'webhook',
            });
          }
        }
      } else if (eventName === 'payment.failed') {
        const rzpOrderId = String(paymentEntity?.order_id || '').trim();
        const notes =
          paymentEntity?.notes && typeof paymentEntity.notes === 'object'
            ? (paymentEntity.notes as Record<string, unknown>)
            : {};
        const hintOrderId = String(notes.order_id || '').trim();
        const orderRow = await findOrderRowByRazorpayOrderId(rzpOrderId, hintOrderId);
        if (orderRow) {
          const mapped = mapOrderRowToClient(orderRow);
          if (mapped.paymentStatus !== 'Paid' && mapped.orderStatus !== 'Refunded') {
            const existingLog = Array.isArray(orderRow.activity_log) ? [...orderRow.activity_log] : [];
            const failReason = String(
              paymentEntity?.error_description || paymentEntity?.error_reason || 'Payment attempt failed'
            );
            existingLog.push({
              id: `log-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
              timestamp: new Date().toISOString(),
              action: 'Razorpay Payment Failed',
              details: `${failReason}${paymentEntity?.id ? ` · Attempt ID: ${String(paymentEntity.id)}` : ''}`,
            });
            await supabaseAdmin
              .from('orders')
              .update({ activity_log: existingLog })
              .eq('id', mapped.id);
          }
        }
      } else if (eventName === 'refund.processed' && refundEntity) {
        const paymentId = String(refundEntity.payment_id || '').trim();
        const refundId = String(refundEntity.id || '').trim();
        const notes =
          refundEntity.notes && typeof refundEntity.notes === 'object'
            ? (refundEntity.notes as Record<string, unknown>)
            : {};
        const hintOrderId = String(notes.order_id || '').trim();
        let orderRow = hintOrderId ? await findOrderRowById(hintOrderId) : null;
        if (!orderRow && paymentId) {
          if (ordersRazorpayColumnsSupported) {
            const resByPay = await supabaseAdmin
              .from('orders')
              .select(getOrderAdminColumns() as '*')
              .eq('razorpay_payment_id', paymentId)
              .maybeSingle();
            if (!resByPay.error) {
              orderRow = (resByPay.data as Record<string, unknown> | null) || null;
            } else if (detectAndDisableUnsupportedOrderColumn(resByPay.error)) {
              // ignore and fallback below
            }
          }
          if (!orderRow) {
            const recent = await supabaseAdmin
              .from('orders')
              .select(getOrderAdminColumns() as '*')
              .eq('payment_utr', paymentId)
              .maybeSingle();
            if (!recent.error && recent.data) {
              orderRow = recent.data as Record<string, unknown>;
            }
          }
        }
        if (orderRow) {
          const mapped = mapOrderRowToClient(orderRow);
          const refundPaise = Number(refundEntity.amount || 0);
          const refundAmtInr =
            Number.isFinite(refundPaise) && refundPaise > 0
              ? Math.round(refundPaise / 100)
              : mapped.subtotal;
          const speedProcessed = String(refundEntity.speed_processed || refundEntity.speed_requested || '').trim();
          const speedRequested = String(refundEntity.speed_requested || '').trim();
          if (mapped.orderStatus !== 'Refunded') {
            const refundedAt = new Date().toISOString();
            const cnNumber = buildCreditNoteNumber(mapped.orderNumber, mapped.invoiceNumber, mapped.id);
            const cnReason = String(notes.credit_note_reason || notes.reason || 'Order Return & Refund').trim().slice(0, 240);
            const isDamagedReturn = String(notes.is_damaged_return || '').toLowerCase() === 'yes' || /damag/i.test(cnReason);
            const cnBreakdown = computeGstCreditNoteBreakdown({
              originalBreakdown: mapped.gstBreakdown,
              refundAmount: refundAmtInr,
            });
            const refundDetails = {
              amount: refundAmtInr,
              itemsAmount: cnBreakdown.totals.itemsInclusive,
              deliveryChargeRefunded: cnBreakdown.totals.deliveryInclusive,
              mode:
                speedProcessed === 'instant' || speedRequested === 'optimum'
                  ? 'Razorpay Instant Refund'
                  : 'Razorpay Normal Refund',
              speed: speedProcessed === 'instant' || speedRequested === 'optimum' ? 'instant' : 'normal',
              speedRequested: speedRequested || 'normal',
              speedProcessed: speedProcessed || 'normal',
              refNumber: refundId || paymentId,
              razorpayRefundId: refundId,
              razorpayPaymentId: paymentId,
              razorpayStatus: String(refundEntity.status || 'processed'),
              refundedAt,
              creditNoteNumber: cnNumber,
              creditNoteAt: refundedAt,
              creditNoteReason: cnReason,
              isDamagedReturn,
              creditNoteBreakdown: cnBreakdown,
              notes: cnReason || 'Refund processed via Razorpay webhook.',
            };
            const existingLog = Array.isArray(orderRow.activity_log) ? [...orderRow.activity_log] : [];
            existingLog.push({
              id: `log-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
              timestamp: refundedAt,
              action: 'Order Refunded & GST Credit Note Issued',
              details: `Credit Note: ${cnNumber} (${cnReason}) · Mode: ${refundDetails.mode} · Ref No: ${refundDetails.refNumber} · Amount: ₹${refundAmtInr.toLocaleString('en-IN')}`,
            });
            const whPayload: Record<string, unknown> = {
              order_status: 'Refunded',
              payment_status: 'Refunded',
              refund_details: refundDetails,
              refunded_at: refundedAt,
              activity_log: existingLog,
              ...(ordersCreditNoteColumnsSupported
                ? {
                    credit_note_number: cnNumber,
                    credit_note_date: refundedAt,
                    credit_note_reason: cnReason,
                    credit_note_breakdown: cnBreakdown,
                  }
                : {}),
            };
            let whRes = await supabaseAdmin.from('orders').update(whPayload).eq('id', mapped.id);
            if (whRes.error && detectAndDisableUnsupportedOrderColumn(whRes.error)) {
              delete whPayload.credit_note_number;
              delete whPayload.credit_note_date;
              delete whPayload.credit_note_reason;
              delete whPayload.credit_note_breakdown;
              await supabaseAdmin.from('orders').update(whPayload).eq('id', mapped.id);
            }
            notifyAdminDataChanged('orders-updated');
          } else if (
            mapped.refundDetails &&
            mapped.refundDetails.razorpayRefundId === refundId &&
            mapped.refundDetails.razorpayStatus !== 'processed'
          ) {
            const settledAt = new Date().toISOString();
            const nextRefundDetails = {
              ...mapped.refundDetails,
              razorpayStatus: 'processed',
              ...(speedProcessed ? { speedProcessed } : {}),
            };
            const existingLog = Array.isArray(orderRow.activity_log) ? [...orderRow.activity_log] : [];
            existingLog.push({
              id: `log-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
              timestamp: settledAt,
              action: 'Razorpay Refund Settled',
              details: `Refund ID: ${refundId} · Speed Processed: ${speedProcessed || 'normal'} · Amount: ₹${refundAmtInr.toLocaleString('en-IN')}`,
            });
            await supabaseAdmin
              .from('orders')
              .update({
                refund_details: nextRefundDetails,
                activity_log: existingLog,
              })
              .eq('id', mapped.id);
            notifyAdminDataChanged('orders-updated');
          }
        }
      }

      res.status(200).json({ ok: true, received: true });
    } catch (err) {
      console.error('Razorpay webhook error:', err);
      res.status(500).json({ error: 'Webhook processing failed.' });
    }
  });

  app.post('/api/store/orders', (_req, res) => {
    res.status(410).json({
      error: 'Direct order creation is disabled. Complete payment via Razorpay checkout.',
    });
  });

  app.post('/api/store/orders/lookup', async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.', fallbackLocal: true });
      return;
    }

    try {
      const normalizeLast10 = (raw: unknown): string => {
        const digits = String(raw || '').replace(/\D/g, '');
        return digits.length >= 10 ? digits.slice(-10) : '';
      };

      const body = req.body || {};
      const rawLookups = Array.isArray(body.lookups)
        ? body.lookups
        : body.orderNumber
          ? [{ orderNumber: body.orderNumber, phone: body.customerPhone || body.phone }]
          : [];

      const cleanedPairs: Array<{ orderNumber: string; phoneLast10: string }> = [];
      const seenPairs = new Set<string>();
      for (const entry of rawLookups) {
        if (!entry || typeof entry !== 'object') continue;
        const rec = entry as Record<string, unknown>;
        const orderNumber = String(rec.orderNumber || '').trim().toUpperCase();
        const phoneLast10 = normalizeLast10(rec.phone || rec.customerPhone || rec.customerPhoneWa);
        if (!orderNumber || !phoneLast10) continue;
        const pairKey = `${orderNumber}::${phoneLast10}`;
        if (seenPairs.has(pairKey)) continue;
        seenPairs.add(pairKey);
        cleanedPairs.push({ orderNumber, phoneLast10 });
        if (cleanedPairs.length >= 30) break;
      }

      if (cleanedPairs.length === 0) {
        res.status(400).json({ error: 'Please provide a valid Order ID and 10-digit mobile number.' });
        return;
      }

      const uniqueOrderNumbers = Array.from(new Set(cleanedPairs.map((p) => p.orderNumber)));
      let lookupRes = await supabaseAdmin
        .from('orders')
        .select(getOrderAdminColumns() as '*')
        .in('order_number', uniqueOrderNumbers)
        .limit(50);

      if (lookupRes.error && detectAndDisableUnsupportedOrderColumn(lookupRes.error)) {
        lookupRes = await supabaseAdmin
          .from('orders')
          .select(getOrderAdminColumns() as '*')
          .in('order_number', uniqueOrderNumbers)
          .limit(50);
      }

      if (lookupRes.error) throw lookupRes.error;
      const rows = lookupRes.data;

      const rowByNumber = new Map<string, ReturnType<typeof mapOrderRowToClient>>();
      (rows || []).forEach((row) => {
        const mapped = mapOrderRowToClient(row as Record<string, unknown>);
        rowByNumber.set(mapped.orderNumber.trim().toUpperCase(), mapped);
      });

      const matchedOrders: Array<Record<string, unknown>> = [];
      for (const pair of cleanedPairs) {
        const found = rowByNumber.get(pair.orderNumber);
        if (!found) continue;
        const phoneA = normalizeLast10(found.customerPhone);
        const phoneB = normalizeLast10(found.customerPhoneWa);
        if (pair.phoneLast10 !== phoneA && pair.phoneLast10 !== phoneB) continue;

        matchedOrders.push({
          id: found.id,
          orderNumber: found.orderNumber,
          invoiceNumber: found.invoiceNumber,
          invoiceToken: found.invoiceToken,
          createdAt: found.createdAt,
          customerId: found.customerId,
          customerName: found.customerName,
          customerEmail: found.customerEmail,
          customerPhone: found.customerPhone,
          customerPhoneWa: found.customerPhoneWa,
          customerGstin: found.customerGstin,
          customerBusinessName: found.customerBusinessName,
          customerBillingAddress: found.customerBillingAddress,
          supplyClass: found.supplyClass,
          sellerState: found.sellerState,
          doorNumber: found.doorNumber,
          streetName: found.streetName,
          townVillage: found.townVillage,
          cityName: found.cityName,
          deliveryState: found.deliveryState,
          pincode: found.pincode,
          deliveryNotes: found.deliveryNotes,
          deliveryAddress: found.deliveryAddress,
          items: found.items,
          totalUnits: found.totalUnits,
          itemsSubtotal: found.itemsSubtotal,
          deliveryCharge: found.deliveryCharge,
          subtotal: found.subtotal,
          totalSavings: found.totalSavings,
          taxableSubtotal: found.taxableSubtotal,
          cgstTotal: found.cgstTotal,
          sgstTotal: found.sgstTotal,
          igstTotal: found.igstTotal,
          totalGst: found.totalGst,
          gstBreakdown: found.gstBreakdown,
          creditNote: found.creditNote,
          orderStatus: found.orderStatus,
          paymentStatus: found.paymentStatus,
          refundStatus: found.refundStatus,
          paymentMode: found.paymentMode,
          paymentUtr: found.paymentUtr,
          razorpayOrderId: found.razorpayOrderId,
          razorpayPaymentId: found.razorpayPaymentId,
          paidAt: found.paidAt,
          dispatchDetails: found.dispatchDetails,
          dispatchedAt: found.dispatchedAt,
          cancellationReason: found.cancellationReason,
          cancelledAt: found.cancelledAt,
          refundDetails: found.refundDetails,
          refundedAt: found.refundedAt,
        });
      }

      const enrichedMatchedOrders = await enrichOrdersWithProductImages(matchedOrders);
      res.set('Cache-Control', 'no-store');
      res.json({
        ok: true,
        orders: enrichedMatchedOrders,
      });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.warn(`[Storefront Order Lookup] Query error: ${diag.friendlyMessage}`);
      res.status(500).json({ error: 'Could not look up orders right now.' });
    }
  });

  function sanitizeAdminForClient(a: AdminUserRecord) {
    return {
      id: a.id,
      username: a.username,
      googleEmail: a.googleEmail || '',
      googleSub: a.googleSub || '',
      isPermanent: Boolean(a.isPermanent),
      createdAt: a.createdAt,
      updatedAt: a.updatedAt,
    };
  }

  function sanitizeStaffForClient(s: StaffUserRecord) {
    return {
      id: s.id,
      username: s.username,
      fullName: s.fullName || '',
      googleEmail: s.googleEmail || '',
      googleSub: s.googleSub || '',
      isActive: s.isActive !== false,
      createdAt: s.createdAt,
      updatedAt: s.updatedAt,
    };
  }

  function formatCustomerDisplayCode(whatsappNumber: unknown): string {
    const normalized = normalizePhoneDigits(whatsappNumber);
    const firstThree = normalized.replace(/\D+/g, '').slice(0, 3);
    return firstThree ? `NC${firstThree}` : '';
  }

  function sanitizeCustomerForClient(c: CustomerUserRecord) {
    return {
      id: c.id,
      customerCode: formatCustomerDisplayCode(c.whatsappNumber),
      fullName: c.fullName || '',
      email: c.email || '',
      whatsappNumber: c.whatsappNumber || '',
      upiNumber: c.upiNumber || '',
      useBothForCheckout: c.useBothForCheckout !== false,
      googleLinked: Boolean(c.googleSub || c.googleEmail),
      googleEmail: c.googleEmail || '',
      avatarUrl: c.avatarUrl || '',
      hasRecoveryPin: customerHasRecoveryPin(c),
      savedAddresses: sanitizeCustomerSavedAddresses(c.savedAddresses),
      bagItems: sanitizeCustomerBagItems(c.bagItems),
      createdAt: c.createdAt,
      updatedAt: c.updatedAt,
    };
  }

  function buildGoogleAuthUrlResponse(
    req: express.Request,
    res: express.Response,
    role: OAuthRole,
    intent: OAuthIntent = 'login'
  ): void {
    if (!isGoogleOAuthConfigured()) {
      res.status(500).json({
        error:
          'Google Sign-In is not configured yet. Please add GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET in Settings > Secrets.',
      });
      return;
    }
    const rawChallenge = typeof req.query.challenge === 'string' ? req.query.challenge : '';
    const { state, cookieToken, challengeToken } = createGoogleOAuthState(role, intent, rawChallenge);
    const cookieAttrs = buildCookieAttributes(req, '/', 600);
    res.append('Set-Cookie', `${OAUTH_STATE_COOKIE_NAME}=${encodeURIComponent(cookieToken)}; ${cookieAttrs}`);
    const params = new URLSearchParams({
      client_id: GOOGLE_CLIENT_ID,
      redirect_uri: getGoogleRedirectUri(req),
      response_type: 'code',
      scope: 'openid email profile',
      state,
      prompt: 'select_account',
    });
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      ok: true,
      url: `https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`,
      state,
      ...(challengeToken ? { challengeToken } : {}),
    });
  }

  // =========================================================================
  // ADMIN AUTH ROUTES
  // =========================================================================
  app.get('/api/admin/auth/status', async (req, res) => {
    try {
      const store = await readAuthStore();
      const envPasscode = getConfiguredEnvPasscode();
      const admin = await getAuthenticatedAdmin(req);
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        needsSetup: store.admins.length === 0,
        authenticated: Boolean(admin),
        username: admin ? admin.username : null,
        isPermanent: admin ? Boolean(admin.isPermanent) : false,
        googleEmail: admin ? admin.googleEmail || '' : '',
        googleOAuthConfigured: isGoogleOAuthConfigured(),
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

  app.get('/api/admin/auth/google/url', async (req, res) => {
    try {
      const store = await readAuthStore();
      if (store.admins.length === 0) {
        res.status(400).json({
          error: 'Complete first-time permanent admin setup with a Google account before using Google Sign-In.',
        });
        return;
      }
      buildGoogleAuthUrlResponse(req, res, 'admin', 'login');
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Admin Google auth URL check failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not initialize Google Sign-In.' });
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
      const rawGoogle =
        typeof req.body?.googleEmail === 'string'
          ? req.body.googleEmail.trim()
          : typeof req.body?.googleAccount === 'string'
            ? req.body.googleAccount.trim()
            : '';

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
      if (rawGoogle && !isValidGoogleAccountInput(rawGoogle)) {
        res.status(400).json({ error: 'Please enter a valid Google email address or Google account ID.' });
        return;
      }
      const googleIdent = normalizeGoogleAccountIdentifier(rawGoogle);

      const now = new Date().toISOString();
      const pwHashed = hashSecret(password);
      const passcodeHashed = hashSecret(resetPasscode);
      const newId = `adm-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;

      const createdRecord: AdminUserRecord = {
        id: newId,
        username,
        passwordHash: pwHashed.hash,
        salt: pwHashed.salt,
        googleEmail: googleIdent.email,
        googleSub: googleIdent.sub,
        isPermanent: true,
        createdAt: now,
        updatedAt: now,
      };

      if (supabaseAdmin && store.source === 'supabase') {
        const basePayload = {
          id: newId,
          username,
          password_hash: pwHashed.hash,
          salt: pwHashed.salt,
          created_at: now,
          updated_at: now,
        };
        let insertRes = await supabaseAdmin.from('admin_users').insert([
          adminExtendedColsSupported
            ? {
                ...basePayload,
                google_email: googleIdent.email,
                google_sub: googleIdent.sub,
                is_permanent: true,
              }
            : basePayload,
        ]);
        if (
          insertRes.error &&
          adminExtendedColsSupported &&
          (isMissingColumnNamedError(insertRes.error, 'google_email') ||
            isMissingColumnNamedError(insertRes.error, 'google_sub') ||
            isMissingColumnNamedError(insertRes.error, 'is_permanent'))
        ) {
          adminExtendedColsSupported = false;
          insertRes = await supabaseAdmin.from('admin_users').insert([basePayload]);
        }
        if (insertRes.error) throw insertRes.error;

        if (!adminExtendedColsSupported) {
          const localMirror = readLocalAuthStore();
          writeLocalAuthStore({
            admins: [createdRecord, ...localMirror.admins.filter((a) => a.id !== newId)],
            resetPasscode: localMirror.resetPasscode,
          });
        }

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
          admins: [createdRecord],
          resetPasscode: {
            hash: passcodeHashed.hash,
            salt: passcodeHashed.salt,
            updatedAt: now,
          },
        };
        writeLocalAuthStore(nextStore);
      }

      const token = setSessionCookie(req, res, username);
      res.status(201).json({ ok: true, username, isPermanent: true, googleEmail: googleIdent.email, token });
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

      const token = setSessionCookie(req, res, admin.username);
      res.json({ ok: true, username: admin.username, isPermanent: Boolean(admin.isPermanent), token });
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

  interface ConsoleActor {
    role: 'admin' | 'staff';
    actorId: string;
    username: string;
    displayName: string;
    isPermanent: boolean;
    permissions: ConsoleFeaturePermissionMap;
    staffPermissionsConfig: StaffPermissionsConfig;
    adminPermissionsConfig?: AdminPermissionsConfig;
    adminUser?: AdminUserRecord;
    staffUser?: StaffUserRecord;
  }

  async function loadCurrentStaffPermissionsConfig(): Promise<StaffPermissionsConfig> {
    if (supabaseAdmin) {
      try {
        const settingsRow = await getCachedAdminSettingsRow();
        return extractStaffPermissionsFromSettingsRow(settingsRow);
      } catch {
        // fall back to local cache/file
      }
    }
    return readStaffPermissionsFallbackFile();
  }

  async function loadCurrentAdminPermissionsConfig(): Promise<AdminPermissionsConfig> {
    if (supabaseAdmin) {
      try {
        const settingsRow = await getCachedAdminSettingsRow();
        return extractAdminPermissionsFromSettingsRow(settingsRow);
      } catch {
        // fall back to local cache/file
      }
    }
    return readAdminPermissionsFallbackFile();
  }

  async function persistAdminPermissionsConfig(nextConfig: AdminPermissionsConfig): Promise<AdminPermissionsConfig> {
    const clean = sanitizeAdminPermissionsConfig(nextConfig);
    writeAdminPermissionsFallbackFile(clean);
    if (!supabaseAdmin) {
      adminVersion += 1;
      adminBootstrapCache = null;
      broadcastSse(adminSseClients, {
        type: 'admin-permissions-updated',
        storeVersion,
        adminVersion,
      });
      return clean;
    }

    const currentSettings = (await fetchStoreSettingsRow(supabaseAdmin, 'admin')) as Record<string, unknown>;
    const existingMap =
      currentSettings.delivery_state_prices && typeof currentSettings.delivery_state_prices === 'object'
        ? (currentSettings.delivery_state_prices as Record<string, unknown>)
        : {};
    const cleanStatePrices = extractCleanStatePrices(existingMap);
    const preservedMeta = extractInternalStatePriceMeta(existingMap);
    const nextStateMap: Record<string, unknown> = {
      ...preservedMeta,
      ...cleanStatePrices,
      __adminPermissions: clean,
    };

    const { error } = await supabaseAdmin
      .from('store_settings')
      .update({ delivery_state_prices: nextStateMap })
      .eq('id', 'default');
    if (error) throw error;

    rawSettingsCache = {
      row: {
        ...currentSettings,
        delivery_state_prices: nextStateMap,
      },
      cachedAt: Date.now(),
    };
    adminVersion += 1;
    adminBootstrapCache = null;
    adminFpNeedsReseed = true;
    broadcastSse(adminSseClients, {
      type: 'admin-permissions-updated',
      storeVersion,
      adminVersion,
    });
    return clean;
  }

  async function persistStaffPermissionsConfig(nextConfig: StaffPermissionsConfig): Promise<StaffPermissionsConfig> {
    const clean = sanitizeStaffPermissionsConfig(nextConfig);
    writeStaffPermissionsFallbackFile(clean);
    if (!supabaseAdmin) return clean;

    const currentSettings = (await fetchStoreSettingsRow(supabaseAdmin, 'admin')) as Record<string, unknown>;
    const existingMap =
      currentSettings.delivery_state_prices && typeof currentSettings.delivery_state_prices === 'object'
        ? (currentSettings.delivery_state_prices as Record<string, unknown>)
        : {};
    const cleanStatePrices = extractCleanStatePrices(existingMap);
    const preservedMeta = extractInternalStatePriceMeta(existingMap);
    const nextStateMap: Record<string, unknown> = {
      ...preservedMeta,
      ...cleanStatePrices,
      __staffPermissions: clean,
    };
    const dbUpdate: Record<string, unknown> = {
      delivery_state_prices: nextStateMap,
      ...(storeSettingsStaffPermissionsColumnSupported ? { staff_permissions: clean } : {}),
    };

    let { error } = await supabaseAdmin.from('store_settings').update(dbUpdate).eq('id', 'default');
    if (error && storeSettingsStaffPermissionsColumnSupported && isMissingStaffPermissionsColumnError(error)) {
      storeSettingsStaffPermissionsColumnSupported = false;
      delete dbUpdate.staff_permissions;
      const retry = await supabaseAdmin.from('store_settings').update(dbUpdate).eq('id', 'default');
      error = retry.error;
    }
    if (error) throw error;

    rawSettingsCache = {
      row: {
        ...currentSettings,
        delivery_state_prices: nextStateMap,
        ...(storeSettingsStaffPermissionsColumnSupported ? { staff_permissions: clean } : {}),
      },
      cachedAt: Date.now(),
    };
    adminVersion += 1;
    adminBootstrapCache = null;
    adminFpNeedsReseed = true;
    broadcastSse(adminSseClients, {
      type: 'staff-permissions-updated',
      storeVersion,
      adminVersion,
    });
    return clean;
  }

  async function persistFallbackOrderAssignment(
    orderId: string,
    record: OrderAssignmentRecord | null
  ): Promise<void> {
    const current = { ...readOrderAssignmentsFallbackFile() };
    if (record && record.assignedStaffId) {
      current[orderId] = record;
    } else {
      delete current[orderId];
    }
    writeOrderAssignmentsFallbackFile(current);

    if (!supabaseAdmin) return;
    try {
      const currentSettings = (await fetchStoreSettingsRow(supabaseAdmin, 'admin')) as Record<string, unknown>;
      const existingMap =
        currentSettings.delivery_state_prices && typeof currentSettings.delivery_state_prices === 'object'
          ? (currentSettings.delivery_state_prices as Record<string, unknown>)
          : {};
      const cleanStatePrices = extractCleanStatePrices(existingMap);
      const preservedMeta = extractInternalStatePriceMeta(existingMap);
      const nextStateMap: Record<string, unknown> = {
        ...preservedMeta,
        ...cleanStatePrices,
        __orderAssignments: current,
      };
      await supabaseAdmin
        .from('store_settings')
        .update({ delivery_state_prices: nextStateMap })
        .eq('id', 'default');
      rawSettingsCache = {
        row: { ...currentSettings, delivery_state_prices: nextStateMap },
        cachedAt: Date.now(),
      };
    } catch {
      // local file fallback already persisted
    }
  }

  async function getAuthenticatedConsoleActor(req: express.Request): Promise<ConsoleActor | null> {
    const [config, adminConfig] = await Promise.all([
      loadCurrentStaffPermissionsConfig(),
      loadCurrentAdminPermissionsConfig(),
    ]);
    const admin = await getAuthenticatedAdmin(req);
    if (admin) {
      const isPermanent = Boolean(admin.isPermanent);
      const effective = resolveEffectiveAdminPermissions(admin.id, isPermanent, adminConfig);
      return {
        role: 'admin',
        actorId: admin.id,
        username: admin.username,
        displayName: admin.username,
        isPermanent,
        permissions: effective,
        staffPermissionsConfig: config,
        ...(isPermanent ? { adminPermissionsConfig: adminConfig } : {}),
        adminUser: admin,
      };
    }
    const staff = await getAuthenticatedStaff(req);
    if (staff) {
      const effective = resolveEffectiveStaffPermissions(staff.id, config);
      return {
        role: 'staff',
        actorId: staff.id,
        username: staff.username,
        displayName: staff.fullName || staff.username,
        isPermanent: false,
        permissions: effective,
        staffPermissionsConfig: config,
        staffUser: staff,
      };
    }
    return null;
  }

  // Require valid admin session for strict Admin-only routes
  async function requireAdmin(
    req: express.Request,
    res: express.Response,
    next: express.NextFunction
  ): Promise<void> {
    try {
      const admin = await getAuthenticatedAdmin(req);
      if (!admin) {
        const staff = await getAuthenticatedStaff(req);
        if (staff) {
          res.status(403).json({ error: 'Administrator permission required for this action.' });
          return;
        }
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

  async function requirePermanentAdmin(
    req: express.Request,
    res: express.Response,
    next: express.NextFunction
  ): Promise<void> {
    try {
      const admin = await getAuthenticatedAdmin(req);
      if (!admin) {
        const staff = await getAuthenticatedStaff(req);
        if (staff) {
          res.status(403).json({ error: 'Only the permanent administrator can perform this action.' });
          return;
        }
        res.status(401).json({ error: 'Admin sign-in required.' });
        return;
      }
      if (!admin.isPermanent) {
        res.status(403).json({ error: 'Only the permanent administrator can perform this action.' });
        return;
      }
      (req as express.Request & { adminUser?: AdminUserRecord }).adminUser = admin;
      next();
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Permanent admin auth middleware error: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Authentication verification failed.' });
    }
  }

  async function requireConsoleActor(
    req: express.Request,
    res: express.Response,
    next: express.NextFunction
  ): Promise<void> {
    try {
      const actor = await getAuthenticatedConsoleActor(req);
      if (!actor) {
        res.status(401).json({ error: 'Console sign-in required.' });
        return;
      }
      (req as express.Request & { consoleActor?: ConsoleActor }).consoleActor = actor;
      next();
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Console auth middleware error: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Authentication verification failed.' });
    }
  }

  function requireConsoleAccess(
    features: ConsoleFeatureKey | ConsoleFeatureKey[],
    mode: 'view' | 'write'
  ): express.RequestHandler {
    return async (req, res, next) => {
      try {
        const actor = await getAuthenticatedConsoleActor(req);
        if (!actor) {
          res.status(401).json({ error: 'Console sign-in required.' });
          return;
        }
        if (!actor.isPermanent && !hasFeatureAccess(actor.permissions, features, mode)) {
          res.status(403).json({
            error: `Your ${actor.role === 'admin' ? 'admin' : 'staff'} account does not have ${mode === 'write' ? 'edit' : 'view'} permission for this section.`,
          });
          return;
        }
        (req as express.Request & { consoleActor?: ConsoleActor }).consoleActor = actor;
        next();
      } catch (err) {
        const diag = getSupabaseDiagnostic(err);
        console.error(`Console RBAC middleware error: ${diag.rawMessage}`);
        res.status(500).json({ error: 'Permission check failed.' });
      }
    };
  }

  app.get('/api/admin/console-session', async (req, res) => {
    try {
      const actor = await getAuthenticatedConsoleActor(req);
      res.setHeader('Cache-Control', 'no-store');
      if (!actor) {
        res.json({ authenticated: false });
        return;
      }
      res.json({
        authenticated: true,
        role: actor.role,
        actorId: actor.actorId,
        username: actor.username,
        displayName: actor.displayName,
        isPermanent: actor.isPermanent,
        permissions: actor.permissions,
      });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Console session check failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not verify console session.' });
    }
  });

  app.get('/api/admin/staff-permissions', requireConsoleAccess('staff_permissions', 'view'), async (_req, res) => {
    try {
      const [config, staffStore] = await Promise.all([
        loadCurrentStaffPermissionsConfig(),
        readStaffAuthStore(),
      ]);
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        ok: true,
        permissionsConfig: config,
        staffs: staffStore.staffs.map((s) => ({
          id: s.id,
          username: s.username,
          fullName: s.fullName,
          isActive: s.isActive,
        })),
      });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Fetch staff permissions failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not load staff permissions.' });
    }
  });

  app.put('/api/admin/staff-permissions', requireConsoleAccess('staff_permissions', 'write'), async (req, res) => {
    try {
      const incoming = req.body?.permissionsConfig ?? req.body;
      const saved = await persistStaffPermissionsConfig(incoming);
      res.json({ ok: true, permissionsConfig: saved, adminVersion });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Save staff permissions failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not save staff permissions.' });
    }
  });

  app.get('/api/admin/admin-permissions', requirePermanentAdmin, async (_req, res) => {
    try {
      const [config, authStore] = await Promise.all([
        loadCurrentAdminPermissionsConfig(),
        readAuthStore({ forceRefresh: true }),
      ]);
      const otherAdmins = (authStore.admins || [])
        .filter((a) => !a.isPermanent)
        .map((a) => sanitizeAdminForClient(a));
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        ok: true,
        permissionsConfig: config,
        admins: otherAdmins,
      });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Fetch admin permissions failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not load admin permissions.' });
    }
  });

  app.put('/api/admin/admin-permissions', requirePermanentAdmin, async (req, res) => {
    try {
      const incoming = req.body?.permissionsConfig ?? req.body;
      const saved = await persistAdminPermissionsConfig(incoming);
      res.json({ ok: true, permissionsConfig: saved, adminVersion });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Save admin permissions failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not save admin permissions.' });
    }
  });

  app.get('/api/admin/accounts', requirePermanentAdmin, async (req, res) => {
    try {
      const adminUser = (req as express.Request & { adminUser?: AdminUserRecord }).adminUser!;
      const store = await readAuthStore({ forceRefresh: req.query.fresh === '1' });
      const envPasscode = getConfiguredEnvPasscode();
      const permanentAdmin = store.admins.find((a) => Boolean(a.isPermanent)) || store.admins[0] || null;
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        currentUsername: adminUser.username,
        currentAdminId: adminUser.id,
        permanentAdminId: permanentAdmin ? permanentAdmin.id : null,
        googleOAuthConfigured: isGoogleOAuthConfigured(),
        admins: store.admins.map(sanitizeAdminForClient),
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

  app.post('/api/admin/accounts', requirePermanentAdmin, async (req, res) => {
    try {
      const username = normalizeUsername(req.body?.username);
      const password = typeof req.body?.password === 'string' ? req.body.password : '';
      const rawGoogle =
        typeof req.body?.googleEmail === 'string'
          ? req.body.googleEmail.trim()
          : typeof req.body?.googleAccount === 'string'
            ? req.body.googleAccount.trim()
            : '';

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
      if (rawGoogle && !isValidGoogleAccountInput(rawGoogle)) {
        res.status(400).json({ error: 'Please enter a valid Google email address or Google account ID.' });
        return;
      }
      const googleIdent = normalizeGoogleAccountIdentifier(rawGoogle);

      const store = await readAuthStore({ forceRefresh: true });
      if (store.admins.some((a) => a.username.toLowerCase() === username.toLowerCase())) {
        res.status(409).json({ error: `Admin username "${username}" already exists.` });
        return;
      }
      if (
        googleIdent.email &&
        store.admins.some((a) => normalizeGoogleEmail(a.googleEmail) === googleIdent.email)
      ) {
        res.status(409).json({ error: `Google account "${googleIdent.email}" is already assigned to an admin.` });
        return;
      }
      if (googleIdent.sub && store.admins.some((a) => a.googleSub === googleIdent.sub)) {
        res.status(409).json({ error: 'That Google account ID is already assigned to an admin.' });
        return;
      }

      const now = new Date().toISOString();
      const pwHashed = hashSecret(password);
      const created: AdminUserRecord = {
        id: `adm-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
        username,
        passwordHash: pwHashed.hash,
        salt: pwHashed.salt,
        googleEmail: googleIdent.email,
        googleSub: googleIdent.sub,
        isPermanent: store.admins.length === 0,
        createdAt: now,
        updatedAt: now,
      };

      if (supabaseAdmin && store.source === 'supabase') {
        const basePayload = {
          id: created.id,
          username: created.username,
          password_hash: created.passwordHash,
          salt: created.salt,
          created_at: created.createdAt,
          updated_at: created.updatedAt,
        };
        let insertRes = await supabaseAdmin.from('admin_users').insert([
          adminExtendedColsSupported
            ? {
                ...basePayload,
                google_email: created.googleEmail || '',
                google_sub: created.googleSub || '',
                is_permanent: Boolean(created.isPermanent),
              }
            : basePayload,
        ]);
        if (
          insertRes.error &&
          adminExtendedColsSupported &&
          (isMissingColumnNamedError(insertRes.error, 'google_email') ||
            isMissingColumnNamedError(insertRes.error, 'google_sub') ||
            isMissingColumnNamedError(insertRes.error, 'is_permanent'))
        ) {
          adminExtendedColsSupported = false;
          insertRes = await supabaseAdmin.from('admin_users').insert([basePayload]);
        }
        if (insertRes.error) throw insertRes.error;
        if (!adminExtendedColsSupported) {
          const localMirror = readLocalAuthStore();
          localMirror.admins = [...localMirror.admins.filter((a) => a.id !== created.id), created];
          writeLocalAuthStore(localMirror);
        }
        invalidateAuthStoreCache();
      } else {
        store.admins.push(created);
        writeLocalAuthStore(store);
      }

      res.status(201).json({
        ok: true,
        admin: sanitizeAdminForClient(created),
      });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Create admin account failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not create admin account.' });
    }
  });

  app.patch('/api/admin/accounts/:id', requirePermanentAdmin, async (req, res) => {
    try {
      const targetId = String(req.params.id || '').trim();
      const store = await readAuthStore({ forceRefresh: true });
      const idx = store.admins.findIndex((a) => a.id === targetId);
      if (idx === -1) {
        res.status(404).json({ error: 'Admin account not found.' });
        return;
      }

      const existing = store.admins[idx];
      const hasGoogleInput = req.body?.googleEmail !== undefined || req.body?.googleAccount !== undefined;
      const rawGoogle =
        typeof req.body?.googleEmail === 'string'
          ? req.body.googleEmail.trim()
          : typeof req.body?.googleAccount === 'string'
            ? req.body.googleAccount.trim()
            : '';

      if (hasGoogleInput && rawGoogle && !isValidGoogleAccountInput(rawGoogle)) {
        res.status(400).json({ error: 'Please enter a valid Google email address or Google account ID.' });
        return;
      }

      const newPassword = typeof req.body?.password === 'string' ? req.body.password : '';
      if (newPassword && (newPassword.length < 6 || newPassword.length > 128)) {
        res.status(400).json({ error: 'New password must be 6–128 characters.' });
        return;
      }

      const makePermanent = req.body?.isPermanent === true;

      let nextGoogleEmail = existing.googleEmail || '';
      let nextGoogleSub = existing.googleSub || '';
      if (hasGoogleInput) {
        if (!rawGoogle) {
          nextGoogleEmail = '';
          nextGoogleSub = '';
        } else {
          const ident = normalizeGoogleAccountIdentifier(rawGoogle);
          if (ident.email) {
            if (ident.email !== normalizeGoogleEmail(existing.googleEmail)) {
              nextGoogleSub = '';
            }
            nextGoogleEmail = ident.email;
          } else {
            nextGoogleSub = ident.sub;
          }
        }
      }

      if (
        nextGoogleEmail &&
        store.admins.some((a) => a.id !== targetId && normalizeGoogleEmail(a.googleEmail) === nextGoogleEmail)
      ) {
        res.status(409).json({ error: `Google account "${nextGoogleEmail}" is already assigned to another admin.` });
        return;
      }
      if (nextGoogleSub && store.admins.some((a) => a.id !== targetId && a.googleSub === nextGoogleSub)) {
        res.status(409).json({ error: 'That Google account ID is already assigned to another admin.' });
        return;
      }

      const now = new Date().toISOString();
      const nextPw = newPassword ? hashSecret(newPassword) : null;
      const updatedRecord: AdminUserRecord = {
        ...existing,
        passwordHash: nextPw ? nextPw.hash : existing.passwordHash,
        salt: nextPw ? nextPw.salt : existing.salt,
        googleEmail: nextGoogleEmail,
        googleSub: nextGoogleSub,
        isPermanent: makePermanent ? true : Boolean(existing.isPermanent),
        updatedAt: now,
      };

      if (supabaseAdmin && store.source === 'supabase') {
        if (makePermanent && adminExtendedColsSupported) {
          await supabaseAdmin.from('admin_users').update({ is_permanent: false }).neq('id', targetId);
        }
        const updatePayload: Record<string, unknown> = {
          updated_at: now,
          ...(nextPw ? { password_hash: nextPw.hash, salt: nextPw.salt } : {}),
          ...(adminExtendedColsSupported
            ? {
                google_email: nextGoogleEmail,
                google_sub: nextGoogleSub,
                is_permanent: Boolean(updatedRecord.isPermanent),
              }
            : {}),
        };
        let updRes = await supabaseAdmin.from('admin_users').update(updatePayload).eq('id', targetId);
        if (
          updRes.error &&
          adminExtendedColsSupported &&
          (isMissingColumnNamedError(updRes.error, 'google_email') ||
            isMissingColumnNamedError(updRes.error, 'google_sub') ||
            isMissingColumnNamedError(updRes.error, 'is_permanent'))
        ) {
          adminExtendedColsSupported = false;
          const fallbackPayload: Record<string, unknown> = {
            updated_at: now,
            ...(nextPw ? { password_hash: nextPw.hash, salt: nextPw.salt } : {}),
          };
          updRes = await supabaseAdmin.from('admin_users').update(fallbackPayload).eq('id', targetId);
        }
        if (updRes.error) throw updRes.error;
        if (!adminExtendedColsSupported) {
          const nextAdmins = store.admins.map((a) =>
            a.id === targetId
              ? updatedRecord
              : makePermanent
                ? { ...a, isPermanent: false }
                : a
          );
          const localMirror = readLocalAuthStore();
          writeLocalAuthStore({ admins: nextAdmins, resetPasscode: localMirror.resetPasscode });
        }
        invalidateAuthStoreCache();
      } else {
        store.admins = store.admins.map((a) =>
          a.id === targetId
            ? updatedRecord
            : makePermanent
              ? { ...a, isPermanent: false }
              : a
        );
        writeLocalAuthStore(store);
      }

      res.json({ ok: true, admin: sanitizeAdminForClient(updatedRecord) });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Update admin account failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not update admin account.' });
    }
  });

  app.delete('/api/admin/accounts/:id', requirePermanentAdmin, async (req, res) => {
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
      if (target.isPermanent) {
        res.status(400).json({ error: 'The permanent admin account cannot be deleted.' });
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

      try {
        const permCfg = await loadCurrentAdminPermissionsConfig();
        if (permCfg.adminOverrides && permCfg.adminOverrides[targetId]) {
          delete permCfg.adminOverrides[targetId];
          await persistAdminPermissionsConfig(permCfg);
        }
      } catch {
        // ignore cleanup error
      }

      res.json({ ok: true, removedUsername: target.username });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Delete admin account failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not remove admin account.' });
    }
  });

  // =========================================================================
  // ADMIN LEDGER — STAFF MANAGEMENT ROUTES
  // =========================================================================
  app.get('/api/admin/staffs', requireConsoleAccess(['ledger_staffs', 'staff_buckets'], 'view'), async (req, res) => {
    try {
      const actor = (req as express.Request & { consoleActor?: ConsoleActor }).consoleActor!;
      const store = await readStaffAuthStore({ forceRefresh: req.query.fresh === '1' });
      const canSeeLedgerDetails =
        actor.isPermanent || hasFeatureAccess(actor.permissions, 'ledger_staffs', 'view');
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        ok: true,
        googleOAuthConfigured: isGoogleOAuthConfigured(),
        staffs: store.staffs.map((s) =>
          canSeeLedgerDetails
            ? sanitizeStaffForClient(s)
            : {
                id: s.id,
                username: s.username,
                fullName: s.fullName,
                isActive: s.isActive,
              }
        ),
      });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Fetch staff ledger failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not load staff ledger.' });
    }
  });

  app.post('/api/admin/staffs', requireConsoleAccess('ledger_staffs', 'write'), async (req, res) => {
    try {
      const username = normalizeUsername(req.body?.username);
      const fullName = typeof req.body?.fullName === 'string' ? req.body.fullName.trim().slice(0, 80) : '';
      const password = typeof req.body?.password === 'string' ? req.body.password : '';
      const rawGoogle =
        typeof req.body?.googleEmail === 'string'
          ? req.body.googleEmail.trim()
          : typeof req.body?.googleAccount === 'string'
            ? req.body.googleAccount.trim()
            : '';

      if (username.length < 3 || username.length > 40 || !/^[a-zA-Z0-9._-]+$/.test(username)) {
        res.status(400).json({
          error: 'Staff username must be 3–40 characters using letters, numbers, dots, underscores, or hyphens.',
        });
        return;
      }
      if (password.length < 6 || password.length > 128) {
        res.status(400).json({ error: 'Password must be at least 6 characters.' });
        return;
      }
      if (!rawGoogle || !isValidGoogleAccountInput(rawGoogle)) {
        res.status(400).json({
          error: 'Please specify a valid Google email address or Google account ID for staff sign-in.',
        });
        return;
      }

      const googleIdent = normalizeGoogleAccountIdentifier(rawGoogle);
      const store = await readStaffAuthStore({ forceRefresh: true });

      if (store.staffs.some((s) => s.username.toLowerCase() === username.toLowerCase())) {
        res.status(409).json({ error: `Staff username "${username}" already exists.` });
        return;
      }
      if (
        googleIdent.email &&
        store.staffs.some((s) => normalizeGoogleEmail(s.googleEmail) === googleIdent.email)
      ) {
        res.status(409).json({ error: `Google account "${googleIdent.email}" is already assigned to another staff member.` });
        return;
      }
      if (googleIdent.sub && store.staffs.some((s) => s.googleSub === googleIdent.sub)) {
        res.status(409).json({ error: 'That Google account ID is already assigned to another staff member.' });
        return;
      }

      const now = new Date().toISOString();
      const pwHashed = hashSecret(password);
      const created: StaffUserRecord = {
        id: `stf-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
        username,
        fullName,
        passwordHash: pwHashed.hash,
        salt: pwHashed.salt,
        googleEmail: googleIdent.email,
        googleSub: googleIdent.sub,
        isActive: true,
        createdAt: now,
        updatedAt: now,
      };

      if (supabaseAdmin && store.source === 'supabase') {
        const { error } = await supabaseAdmin.from('staff_users').insert([
          {
            id: created.id,
            username: created.username,
            full_name: created.fullName,
            password_hash: created.passwordHash,
            salt: created.salt,
            google_email: created.googleEmail,
            google_sub: created.googleSub,
            is_active: true,
            created_at: created.createdAt,
            updated_at: created.updatedAt,
          },
        ]);
        if (error) throw error;
        invalidateStaffStoreCache();
      } else {
        store.staffs.push(created);
        writeLocalStaffAuthStore(store);
      }

      res.status(201).json({ ok: true, staff: sanitizeStaffForClient(created) });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Create staff failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not add staff account.' });
    }
  });

  app.patch('/api/admin/staffs/:id', requireConsoleAccess('ledger_staffs', 'write'), async (req, res) => {
    try {
      const targetId = String(req.params.id || '').trim();
      const store = await readStaffAuthStore({ forceRefresh: true });
      const idx = store.staffs.findIndex((s) => s.id === targetId);
      if (idx === -1) {
        res.status(404).json({ error: 'Staff account not found.' });
        return;
      }

      const existing = store.staffs[idx];
      const hasGoogleInput = req.body?.googleEmail !== undefined || req.body?.googleAccount !== undefined;
      const rawGoogle =
        typeof req.body?.googleEmail === 'string'
          ? req.body.googleEmail.trim()
          : typeof req.body?.googleAccount === 'string'
            ? req.body.googleAccount.trim()
            : '';

      if (hasGoogleInput && rawGoogle && !isValidGoogleAccountInput(rawGoogle)) {
        res.status(400).json({ error: 'Please enter a valid Google email address or Google account ID.' });
        return;
      }

      const newPassword = typeof req.body?.password === 'string' ? req.body.password : '';
      if (newPassword && (newPassword.length < 6 || newPassword.length > 128)) {
        res.status(400).json({ error: 'Password must be 6–128 characters.' });
        return;
      }

      let nextGoogleEmail = existing.googleEmail;
      let nextGoogleSub = existing.googleSub;
      if (hasGoogleInput) {
        if (!rawGoogle) {
          nextGoogleEmail = '';
          nextGoogleSub = '';
        } else {
          const ident = normalizeGoogleAccountIdentifier(rawGoogle);
          if (ident.email) {
            if (ident.email !== normalizeGoogleEmail(existing.googleEmail)) {
              nextGoogleSub = '';
            }
            nextGoogleEmail = ident.email;
          } else {
            nextGoogleSub = ident.sub;
          }
        }
      }

      if (
        nextGoogleEmail &&
        store.staffs.some((s) => s.id !== targetId && normalizeGoogleEmail(s.googleEmail) === nextGoogleEmail)
      ) {
        res.status(409).json({ error: `Google account "${nextGoogleEmail}" is already assigned to another staff member.` });
        return;
      }
      if (nextGoogleSub && store.staffs.some((s) => s.id !== targetId && s.googleSub === nextGoogleSub)) {
        res.status(409).json({ error: 'That Google account ID is already assigned to another staff member.' });
        return;
      }

      const nextFullName =
        typeof req.body?.fullName === 'string' ? req.body.fullName.trim().slice(0, 80) : existing.fullName;
      const nextIsActive =
        typeof req.body?.isActive === 'boolean' ? req.body.isActive : existing.isActive;
      const nextPw = newPassword ? hashSecret(newPassword) : null;
      const now = new Date().toISOString();

      const updated: StaffUserRecord = {
        ...existing,
        fullName: nextFullName,
        passwordHash: nextPw ? nextPw.hash : existing.passwordHash,
        salt: nextPw ? nextPw.salt : existing.salt,
        googleEmail: nextGoogleEmail,
        googleSub: nextGoogleSub,
        isActive: nextIsActive,
        updatedAt: now,
      };

      if (supabaseAdmin && store.source === 'supabase') {
        const { error } = await supabaseAdmin
          .from('staff_users')
          .update({
            full_name: updated.fullName,
            password_hash: updated.passwordHash,
            salt: updated.salt,
            google_email: updated.googleEmail,
            google_sub: updated.googleSub,
            is_active: updated.isActive,
            updated_at: now,
          })
          .eq('id', targetId);
        if (error) throw error;
        invalidateStaffStoreCache();
      } else {
        store.staffs[idx] = updated;
        writeLocalStaffAuthStore(store);
      }

      res.json({ ok: true, staff: sanitizeStaffForClient(updated) });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Update staff failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not update staff account.' });
    }
  });

  app.delete('/api/admin/staffs/:id', requireConsoleAccess('ledger_staffs', 'write'), async (req, res) => {
    try {
      const targetId = String(req.params.id || '').trim();
      const store = await readStaffAuthStore({ forceRefresh: true });
      const target = store.staffs.find((s) => s.id === targetId);
      if (!target) {
        res.status(404).json({ error: 'Staff account not found.' });
        return;
      }

      if (supabaseAdmin && store.source === 'supabase') {
        const { error } = await supabaseAdmin.from('staff_users').delete().eq('id', targetId);
        if (error) throw error;
        invalidateStaffStoreCache();
      } else {
        store.staffs = store.staffs.filter((s) => s.id !== targetId);
        writeLocalStaffAuthStore(store);
      }

      res.json({ ok: true, removedUsername: target.username });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Delete staff failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not remove staff account.' });
    }
  });

  // =========================================================================
  // STAFF AUTH & WORKSPACE ROUTES
  // =========================================================================
  app.get('/api/staff/auth/status', async (req, res) => {
    try {
      const staff = await getAuthenticatedStaff(req);
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        authenticated: Boolean(staff),
        staff: staff ? sanitizeStaffForClient(staff) : null,
        googleOAuthConfigured: isGoogleOAuthConfigured(),
      });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Staff status check failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not verify staff session status.' });
    }
  });

  app.get('/api/staff/auth/google/url', (req, res) => {
    buildGoogleAuthUrlResponse(req, res, 'staff', 'login');
  });

  app.post('/api/staff/auth/login', async (req, res) => {
    try {
      const clientIp = req.ip || 'unknown';
      if (!checkRateLimit(`staff-login:${clientIp}`)) {
        res.status(429).json({ error: 'Too many login attempts. Please wait a few minutes and try again.' });
        return;
      }

      const username = normalizeUsername(req.body?.username);
      const password = typeof req.body?.password === 'string' ? req.body.password : '';
      const store = await readStaffAuthStore();
      const staff = store.staffs.find((s) => s.username.toLowerCase() === username.toLowerCase());

      if (!staff || !verifySecret(password, staff.passwordHash, staff.salt)) {
        res.status(401).json({ error: 'Invalid staff username or password.' });
        return;
      }
      if (!staff.isActive) {
        res.status(403).json({ error: 'This staff account is currently disabled.' });
        return;
      }

      const token = setStaffSessionCookie(req, res, staff);
      res.json({ ok: true, staff: sanitizeStaffForClient(staff), token });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Staff login failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Staff sign-in failed. Please try again.' });
    }
  });

  app.post('/api/staff/auth/logout', (req, res) => {
    clearNamedCookie(req, res, STAFF_SESSION_COOKIE_NAME, '/');
    res.json({ ok: true });
  });

  async function requireStaff(
    req: express.Request,
    res: express.Response,
    next: express.NextFunction
  ): Promise<void> {
    try {
      const staff = await getAuthenticatedStaff(req);
      if (!staff) {
        res.status(401).json({ error: 'Staff sign-in required.' });
        return;
      }
      (req as express.Request & { staffUser?: StaffUserRecord }).staffUser = staff;
      next();
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Staff auth middleware error: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Authentication verification failed.' });
    }
  }

  app.get('/api/staff/workspace', requireStaff, async (req, res) => {
    const staffUser = (req as express.Request & { staffUser?: StaffUserRecord }).staffUser!;
    if (!supabaseAdmin) {
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        ok: true,
        staff: sanitizeStaffForClient(staffUser),
        supabaseConfigured: false,
        orders: [],
        products: [],
      });
      return;
    }
    try {
      const runOrdersQuery = () =>
        supabaseAdmin!
          .from('orders')
          .select(getOrderAdminColumns() as '*')
          .order('created_at', { ascending: false })
          .limit(60);
      const runProductsQuery = () =>
        supabaseAdmin!
          .from('products')
          .select(getProductColumns('list'))
          .order('created_at', { ascending: false })
          .limit(100);

      let [ordersRes, productsRes] = await Promise.all([runOrdersQuery(), runProductsQuery()]);
      if (ordersRes.error && detectAndDisableUnsupportedOrderColumn(ordersRes.error)) {
        ordersRes = await runOrdersQuery();
      }
      for (
        let attempt = 0;
        attempt < 5 && productsRes.error && detectAndDisableUnsupportedProductColumn(productsRes.error);
        attempt++
      ) {
        productsRes = await runProductsQuery();
      }
      if (ordersRes.error) throw ordersRes.error;
      if (productsRes.error) throw productsRes.error;

      res.setHeader('Cache-Control', 'no-store');
      res.json({
        ok: true,
        staff: sanitizeStaffForClient(staffUser),
        supabaseConfigured: true,
        orders: ((ordersRes.data || []) as Array<Record<string, unknown>>).map(mapOrderRowToClient),
        products: ((productsRes.data || []) as Array<Record<string, unknown>>).map((row) =>
          toStoreListProduct(row)
        ),
      });
    } catch (err) {
      console.error('Staff workspace load failed:', err);
      res.status(500).json({ error: 'Could not load staff workspace data.' });
    }
  });

  app.patch('/api/staff/orders/:id', requireStaff, async (req, res) => {
    const staffUser = (req as express.Request & { staffUser?: StaffUserRecord }).staffUser!;
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Database is not configured on server.' });
      return;
    }
    try {
      const orderId = String(req.params.id || '').trim();
      const allowedStatuses = new Set(['Pending', 'Paid', 'Shipped', 'Delivered', 'Cancelled']);
      const nextStatus = typeof req.body?.orderStatus === 'string' ? req.body.orderStatus.trim() : '';
      if (!allowedStatuses.has(nextStatus)) {
        res.status(400).json({ error: 'Invalid order status.' });
        return;
      }

      const { data: existing, error: fetchErr } = await supabaseAdmin
        .from('orders')
        .select(getOrderAdminColumns() as '*')
        .eq('id', orderId)
        .maybeSingle();
      if (fetchErr) throw fetchErr;
      if (!existing) {
        res.status(404).json({ error: 'Order not found.' });
        return;
      }

      const existingRow = existing as Record<string, unknown>;
      const prevLog = Array.isArray(existingRow.activity_log) ? existingRow.activity_log : [];
      const now = new Date().toISOString();
      const nextLog = [
        ...prevLog,
        {
          id: `act-${Date.now()}`,
          action: `Order ${nextStatus}`,
          detail: `Updated by staff (${staffUser.username})`,
          timestamp: now,
        },
      ];

      const updateFields: Record<string, unknown> = {
        order_status: nextStatus,
        activity_log: nextLog,
      };
      if (nextStatus === 'Paid' && !existingRow.paid_at) {
        updateFields.payment_status = 'Paid';
        updateFields.paid_at = now;
      }
      if (nextStatus === 'Shipped' && !existingRow.dispatched_at) {
        updateFields.dispatched_at = now;
      }

      const { data: updated, error: updErr } = await supabaseAdmin
        .from('orders')
        .update(updateFields)
        .eq('id', orderId)
        .select(getOrderAdminColumns() as '*')
        .maybeSingle();
      if (updErr) throw updErr;
      if (!updated) {
        res.status(404).json({ error: 'Order not found.' });
        return;
      }

      const clientOrder = mapOrderRowToClient(updated as Record<string, unknown>);
      adminVersion += 1;
      if (adminBootstrapCache) {
        const nextOrders = adminBootstrapCache.data.orders.map((o) =>
          o.id === clientOrder.id ? clientOrder : o
        );
        rebuildAdminCacheFromData({ ...adminBootstrapCache.data, orders: nextOrders });
      }
      adminFpNeedsReseed = true;
      broadcastSse(adminSseClients, {
        type: 'orders-updated',
        storeVersion,
        adminVersion,
        order: clientOrder,
      });

      res.json({ ok: true, order: clientOrder });
    } catch (err) {
      console.error('Staff order update failed:', err);
      res.status(500).json({ error: 'Could not update order status.' });
    }
  });

  app.patch('/api/staff/products/:id/stock', requireStaff, async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Database is not configured on server.' });
      return;
    }
    try {
      const productId = String(req.params.id || '').trim();
      const { data: existing, error: fetchErr } = await supabaseAdmin
        .from('products')
        .select(getProductColumns('detail'))
        .eq('id', productId)
        .maybeSingle();
      if (fetchErr) throw fetchErr;
      if (!existing) {
        res.status(404).json({ error: 'Product not found.' });
        return;
      }

      const body = (req.body || {}) as Record<string, unknown>;
      const rec = existing as Record<string, unknown>;
      const merged = normalizeServerProduct({
        ...rec,
        ...(body.size_stock !== undefined ? { size_stock: body.size_stock } : {}),
        ...(body.stock_quantity !== undefined ? { stock_quantity: body.stock_quantity } : {}),
        ...(body.out_of_stock !== undefined ? { out_of_stock: Boolean(body.out_of_stock) } : {}),
      });

      const { data: updated, error: updErr } = await supabaseAdmin
        .from('products')
        .update({
          stock_quantity: merged.stock_quantity,
          size_stock: merged.size_stock,
          out_of_stock: merged.out_of_stock,
          updated_at: new Date().toISOString(),
        })
        .eq('id', productId)
        .select(getProductColumns('list'))
        .maybeSingle();
      if (updErr) throw updErr;

      applyProductWriteThrough('upsert', merged, Date.now(), { isNewProduct: false });

      res.json({
        ok: true,
        product: toStoreListProduct((updated || merged) as Record<string, unknown>),
      });
    } catch (err) {
      console.error('Staff stock update failed:', err);
      res.status(500).json({ error: 'Could not update stock.' });
    }
  });

  // =========================================================================
  // CUSTOMER AUTH & ACCOUNT PROFILE ROUTES
  // =========================================================================
  app.get('/api/customer/auth/status', async (req, res) => {
    try {
      const customer = await getAuthenticatedCustomer(req);
      const pendingGoogle = customer ? null : getPendingGoogleCustomerProfile(req);
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        authenticated: Boolean(customer),
        customer: customer ? sanitizeCustomerForClient(customer) : null,
        pendingGoogle,
        googleOAuthConfigured: isGoogleOAuthConfigured(),
        googleClientId: GOOGLE_CLIENT_ID || '',
      });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Customer auth status failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not verify customer account status.' });
    }
  });

  app.get('/api/customer/auth/google/url', (req, res) => {
    const rawIntent = String(req.query.intent || '').trim().toLowerCase();
    const intent: OAuthIntent =
      rawIntent === 'register'
        ? 'register'
        : rawIntent === 'verify_owner'
          ? 'verify_owner'
          : 'login';
    buildGoogleAuthUrlResponse(req, res, 'customer', intent);
  });

  app.post('/api/customer/auth/google/verify-id-token', async (req, res) => {
    try {
      const clientIp = req.ip || 'unknown';
      if (!checkRateLimit(`cust-idtok:${clientIp}`)) {
        res.status(429).json({ error: 'Too many Google verification attempts. Please wait a moment and try again.' });
        return;
      }

      if (!GOOGLE_CLIENT_ID) {
        res.status(500).json({
          error: 'Google Sign-In is not configured yet. Please add GOOGLE_CLIENT_ID in Settings > Secrets.',
        });
        return;
      }

      const rawIdToken =
        typeof req.body?.credential === 'string'
          ? req.body.credential.trim()
          : typeof req.body?.idToken === 'string'
            ? req.body.idToken.trim()
            : '';
      const rawIntent = typeof req.body?.intent === 'string' ? req.body.intent.trim().toLowerCase() : 'login';
      const intent: OAuthIntent =
        rawIntent === 'register'
          ? 'register'
          : rawIntent === 'verify_owner'
            ? 'verify_owner'
            : 'login';

      const verified = await verifyGoogleIdToken(rawIdToken);
      if (!verified) {
        res.status(401).json({ error: 'Invalid or expired Google ID token. Please sign in with Google again.' });
        return;
      }

      if (intent === 'verify_owner') {
        const ownerVerifyToken = signPayloadToken(
          {
            purpose: 'customer_owner_google_verify',
            nonce: crypto.randomBytes(16).toString('hex'),
            sub: verified.sub,
            email: verified.email,
          },
          300
        );
        res.setHeader('Cache-Control', 'no-store');
        res.json({
          ok: true,
          role: 'customer_owner_verify',
          ownerVerifyToken,
          profile: { email: verified.email, name: verified.name, picture: verified.picture },
        });
        return;
      }

      const custStore = await readCustomerAuthStore({ forceRefresh: true });
      const custMatch =
        custStore.customers.find((c) => c.googleSub && c.googleSub === verified.sub) ||
        custStore.customers.find(
          (c) =>
            !c.googleSub &&
            ((c.googleEmail && normalizeGoogleEmail(c.googleEmail) === verified.email) ||
              (c.email && normalizeGoogleEmail(c.email) === verified.email))
        );

      if (custMatch && intent !== 'register') {
        if (!custMatch.googleSub || !custMatch.googleEmail || (!custMatch.avatarUrl && verified.picture)) {
          const now = new Date().toISOString();
          const nextEmail = custMatch.googleEmail || verified.email;
          const nextPic = custMatch.avatarUrl || verified.picture;
          if (supabaseAdmin && custStore.source === 'supabase') {
            await supabaseAdmin
              .from('customer_users')
              .update({
                google_sub: verified.sub,
                google_email: nextEmail,
                avatar_url: nextPic,
                updated_at: now,
              })
              .eq('id', custMatch.id);
            invalidateCustomerStoreCache();
          } else {
            custStore.customers = custStore.customers.map((c) =>
              c.id === custMatch.id
                ? { ...c, googleSub: verified.sub, googleEmail: nextEmail, avatarUrl: nextPic, updatedAt: now }
                : c
            );
            writeLocalCustomerAuthStore(custStore);
          }
        }
        clearNamedCookie(req, res, CUSTOMER_GOOGLE_PENDING_COOKIE, '/');
        const token = await issueCustomerSession(req, res, custMatch);
        res.setHeader('Cache-Control', 'no-store');
        res.json({
          ok: true,
          authenticated: true,
          customer: sanitizeCustomerForClient(custMatch),
          token,
        });
        return;
      }

      const pendingToken = signPayloadToken(
        {
          purpose: 'customer_google_register',
          sub: verified.sub,
          email: verified.email,
          name: verified.name,
          picture: verified.picture,
        },
        900
      );
      setSignedCookie(req, res, CUSTOMER_GOOGLE_PENDING_COOKIE, pendingToken, 900, '/');
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        ok: true,
        authenticated: false,
        needsRegister: true,
        pendingToken,
        profile: { email: verified.email, name: verified.name, picture: verified.picture },
      });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Google ID token verification failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not verify Google sign-in token.' });
    }
  });

  app.post('/api/customer/auth/login', async (req, res) => {
    try {
      const clientIp = req.ip || 'unknown';
      if (!checkRateLimit(`cust-login:${clientIp}`)) {
        res.status(429).json({ error: 'Too many sign-in attempts. Please wait a few minutes and try again.' });
        return;
      }

      const rawIdentifier =
        typeof req.body?.identifier === 'string' ? req.body.identifier.trim() : '';
      const password = typeof req.body?.password === 'string' ? req.body.password : '';

      if (!rawIdentifier) {
        res.status(400).json({ error: 'Please enter your WhatsApp number or email address.' });
        return;
      }

      const identEmail = rawIdentifier.includes('@') ? rawIdentifier.toLowerCase() : '';
      const identPhone = normalizePhoneDigits(rawIdentifier);
      const store = await readCustomerAuthStore();

      const customer = store.customers.find((c) => {
        if (identEmail) {
          return (
            (c.email && c.email.toLowerCase() === identEmail) ||
            (c.googleEmail && c.googleEmail.toLowerCase() === identEmail)
          );
        }
        return Boolean(identPhone && identPhone.length >= 10 && c.whatsappNumber === identPhone);
      });

      if (!customer) {
        res.status(404).json({
          error: 'No registered customer account found. Please register to continue.',
          code: 'NOT_REGISTERED',
          identifier: rawIdentifier,
        });
        return;
      }

      if (!customer.passwordHash || customer.passwordHash.startsWith(RECOVERY_PIN_FALLBACK_PREFIX) || !customer.salt) {
        res.status(400).json({
          error: 'This account was registered with Google. Please use "Sign in with Google".',
          code: 'USE_GOOGLE',
        });
        return;
      }

      if (!verifySecret(password, customer.passwordHash, customer.salt)) {
        res.status(401).json({ error: 'Incorrect password. Please try again.' });
        return;
      }

      const token = await issueCustomerSession(req, res, customer);
      clearNamedCookie(req, res, CUSTOMER_GOOGLE_PENDING_COOKIE, '/');
      res.json({ ok: true, customer: sanitizeCustomerForClient(customer), token });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Customer login failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Customer sign-in failed. Please try again.' });
    }
  });

  interface CustomerRecoveryOrderRow {
    id: string;
    orderNumber: string;
    pincode: string;
    paymentUtr: string;
  }

  async function fetchOrdersForCustomerRecovery(
    customer: CustomerUserRecord
  ): Promise<CustomerRecoveryOrderRow[]> {
    if (!supabaseAdmin) return [];
    const wa10 = normalizePhoneDigits(customer.whatsappNumber);
    const waVariants = Array.from(
      new Set(
        [
          customer.whatsappNumber,
          wa10,
          wa10.length === 10 ? `91${wa10}` : '',
          wa10.length === 10 ? `+91${wa10}` : '',
        ].filter(Boolean)
      )
    );

    const run = async (): Promise<CustomerRecoveryOrderRow[]> => {
      const queries: Array<PromiseLike<{ data: unknown[] | null; error: unknown }>> = [];
      const cols = ordersCustomerColumnsSupported
        ? ('id, order_number, pincode, payment_utr, customer_id, customer_phone, customer_phone_wa' as '*')
        : ('id, order_number, pincode, payment_utr, customer_phone, customer_phone_wa' as '*');

      if (ordersCustomerColumnsSupported && customer.id) {
        queries.push(
          supabaseAdmin!
            .from('orders')
            .select(cols)
            .eq('customer_id', customer.id)
            .order('created_at', { ascending: false })
            .limit(100)
        );
      }
      if (waVariants.length > 0) {
        queries.push(
          supabaseAdmin!
            .from('orders')
            .select(cols)
            .in('customer_phone_wa', waVariants)
            .order('created_at', { ascending: false })
            .limit(100)
        );
        queries.push(
          supabaseAdmin!
            .from('orders')
            .select(cols)
            .in('customer_phone', waVariants)
            .order('created_at', { ascending: false })
            .limit(100)
        );
      }

      if (queries.length === 0) return [];
      const results = await Promise.all(queries);
      for (const r of results) {
        if (r.error && detectAndDisableUnsupportedOrderColumn(r.error)) {
          return run();
        }
        if (r.error) throw r.error;
      }

      const byId = new Map<string, CustomerRecoveryOrderRow>();
      for (const r of results) {
        (r.data || []).forEach((row) => {
          const rec = row as Record<string, unknown>;
          const id = String(rec.id || '').trim();
          const orderNumber = String(rec.order_number || '').trim().toUpperCase();
          const pincode = String(rec.pincode || '').replace(/\D+/g, '');
          const paymentUtr = String(rec.payment_utr || '').trim();
          if (id && !byId.has(id)) {
            byId.set(id, { id, orderNumber, pincode, paymentUtr });
          }
        });
      }
      return Array.from(byId.values());
    };

    try {
      return await run();
    } catch (err) {
      console.warn(
        '[Customer Recovery] Failed to inspect customer orders:',
        err instanceof Error ? err.message : err
      );
      return [];
    }
  }

  async function doesCustomerHaveRecoveryOrders(customer: CustomerUserRecord): Promise<boolean> {
    const orders = await fetchOrdersForCustomerRecovery(customer);
    return orders.some((o) => o.orderNumber.length >= 3 && o.pincode.length === 6);
  }

  async function persistCustomerRecoveryPinToSupabase(
    customerId: string,
    pinHash: string,
    pinSalt: string,
    nowIso: string
  ): Promise<void> {
    if (!supabaseAdmin) return;
    if (customerRecoveryPinColsSupported) {
      const res = await supabaseAdmin
        .from('customer_users')
        .update({
          recovery_pin_hash: pinHash,
          recovery_pin_salt: pinSalt,
          updated_at: nowIso,
        })
        .eq('id', customerId);
      if (!res.error) return;
      if (
        !isMissingColumnNamedError(res.error, 'recovery_pin_hash') &&
        !isMissingColumnNamedError(res.error, 'recovery_pin_salt')
      ) {
        throw res.error;
      }
      customerRecoveryPinColsSupported = false;
    }

    // Fallback when recovery_pin_hash/recovery_pin_salt columns are not yet applied in Supabase
    const fallbackRes = await supabaseAdmin
      .from('customer_users')
      .update({
        password_hash: pinHash ? `${RECOVERY_PIN_FALLBACK_PREFIX}${pinHash}` : '',
        salt: pinHash ? pinSalt : '',
        updated_at: nowIso,
      })
      .eq('id', customerId);
    if (fallbackRes.error) throw fallbackRes.error;
  }

  app.post('/api/customer/auth/verify-phone-owner-recovery', async (req, res) => {
    try {
      if (!isSameOriginStateChange(req)) {
        res.status(403).json({ error: 'Cross-origin recovery requests are not allowed.' });
        return;
      }

      const clientIp = req.ip || 'unknown';
      if (!checkRateLimit(`cust-rec-ip:${clientIp}`, 12, 15 * 60 * 1000)) {
        res.status(429).json({
          error: 'Too many recovery verification attempts. Please wait 15 minutes and try again.',
        });
        return;
      }

      const directIdToken =
        typeof req.body?.googleIdToken === 'string'
          ? req.body.googleIdToken.trim()
          : typeof req.body?.credential === 'string'
            ? req.body.credential.trim()
            : '';

      let pendingGoogle = directIdToken ? null : getPendingGoogleCustomerProfile(req);
      if (directIdToken) {
        const verifiedDirect = await verifyGoogleIdToken(directIdToken);
        if (!verifiedDirect) {
          res.status(401).json({
            error: 'Your Google ID token is invalid or expired. Please sign in with Google again.',
          });
          return;
        }
        pendingGoogle = {
          sub: verifiedDirect.sub,
          email: verifiedDirect.email,
          name: verifiedDirect.name,
          picture: verifiedDirect.picture,
        };
      }

      if (!pendingGoogle) {
        res.status(401).json({
          error: 'Please sign in with your new Google account before verifying account ownership.',
        });
        return;
      }

      const whatsappNumber = normalizePhoneDigits(req.body?.whatsappNumber ?? req.body?.phoneNumber);
      if (whatsappNumber.length < 10 || whatsappNumber.length > 15) {
        res.status(400).json({ error: 'Please enter a valid 10-digit mobile number.' });
        return;
      }

      if (!checkRateLimit(`cust-rec-acct:${clientIp}:${whatsappNumber}`, 5, 15 * 60 * 1000)) {
        res.status(429).json({
          error:
            'Too many recovery attempts for this mobile number. Please wait 15 minutes before trying again.',
        });
        return;
      }

      const method = typeof req.body?.method === 'string' ? req.body.method.trim().toLowerCase() : '';
      const store = await readCustomerAuthStore({ forceRefresh: true });
      const existingByWhatsapp = store.customers.find((c) => c.whatsappNumber === whatsappNumber);

      if (!existingByWhatsapp) {
        res.status(404).json({
          error: 'No existing account matched that mobile number. Please submit registration normally.',
        });
        return;
      }

      let verifiedBy: 'recovery_pin' | 'order_details' | null = null;
      if (method === 'pin') {
        const pin = typeof req.body?.recoveryPin === 'string' ? req.body.recoveryPin.trim() : '';
        if (!isValidRecoveryPin(pin)) {
          res.status(400).json({ error: 'Please enter a valid 6-digit Recovery PIN.' });
          return;
        }
        if (!customerHasRecoveryPin(existingByWhatsapp)) {
          res.status(400).json({
            error:
              'This account does not have a Recovery PIN set. Please verify using Past Order Details or your original Google account.',
          });
          return;
        }
        if (!verifySecret(pin, existingByWhatsapp.recoveryPinHash, existingByWhatsapp.recoveryPinSalt)) {
          res.status(403).json({
            error: 'Incorrect 6-digit Account Recovery PIN. Please check and try again.',
          });
          return;
        }
        verifiedBy = 'recovery_pin';
      } else if (method === 'order') {
        const orderNumberInput =
          typeof req.body?.orderNumber === 'string' ? req.body.orderNumber.trim().toUpperCase() : '';
        const pincodeInput = String(req.body?.pincode || '').replace(/\D+/g, '');
        if (orderNumberInput.length < 3 || pincodeInput.length !== 6) {
          res.status(400).json({
            error: 'Please enter a valid Order Number and 6-digit Delivery Pincode.',
          });
          return;
        }
        const orders = await fetchOrdersForCustomerRecovery(existingByWhatsapp);
        if (orders.length === 0) {
          res.status(400).json({
            error:
              'No past orders were found on this account. Please verify with your Recovery PIN or original Google account.',
          });
          return;
        }
        const matchedOrder = orders.find(
          (o) =>
            o.orderNumber &&
            o.orderNumber === orderNumberInput &&
            o.pincode &&
            o.pincode === pincodeInput
        );
        if (!matchedOrder) {
          res.status(403).json({
            error:
              'Order Number and Delivery Pincode did not match any order on this account. Please check and try again.',
          });
          return;
        }
        verifiedBy = 'order_details';
      } else {
        res.status(400).json({ error: 'Unsupported recovery verification method.' });
        return;
      }

      const ownerVerifyToken = signPayloadToken(
        {
          purpose: 'customer_owner_recovery_verify',
          nonce: crypto.randomBytes(16).toString('hex'),
          customerId: existingByWhatsapp.id,
          whatsappNumber,
          forGoogleSub: pendingGoogle.sub,
          verifiedBy,
        },
        300
      );

      res.setHeader('Cache-Control', 'no-store');
      res.json({
        ok: true,
        verifiedBy,
        ownerVerifyToken,
      });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Customer recovery verification failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not verify recovery details. Please try again.' });
    }
  });

  app.post('/api/customer/auth/register', async (req, res) => {
    try {
      const clientIp = req.ip || 'unknown';
      if (!checkRateLimit(`cust-reg:${clientIp}`)) {
        res.status(429).json({ error: 'Too many registration attempts. Please wait a few minutes and try again.' });
        return;
      }

      const directIdToken =
        typeof req.body?.googleIdToken === 'string'
          ? req.body.googleIdToken.trim()
          : typeof req.body?.credential === 'string'
            ? req.body.credential.trim()
            : '';

      let pendingGoogle = directIdToken ? null : getPendingGoogleCustomerProfile(req);
      if (directIdToken) {
        const verifiedDirect = await verifyGoogleIdToken(directIdToken);
        if (!verifiedDirect) {
          res.status(401).json({
            error: 'Your Google ID token is invalid or expired. Please click "Sign up with Google" again.',
          });
          return;
        }
        pendingGoogle = {
          sub: verifiedDirect.sub,
          email: verifiedDirect.email,
          name: verifiedDirect.name,
          picture: verifiedDirect.picture,
        };
      }

      if (!pendingGoogle) {
        res.status(401).json({
          error: 'Google Sign-In verification is required. Please sign in with Google first.',
        });
        return;
      }

      const fullNameRaw = typeof req.body?.fullName === 'string' ? req.body.fullName.trim() : '';
      const fullName = (fullNameRaw || pendingGoogle.name || '').slice(0, 100);
      const whatsappNumber = normalizePhoneDigits(req.body?.whatsappNumber ?? req.body?.phoneNumber);
      const upiNumberRaw = typeof req.body?.upiNumber === 'string' ? req.body.upiNumber.trim() : '';
      const upiNumber = upiNumberRaw.slice(0, 100);
      const recoveryPin = typeof req.body?.recoveryPin === 'string' ? req.body.recoveryPin.trim() : '';
      const useBothForCheckout = req.body?.useBothForCheckout !== false;
      const email = normalizeGoogleEmail(pendingGoogle.email);

      if (fullName.length < 2) {
        res.status(400).json({ error: 'Please enter your full name.' });
        return;
      }
      if (whatsappNumber.length < 10 || whatsappNumber.length > 15) {
        res.status(400).json({ error: 'Please enter a valid 10-digit mobile number.' });
        return;
      }
      if (!upiNumber || upiNumber.length < 5) {
        res.status(400).json({ error: 'Please enter a valid UPI number or UPI ID.' });
        return;
      }
      if (!isValidRecoveryPin(recoveryPin)) {
        res.status(400).json({
          error: 'Please set a 6-digit Account Recovery PIN (numbers only) for future account recovery.',
        });
        return;
      }
      if (!email || !isValidEmailAddress(email)) {
        res.status(400).json({ error: 'A verified Google email address is required.' });
        return;
      }

      const store = await readCustomerAuthStore({ forceRefresh: true });
      const existingByWhatsapp = store.customers.find((c) => c.whatsappNumber === whatsappNumber);
      const existingByGoogleSub = store.customers.find(
        (c) => c.googleSub && c.googleSub === pendingGoogle!.sub
      );
      const existingByLegacyEmail = !existingByGoogleSub
        ? store.customers.find(
            (c) =>
              !c.googleSub &&
              ((c.googleEmail && normalizeGoogleEmail(c.googleEmail) === email) ||
                (c.email && normalizeGoogleEmail(c.email) === email))
          )
        : undefined;
      const existingByGoogle = existingByGoogleSub || existingByLegacyEmail;

      if (existingByWhatsapp || existingByGoogle) {
        const matchedCustomers = [existingByGoogle, existingByWhatsapp].filter(
          (v, idx, arr): v is CustomerUserRecord =>
            Boolean(v) && arr.findIndex((item) => item?.id === v?.id) === idx
        );
        const matchedCustomerIds = matchedCustomers.map((c) => c.id);

        // Ownership rule without SMS OTP or staff interaction:
        // - Verified Google ID token proves ownership of existingByGoogle.
        // - If existingByWhatsapp exists and is NOT owned by pendingGoogle, verify via:
        //   (1) original Google account sign-in, OR
        //   (2) automated 6-digit Account Recovery PIN, OR
        //   (3) automated Past Order Number + Delivery Pincode verification.
        const phoneNeedsSeparateOwnerVerification = Boolean(
          existingByWhatsapp && !doesGoogleIdentityOwnCustomer(existingByWhatsapp, pendingGoogle.sub, email)
        );

        let verifiedPhoneOwner: VerifiedOwnerProof | null = null;
        if (phoneNeedsSeparateOwnerVerification && existingByWhatsapp) {
          const candidateOwnerProof = getVerifiedOwnerProof(req, req.body?.ownerVerifyToken);
          if (candidateOwnerProof) {
            let ownershipValid = false;
            if (candidateOwnerProof.kind === 'google') {
              ownershipValid = doesGoogleIdentityOwnCustomer(
                existingByWhatsapp,
                candidateOwnerProof.sub,
                candidateOwnerProof.email
              );
            } else if (candidateOwnerProof.kind === 'recovery') {
              ownershipValid =
                candidateOwnerProof.customerId === existingByWhatsapp.id &&
                candidateOwnerProof.whatsappNumber === whatsappNumber &&
                candidateOwnerProof.forGoogleSub === pendingGoogle.sub;
            }
            if (!ownershipValid) {
              res.status(403).json({
                code: 'PHONE_OWNER_MISMATCH',
                error:
                  candidateOwnerProof.kind === 'google'
                    ? 'The Google account you verified does not match the owner of that mobile number. Verify with the original Google account, your Recovery PIN, or Past Order Details, or use a different mobile number.'
                    : 'Your recovery verification did not match this mobile number or Google sign-in session. Please verify again.',
              });
              return;
            }
            verifiedPhoneOwner = candidateOwnerProof;
          } else {
            const canVerifyWithExistingGoogle = Boolean(
              existingByWhatsapp.googleSub || existingByWhatsapp.googleEmail || existingByWhatsapp.email
            );
            const canVerifyWithRecoveryPin = customerHasRecoveryPin(existingByWhatsapp);
            const canVerifyWithOrderDetails = await doesCustomerHaveRecoveryOrders(existingByWhatsapp);
            const maskedOwnerEmail = maskEmailForDisplay(
              existingByWhatsapp.googleEmail || existingByWhatsapp.email
            );

            const methodHints: string[] = [];
            if (canVerifyWithRecoveryPin) methodHints.push('your 6-digit Recovery PIN');
            if (canVerifyWithOrderDetails) methodHints.push('past Order Details');
            if (canVerifyWithExistingGoogle) methodHints.push('your original Google account');

            const guidanceMsg =
              methodHints.length > 0
                ? `This mobile number is already registered with another account${maskedOwnerEmail ? ` (${maskedOwnerEmail})` : ''}. Verify ownership automatically using ${methodHints.join(', or ')}, or use a different mobile number.`
                : 'This mobile number is already registered to an account with no Recovery PIN, past orders, or linked Google account. Please use a different mobile number.';

            res.status(409).json({
              code: 'PHONE_OWNERSHIP_VERIFICATION_REQUIRED',
              requiresRebindConfirmation: false,
              requiresExistingGoogleVerification: canVerifyWithExistingGoogle,
              canVerifyWithRecoveryPin,
              canVerifyWithOrderDetails,
              conflict: {
                matchedByGoogle: Boolean(existingByGoogle),
                matchedByPhone: true,
                distinctAccountCount: matchedCustomerIds.length,
                ...(maskedOwnerEmail ? { maskedPhoneOwnerEmail: maskedOwnerEmail } : {}),
              },
              error: guidanceMsg,
            });
            return;
          }
        }

        const anchorCustomerId = existingByWhatsapp?.id || existingByGoogle!.id;
        const registeredEmail = normalizeGoogleEmail(
          existingByWhatsapp?.googleEmail ||
            existingByWhatsapp?.email ||
            existingByGoogle?.googleEmail ||
            existingByGoogle?.email ||
            email
        );
        const registeredWhatsapp = String(
          existingByGoogle?.whatsappNumber || existingByWhatsapp?.whatsappNumber || ''
        ).trim();

        const hashedRecoveryPin = hashRecoveryPinWithReveal(recoveryPin);
        const rebindNonce = crypto.randomBytes(16).toString('hex');
        const rebindToken = signPayloadToken(
          {
            purpose: 'customer_account_rebind',
            nonce: rebindNonce,
            anchorCustomerId,
            matchedCustomerIds,
            verifiedOwnerAccountIds: matchedCustomerIds,
            ...(verifiedPhoneOwner && existingByWhatsapp
              ? verifiedPhoneOwner.kind === 'google'
                ? {
                    verifiedPhoneOwnerId: existingByWhatsapp.id,
                    verifiedPhoneOwnerMethod: 'google',
                    verifiedPhoneOwnerGoogleSub: verifiedPhoneOwner.sub,
                    verifiedPhoneOwnerGoogleEmail: verifiedPhoneOwner.email,
                    ownershipNonce: verifiedPhoneOwner.nonce,
                  }
                : {
                    verifiedPhoneOwnerId: existingByWhatsapp.id,
                    verifiedPhoneOwnerMethod: verifiedPhoneOwner.verifiedBy,
                    verifiedPhoneOwnerForGoogleSub: verifiedPhoneOwner.forGoogleSub,
                    ownershipNonce: verifiedPhoneOwner.nonce,
                  }
              : {}),
            googleSub: pendingGoogle.sub,
            googleEmail: pendingGoogle.email,
            avatarUrl: pendingGoogle.picture || '',
            fullName,
            whatsappNumber,
            upiNumber,
            useBothForCheckout,
            recoveryPinHash: hashedRecoveryPin.hash,
            recoveryPinSalt: hashedRecoveryPin.salt,
          },
          300
        );

        const primaryConflictMsg =
          existingByGoogle && existingByWhatsapp && existingByGoogle.id !== existingByWhatsapp.id
            ? 'Ownership verified. Your Google account and mobile number belong to two existing accounts and will be merged into your new details.'
            : existingByGoogle && registeredWhatsapp
              ? `Your Google account is already registered with mobile number ${registeredWhatsapp}.`
              : existingByWhatsapp && registeredEmail
                ? `Ownership verified for mobile number ${whatsappNumber}.`
                : 'An existing account matches your verified details.';

        res.status(409).json({
          code: 'ACCOUNT_CONFLICT_REBIND_REQUIRED',
          requiresRebindConfirmation: true,
          rebindToken,
          conflict: {
            matchedByGoogle: Boolean(existingByGoogle),
            matchedByPhone: Boolean(existingByWhatsapp),
            distinctAccountCount: matchedCustomerIds.length,
            ...(registeredEmail ? { existingGoogleEmail: registeredEmail } : {}),
            ...(registeredWhatsapp ? { existingWhatsappNumber: registeredWhatsapp } : {}),
          },
          preview: {
            fullName,
            whatsappNumber,
            upiNumber,
            googleEmail: pendingGoogle.email,
            avatarUrl: pendingGoogle.picture || '',
          },
          error: primaryConflictMsg,
          ...(registeredEmail ? { registeredEmail } : {}),
          ...(registeredWhatsapp ? { registeredWhatsapp } : {}),
        });
        return;
      }

      const now = new Date().toISOString();
      const hashedRecoveryPin = hashRecoveryPinWithReveal(recoveryPin);
      const created: CustomerUserRecord = {
        id: `cus-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
        fullName,
        email,
        whatsappNumber,
        upiNumber,
        useBothForCheckout,
        passwordHash: '',
        salt: '',
        recoveryPinHash: hashedRecoveryPin.hash,
        recoveryPinSalt: hashedRecoveryPin.salt,
        googleSub: pendingGoogle.sub,
        googleEmail: pendingGoogle.email,
        avatarUrl: pendingGoogle.picture || '',
        savedAddresses: [],
        bagItems: [],
        sessionVersion: 1,
        createdAt: now,
        updatedAt: now,
      };

      if (supabaseAdmin && store.source === 'supabase') {
        const insertRow: Record<string, unknown> = {
          id: created.id,
          full_name: created.fullName,
          email: created.email,
          whatsapp_number: created.whatsappNumber,
          upi_number: created.upiNumber,
          use_both_for_checkout: created.useBothForCheckout,
          password_hash: customerRecoveryPinColsSupported
            ? ''
            : `${RECOVERY_PIN_FALLBACK_PREFIX}${created.recoveryPinHash}`,
          salt: customerRecoveryPinColsSupported ? '' : created.recoveryPinSalt,
          ...(customerRecoveryPinColsSupported
            ? {
                recovery_pin_hash: created.recoveryPinHash,
                recovery_pin_salt: created.recoveryPinSalt,
              }
            : {}),
          google_sub: created.googleSub,
          google_email: created.googleEmail,
          avatar_url: created.avatarUrl,
          ...(customerAddressColSupported ? { saved_addresses: [] } : {}),
          ...(customerBagColSupported ? { bag_items: [] } : {}),
          ...(customerSessionVersionColSupported ? { session_version: 1 } : {}),
          created_at: created.createdAt,
          updated_at: created.updatedAt,
        };
        let insRes = await supabaseAdmin.from('customer_users').insert([insertRow]);
        for (let attempt = 0; attempt < 4 && insRes.error; attempt += 1) {
          let retried = false;
          if (
            customerRecoveryPinColsSupported &&
            (isMissingColumnNamedError(insRes.error, 'recovery_pin_hash') ||
              isMissingColumnNamedError(insRes.error, 'recovery_pin_salt'))
          ) {
            customerRecoveryPinColsSupported = false;
            delete insertRow.recovery_pin_hash;
            delete insertRow.recovery_pin_salt;
            insertRow.password_hash = `${RECOVERY_PIN_FALLBACK_PREFIX}${created.recoveryPinHash}`;
            insertRow.salt = created.recoveryPinSalt;
            retried = true;
          }
          if (customerAddressColSupported && isMissingColumnNamedError(insRes.error, 'saved_addresses')) {
            customerAddressColSupported = false;
            delete insertRow.saved_addresses;
            retried = true;
          }
          if (customerBagColSupported && isMissingColumnNamedError(insRes.error, 'bag_items')) {
            customerBagColSupported = false;
            delete insertRow.bag_items;
            retried = true;
          }
          if (
            customerSessionVersionColSupported &&
            isMissingColumnNamedError(insRes.error, 'session_version')
          ) {
            customerSessionVersionColSupported = false;
            delete insertRow.session_version;
            retried = true;
          }
          if (!retried) break;
          insRes = await supabaseAdmin.from('customer_users').insert([insertRow]);
        }
        if (insRes.error) throw insRes.error;
        invalidateCustomerStoreCache();
      } else {
        store.customers.push(created);
        writeLocalCustomerAuthStore(store);
      }

      clearNamedCookie(req, res, CUSTOMER_GOOGLE_PENDING_COOKIE, '/');
      const token = await issueCustomerSession(req, res, created);
      res.status(201).json({ ok: true, customer: sanitizeCustomerForClient(created), token });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Customer registration failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not complete registration. Please try again.' });
    }
  });

  app.post('/api/customer/auth/rebind', async (req, res) => {
    try {
      if (!isSameOriginStateChange(req)) {
        res.status(403).json({ error: 'Cross-origin account rebinding requests are not allowed.' });
        return;
      }

      const clientIp = req.ip || 'unknown';
      if (!checkRateLimit(`cust-rebind:${clientIp}`)) {
        res.status(429).json({ error: 'Too many rebind attempts. Please wait a few minutes and try again.' });
        return;
      }

      const directIdToken =
        typeof req.body?.googleIdToken === 'string'
          ? req.body.googleIdToken.trim()
          : typeof req.body?.credential === 'string'
            ? req.body.credential.trim()
            : '';

      let pendingGoogle = directIdToken ? null : getPendingGoogleCustomerProfile(req);
      if (directIdToken) {
        const verifiedDirect = await verifyGoogleIdToken(directIdToken);
        if (verifiedDirect) {
          pendingGoogle = {
            sub: verifiedDirect.sub,
            email: verifiedDirect.email,
            name: verifiedDirect.name,
            picture: verifiedDirect.picture,
          };
        }
      }

      if (!pendingGoogle) {
        res.status(401).json({
          error: 'Google account ownership verification expired. Please click "Sign up with Google" again.',
        });
        return;
      }

      const rawRebindToken =
        typeof req.body?.rebindToken === 'string' ? req.body.rebindToken.trim() : '';
      const verifiedRebind = verifyPayloadToken<{
        purpose?: string;
        nonce?: string;
        anchorCustomerId?: string;
        matchedCustomerIds?: string[];
        verifiedOwnerAccountIds?: string[];
        verifiedPhoneOwnerId?: string;
        verifiedPhoneOwnerMethod?: string;
        verifiedPhoneOwnerGoogleSub?: string;
        verifiedPhoneOwnerGoogleEmail?: string;
        verifiedPhoneOwnerForGoogleSub?: string;
        ownershipNonce?: string;
        googleSub?: string;
        googleEmail?: string;
        avatarUrl?: string;
        fullName?: string;
        whatsappNumber?: string;
        upiNumber?: string;
        useBothForCheckout?: boolean;
        recoveryPinHash?: string;
        recoveryPinSalt?: string;
        exp?: number;
      }>(rawRebindToken);

      if (
        !verifiedRebind ||
        verifiedRebind.purpose !== 'customer_account_rebind' ||
        !verifiedRebind.nonce ||
        !verifiedRebind.googleSub ||
        !verifiedRebind.googleEmail
      ) {
        res.status(400).json({
          error: 'Account rebind confirmation expired or is invalid. Please submit your registration again.',
        });
        return;
      }

      if (
        verifiedRebind.googleSub !== pendingGoogle.sub ||
        normalizeGoogleEmail(verifiedRebind.googleEmail) !== pendingGoogle.email
      ) {
        res.status(403).json({
          error: 'Verified Google account does not match this rebind confirmation.',
        });
        return;
      }

      if (!markRebindNonceConsumed(verifiedRebind.nonce, verifiedRebind.exp)) {
        res.status(409).json({
          error: 'This account rebind confirmation has already been used. Please submit again if needed.',
        });
        return;
      }

      if (verifiedRebind.ownershipNonce && !markRebindNonceConsumed(verifiedRebind.ownershipNonce, verifiedRebind.exp)) {
        res.status(409).json({
          error: 'Ownership verification has already been used. Please verify again.',
        });
        return;
      }

      const fullName = String(verifiedRebind.fullName || '').trim().slice(0, 100);
      const whatsappNumber = normalizePhoneDigits(verifiedRebind.whatsappNumber);
      const upiNumber = String(verifiedRebind.upiNumber || '').trim().slice(0, 100);
      const useBothForCheckout = verifiedRebind.useBothForCheckout !== false;
      const recoveryPinHash = String(verifiedRebind.recoveryPinHash || '').trim();
      const recoveryPinSalt = String(verifiedRebind.recoveryPinSalt || '').trim();
      const googleSub = pendingGoogle.sub;
      const googleEmail = pendingGoogle.email;
      const avatarUrl = String(verifiedRebind.avatarUrl || pendingGoogle.picture || '').trim();
      const preferredAnchorId = String(verifiedRebind.anchorCustomerId || '').trim();

      if (fullName.length < 2 || whatsappNumber.length < 10 || whatsappNumber.length > 15 || upiNumber.length < 5) {
        res.status(400).json({ error: 'Invalid registration details in rebind request.' });
        return;
      }

      const store = await readCustomerAuthStore({ forceRefresh: true });
      const matchingCustomers = store.customers.filter(
        (c) =>
          (c.googleSub && c.googleSub === googleSub) ||
          c.whatsappNumber === whatsappNumber ||
          (!c.googleSub &&
            googleEmail &&
            ((c.googleEmail && normalizeGoogleEmail(c.googleEmail) === googleEmail) ||
              (c.email && normalizeGoogleEmail(c.email) === googleEmail)))
      );

      if (matchingCustomers.length === 0) {
        res.status(404).json({
          error: 'No existing account matched anymore. Please click "Sign up with Google" to register cleanly.',
        });
        return;
      }

      // Defense-in-depth ownership enforcement on rebind:
      // Every matched account must either be owned by pendingGoogle (google_sub / unlinked email)
      // or explicitly authorized by verifiedPhoneOwnerId via original Google sign-in, Recovery PIN, or Past Order details.
      const authorizedIdSet = new Set(
        Array.isArray(verifiedRebind.verifiedOwnerAccountIds) ? verifiedRebind.verifiedOwnerAccountIds : []
      );
      for (const matched of matchingCustomers) {
        if (!authorizedIdSet.has(matched.id)) {
          res.status(409).json({
            error: 'Account state changed during confirmation. Please re-submit your registration to re-verify.',
          });
          return;
        }
        const ownedByPrimaryGoogle = doesGoogleIdentityOwnCustomer(matched, googleSub, googleEmail);
        const ownerMethod = verifiedRebind.verifiedPhoneOwnerMethod || (verifiedRebind.verifiedPhoneOwnerGoogleSub ? 'google' : '');
        const ownedByVerifiedGoogleOwner = Boolean(
          ownerMethod === 'google' &&
            verifiedRebind.verifiedPhoneOwnerId &&
            verifiedRebind.verifiedPhoneOwnerGoogleSub &&
            matched.id === verifiedRebind.verifiedPhoneOwnerId &&
            doesGoogleIdentityOwnCustomer(
              matched,
              verifiedRebind.verifiedPhoneOwnerGoogleSub,
              verifiedRebind.verifiedPhoneOwnerGoogleEmail || ''
            )
        );
        const ownedByVerifiedRecoveryOwner = Boolean(
          (ownerMethod === 'recovery_pin' || ownerMethod === 'order_details') &&
            verifiedRebind.verifiedPhoneOwnerId &&
            matched.id === verifiedRebind.verifiedPhoneOwnerId &&
            matched.whatsappNumber === whatsappNumber &&
            verifiedRebind.verifiedPhoneOwnerForGoogleSub === googleSub
        );
        if (!ownedByPrimaryGoogle && !ownedByVerifiedGoogleOwner && !ownedByVerifiedRecoveryOwner) {
          res.status(403).json({
            error:
              'Cannot overwrite an account matched only by mobile number without completing ownership verification first.',
          });
          return;
        }
      }

      const matchedIds = matchingCustomers.map((c) => c.id);
      const anchorRecord =
        (preferredAnchorId ? matchingCustomers.find((c) => c.id === preferredAnchorId) : undefined) ||
        matchingCustomers.find((c) => c.whatsappNumber === whatsappNumber) ||
        matchingCustomers[0];
      const secondaryIds = matchedIds.filter((id) => id !== anchorRecord.id);
      const nextSessionVersion = (anchorRecord.sessionVersion || 1) + 1;
      const now = new Date().toISOString();
      const formattedPhoneWa = whatsappNumber.length === 10 ? `91${whatsappNumber}` : whatsappNumber;

      let reboundCustomer: CustomerUserRecord = {
        id: anchorRecord.id,
        fullName,
        email: googleEmail,
        whatsappNumber,
        upiNumber,
        useBothForCheckout,
        passwordHash: '',
        salt: '',
        recoveryPinHash,
        recoveryPinSalt,
        googleSub,
        googleEmail,
        avatarUrl,
        savedAddresses: [],
        bagItems: sanitizeCustomerBagItems(anchorRecord.bagItems),
        sessionVersion: nextSessionVersion,
        createdAt: anchorRecord.createdAt,
        updatedAt: now,
      };

      if (supabaseAdmin && store.source === 'supabase') {
        let handledByRpc = false;
        if (customerRebindRpcSupported) {
          let rpcRes = customerRebind10ParamRpcSupported
            ? await supabaseAdmin.rpc('rebind_customer_account', {
                p_google_sub: googleSub,
                p_google_email: googleEmail,
                p_avatar_url: avatarUrl,
                p_whatsapp_number: whatsappNumber,
                p_full_name: fullName,
                p_upi_number: upiNumber,
                p_use_both_for_checkout: useBothForCheckout,
                p_preferred_anchor_id: anchorRecord.id,
                p_recovery_pin_hash: customerRecoveryPinColsSupported ? recoveryPinHash : '',
                p_recovery_pin_salt: customerRecoveryPinColsSupported ? recoveryPinSalt : '',
              })
            : await supabaseAdmin.rpc('rebind_customer_account', {
                p_google_sub: googleSub,
                p_google_email: googleEmail,
                p_avatar_url: avatarUrl,
                p_whatsapp_number: whatsappNumber,
                p_full_name: fullName,
                p_upi_number: upiNumber,
                p_use_both_for_checkout: useBothForCheckout,
                p_preferred_anchor_id: anchorRecord.id,
              });

          if (
            rpcRes.error &&
            customerRebind10ParamRpcSupported &&
            isMissingFunctionNamedError(rpcRes.error, 'rebind_customer_account')
          ) {
            customerRebind10ParamRpcSupported = false;
            rpcRes = await supabaseAdmin.rpc('rebind_customer_account', {
              p_google_sub: googleSub,
              p_google_email: googleEmail,
              p_avatar_url: avatarUrl,
              p_whatsapp_number: whatsappNumber,
              p_full_name: fullName,
              p_upi_number: upiNumber,
              p_use_both_for_checkout: useBothForCheckout,
              p_preferred_anchor_id: anchorRecord.id,
            });
          }

          if (rpcRes.error) {
            if (isMissingFunctionNamedError(rpcRes.error, 'rebind_customer_account')) {
              customerRebindRpcSupported = false;
            } else {
              throw rpcRes.error;
            }
          } else if (Array.isArray(rpcRes.data) && rpcRes.data.length > 0) {
            if (
              recoveryPinHash &&
              recoveryPinSalt &&
              (!customerRebind10ParamRpcSupported || !customerRecoveryPinColsSupported)
            ) {
              await persistCustomerRecoveryPinToSupabase(
                anchorRecord.id,
                recoveryPinHash,
                recoveryPinSalt,
                now
              );
            }
            reboundCustomer = mapSupabaseCustomerRowToRecord(
              rpcRes.data[0] as Record<string, unknown>
            );
            reboundCustomer.recoveryPinHash = recoveryPinHash;
            reboundCustomer.recoveryPinSalt = recoveryPinSalt;
            handledByRpc = true;
          }
        }

        if (!handledByRpc) {
          // Ordered fallback when rebind_customer_account RPC is not yet applied in Supabase SQL Editor:
          // 1. Delete all sessions for matched accounts
          await revokeCustomerSessionsForIds(matchedIds);

          // 2. Re-point orders & product_reviews from secondary accounts onto surviving anchor & map contact data
          if (secondaryIds.length > 0 && ordersCustomerColumnsSupported) {
            await supabaseAdmin
              .from('orders')
              .update({
                customer_id: anchorRecord.id,
                customer_email: googleEmail,
                customer_phone: whatsappNumber,
                customer_phone_wa: formattedPhoneWa,
              })
              .in('customer_id', secondaryIds);
          }
          if (secondaryIds.length > 0 && productReviewsTableSupported) {
            await supabaseAdmin
              .from('product_reviews')
              .update({ customer_id: anchorRecord.id })
              .in('customer_id', secondaryIds);
          }
          if (ordersCustomerColumnsSupported) {
            await supabaseAdmin
              .from('orders')
              .update({
                customer_email: googleEmail,
                customer_phone: whatsappNumber,
                customer_phone_wa: formattedPhoneWa,
              })
              .eq('customer_id', anchorRecord.id);
          }

          // 3. Delete secondary conflicting accounts BEFORE updating anchor to prevent UNIQUE constraint collisions
          if (secondaryIds.length > 0) {
            const delRes = await supabaseAdmin
              .from('customer_users')
              .delete()
              .in('id', secondaryIds);
            if (delRes.error) throw delRes.error;
          }

          // 4. Update anchor user_id row & wipe old credentials and saved profile addresses
          const updateRow: Record<string, unknown> = {
            full_name: fullName,
            email: googleEmail,
            whatsapp_number: whatsappNumber,
            upi_number: upiNumber,
            use_both_for_checkout: useBothForCheckout,
            password_hash:
              !customerRecoveryPinColsSupported && recoveryPinHash
                ? `${RECOVERY_PIN_FALLBACK_PREFIX}${recoveryPinHash}`
                : '',
            salt: !customerRecoveryPinColsSupported && recoveryPinHash ? recoveryPinSalt : '',
            ...(customerRecoveryPinColsSupported
              ? {
                  recovery_pin_hash: recoveryPinHash,
                  recovery_pin_salt: recoveryPinSalt,
                }
              : {}),
            google_sub: googleSub,
            google_email: googleEmail,
            avatar_url: avatarUrl,
            ...(customerAddressColSupported ? { saved_addresses: [] } : {}),
            ...(customerSessionVersionColSupported ? { session_version: nextSessionVersion } : {}),
            updated_at: now,
          };
          let updRes = await supabaseAdmin
            .from('customer_users')
            .update(updateRow)
            .eq('id', anchorRecord.id);
          for (let attempt = 0; attempt < 3 && updRes.error; attempt += 1) {
            let retried = false;
            if (
              customerRecoveryPinColsSupported &&
              (isMissingColumnNamedError(updRes.error, 'recovery_pin_hash') ||
                isMissingColumnNamedError(updRes.error, 'recovery_pin_salt'))
            ) {
              customerRecoveryPinColsSupported = false;
              delete updateRow.recovery_pin_hash;
              delete updateRow.recovery_pin_salt;
              if (recoveryPinHash) {
                updateRow.password_hash = `${RECOVERY_PIN_FALLBACK_PREFIX}${recoveryPinHash}`;
                updateRow.salt = recoveryPinSalt;
              }
              retried = true;
            }
            if (
              customerAddressColSupported &&
              isMissingColumnNamedError(updRes.error, 'saved_addresses')
            ) {
              customerAddressColSupported = false;
              delete updateRow.saved_addresses;
              retried = true;
            }
            if (
              customerSessionVersionColSupported &&
              isMissingColumnNamedError(updRes.error, 'session_version')
            ) {
              customerSessionVersionColSupported = false;
              delete updateRow.session_version;
              retried = true;
            }
            if (!retried) break;
            updRes = await supabaseAdmin
              .from('customer_users')
              .update(updateRow)
              .eq('id', anchorRecord.id);
          }
          if (updRes.error) throw updRes.error;
        }

        // Also purge any local session entries & local fallback store copies for merged/old accounts
        const existingLocal = readLocalCustomerSessions();
        if (existingLocal.length > 0) {
          const matchedSet = new Set(matchedIds);
          writeLocalCustomerSessions(existingLocal.filter((s) => !matchedSet.has(s.customerId)));
        }
        invalidateCustomerStoreCache();
      } else {
        const localSessions = readLocalCustomerSessions();
        if (localSessions.length > 0) {
          const matchedSet = new Set(matchedIds);
          writeLocalCustomerSessions(localSessions.filter((s) => !matchedSet.has(s.customerId)));
        }
        const secondarySet = new Set(secondaryIds);
        store.customers = store.customers
          .filter((c) => !secondarySet.has(c.id))
          .map((c) => (c.id === anchorRecord.id ? reboundCustomer : c));
        writeLocalCustomerAuthStore(store);
      }

      adminVersion += 1;
      adminBootstrapCache = null;
      adminFpNeedsReseed = true;

      clearNamedCookie(req, res, CUSTOMER_GOOGLE_PENDING_COOKIE, '/');
      const token = await issueCustomerSession(req, res, reboundCustomer);
      res.json({
        ok: true,
        rebound: true,
        anchorCustomerId: reboundCustomer.id,
        mergedCount: secondaryIds.length,
        customer: sanitizeCustomerForClient(reboundCustomer),
        token,
      });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Customer account rebind failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not complete account rebinding. Please try again.' });
    }
  });

  app.post('/api/customer/auth/logout', async (req, res) => {
    await revokeSingleCustomerSession(req).catch(() => {});
    clearNamedCookie(req, res, CUSTOMER_SESSION_COOKIE_NAME, '/');
    clearNamedCookie(req, res, CUSTOMER_GOOGLE_PENDING_COOKIE, '/');
    res.json({ ok: true });
  });

  app.delete('/api/customer/auth/google-pending', (req, res) => {
    clearNamedCookie(req, res, CUSTOMER_GOOGLE_PENDING_COOKIE, '/');
    res.json({ ok: true });
  });

  async function requireCustomer(
    req: express.Request,
    res: express.Response,
    next: express.NextFunction
  ): Promise<void> {
    try {
      const customer = await getAuthenticatedCustomer(req);
      if (!customer) {
        res.status(401).json({ error: 'Customer sign-in required.' });
        return;
      }
      (req as express.Request & { customerUser?: CustomerUserRecord }).customerUser = customer;
      next();
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Customer auth middleware error: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Authentication verification failed.' });
    }
  }

  app.get('/api/customer/orders', requireCustomer, async (req, res) => {
    const customer = (req as express.Request & { customerUser?: CustomerUserRecord }).customerUser!;
    if (!supabaseAdmin) {
      res.set('Cache-Control', 'no-store');
      res.json({
        ok: true,
        customer: sanitizeCustomerForClient(customer),
        orders: [],
      });
      return;
    }

    try {
      const wa10 = normalizePhoneDigits(customer.whatsappNumber);
      const waVariants = Array.from(
        new Set(
          [
            customer.whatsappNumber,
            wa10,
            wa10.length === 10 ? `91${wa10}` : '',
            wa10.length === 10 ? `+91${wa10}` : '',
          ].filter(Boolean)
        )
      );
      const emailVariants = Array.from(
        new Set(
          [normalizeGoogleEmail(customer.email), normalizeGoogleEmail(customer.googleEmail)].filter(Boolean)
        )
      );

      const runOrderQueries = async (): Promise<Array<Record<string, unknown>>> => {
        const queries: Array<PromiseLike<{ data: unknown[] | null; error: unknown }>> = [];
        const cols = getOrderAdminColumns() as '*';

        if (ordersCustomerColumnsSupported && customer.id) {
          queries.push(
            supabaseAdmin!
              .from('orders')
              .select(cols)
              .eq('customer_id', customer.id)
              .order('created_at', { ascending: false })
              .limit(100)
          );
        }
        if (ordersCustomerColumnsSupported) {
          for (const email of emailVariants) {
            queries.push(
              supabaseAdmin!
                .from('orders')
                .select(cols)
                .ilike('customer_email', email)
                .order('created_at', { ascending: false })
                .limit(100)
            );
          }
        }
        if (waVariants.length > 0) {
          queries.push(
            supabaseAdmin!
              .from('orders')
              .select(cols)
              .in('customer_phone_wa', waVariants)
              .order('created_at', { ascending: false })
              .limit(100)
          );
          queries.push(
            supabaseAdmin!
              .from('orders')
              .select(cols)
              .in('customer_phone', waVariants)
              .order('created_at', { ascending: false })
              .limit(100)
          );
        }

        const results = await Promise.all(queries);
        for (const r of results) {
          if (r.error && detectAndDisableUnsupportedOrderColumn(r.error)) {
            return runOrderQueries();
          }
          if (r.error) throw r.error;
        }

        const byId = new Map<string, Record<string, unknown>>();
        for (const r of results) {
          (r.data || []).forEach((row) => {
            const rec = row as Record<string, unknown>;
            const id = String(rec.id || '');
            if (id && !byId.has(id)) {
              byId.set(id, rec);
            }
          });
        }
        return Array.from(byId.values());
      };

      const rawRows = await runOrderQueries();
      const mappedOrders = rawRows
        .map(mapOrderRowToClient)
        .sort((a, b) => Date.parse(b.createdAt || '') - Date.parse(a.createdAt || ''))
        .map((found) => ({
          id: found.id,
          orderNumber: found.orderNumber,
          invoiceNumber: found.invoiceNumber,
          invoiceToken: found.invoiceToken,
          createdAt: found.createdAt,
          customerId: found.customerId,
          customerName: found.customerName,
          customerEmail: found.customerEmail,
          customerPhone: found.customerPhone,
          customerPhoneWa: found.customerPhoneWa,
          customerGstin: found.customerGstin,
          customerBusinessName: found.customerBusinessName,
          customerBillingAddress: found.customerBillingAddress,
          supplyClass: found.supplyClass,
          sellerState: found.sellerState,
          doorNumber: found.doorNumber,
          streetName: found.streetName,
          townVillage: found.townVillage,
          cityName: found.cityName,
          deliveryState: found.deliveryState,
          pincode: found.pincode,
          deliveryNotes: found.deliveryNotes,
          deliveryAddress: found.deliveryAddress,
          items: found.items,
          totalUnits: found.totalUnits,
          itemsSubtotal: found.itemsSubtotal,
          deliveryCharge: found.deliveryCharge,
          subtotal: found.subtotal,
          totalSavings: found.totalSavings,
          taxableSubtotal: found.taxableSubtotal,
          cgstTotal: found.cgstTotal,
          sgstTotal: found.sgstTotal,
          igstTotal: found.igstTotal,
          totalGst: found.totalGst,
          gstBreakdown: found.gstBreakdown,
          creditNote: found.creditNote,
          orderStatus: found.orderStatus,
          paymentStatus: found.paymentStatus,
          refundStatus: found.refundStatus,
          paymentMode: found.paymentMode,
          paymentUtr: found.paymentUtr,
          razorpayOrderId: found.razorpayOrderId,
          razorpayPaymentId: found.razorpayPaymentId,
          paidAt: found.paidAt,
          dispatchDetails: found.dispatchDetails,
          dispatchedAt: found.dispatchedAt,
          cancellationReason: found.cancellationReason,
          cancelledAt: found.cancelledAt,
          refundDetails: found.refundDetails,
          refundedAt: found.refundedAt,
        }));

      const enrichedCustomerOrders = await enrichOrdersWithProductImages(mappedOrders);
      res.set('Cache-Control', 'no-store');
      res.json({
        ok: true,
        customer: sanitizeCustomerForClient(customer),
        orders: enrichedCustomerOrders,
      });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Customer orders fetch failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not load your orders right now.' });
    }
  });

  app.patch('/api/customer/profile', requireCustomer, async (req, res) => {
    try {
      const current = (req as express.Request & { customerUser?: CustomerUserRecord }).customerUser!;
      const store = await readCustomerAuthStore({ forceRefresh: true });
      const idx = store.customers.findIndex((c) => c.id === current.id);
      if (idx === -1) {
        res.status(404).json({ error: 'Customer account not found.' });
        return;
      }

      const fullName =
        typeof req.body?.fullName === 'string' ? req.body.fullName.trim().slice(0, 100) : current.fullName;
      const whatsappNumber =
        req.body?.whatsappNumber !== undefined
          ? normalizePhoneDigits(req.body.whatsappNumber)
          : current.whatsappNumber;
      const upiNumber =
        typeof req.body?.upiNumber === 'string' ? req.body.upiNumber.trim().slice(0, 100) : current.upiNumber;
      const useBothForCheckout =
        typeof req.body?.useBothForCheckout === 'boolean'
          ? req.body.useBothForCheckout
          : current.useBothForCheckout;
      const email =
        typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : current.email;

      if (fullName.length < 2) {
        res.status(400).json({ error: 'Please enter your full name.' });
        return;
      }
      if (whatsappNumber.length < 10 || whatsappNumber.length > 15) {
        res.status(400).json({ error: 'Please enter a valid 10-digit WhatsApp number.' });
        return;
      }
      if (!upiNumber || upiNumber.length < 5) {
        res.status(400).json({ error: 'Please enter a valid UPI number or UPI ID.' });
        return;
      }
      if (email && !isValidEmailAddress(email)) {
        res.status(400).json({ error: 'Please enter a valid email address.' });
        return;
      }

      if (store.customers.some((c) => c.id !== current.id && c.whatsappNumber === whatsappNumber)) {
        res.status(409).json({ error: 'That WhatsApp number is already used by another account.' });
        return;
      }
      if (
        email &&
        store.customers.some(
          (c) =>
            c.id !== current.id &&
            ((c.email && c.email.toLowerCase() === email) ||
              (c.googleEmail && c.googleEmail.toLowerCase() === email))
        )
      ) {
        res.status(409).json({ error: 'That email address is already used by another account.' });
        return;
      }

      const now = new Date().toISOString();
      const prevWhatsapp = normalizePhoneDigits(current.whatsappNumber);
      const prevFormattedPhoneWa = prevWhatsapp.length === 10 ? `91${prevWhatsapp}` : prevWhatsapp;
      const formattedPhoneWa = whatsappNumber.length === 10 ? `91${whatsappNumber}` : whatsappNumber;
      const updated: CustomerUserRecord = {
        ...store.customers[idx],
        fullName,
        email,
        whatsappNumber,
        upiNumber,
        useBothForCheckout,
        updatedAt: now,
      };

      if (supabaseAdmin && store.source === 'supabase') {
        const { error } = await supabaseAdmin
          .from('customer_users')
          .update({
            full_name: updated.fullName,
            email: updated.email,
            whatsapp_number: updated.whatsappNumber,
            upi_number: updated.upiNumber,
            use_both_for_checkout: updated.useBothForCheckout,
            updated_at: now,
          })
          .eq('id', current.id);
        if (error) throw error;
        invalidateCustomerStoreCache();

        const orderContactPatch: Record<string, unknown> = {
          customer_phone: whatsappNumber,
          customer_phone_wa: formattedPhoneWa,
          ...(email ? { customer_email: email } : {}),
          updated_at: now,
        };
        if (ordersCustomerColumnsSupported) {
          const ordUpd = await supabaseAdmin
            .from('orders')
            .update(orderContactPatch)
            .eq('customer_id', current.id);
          if (ordUpd.error && detectAndDisableUnsupportedOrderColumn(ordUpd.error)) {
            delete orderContactPatch.customer_email;
          }
        }
        if (!ordersCustomerColumnsSupported && prevWhatsapp) {
          const waVariants = Array.from(new Set([prevWhatsapp, prevFormattedPhoneWa].filter(Boolean)));
          delete orderContactPatch.customer_email;
          await supabaseAdmin
            .from('orders')
            .update(orderContactPatch)
            .in('customer_phone_wa', waVariants);
        }
      } else {
        store.customers[idx] = updated;
        writeLocalCustomerAuthStore(store);
      }

      adminVersion += 1;
      adminFpNeedsReseed = true;
      if (adminBootstrapCache) {
        const nextOrders = adminBootstrapCache.data.orders.map((o) =>
          o.customerId === current.id
            ? {
                ...o,
                customerPhone: whatsappNumber,
                customerPhoneWa: formattedPhoneWa,
                ...(email ? { customerEmail: email } : {}),
              }
            : o
        );
        rebuildAdminCacheFromData({ ...adminBootstrapCache.data, orders: nextOrders });
      }

      res.json({ ok: true, customer: sanitizeCustomerForClient(updated) });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Update customer profile failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not update profile.' });
    }
  });

  app.get('/api/customer/recovery-pin', requireCustomer, async (req, res) => {
    try {
      const current = (req as express.Request & { customerUser?: CustomerUserRecord }).customerUser!;
      const store = await readCustomerAuthStore({ forceRefresh: false });
      const latest = store.customers.find((c) => c.id === current.id) || current;
      const hasRecoveryPin = customerHasRecoveryPin(latest);
      const decryptedPin = hasRecoveryPin ? decryptRecoveryPinFromSalt(latest.recoveryPinSalt) : null;
      const canReveal = Boolean(
        decryptedPin && verifySecret(decryptedPin, latest.recoveryPinHash, latest.recoveryPinSalt)
      );

      res.setHeader('Cache-Control', 'no-store');
      res.json({
        ok: true,
        hasRecoveryPin,
        canReveal,
        recoveryPin: canReveal ? decryptedPin! : '',
      });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Fetch customer recovery PIN failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not load Account Recovery PIN.' });
    }
  });

  app.post('/api/customer/recovery-pin', requireCustomer, async (req, res) => {
    try {
      if (!isSameOriginStateChange(req)) {
        res.status(403).json({ error: 'Cross-origin PIN updates are not allowed.' });
        return;
      }

      const current = (req as express.Request & { customerUser?: CustomerUserRecord }).customerUser!;
      const recoveryPin = typeof req.body?.recoveryPin === 'string' ? req.body.recoveryPin.trim() : '';
      if (!isValidRecoveryPin(recoveryPin)) {
        res.status(400).json({ error: 'Please enter a valid 6-digit Recovery PIN (numbers only).' });
        return;
      }

      const store = await readCustomerAuthStore({ forceRefresh: true });
      const idx = store.customers.findIndex((c) => c.id === current.id);
      if (idx === -1) {
        res.status(404).json({ error: 'Customer account not found.' });
        return;
      }

      const hashed = hashRecoveryPinWithReveal(recoveryPin);
      const now = new Date().toISOString();
      const updated: CustomerUserRecord = {
        ...store.customers[idx],
        recoveryPinHash: hashed.hash,
        recoveryPinSalt: hashed.salt,
        updatedAt: now,
      };

      if (supabaseAdmin && store.source === 'supabase') {
        await persistCustomerRecoveryPinToSupabase(current.id, hashed.hash, hashed.salt, now);
        invalidateCustomerStoreCache();
      } else {
        store.customers[idx] = updated;
        writeLocalCustomerAuthStore(store);
      }

      res.setHeader('Cache-Control', 'no-store');
      res.json({ ok: true, canReveal: true, customer: sanitizeCustomerForClient(updated) });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Update customer recovery PIN failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not save Account Recovery PIN. Please try again.' });
    }
  });

  async function persistCustomerAddresses(
    customerId: string,
    nextAddresses: CustomerSavedAddress[]
  ): Promise<CustomerUserRecord> {
    const store = await readCustomerAuthStore({ forceRefresh: true });
    const idx = store.customers.findIndex((c) => c.id === customerId);
    if (idx === -1) {
      throw new Error('Customer account not found.');
    }
    const sanitized = sanitizeCustomerSavedAddresses(nextAddresses);
    const now = new Date().toISOString();
    const updated: CustomerUserRecord = {
      ...store.customers[idx],
      savedAddresses: sanitized,
      updatedAt: now,
    };

    if (supabaseAdmin && store.source === 'supabase') {
      if (customerAddressColSupported) {
        const updRes = await supabaseAdmin
          .from('customer_users')
          .update({ saved_addresses: sanitized, updated_at: now })
          .eq('id', customerId);
        if (updRes.error && isMissingColumnNamedError(updRes.error, 'saved_addresses')) {
          customerAddressColSupported = false;
        } else if (updRes.error) {
          throw updRes.error;
        }
      }
      if (!customerAddressColSupported) {
        const localMirror = readLocalCustomerAuthStore();
        const localIdx = localMirror.customers.findIndex((c) => c.id === customerId);
        if (localIdx >= 0) {
          localMirror.customers[localIdx] = {
            ...localMirror.customers[localIdx],
            savedAddresses: sanitized,
            updatedAt: now,
          };
        } else {
          localMirror.customers.push(updated);
        }
        writeLocalCustomerAuthStore(localMirror);
      }
      invalidateCustomerStoreCache();
    } else {
      store.customers[idx] = updated;
      writeLocalCustomerAuthStore(store);
    }

    return updated;
  }

  function validateCustomerAddressBody(body: Record<string, unknown> | undefined) {
    const label = typeof body?.label === 'string' ? body.label.trim().slice(0, 40) : '';
    const recipientName =
      typeof body?.recipientName === 'string' ? body.recipientName.trim().slice(0, 100) : '';
    const phone = body?.phone !== undefined ? normalizePhoneDigits(body.phone).slice(0, 15) : '';
    const doorNumber =
      typeof body?.doorNumber === 'string' ? body.doorNumber.trim().slice(0, 120) : '';
    const streetName =
      typeof body?.streetName === 'string' ? body.streetName.trim().slice(0, 160) : '';
    const townVillage =
      typeof body?.townVillage === 'string' ? body.townVillage.trim().slice(0, 120) : '';
    const cityName = typeof body?.cityName === 'string' ? body.cityName.trim().slice(0, 120) : '';
    const deliveryState =
      typeof body?.deliveryState === 'string' ? body.deliveryState.trim().slice(0, 80) : '';
    const pincode =
      typeof body?.pincode === 'string'
        ? body.pincode.replace(/\D+/g, '').slice(0, 6)
        : String(body?.pincode || '')
            .replace(/\D+/g, '')
            .slice(0, 6);
    const isDefault = Boolean(body?.isDefault);

    if (!doorNumber) return { error: 'Please enter door / flat / house number.' };
    if (!streetName) return { error: 'Please enter street / colony name.' };
    if (!townVillage) return { error: 'Please enter town / village name.' };
    if (!cityName) return { error: 'Please enter city name.' };
    if (!deliveryState) return { error: 'Please select a delivery state / union territory.' };
    if (pincode.length !== 6) return { error: 'Please enter a valid 6-digit pincode.' };
    if (phone && phone.length < 10) return { error: 'Please enter a valid 10-digit mobile number.' };

    return {
      address: {
        label,
        recipientName,
        phone,
        doorNumber,
        streetName,
        townVillage,
        cityName,
        deliveryState,
        pincode,
        isDefault,
      },
    };
  }

  app.post('/api/customer/addresses', requireCustomer, async (req, res) => {
    try {
      const current = (req as express.Request & { customerUser?: CustomerUserRecord }).customerUser!;
      const store = await readCustomerAuthStore({ forceRefresh: true });
      const liveCustomer = store.customers.find((c) => c.id === current.id);
      if (!liveCustomer) {
        res.status(404).json({ error: 'Customer account not found.' });
        return;
      }

      const existing = sanitizeCustomerSavedAddresses(liveCustomer.savedAddresses);
      if (existing.length >= 5) {
        res.status(400).json({ error: 'You can save up to 5 delivery addresses. Edit or remove an existing one.' });
        return;
      }

      const parsed = validateCustomerAddressBody(req.body);
      if ('error' in parsed) {
        res.status(400).json({ error: parsed.error });
        return;
      }

      const makeDefault = parsed.address.isDefault || existing.length === 0;
      const now = new Date().toISOString();
      const createdAddr: CustomerSavedAddress = {
        id: `addr-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
        ...parsed.address,
        isDefault: makeDefault,
        updatedAt: now,
      };
      const nextList = makeDefault
        ? existing.map((a) => ({ ...a, isDefault: false })).concat(createdAddr)
        : existing.concat(createdAddr);

      const updated = await persistCustomerAddresses(current.id, nextList);
      res.status(201).json({ ok: true, customer: sanitizeCustomerForClient(updated) });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Add customer address failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not save address.' });
    }
  });

  app.patch('/api/customer/addresses/:id', requireCustomer, async (req, res) => {
    try {
      const current = (req as express.Request & { customerUser?: CustomerUserRecord }).customerUser!;
      const addrId = String(req.params.id || '').trim();
      const store = await readCustomerAuthStore({ forceRefresh: true });
      const liveCustomer = store.customers.find((c) => c.id === current.id);
      if (!liveCustomer) {
        res.status(404).json({ error: 'Customer account not found.' });
        return;
      }

      const existing = sanitizeCustomerSavedAddresses(liveCustomer.savedAddresses);
      const targetIdx = existing.findIndex((a) => a.id === addrId);
      if (targetIdx === -1) {
        res.status(404).json({ error: 'Saved address not found.' });
        return;
      }

      const isOnlyDefaultToggle =
        req.body?.isDefault === true &&
        req.body?.doorNumber === undefined &&
        req.body?.streetName === undefined;

      const now = new Date().toISOString();
      let nextList: CustomerSavedAddress[];
      if (isOnlyDefaultToggle) {
        nextList = existing.map((a) => ({
          ...a,
          isDefault: a.id === addrId,
          updatedAt: a.id === addrId ? now : a.updatedAt,
        }));
      } else {
        const parsed = validateCustomerAddressBody(req.body);
        if ('error' in parsed) {
          res.status(400).json({ error: parsed.error });
          return;
        }
        const makeDefault = parsed.address.isDefault || existing[targetIdx].isDefault;
        nextList = existing.map((a) => {
          if (a.id !== addrId) {
            return makeDefault ? { ...a, isDefault: false } : a;
          }
          return {
            ...a,
            ...parsed.address,
            isDefault: makeDefault,
            updatedAt: now,
          };
        });
      }

      const updated = await persistCustomerAddresses(current.id, nextList);
      res.json({ ok: true, customer: sanitizeCustomerForClient(updated) });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Update customer address failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not update saved address.' });
    }
  });

  app.delete('/api/customer/addresses/:id', requireCustomer, async (req, res) => {
    try {
      const current = (req as express.Request & { customerUser?: CustomerUserRecord }).customerUser!;
      const addrId = String(req.params.id || '').trim();
      const store = await readCustomerAuthStore({ forceRefresh: true });
      const liveCustomer = store.customers.find((c) => c.id === current.id);
      if (!liveCustomer) {
        res.status(404).json({ error: 'Customer account not found.' });
        return;
      }

      const existing = sanitizeCustomerSavedAddresses(liveCustomer.savedAddresses);
      const nextList = existing.filter((a) => a.id !== addrId);
      if (nextList.length === existing.length) {
        res.status(404).json({ error: 'Saved address not found.' });
        return;
      }

      const updated = await persistCustomerAddresses(current.id, nextList);
      res.json({ ok: true, customer: sanitizeCustomerForClient(updated) });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Delete customer address failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not remove saved address.' });
    }
  });

  async function persistCustomerBagItems(
    customerId: string,
    nextBagItems: CustomerBagItem[]
  ): Promise<CustomerUserRecord> {
    const store = await readCustomerAuthStore({ forceRefresh: true });
    const idx = store.customers.findIndex((c) => c.id === customerId);
    if (idx === -1) {
      throw new Error('Customer account not found.');
    }
    const sanitized = sanitizeCustomerBagItems(nextBagItems);
    const now = new Date().toISOString();
    const updated: CustomerUserRecord = {
      ...store.customers[idx],
      bagItems: sanitized,
      updatedAt: now,
    };

    if (supabaseAdmin && store.source === 'supabase') {
      if (customerBagColSupported) {
        const updRes = await supabaseAdmin
          .from('customer_users')
          .update({ bag_items: sanitized, updated_at: now })
          .eq('id', customerId);
        if (updRes.error && isMissingColumnNamedError(updRes.error, 'bag_items')) {
          customerBagColSupported = false;
        } else if (updRes.error) {
          throw updRes.error;
        }
      }
      if (!customerBagColSupported) {
        const localMirror = readLocalCustomerAuthStore();
        const localIdx = localMirror.customers.findIndex((c) => c.id === customerId);
        if (localIdx >= 0) {
          localMirror.customers[localIdx] = {
            ...localMirror.customers[localIdx],
            bagItems: sanitized,
            updatedAt: now,
          };
        } else {
          localMirror.customers.push(updated);
        }
        writeLocalCustomerAuthStore(localMirror);
      }
      invalidateCustomerStoreCache();
    } else {
      store.customers[idx] = updated;
      writeLocalCustomerAuthStore(store);
    }

    return updated;
  }

  app.get('/api/customer/bag', requireCustomer, async (req, res) => {
    try {
      const current = (req as express.Request & { customerUser?: CustomerUserRecord }).customerUser!;
      const store = await readCustomerAuthStore({ forceRefresh: true });
      const liveCustomer = store.customers.find((c) => c.id === current.id) || current;
      const bag = sanitizeCustomerBagItems(liveCustomer.bagItems);
      res.setHeader('Cache-Control', 'no-store');
      res.json({ ok: true, bag });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Fetch customer bag failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not load your shopping bag.' });
    }
  });

  app.put('/api/customer/bag', requireCustomer, async (req, res) => {
    try {
      if (!isSameOriginStateChange(req)) {
        res.status(403).json({ error: 'Cross-origin bag updates are not allowed.' });
        return;
      }
      const current = (req as express.Request & { customerUser?: CustomerUserRecord }).customerUser!;
      const rawItems = Array.isArray(req.body?.items)
        ? req.body.items
        : Array.isArray(req.body?.bag)
          ? req.body.bag
          : [];
      const updated = await persistCustomerBagItems(current.id, sanitizeCustomerBagItems(rawItems));
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        ok: true,
        bag: sanitizeCustomerBagItems(updated.bagItems),
        customer: sanitizeCustomerForClient(updated),
      });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Save customer bag failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not save your shopping bag.' });
    }
  });

  app.post('/api/customer/bag/merge', requireCustomer, async (req, res) => {
    try {
      if (!isSameOriginStateChange(req)) {
        res.status(403).json({ error: 'Cross-origin bag updates are not allowed.' });
        return;
      }
      const current = (req as express.Request & { customerUser?: CustomerUserRecord }).customerUser!;
      const store = await readCustomerAuthStore({ forceRefresh: true });
      const liveCustomer = store.customers.find((c) => c.id === current.id) || current;
      const guestItems = Array.isArray(req.body?.items)
        ? req.body.items
        : Array.isArray(req.body?.bag)
          ? req.body.bag
          : [];
      const mergedBag = mergeCustomerBagItems(liveCustomer.bagItems, guestItems);
      const updated = await persistCustomerBagItems(current.id, mergedBag);
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        ok: true,
        bag: sanitizeCustomerBagItems(updated.bagItems),
        customer: sanitizeCustomerForClient(updated),
      });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error(`Merge customer bag failed: ${diag.rawMessage}`);
      res.status(500).json({ error: 'Could not merge your shopping bag.' });
    }
  });

  // =========================================================================
  // SHARED GOOGLE OAUTH 2.0 CALLBACK ROUTE (/auth/callback)
  // =========================================================================
  async function completeGoogleOAuthCallback(
    req: express.Request,
    res: express.Response,
    code: string,
    stateEntry: PendingOAuthStateEntry
  ): Promise<void> {
    if (!isGoogleOAuthConfigured()) {
      const msg = 'Google OAuth credentials are not configured on the server.';
      res.status(200).type('text/html; charset=utf-8').send(
        renderGoogleOAuthCallbackHtml({ type: 'OAUTH_AUTH_ERROR', error: msg }, '/', msg)
      );
      return;
    }

    try {
      const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          code,
          client_id: GOOGLE_CLIENT_ID,
          client_secret: GOOGLE_CLIENT_SECRET,
          redirect_uri: getGoogleRedirectUri(req),
          grant_type: 'authorization_code',
        }).toString(),
      });

      const tokenJson = (await tokenRes.json().catch(() => ({}))) as {
        access_token?: string;
        id_token?: string;
        error_description?: string;
        error?: string;
      };
      if (!tokenRes.ok || !tokenJson.access_token) {
        const msg = tokenJson.error_description || tokenJson.error || 'Could not complete Google token exchange.';
        res.status(200).type('text/html; charset=utf-8').send(
          renderGoogleOAuthCallbackHtml(
            { type: 'OAUTH_AUTH_ERROR', role: stateEntry.role, error: msg },
            '/',
            msg
          )
        );
        return;
      }

      type GoogleUserInfoPayload = {
        sub?: string;
        email?: string;
        email_verified?: boolean | string;
        name?: string;
        picture?: string;
        aud?: string;
        iss?: string;
      };

      const fetchGoogleUserInfo = async (url: string): Promise<GoogleUserInfoPayload | null> => {
        try {
          const response = await fetch(url, {
            headers: { Authorization: `Bearer ${tokenJson.access_token}` },
          });
          if (!response.ok) {
            console.warn(`[Google OAuth] UserInfo request failed (${response.status}) for ${url}`);
            return null;
          }
          const parsed = (await response.json().catch(() => null)) as GoogleUserInfoPayload | null;
          return parsed && typeof parsed === 'object' ? parsed : null;
        } catch (err) {
          console.warn(`[Google OAuth] UserInfo fetch error for ${url}:`, err instanceof Error ? err.message : err);
          return null;
        }
      };

      let userJson: GoogleUserInfoPayload | null = null;

      // Primary identity verification: cryptographically verify Google ID token via Google OAuth 2.0 public keys
      if (typeof tokenJson.id_token === 'string' && tokenJson.id_token.trim()) {
        const verifiedIdToken = await verifyGoogleIdToken(tokenJson.id_token);
        if (!verifiedIdToken) {
          const msg = 'Google ID token signature or claims could not be verified.';
          res.status(200).type('text/html; charset=utf-8').send(
            renderGoogleOAuthCallbackHtml(
              { type: 'OAUTH_AUTH_ERROR', role: stateEntry.role, error: msg },
              '/',
              msg
            )
          );
          return;
        }
        userJson = {
          sub: verifiedIdToken.sub,
          email: verifiedIdToken.email,
          email_verified: verifiedIdToken.emailVerified,
          name: verifiedIdToken.name,
          picture: verifiedIdToken.picture,
        };
      } else {
        userJson = await fetchGoogleUserInfo('https://openidconnect.googleapis.com/v1/userinfo');
        if (!userJson?.sub || !userJson?.email) {
          userJson = await fetchGoogleUserInfo('https://www.googleapis.com/oauth2/v3/userinfo');
        }
      }

      const googleSub = String(userJson?.sub || '').trim();
      const googleEmail = normalizeGoogleEmail(userJson?.email);
      const googleName = String(userJson?.name || '').trim().slice(0, 100);
      const googlePicture = String(userJson?.picture || '').trim();
      const isEmailVerified =
        userJson?.email_verified === true || userJson?.email_verified === 'true';

      if (!googleSub || !googleEmail || !isEmailVerified) {
        const msg = 'Could not verify your Google account email.';
        res.status(200).type('text/html; charset=utf-8').send(
          renderGoogleOAuthCallbackHtml(
            { type: 'OAUTH_AUTH_ERROR', role: stateEntry.role, error: msg },
            '/',
            msg
          )
        );
        return;
      }

      if (stateEntry.role === 'admin') {
        const store = await readAuthStore({ forceRefresh: true });
        const match = store.admins.find(
          (a) =>
            (a.googleSub && a.googleSub === googleSub) ||
            (a.googleEmail && normalizeGoogleEmail(a.googleEmail) === googleEmail)
        );
        if (!match) {
          const msg = `Google account "${googleEmail}" is not authorized in the Admins Ledger.`;
          res.status(200).type('text/html; charset=utf-8').send(
            renderGoogleOAuthCallbackHtml(
              { type: 'OAUTH_AUTH_ERROR', role: 'admin', error: msg },
              '/admin-login.html',
              msg
            )
          );
          return;
        }
        if (!match.googleSub || !match.googleEmail) {
          const now = new Date().toISOString();
          const nextEmail = match.googleEmail || googleEmail;
          if (supabaseAdmin && store.source === 'supabase' && adminExtendedColsSupported) {
            await supabaseAdmin
              .from('admin_users')
              .update({ google_sub: googleSub, google_email: nextEmail, updated_at: now })
              .eq('id', match.id);
            invalidateAuthStoreCache();
          } else {
            const localStore = readLocalAuthStore();
            localStore.admins = (localStore.admins.length > 0 ? localStore.admins : store.admins).map((a) =>
              a.id === match.id ? { ...a, googleSub, googleEmail: nextEmail, updatedAt: now } : a
            );
            writeLocalAuthStore(localStore);
          }
        }
        const token = setSessionCookie(req, res, match.username);
        const handoffCode = createOAuthHandoffCode({ role: 'admin', token });
        res.status(200).type('text/html; charset=utf-8').send(
          renderGoogleOAuthCallbackHtml(
            { type: 'OAUTH_AUTH_SUCCESS', role: 'admin', username: match.username, handoffCode },
            '/admin.html',
            'Signed in. Returning to console...'
          )
        );
        return;
      }

      if (stateEntry.role === 'staff') {
        const store = await readStaffAuthStore({ forceRefresh: true });
        const match = store.staffs.find(
          (s) =>
            (s.googleSub && s.googleSub === googleSub) ||
            (s.googleEmail && normalizeGoogleEmail(s.googleEmail) === googleEmail)
        );
        if (!match) {
          const msg = `Google account "${googleEmail}" is not authorized in the Staff Ledger.`;
          res.status(200).type('text/html; charset=utf-8').send(
            renderGoogleOAuthCallbackHtml(
              { type: 'OAUTH_AUTH_ERROR', role: 'staff', error: msg },
              '/staff-login.html',
              msg
            )
          );
          return;
        }
        if (!match.isActive) {
          const msg = 'This staff account is currently disabled.';
          res.status(200).type('text/html; charset=utf-8').send(
            renderGoogleOAuthCallbackHtml(
              { type: 'OAUTH_AUTH_ERROR', role: 'staff', error: msg },
              '/staff-login.html',
              msg
            )
          );
          return;
        }
        if (!match.googleSub || !match.googleEmail) {
          const now = new Date().toISOString();
          const nextEmail = match.googleEmail || googleEmail;
          if (supabaseAdmin && store.source === 'supabase') {
            await supabaseAdmin
              .from('staff_users')
              .update({ google_sub: googleSub, google_email: nextEmail, updated_at: now })
              .eq('id', match.id);
            invalidateStaffStoreCache();
          } else {
            store.staffs = store.staffs.map((s) =>
              s.id === match.id ? { ...s, googleSub, googleEmail: nextEmail, updatedAt: now } : s
            );
            writeLocalStaffAuthStore(store);
          }
        }
        const token = setStaffSessionCookie(req, res, match);
        const handoffCode = createOAuthHandoffCode({ role: 'staff', token });
        res.status(200).type('text/html; charset=utf-8').send(
          renderGoogleOAuthCallbackHtml(
            { type: 'OAUTH_AUTH_SUCCESS', role: 'staff', username: match.username, handoffCode },
            '/admin.html?portal=staff',
            'Signed in. Opening staff portal...'
          )
        );
        return;
      }

      // Customer Google Sign-In / Sign-Up / Ownership Verification
      if (stateEntry.intent === 'verify_owner') {
        const ownerVerifyToken = signPayloadToken(
          {
            purpose: 'customer_owner_google_verify',
            nonce: crypto.randomBytes(16).toString('hex'),
            sub: googleSub,
            email: googleEmail,
          },
          300
        );
        const handoffCode = createOAuthHandoffCode({
          role: 'customer_owner_verify',
          token: ownerVerifyToken,
        });
        res.status(200).type('text/html; charset=utf-8').send(
          renderGoogleOAuthCallbackHtml(
            {
              type: 'OAUTH_OWNER_VERIFIED',
              role: 'customer',
              handoffCode,
              profile: { email: googleEmail, name: googleName, picture: googlePicture },
            },
            '/customer-login.html?tab=register',
            'Existing Google account verified. Returning to registration...'
          )
        );
        return;
      }

      const custStore = await readCustomerAuthStore({ forceRefresh: true });
      const custMatch =
        custStore.customers.find((c) => c.googleSub && c.googleSub === googleSub) ||
        custStore.customers.find(
          (c) =>
            !c.googleSub &&
            ((c.googleEmail && normalizeGoogleEmail(c.googleEmail) === googleEmail) ||
              (c.email && normalizeGoogleEmail(c.email) === googleEmail))
        );

      if (custMatch && stateEntry.intent !== 'register') {
        if (!custMatch.googleSub || !custMatch.googleEmail || (!custMatch.avatarUrl && googlePicture)) {
          const now = new Date().toISOString();
          const nextEmail = custMatch.googleEmail || googleEmail;
          const nextPic = custMatch.avatarUrl || googlePicture;
          if (supabaseAdmin && custStore.source === 'supabase') {
            await supabaseAdmin
              .from('customer_users')
              .update({
                google_sub: googleSub,
                google_email: nextEmail,
                avatar_url: nextPic,
                updated_at: now,
              })
              .eq('id', custMatch.id);
            invalidateCustomerStoreCache();
          } else {
            custStore.customers = custStore.customers.map((c) =>
              c.id === custMatch.id
                ? { ...c, googleSub, googleEmail: nextEmail, avatarUrl: nextPic, updatedAt: now }
                : c
            );
            writeLocalCustomerAuthStore(custStore);
          }
        }
        clearNamedCookie(req, res, CUSTOMER_GOOGLE_PENDING_COOKIE, '/');
        const token = await issueCustomerSession(req, res, custMatch);
        const handoffCode = createOAuthHandoffCode({ role: 'customer', token });
        res.status(200).type('text/html; charset=utf-8').send(
          renderGoogleOAuthCallbackHtml(
            { type: 'OAUTH_AUTH_SUCCESS', role: 'customer', customerId: custMatch.id, handoffCode },
            '/my-account.html',
            'Signed in. Opening My Account...'
          )
        );
        return;
      }

      // Unregistered customer (or explicit register flow) -> save short-lived signed Google profile and route to Register tab
      const pendingToken = signPayloadToken(
        {
          purpose: 'customer_google_register',
          sub: googleSub,
          email: googleEmail,
          name: googleName,
          picture: googlePicture,
        },
        900
      );
      setSignedCookie(req, res, CUSTOMER_GOOGLE_PENDING_COOKIE, pendingToken, 900, '/');
      const handoffCode = createOAuthHandoffCode({ role: 'customer_pending', token: pendingToken });
      const msgType =
        stateEntry.intent === 'register' ? 'OAUTH_GOOGLE_PROFILE_READY' : 'OAUTH_AUTH_NEEDS_REGISTER';
      res.status(200).type('text/html; charset=utf-8').send(
        renderGoogleOAuthCallbackHtml(
          {
            type: msgType,
            role: 'customer',
            handoffCode,
            profile: { email: googleEmail, name: googleName, picture: googlePicture },
          },
          '/customer-login.html?tab=register',
          'Google account verified. Please complete your registration.'
        )
      );
    } catch (err) {
      console.error('Google OAuth callback error:', err);
      const msg = 'Google authentication encountered an error. Please try again.';
      res.status(200).type('text/html; charset=utf-8').send(
        renderGoogleOAuthCallbackHtml({ type: 'OAUTH_AUTH_ERROR', role: stateEntry.role, error: msg }, '/', msg)
      );
    }
  }

  app.get(
    ['/auth/callback', '/auth/callback/', '/api/auth/callback', '/api/auth/callback/'],
    async (req, res) => {
      const cookies = parseCookies(req.headers.cookie);
      const cookieNonce = cookies[OAUTH_STATE_COOKIE_NAME];
      clearNamedCookie(req, res, OAUTH_STATE_COOKIE_NAME, '/');
      clearNamedCookie(req, res, OAUTH_STATE_COOKIE_NAME, '/auth/callback');
      res.setHeader('Cache-Control', 'no-store');

      const oauthErr = typeof req.query.error === 'string' ? req.query.error : '';
      if (oauthErr) {
        const desc =
          typeof req.query.error_description === 'string' && req.query.error_description
            ? req.query.error_description
            : oauthErr === 'access_denied'
              ? 'Google sign-in was cancelled.'
              : 'Google sign-in failed.';
        res.status(200).type('text/html; charset=utf-8').send(
          renderGoogleOAuthCallbackHtml({ type: 'OAUTH_AUTH_ERROR', error: desc }, '/', desc)
        );
        return;
      }

      const code = typeof req.query.code === 'string' ? req.query.code.trim() : '';
      const incomingState = typeof req.query.state === 'string' ? req.query.state.trim() : '';
      if (!code || !incomingState) {
        const msg = 'Sign-in verification expired or was invalid. Please try again.';
        res.status(200).type('text/html; charset=utf-8').send(
          renderGoogleOAuthCallbackHtml({ type: 'OAUTH_AUTH_ERROR', error: msg }, '/', msg)
        );
        return;
      }

      if (!cookieNonce) {
        res.status(200).type('text/html; charset=utf-8').send(
          renderGoogleOAuthChallengeBridgeHtml(code, incomingState)
        );
        return;
      }

      const stateEntry = consumeGoogleOAuthState(incomingState, cookieNonce);
      if (!stateEntry) {
        const msg = 'Sign-in verification expired or was invalid. Please try again.';
        res.status(200).type('text/html; charset=utf-8').send(
          renderGoogleOAuthCallbackHtml({ type: 'OAUTH_AUTH_ERROR', error: msg }, '/', msg)
        );
        return;
      }

      await completeGoogleOAuthCallback(req, res, code, stateEntry);
    }
  );

  app.post(
    ['/auth/callback/complete', '/api/auth/callback/complete'],
    express.urlencoded({ extended: false }),
    async (req, res) => {
      res.setHeader('Cache-Control', 'no-store');
      const code = typeof req.body?.code === 'string' ? req.body.code.trim() : '';
      const incomingState = typeof req.body?.state === 'string' ? req.body.state.trim() : '';
      const clientNonce = typeof req.body?.clientNonce === 'string' ? req.body.clientNonce.trim() : '';
      const challengeToken =
        typeof req.body?.challengeToken === 'string' ? req.body.challengeToken.trim() : '';

      const stateEntry = consumeGoogleOAuthChallenge(incomingState, clientNonce, challengeToken);
      if (!code || !stateEntry) {
        const msg = 'Sign-in verification expired or was invalid. Please try again.';
        res.status(200).type('text/html; charset=utf-8').send(
          renderGoogleOAuthCallbackHtml({ type: 'OAUTH_AUTH_ERROR', error: msg }, '/', msg)
        );
        return;
      }

      await completeGoogleOAuthCallback(req, res, code, stateEntry);
    }
  );

  app.post('/api/auth/exchange-handoff', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const handoffCode = typeof req.body?.handoffCode === 'string' ? req.body.handoffCode.trim() : '';
    const entry = consumeOAuthHandoffCode(handoffCode);
    if (!entry) {
      res.status(400).json({ error: 'Google sign-in handoff expired. Please try again.' });
      return;
    }

    if (entry.role === 'admin') {
      setSignedCookie(req, res, SESSION_COOKIE_NAME, entry.token, SESSION_TTL_SECONDS, '/');
      res.json({ ok: true, role: 'admin', token: entry.token });
      return;
    }
    if (entry.role === 'staff') {
      setSignedCookie(req, res, STAFF_SESSION_COOKIE_NAME, entry.token, SESSION_TTL_SECONDS, '/');
      res.json({ ok: true, role: 'staff', token: entry.token });
      return;
    }
    if (entry.role === 'customer') {
      clearNamedCookie(req, res, CUSTOMER_GOOGLE_PENDING_COOKIE, '/');
      setSignedCookie(req, res, CUSTOMER_SESSION_COOKIE_NAME, entry.token, CUSTOMER_SESSION_TTL_SECONDS, '/');
      res.json({ ok: true, role: 'customer', token: entry.token });
      return;
    }
    if (entry.role === 'customer_owner_verify') {
      res.json({ ok: true, role: 'customer_owner_verify', ownerVerifyToken: entry.token });
      return;
    }
    setSignedCookie(req, res, CUSTOMER_GOOGLE_PENDING_COOKIE, entry.token, 900, '/');
    res.json({ ok: true, role: 'customer_pending', pendingToken: entry.token });
  });

  app.put('/api/admin/reset-passcode', requirePermanentAdmin, async (req, res) => {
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
  app.get('/api/admin/supabase/schema.sql', requireConsoleAccess('settings_system', 'view'), (_req, res) => {
    const candidates = [SCHEMA_SQL_FILE, path.resolve(process.cwd(), 'supabase', 'schema.sql')];
    const resolvedSchema = candidates.find((candidate) => fs.existsSync(candidate));
    if (!resolvedSchema) {
      res.status(404).send('-- schema.sql not found');
      return;
    }
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.send(fs.readFileSync(resolvedSchema, 'utf8'));
  });

  app.get('/api/admin/version', requireConsoleActor, async (req, res) => {
    try {
      res.setHeader('Cache-Control', 'no-store');
      if (req.query.probe === '1' && supabaseAdmin) {
        await probeAdminDbForChanges();
      }
      res.json({
        version: adminVersion,
        storeVersion,
        dbToken: formatAdminDbToken(lastAdminDbFp),
        supabaseConfigured: isSupabaseEnabled(),
      });
    } catch (err) {
      console.warn('[Admin Version] Probe failed:', err);
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        version: adminVersion,
        storeVersion,
        dbToken: formatAdminDbToken(lastAdminDbFp),
        supabaseConfigured: isSupabaseEnabled(),
      });
    }
  });

  app.get('/api/admin/events', requireConsoleActor, (req, res) => {
    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();
    res.write(
      `data: ${JSON.stringify({
        type: 'connected',
        adminVersion,
        storeVersion,
        dbToken: formatAdminDbToken(lastAdminDbFp),
      })}\n\n`
    );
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

  app.get('/api/admin/bootstrap', requireConsoleActor, async (req, res) => {
    const actor = (req as express.Request & { consoleActor?: ConsoleActor }).consoleActor!;
    const staffStore = await readStaffAuthStore().catch(() => ({ staffs: [] as StaffUserRecord[] }));
    const staffBucketMembers = (staffStore.staffs || []).map((s) => ({
      id: s.id,
      username: s.username,
      fullName: s.fullName || s.username,
      isActive: Boolean(s.isActive),
    }));

    if (!supabaseAdmin) {
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        supabaseConfigured: false,
        version: adminVersion,
        actorRole: actor.role,
        actorId: actor.actorId,
        actorUsername: actor.username,
        actorDisplayName: actor.displayName,
        isPermanent: actor.isPermanent,
        actorPermissions: actor.permissions,
        staffBucketMembers:
          actor.isPermanent || actor.permissions.staff_buckets.view ? staffBucketMembers : [],
        ...(actor.isPermanent
          ? {
              staffPermissions: actor.staffPermissionsConfig,
              adminPermissions: actor.adminPermissionsConfig,
            }
          : actor.role === 'admin' && actor.permissions.staff_permissions.view
            ? { staffPermissions: actor.staffPermissionsConfig }
            : {}),
        ...(supabaseInitIssue ? { supabaseWarning: supabaseInitIssue } : {}),
      });
      return;
    }

    try {
      const forceFresh = req.query.fresh === '1';
      const entry = await fetchAndBuildAdminBootstrap(forceFresh);
      const baseData = entry.data;
      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');

      if (actor.isPermanent) {
        res.json({
          ...baseData,
          staffBucketMembers,
          staffPermissions: actor.staffPermissionsConfig,
          adminPermissions: actor.adminPermissionsConfig,
          actorRole: 'admin',
          actorId: actor.actorId,
          actorUsername: actor.username,
          actorDisplayName: actor.displayName,
          isPermanent: true,
          actorPermissions: actor.permissions,
        });
        return;
      }

      const perms = actor.permissions;
      const canViewOrders = perms.staff_buckets.view || perms.analytics.view;
      const canViewCatalog =
        perms.inventory.view || perms.offers.view || perms.staff_buckets.view;
      const canViewNotifs = perms.notifications.view;
      const canViewCouriers = perms.settings_delivery.view || perms.staff_buckets.view;
      const canViewBanners = perms.settings_banners.view;
      const canViewDelivery = perms.settings_delivery.view;
      const canViewOrderDeleteLock = perms.order_deletion.view;

      res.json({
        ...baseData,
        products: canViewCatalog ? baseData.products : [],
        categories: canViewCatalog ? baseData.categories : { saree: [], blouse: [] },
        categoryImages: canViewCatalog ? baseData.categoryImages : {},
        hiddenCategories: canViewCatalog ? baseData.hiddenCategories : [],
        notices: canViewBanners ? baseData.notices : [],
        orders: canViewOrders ? baseData.orders : [],
        couriers: canViewCouriers ? baseData.couriers : [],
        notifications: canViewNotifs ? baseData.notifications : [],
        settings: {
          whatsappNumber:
            canViewBanners || canViewDelivery || perms.staff_buckets.view
              ? baseData.settings.whatsappNumber
              : '',
          socialLinks: canViewBanners
            ? baseData.settings.socialLinks
            : { instagram: '', facebook: '', youtube: '', whatsapp: '' },
          youtubeShorts: canViewBanners ? baseData.settings.youtubeShorts : [],
          homeBanners: canViewBanners ? baseData.settings.homeBanners : [],
          hiddenCategories: canViewCatalog ? baseData.settings.hiddenCategories : [],
          orderDeletionLocked: canViewOrderDeleteLock ? baseData.settings.orderDeletionLocked : true,
          deliveryCharges: canViewDelivery
            ? baseData.settings.deliveryCharges
            : { defaultPrice: 0, statePrices: {} },
        },
        staffBucketMembers: perms.staff_buckets.view ? staffBucketMembers : [],
        ...(actor.role === 'admin' && perms.staff_permissions.view
          ? { staffPermissions: actor.staffPermissionsConfig }
          : {}),
        actorRole: actor.role,
        actorId: actor.actorId,
        actorUsername: actor.username,
        actorDisplayName: actor.displayName,
        isPermanent: false,
        actorPermissions: perms,
      });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.warn(`[Admin Bootstrap] Falling back to local store: ${diag.friendlyMessage}`);
      res.json({
        supabaseConfigured: false,
        supabaseSchemaMissing: diag.schemaMissing,
        supabaseWarning: diag.friendlyMessage,
        actorRole: actor.role,
        actorId: actor.actorId,
        actorUsername: actor.username,
        actorDisplayName: actor.displayName,
        isPermanent: actor.isPermanent,
        actorPermissions: actor.permissions,
      });
    }
  });

  app.get(
    '/api/admin/products',
    requireConsoleAccess(['inventory', 'offers', 'staff_buckets'], 'view'),
    async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const { page, limit, from, to } = parsePaginationParams(
        req.query as Record<string, unknown>,
        24,
        MAX_PAGE_LIMIT
      );
      const rawCat = String(req.query.category || '').trim().toLowerCase();
      const category = rawCat === 'saree' || rawCat === 'blouse' ? rawCat : '';
      const subcategory = String(req.query.subcategory || '').trim().slice(0, 80);
      const search = String(req.query.search || '').trim().replace(/[,%()]/g, ' ').slice(0, 80);

      const runAdminProductsQuery = (cols: '*') => {
        let q = supabaseAdmin!
          .from('products')
          .select(cols, { count: 'exact' })
          .order('created_at', { ascending: false });
        if (category) q = q.eq('category', category);
        if (subcategory) q = q.eq('subcategory', subcategory);
        if (search) {
          q = q.or(`title.ilike.%${search}%,sku.ilike.%${search}%,fabric.ilike.%${search}%,subcategory.ilike.%${search}%`);
        }
        return q.range(from, to);
      };

      let [prodRes, settingsRow] = await Promise.all([
        runAdminProductsQuery(getProductColumns('list')),
        rawSettingsCache && Date.now() - rawSettingsCache.cachedAt < STORE_BOOTSTRAP_CACHE_TTL_MS
          ? Promise.resolve(rawSettingsCache.row)
          : fetchStoreSettingsRow(supabaseAdmin, 'admin'),
      ]);
      for (let attempt = 0; attempt < 5 && prodRes.error && detectAndDisableUnsupportedProductColumn(prodRes.error); attempt++) {
        prodRes = await runAdminProductsQuery(getProductColumns('list'));
      }
      if (prodRes.error) throw prodRes.error;

      const vis = extractVisibilityFromSettingsRow(settingsRow as Record<string, unknown>);
      const fallbackImagesMap = extractFallbackProductImagesMap(settingsRow as Record<string, unknown>);
      const fallbackColorVariantsMap = extractFallbackProductColorVariantsMap(settingsRow as Record<string, unknown>);
      const fallbackOfferZoneSet = extractFallbackOfferZoneSet(settingsRow as Record<string, unknown>);
      const fallbackSareeAttrsMap = extractFallbackSareeAttrsMap(settingsRow as Record<string, unknown>);
      const fallbackGstMap = extractFallbackProductGstMap(settingsRow as Record<string, unknown>);
      const fallbackCostPricesMap = extractFallbackProductCostPricesMap(settingsRow as Record<string, unknown>);
      const fallbackCostGstModesMap = extractFallbackProductCostGstModeMap(settingsRow as Record<string, unknown>);
      const hiddenProdSet = new Set(vis.hiddenProducts);
      const rows = (prodRes.data || []) as Array<Record<string, unknown>>;
      const total = prodRes.count ?? rows.length;
      const products = rows.map((row) => {
        const mergedRow = mergeFallbackProductCostPriceRow(
          mergeFallbackProductImagesRow(row, fallbackImagesMap, fallbackColorVariantsMap, fallbackOfferZoneSet, fallbackSareeAttrsMap, fallbackGstMap),
          fallbackCostPricesMap,
          fallbackCostGstModesMap
        );
        const norm = toAdminListProduct(mergedRow);
        return { ...norm, hidden: hiddenProdSet.has(norm.id) };
      });
      res.setHeader('Cache-Control', PRIVATE_ADMIN_CACHE_CONTROL);
      res.json({
        ok: true,
        adminVersion,
        products,
        pagination: { page, limit, total, hasMore: from + rows.length < total },
      });
    } catch (err) {
      console.error('Admin products query failed:', err);
      res.status(500).json({ error: 'Could not load products from Supabase.' });
    }
  });

  app.get(
    '/api/admin/products/:id',
    requireConsoleAccess(['inventory', 'offers', 'staff_buckets'], 'view'),
    async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const productId = String(req.params.id || '').trim();
      let [detailRes, settingsRow] = await Promise.all([
        supabaseAdmin
          .from('products')
          .select(getProductColumns('detail'))
          .eq('id', productId)
          .maybeSingle(),
        rawSettingsCache && Date.now() - rawSettingsCache.cachedAt < STORE_BOOTSTRAP_CACHE_TTL_MS
          ? Promise.resolve(rawSettingsCache.row)
          : fetchStoreSettingsRow(supabaseAdmin, 'admin'),
      ]);
      for (let attempt = 0; attempt < 5 && detailRes.error && detectAndDisableUnsupportedProductColumn(detailRes.error); attempt++) {
        detailRes = await supabaseAdmin
          .from('products')
          .select(getProductColumns('detail'))
          .eq('id', productId)
          .maybeSingle();
      }
      if (detailRes.error) throw detailRes.error;
      if (!detailRes.data) {
        res.status(404).json({ error: 'Product not found.' });
        return;
      }
      const vis = extractVisibilityFromSettingsRow(settingsRow as Record<string, unknown>);
      const fallbackImagesMap = extractFallbackProductImagesMap(settingsRow as Record<string, unknown>);
      const fallbackColorVariantsMap = extractFallbackProductColorVariantsMap(settingsRow as Record<string, unknown>);
      const fallbackOfferZoneSet = extractFallbackOfferZoneSet(settingsRow as Record<string, unknown>);
      const fallbackSareeAttrsMap = extractFallbackSareeAttrsMap(settingsRow as Record<string, unknown>);
      const fallbackGstMap = extractFallbackProductGstMap(settingsRow as Record<string, unknown>);
      const fallbackCostPricesMap = extractFallbackProductCostPricesMap(settingsRow as Record<string, unknown>);
      const fallbackCostGstModesMap = extractFallbackProductCostGstModeMap(settingsRow as Record<string, unknown>);
      const norm = normalizeServerProduct(
        mergeFallbackProductCostPriceRow(
          mergeFallbackProductImagesRow(detailRes.data as Record<string, unknown>, fallbackImagesMap, fallbackColorVariantsMap, fallbackOfferZoneSet, fallbackSareeAttrsMap, fallbackGstMap),
          fallbackCostPricesMap,
          fallbackCostGstModesMap
        )
      );
      res.setHeader('Cache-Control', PRIVATE_ADMIN_CACHE_CONTROL);
      res.json({
        ok: true,
        product: { ...norm, hidden: vis.hiddenProducts.includes(norm.id) },
      });
    } catch (err) {
      console.error('Admin product detail failed:', err);
      res.status(500).json({ error: 'Could not load product from Supabase.' });
    }
  });

  app.get(
    '/api/admin/orders',
    requireConsoleAccess(['staff_buckets', 'analytics'], 'view'),
    async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const { page, limit, from, to } = parsePaginationParams(
        req.query as Record<string, unknown>,
        24,
        MAX_PAGE_LIMIT
      );
      const status = String(req.query.status || '').trim();
      const runOrdersQuery = () => {
        let q = supabaseAdmin!
          .from('orders')
          .select(getOrderAdminColumns() as '*', { count: 'exact' })
          .order('created_at', { ascending: false });
        if (status && status !== 'ALL') {
          q = q.eq('order_status', status);
        }
        return q.range(from, to);
      };
      let ordersRes = await runOrdersQuery();
      if (ordersRes.error && detectAndDisableUnsupportedOrderColumn(ordersRes.error)) {
        ordersRes = await runOrdersQuery();
      }
      const { data, count, error } = ordersRes;
      if (error) throw error;
      const rows = (data || []) as Array<Record<string, unknown>>;
      const total = count ?? rows.length;
      const enrichedOrders = await enrichOrdersWithCustomerAccounts(
        await enrichOrdersWithProductImages(rows.map(mapOrderRowToClient))
      );
      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
      res.json({
        ok: true,
        adminVersion,
        orders: enrichedOrders,
        pagination: { page, limit, total, hasMore: from + rows.length < total },
      });
    } catch (err) {
      console.error('Admin orders query failed:', err);
      res.status(500).json({ error: 'Could not load orders from Supabase.' });
    }
  });

  app.get(
    '/api/admin/customers',
    requireConsoleAccess('analytics', 'view'),
    async (_req, res) => {
      try {
        const store = await readCustomerAuthStore();
        const customers = (store.customers || []).map((c) => ({
          id: String(c.id || ''),
          fullName: String(c.fullName || '').trim(),
          email: String(c.email || c.googleEmail || '').trim().toLowerCase(),
          whatsappNumber: normalizePhoneDigits(c.whatsappNumber),
          bagItems: sanitizeCustomerBagItems(c.bagItems),
          savedAddressesCount: Array.isArray(c.savedAddresses) ? c.savedAddresses.length : 0,
          createdAt: String(c.createdAt || ''),
          updatedAt: String(c.updatedAt || ''),
        }));
        res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
        res.json({
          ok: true,
          customers,
          source: store.source || (supabaseAdmin ? 'supabase' : 'local'),
        });
      } catch (err) {
        console.error('Admin customers query failed:', err);
        res.status(500).json({ error: 'Could not load customer accounts.' });
      }
    }
  );

  app.get(
    '/api/admin/gst-report',
    requireConsoleAccess('analytics', 'view'),
    async (req, res) => {
      if (!supabaseAdmin) {
        res.status(503).json({ error: 'Supabase not configured on server.' });
        return;
      }
      try {
        const fromDate = normalizeIstDateBound(req.query.from);
        const toDate = normalizeIstDateBound(req.query.to);
        const scope = String(req.query.scope || 'paid_active').trim();
        const supplyType = String(req.query.supplyType || 'ALL').trim();

        const [settingsRow, gstCategories] = await Promise.all([
          fetchStoreSettingsRow(supabaseAdmin, 'public').catch(() => ({} as Record<string, unknown>)),
          fetchGstCategories(supabaseAdmin).catch(() => [...DEFAULT_GST_CATEGORIES]),
        ]);
        const sellerTaxProfile = extractSellerTaxProfileFromSettingsRow(settingsRow);
        const shippingGstRule = extractShippingGstRuleFromSettingsRow(settingsRow);

        const allRows: Array<Record<string, unknown>> = [];
        const batchSize = 1000;
        const maxBatches = 25;

        // Bound created_at upper limit safely (+2 days for timezone margin; paid_at >= created_at always)
        let upperCreatedAtIso = '';
        if (toDate) {
          const upperDt = new Date(`${toDate}T23:59:59.999Z`);
          if (!Number.isNaN(upperDt.getTime())) {
            upperCreatedAtIso = new Date(upperDt.getTime() + 48 * 60 * 60 * 1000).toISOString();
          }
        }

        for (let batchIdx = 0; batchIdx < maxBatches; batchIdx += 1) {
          const rangeFrom = batchIdx * batchSize;
          const rangeTo = rangeFrom + batchSize - 1;
          const runBatchQuery = () => {
            let q = supabaseAdmin!
              .from('orders')
              .select(getOrderAdminColumns() as '*')
              .order('created_at', { ascending: false });
            if (upperCreatedAtIso) {
              q = q.lte('created_at', upperCreatedAtIso);
            }
            return q.range(rangeFrom, rangeTo);
          };

          let batchRes = await runBatchQuery();
          if (batchRes.error && detectAndDisableUnsupportedOrderColumn(batchRes.error)) {
            batchRes = await runBatchQuery();
          }
          if (batchRes.error) throw batchRes.error;

          const rows = Array.isArray(batchRes.data)
            ? (batchRes.data as Array<Record<string, unknown>>)
            : [];
          allRows.push(...rows);

          if (rows.length < batchSize) break;
        }

        const report = buildGstSalesReport({
          rows: allRows,
          gstCategories,
          sellerTaxProfile,
          shippingGstRule,
          fromDate,
          toDate,
          scope,
          supplyType,
        });

        res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
        res.json({ ok: true, report });
      } catch (err) {
        const diag = getSupabaseDiagnostic(err);
        console.error('Admin GST report query failed:', diag.rawMessage || err);
        res.status(500).json({ error: 'Could not generate GST sales report.' });
      }
    }
  );

  // Products CRUD
  app.post('/api/admin/products', requireConsoleAccess('inventory', 'write'), async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const body = (req.body || {}) as Record<string, unknown>;
      const rawCat = String(body.category || '').toLowerCase();
      const catType: 'saree' | 'blouse' = rawCat === 'saree' ? 'saree' : 'blouse';
      const requestedSku = String(body.sku || '').trim().toUpperCase();

      let usedSkus: Set<string> | undefined;
      if (requestedSku) {
        const { data: conflictRows, error: conflictErr } = await supabaseAdmin
          .from('products')
          .select('id, sku')
          .ilike('sku', requestedSku)
          .limit(1);
        if (conflictErr) throw conflictErr;
        if (conflictRows && conflictRows.length > 0) {
          res.status(409).json({
            error: `SKU "${requestedSku}" already exists. Every product must have a unique SKU code.`,
          });
          return;
        }
      } else {
        const typeCode = catType === 'saree' ? 'SAR' : 'BLS';
        const catCode = extractServerSkuLetters(body.subcategory, typeCode);
        const titleCode = extractServerSkuLetters(body.title, 'PRD');
        const skuPrefix = `NC-${typeCode}-${catCode}-${titleCode}`;
        const { data: existingSkuRows, error: skuListErr } = await supabaseAdmin
          .from('products')
          .select('sku')
          .ilike('sku', `${skuPrefix}-%`)
          .limit(200);
        if (skuListErr) throw skuListErr;
        usedSkus = new Set<string>(
          (existingSkuRows || [])
            .map((r) => String((r as Record<string, unknown>).sku || '').trim().toUpperCase())
            .filter(Boolean)
        );
      }

      const normalized = normalizeServerProduct(body, usedSkus);
      const offloadedGallery = await offloadProductGalleryToR2(normalized.id, normalized.images);
      normalized.images = offloadedGallery.images;
      normalized.image_url = offloadedGallery.image_url;

      const cachedCategories =
        adminBootstrapCache?.data.categories[normalized.category] ||
        storeBootstrapCache?.data.categories[normalized.category] ||
        [];
      const categoryAlreadyCached = cachedCategories.some(
        (c) => c.toLowerCase() === normalized.subcategory.toLowerCase()
      );

      const buildInsertPayload = () => [stripUnsupportedProductFields(normalized)];

      const productInsertPromise = supabaseAdmin
        .from('products')
        .insert(buildInsertPayload())
        .select(getProductColumns('detail'))
        .single();

      let productInsertRes = categoryAlreadyCached
        ? await productInsertPromise
        : (
            await Promise.all([
              supabaseAdmin.from('categories').upsert(
                {
                  id: slugifyId(`cat-${normalized.category}`, normalized.subcategory),
                  type: normalized.category,
                  name: normalized.subcategory,
                },
                { onConflict: 'type,name', ignoreDuplicates: true }
              ),
              productInsertPromise,
            ])
          )[1];

      for (let attempt = 0; attempt < 10 && productInsertRes.error && detectAndDisableUnsupportedProductColumn(productInsertRes.error); attempt++) {
        productInsertRes = await supabaseAdmin
          .from('products')
          .insert(buildInsertPayload())
          .select(getProductColumns('detail'))
          .single();
      }

      if (productInsertRes.error) throw productInsertRes.error;
      const insertedRec = productInsertRes.data as Record<string, unknown>;
      if (!productsImagesColumnSupported && normalized.images.length > 1) {
        await persistFallbackProductImagesUpdates({ [normalized.id]: normalized.images });
      }
      if (!productsColorVariantsColumnSupported && normalized.color_variants.length > 0) {
        await persistFallbackProductColorVariantsUpdates({ [normalized.id]: normalized.color_variants });
      }
      if (!productsOfferZoneColumnSupported && normalized.offer_zone) {
        await persistFallbackOfferZoneUpdates({ [normalized.id]: true });
        rawSettingsCache = null;
      }
      if (
        normalized.category === 'saree' &&
        (!productsSareeLengthColumnSupported || !productsWithBlouseColumnSupported)
      ) {
        await persistFallbackSareeAttrsUpdates({
          [normalized.id]: {
            saree_length: normalized.saree_length,
            with_blouse: normalized.with_blouse,
          },
        });
        rawSettingsCache = null;
      }
      if ((!productsCostPriceColumnSupported && normalized.cost_price !== null) || !productsCostGstModeColumnSupported) {
        await persistFallbackProductCostPricesUpdates(
          !productsCostPriceColumnSupported && normalized.cost_price !== null ? { [normalized.id]: normalized.cost_price } : {},
          !productsCostGstModeColumnSupported ? { [normalized.id]: normalized.cost_gst_mode } : {}
        );
        rawSettingsCache = null;
      }
      if (!productsGstCategoryColumnSupported || !productsHsnCodeColumnSupported) {
        await persistFallbackProductGstUpdates({
          [normalized.id]: {
            gst_category_id: normalized.gst_category_id,
            hsn_code: normalized.hsn_code,
          },
        });
        rawSettingsCache = null;
      }
      await syncProductImagesTable(normalized.id, normalized.images);
      const isNewHidden = body.hidden === true || body.published === false;
      if (isNewHidden) {
        const settingsForVis = await getCachedAdminSettingsRow().catch(() => null);
        if (settingsForVis) {
          const vis = extractVisibilityFromSettingsRow(settingsForVis);
          if (!vis.hiddenProducts.includes(normalized.id)) {
            await persistVisibilityUpdate(settingsForVis, {
              hiddenCategories: vis.hiddenCategories,
              hiddenProducts: sanitizeVisibilityList([...vis.hiddenProducts, normalized.id]),
            });
          }
        }
      }

      const savedBaseProduct = normalizeServerProduct({
        ...insertedRec,
        ...(!productsImagesColumnSupported ? { images: normalized.images, image_url: normalized.image_url } : {}),
        ...(!productsColorVariantsColumnSupported ? { color_variants: normalized.color_variants } : {}),
        ...(!productsOfferZoneColumnSupported ? { offer_zone: normalized.offer_zone } : {}),
        ...(!productsSareeLengthColumnSupported ? { saree_length: normalized.saree_length } : {}),
        ...(!productsWithBlouseColumnSupported ? { with_blouse: normalized.with_blouse } : {}),
        ...(!productsGstCategoryColumnSupported ? { gst_category_id: normalized.gst_category_id } : {}),
        ...(!productsHsnCodeColumnSupported ? { hsn_code: normalized.hsn_code } : {}),
        ...(!productsCostPriceColumnSupported ? { cost_price: normalized.cost_price } : {}),
        ...(!productsCostGstModeColumnSupported ? { cost_gst_mode: normalized.cost_gst_mode } : {}),
      });
      const savedProduct = { ...savedBaseProduct, hidden: isNewHidden };
      const updatedMs = toTsMs(insertedRec.updated_at) || toTsMs(insertedRec.created_at);
      applyProductWriteThrough('upsert', savedProduct, updatedMs, { isNewProduct: true });

      const updatedLinkedProducts: Array<ReturnType<typeof normalizeServerProduct> & { hidden?: boolean }> = [];
      if (savedProduct.color_variants.length > 0) {
        const settingsForSync = await getCachedAdminSettingsRow().catch(() => null);
        const visForSync = extractVisibilityFromSettingsRow(settingsForSync);
        const fbImgsSync = extractFallbackProductImagesMap(settingsForSync);
        const fbVarsSync = extractFallbackProductColorVariantsMap(settingsForSync);
        const fbOfferSync = extractFallbackOfferZoneSet(settingsForSync);
        const fbSareeSync = extractFallbackSareeAttrsMap(settingsForSync);
        const fbGstSync = extractFallbackProductGstMap(settingsForSync);
        let linkedRowsRes = await supabaseAdmin
          .from('products')
          .select(getProductColumns('list'))
          .in('id', savedProduct.color_variants);
        for (let attempt = 0; attempt < 5 && linkedRowsRes.error && detectAndDisableUnsupportedProductColumn(linkedRowsRes.error); attempt++) {
          linkedRowsRes = await supabaseAdmin
            .from('products')
            .select(getProductColumns('list'))
            .in('id', savedProduct.color_variants);
        }
        const fbVariantUpdates: Record<string, string[] | null> = {};
        for (const lRow of (linkedRowsRes.data || []) as Array<Record<string, unknown>>) {
          const mergedL = mergeFallbackProductImagesRow(lRow, fbImgsSync, fbVarsSync, fbOfferSync, fbSareeSync, fbGstSync);
          const normL = normalizeServerProduct(mergedL);
          const nextVars = sanitizeColorVariantsList([...normL.color_variants, savedProduct.id], normL.id);
          if (nextVars.length === normL.color_variants.length && nextVars.every((v, i) => v === normL.color_variants[i])) {
            continue;
          }
          if (productsColorVariantsColumnSupported) {
            const { error: lUpdErr } = await supabaseAdmin
              .from('products')
              .update({ color_variants: nextVars, updated_at: new Date().toISOString() })
              .eq('id', normL.id);
            if (lUpdErr && isMissingColorVariantsColumnError(lUpdErr)) {
              productsColorVariantsColumnSupported = false;
            }
          }
          if (!productsColorVariantsColumnSupported) {
            fbVariantUpdates[normL.id] = nextVars;
          }
          const updatedTarget = {
            ...normL,
            color_variants: nextVars,
            hidden: visForSync.hiddenProducts.includes(normL.id),
          };
          applyProductWriteThrough('upsert', updatedTarget, Date.now());
          updatedLinkedProducts.push(updatedTarget);
        }
        if (Object.keys(fbVariantUpdates).length > 0) {
          await persistFallbackProductColorVariantsUpdates(fbVariantUpdates);
        }
      }

      if (!isNewHidden && !savedProduct.out_of_stock && Number(savedProduct.stock_quantity || 0) > 0) {
        const effPrice =
          savedProduct.discount_price !== null &&
          savedProduct.discount_price > 0 &&
          savedProduct.discount_price < savedProduct.price
            ? savedProduct.discount_price
            : savedProduct.price;
        await emitCustomerStoreNotification({
          category: 'new_stock',
          badge: 'New Arrival',
          title: `New Stock · ${savedProduct.title}`,
          message: `Fresh in ${savedProduct.subcategory} (${savedProduct.sku}) · ₹${Number(effPrice || 0).toLocaleString('en-IN')}`,
          productId: savedProduct.id,
          productSku: savedProduct.sku,
          productImage: savedProduct.image_url,
          targetUrl: `/product.html?id=${encodeURIComponent(savedProduct.id)}`,
          tag: `new-stock:${savedProduct.id}`,
        }).catch(() => {});
      }
      await flushR2CatalogSync();
      res.status(201).json({ ok: true, product: savedProduct, updatedLinkedProducts, storeVersion, adminVersion });
    } catch (err) {
      console.error('Create product failed:', err);
      res.status(500).json({ error: 'Could not create product in Supabase.' });
    }
  });

  app.patch(
    '/api/admin/products/:id',
    requireConsoleAccess(['inventory', 'offers'], 'write'),
    async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const actor = (req as express.Request & { consoleActor?: ConsoleActor }).consoleActor!;
      const productId = String(req.params.id || '').trim();
      const body = (req.body || {}) as Record<string, unknown>;
      if (actor.role === 'staff' && !actor.permissions.inventory.write) {
        const offerAllowedFields = new Set([
          'offer_zone',
          'offerZone',
          'discount_price',
          'discountPrice',
          'discount_percent',
          'discountPercent',
        ]);
        const disallowedKeys = Object.keys(body).filter((k) => !offerAllowedFields.has(k));
        if (disallowedKeys.length > 0) {
          res.status(403).json({
            error: 'Your staff account only has Offers edit permission and cannot edit general inventory fields.',
          });
          return;
        }
      }

      const cachedAdminExisting =
        adminBootstrapCache?.data.products.find((p) => p.id === productId) || null;
      const canUseStoreCacheFallback =
        !cachedAdminExisting &&
        (body.cost_price !== undefined || body.costPrice !== undefined) &&
        (body.cost_gst_mode !== undefined || body.costGstMode !== undefined) &&
        body.description !== undefined;
      const cachedExisting =
        cachedAdminExisting ||
        (canUseStoreCacheFallback
          ? storeBootstrapCache?.data.products.find((p) => p.id === productId) || null
          : null);

      let baseRecord: Record<string, unknown>;
      let prevStockQty: number | null = null;
      let prevOutOfStock = false;
      let prevSizeStock: Record<string, number> = {};
      let prevImageUrl = '';
      let prevImages: string[] = [];
      let fallbackSettingsRow: Record<string, unknown> | null =
        rawSettingsCache && Date.now() - rawSettingsCache.cachedAt < STORE_BOOTSTRAP_CACHE_TTL_MS
          ? rawSettingsCache.row
          : null;

      if (cachedExisting) {
        prevStockQty = Number(cachedExisting.stock_quantity || 0);
        prevOutOfStock = Boolean(cachedExisting.out_of_stock);
        prevSizeStock =
          cachedExisting.size_stock && typeof cachedExisting.size_stock === 'object'
            ? { ...(cachedExisting.size_stock as Record<string, number>) }
            : {};
        prevImageUrl = String(cachedExisting.image_url || '').trim();
        const cachedGallery = Array.isArray((cachedExisting as { images?: unknown }).images)
          ? ((cachedExisting as { images: unknown[] }).images
              .map((u) => String(u || '').trim())
              .filter(Boolean))
          : [];
        prevImages =
          cachedGallery.length > 0 ? cachedGallery : prevImageUrl ? [prevImageUrl] : [];
        baseRecord = { ...cachedExisting, ...body, id: productId };
      } else {
        let existingFetch = await supabaseAdmin
          .from('products')
          .select(getProductColumns('detail'))
          .eq('id', productId)
          .limit(1)
          .maybeSingle();
        for (let attempt = 0; attempt < 5 && existingFetch.error && detectAndDisableUnsupportedProductColumn(existingFetch.error); attempt++) {
          existingFetch = await supabaseAdmin
            .from('products')
            .select(getProductColumns('detail'))
            .eq('id', productId)
            .limit(1)
            .maybeSingle();
        }
        if (existingFetch.error) throw existingFetch.error;
        if (!existingFetch.data) {
          res.status(404).json({ error: 'Product not found.' });
          return;
        }
        if (
          !fallbackSettingsRow &&
          (!productsImagesColumnSupported ||
            !productsOfferZoneColumnSupported ||
            !productsColorVariantsColumnSupported ||
            !productsSareeLengthColumnSupported ||
            !productsWithBlouseColumnSupported ||
            !productsGstCategoryColumnSupported ||
            !productsHsnCodeColumnSupported ||
            !productsCostPriceColumnSupported ||
            !productsCostGstModeColumnSupported)
        ) {
          fallbackSettingsRow = await fetchStoreSettingsRow(supabaseAdmin, 'admin').catch(() => null);
        }
        const fbMap = extractFallbackProductImagesMap(fallbackSettingsRow);
        const fbVarsMap = extractFallbackProductColorVariantsMap(fallbackSettingsRow);
        const fbOfferSet = extractFallbackOfferZoneSet(fallbackSettingsRow);
        const fbSareeAttrsMap = extractFallbackSareeAttrsMap(fallbackSettingsRow);
        const fbGstMap = extractFallbackProductGstMap(fallbackSettingsRow);
        const fbCostPricesMap = extractFallbackProductCostPricesMap(fallbackSettingsRow);
        const fbCostGstModesMap = extractFallbackProductCostGstModeMap(fallbackSettingsRow);
        const existingRec = mergeFallbackProductCostPriceRow(
          mergeFallbackProductImagesRow(
            existingFetch.data as Record<string, unknown>,
            fbMap,
            fbVarsMap,
            fbOfferSet,
            fbSareeAttrsMap,
            fbGstMap
          ),
          fbCostPricesMap,
          fbCostGstModesMap
        );
        prevStockQty = Number(existingRec.stock_quantity || 0);
        prevOutOfStock = Boolean(existingRec.out_of_stock);
        prevSizeStock =
          existingRec.size_stock && typeof existingRec.size_stock === 'object'
            ? { ...(existingRec.size_stock as Record<string, number>) }
            : {};
        prevImageUrl = String(existingRec.image_url || '').trim();
        const recGallery = Array.isArray(existingRec.images)
          ? existingRec.images.map((u) => String(u || '').trim()).filter(Boolean)
          : [];
        prevImages = recGallery.length > 0 ? recGallery : prevImageUrl ? [prevImageUrl] : [];
        baseRecord = { ...existingRec, ...body, id: productId };
      }

      if (body.images !== undefined && body.image_url === undefined) {
        baseRecord.image_url = '';
      } else if (body.images === undefined && body.image_url !== undefined) {
        const nextPrimary = String(body.image_url || '').trim();
        baseRecord.images = nextPrimary
          ? [nextPrimary, ...prevImages.filter((u) => u && u !== nextPrimary)]
          : [];
      }

      const merged = normalizeServerProduct(baseRecord);
      const offloadedGallery = await offloadProductGalleryToR2(merged.id, merged.images);
      merged.images = offloadedGallery.images;
      merged.image_url = offloadedGallery.image_url;

      const skuUnchangedInCache =
        Boolean(cachedExisting) &&
        String(cachedExisting!.sku || '').trim().toUpperCase() === merged.sku;

      if (typeof body.sku === 'string' && merged.sku && !skuUnchangedInCache) {
        const { data: conflictRows, error: conflictErr } = await supabaseAdmin
          .from('products')
          .select('id, sku')
          .ilike('sku', merged.sku)
          .neq('id', productId)
          .limit(1);
        if (conflictErr) throw conflictErr;
        if (conflictRows && conflictRows.length > 0) {
          res.status(409).json({
            error: `SKU "${merged.sku}" is already assigned to another product. Every product must have a unique SKU code.`,
          });
          return;
        }
      }

      let prevColorVariants: string[] = [];
      if (cachedExisting) {
        prevColorVariants = sanitizeColorVariantsList((cachedExisting as { color_variants?: unknown }).color_variants, productId);
      } else {
        const fbVarsExisting = extractFallbackProductColorVariantsMap(fallbackSettingsRow);
        prevColorVariants = sanitizeColorVariantsList(baseRecord.color_variants ?? fbVarsExisting[productId], productId);
      }
      if (!cachedExisting && fallbackSettingsRow) {
        const fbVarsExisting = extractFallbackProductColorVariantsMap(fallbackSettingsRow);
        if (sanitizeColorVariantsList(baseRecord.color_variants, productId).length === 0 && fbVarsExisting[productId]) {
          baseRecord.color_variants = fbVarsExisting[productId];
        }
      }

      const updateFields: Record<string, unknown> = {
        sku: merged.sku,
        category: merged.category,
        subcategory: merged.subcategory,
        title: merged.title,
        fabric: merged.fabric,
        price: merged.price,
        discount_price: merged.discount_price,
        discount_percent: merged.discount_percent,
        stock_quantity: merged.stock_quantity,
        sizes: merged.sizes,
        size_stock: merged.size_stock,
        size_prices: merged.size_prices,
        image_url: merged.image_url,
        ...(productsImagesColumnSupported ? { images: merged.images } : {}),
        ...(productsColorVariantsColumnSupported ? { color_variants: merged.color_variants } : {}),
        ...(productsOfferZoneColumnSupported ? { offer_zone: merged.offer_zone } : {}),
        ...(productsSareeLengthColumnSupported ? { saree_length: merged.saree_length } : {}),
        ...(productsWithBlouseColumnSupported ? { with_blouse: merged.with_blouse } : {}),
        ...(productsGstCategoryColumnSupported ? { gst_category_id: merged.gst_category_id } : {}),
        ...(productsHsnCodeColumnSupported ? { hsn_code: merged.hsn_code } : {}),
        ...(productsCostPriceColumnSupported ? { cost_price: merged.cost_price } : {}),
        ...(productsCostGstModeColumnSupported ? { cost_gst_mode: merged.cost_gst_mode } : {}),
        out_of_stock: merged.out_of_stock,
        updated_at: new Date().toISOString(),
      };
      if (body.description !== undefined) {
        updateFields.description = merged.description;
      }

      const hasVisibilityPatch = body.hidden !== undefined || body.published !== undefined;
      const nextHiddenInput =
        body.hidden !== undefined
          ? Boolean(body.hidden)
          : body.published !== undefined
            ? !Boolean(body.published)
            : undefined;

      const needSettingsForUpdate =
        hasVisibilityPatch ||
        body.color_variants !== undefined ||
        body.colorVariants !== undefined ||
        (!cachedExisting && !rawSettingsCache);

      let [updateRes, fetchedSettings] = await Promise.all([
        supabaseAdmin
          .from('products')
          .update(stripUnsupportedProductFields(updateFields))
          .eq('id', productId)
          .select(getProductColumns('detail'))
          .maybeSingle(),
        needSettingsForUpdate ? getCachedAdminSettingsRow() : Promise.resolve(null),
      ]);

      for (let attempt = 0; attempt < 10 && updateRes.error && detectAndDisableUnsupportedProductColumn(updateRes.error); attempt++) {
        updateRes = await supabaseAdmin
          .from('products')
          .update(stripUnsupportedProductFields(updateFields))
          .eq('id', productId)
          .select(getProductColumns('detail'))
          .maybeSingle();
      }

      const { data, error } = updateRes;
      if (error) throw error;
      if (!data) {
        res.status(404).json({ error: 'Product not found.' });
        return;
      }

      if (!productsImagesColumnSupported) {
        await persistFallbackProductImagesUpdates({ [productId]: merged.images });
        rawSettingsCache = null;
      }
      if (!productsColorVariantsColumnSupported && (body.color_variants !== undefined || body.colorVariants !== undefined)) {
        await persistFallbackProductColorVariantsUpdates({ [productId]: merged.color_variants });
        rawSettingsCache = null;
      }
      if (!productsOfferZoneColumnSupported && (body.offer_zone !== undefined || body.offerZone !== undefined)) {
        await persistFallbackOfferZoneUpdates({ [productId]: merged.offer_zone });
        rawSettingsCache = null;
      }
      if (!productsSareeLengthColumnSupported || !productsWithBlouseColumnSupported) {
        await persistFallbackSareeAttrsUpdates({
          [productId]:
            merged.category === 'saree'
              ? { saree_length: merged.saree_length, with_blouse: merged.with_blouse }
              : null,
        });
        rawSettingsCache = null;
      }
      if (
        (!productsCostPriceColumnSupported && (body.cost_price !== undefined || body.costPrice !== undefined)) ||
        (!productsCostGstModeColumnSupported && (body.cost_gst_mode !== undefined || body.costGstMode !== undefined))
      ) {
        await persistFallbackProductCostPricesUpdates(
          !productsCostPriceColumnSupported && (body.cost_price !== undefined || body.costPrice !== undefined)
            ? { [productId]: merged.cost_price }
            : {},
          !productsCostGstModeColumnSupported && (body.cost_gst_mode !== undefined || body.costGstMode !== undefined)
            ? { [productId]: merged.cost_gst_mode }
            : {}
        );
        rawSettingsCache = null;
      }
      if (
        (!productsGstCategoryColumnSupported || !productsHsnCodeColumnSupported) &&
        (body.gst_category_id !== undefined ||
          body.gstCategoryId !== undefined ||
          body.hsn_code !== undefined ||
          body.hsnCode !== undefined)
      ) {
        await persistFallbackProductGstUpdates({
          [productId]: {
            gst_category_id: merged.gst_category_id,
            hsn_code: merged.hsn_code,
          },
        });
        rawSettingsCache = null;
      }
      await syncProductImagesTable(productId, merged.images);
      const savedRec = data as Record<string, unknown>;
      const savedBase = normalizeServerProduct({
        ...savedRec,
        ...(!productsImagesColumnSupported ? { images: merged.images, image_url: merged.image_url } : {}),
        ...(!productsColorVariantsColumnSupported ? { color_variants: merged.color_variants } : {}),
        ...(!productsOfferZoneColumnSupported ? { offer_zone: merged.offer_zone } : {}),
        ...(!productsSareeLengthColumnSupported ? { saree_length: merged.saree_length } : {}),
        ...(!productsWithBlouseColumnSupported ? { with_blouse: merged.with_blouse } : {}),
        ...(!productsGstCategoryColumnSupported ? { gst_category_id: merged.gst_category_id } : {}),
        ...(!productsHsnCodeColumnSupported ? { hsn_code: merged.hsn_code } : {}),
        ...(!productsCostPriceColumnSupported ? { cost_price: merged.cost_price } : {}),
        ...(!productsCostGstModeColumnSupported ? { cost_gst_mode: merged.cost_gst_mode } : {}),
      });
      const settingsForVisCheck = fetchedSettings || fallbackSettingsRow || rawSettingsCache?.row || null;
      const prevProductHidden =
        cachedExisting && typeof (cachedExisting as { hidden?: boolean }).hidden === 'boolean'
          ? Boolean((cachedExisting as { hidden?: boolean }).hidden)
          : settingsForVisCheck
            ? extractVisibilityFromSettingsRow(settingsForVisCheck).hiddenProducts.includes(productId)
            : false;
      let isProductHidden = prevProductHidden;
      if (hasVisibilityPatch && nextHiddenInput !== undefined) {
        isProductHidden = nextHiddenInput;
        const settingsForVisUpdate =
          settingsForVisCheck || (await fetchStoreSettingsRow(supabaseAdmin, 'admin').catch(() => null));
        if (settingsForVisUpdate) {
          const vis = extractVisibilityFromSettingsRow(settingsForVisUpdate);
          const nextHiddenProds = isProductHidden
            ? sanitizeVisibilityList([...vis.hiddenProducts, productId])
            : vis.hiddenProducts.filter((id) => id !== productId);
          const changed =
            nextHiddenProds.length !== vis.hiddenProducts.length ||
            nextHiddenProds.some((id, idx) => id !== vis.hiddenProducts[idx]);
          if (changed) {
            await persistVisibilityUpdate(settingsForVisUpdate, {
              hiddenCategories: vis.hiddenCategories,
              hiddenProducts: nextHiddenProds,
            });
          }
        }
      }

      const savedProduct = { ...savedBase, hidden: isProductHidden };
      const keptSet = new Set(savedProduct.images);
      const removedImageUrls = Array.from(
        new Set([...prevImages, prevImageUrl].map((u) => String(u || '').trim()).filter(Boolean))
      ).filter((u) => !keptSet.has(u));
      if (removedImageUrls.length > 0) {
        await deleteR2MediaUrlsIfUnused(removedImageUrls).catch(() => {});
      }
      const updatedMs =
        toTsMs((data as Record<string, unknown>).updated_at) ||
        toTsMs((data as Record<string, unknown>).created_at);
      applyProductWriteThrough('upsert', savedProduct, updatedMs);

      const updatedLinkedProducts: Array<ReturnType<typeof normalizeServerProduct> & { hidden?: boolean }> = [];
      if (body.color_variants !== undefined || body.colorVariants !== undefined) {
        const prevSet = new Set(prevColorVariants);
        const nextSet = new Set(savedProduct.color_variants);
        const addedIds = savedProduct.color_variants.filter((id) => id !== productId && !prevSet.has(id));
        const removedIds = prevColorVariants.filter((id) => id !== productId && !nextSet.has(id));
        const affectedIds = Array.from(new Set([...addedIds, ...removedIds]));
        if (affectedIds.length > 0) {
          const settingsForSync = fetchedSettings || (await getCachedAdminSettingsRow().catch(() => null));
          const visForSync = extractVisibilityFromSettingsRow(settingsForSync);
          const fbImgsSync = extractFallbackProductImagesMap(settingsForSync);
          const fbVarsSync = extractFallbackProductColorVariantsMap(settingsForSync);
          const fbOfferSync = extractFallbackOfferZoneSet(settingsForSync);
          const fbSareeSync = extractFallbackSareeAttrsMap(settingsForSync);
          const fbGstSync = extractFallbackProductGstMap(settingsForSync);
          let linkedRowsRes = await supabaseAdmin
            .from('products')
            .select(getProductColumns('list'))
            .in('id', affectedIds);
          for (let attempt = 0; attempt < 5 && linkedRowsRes.error && detectAndDisableUnsupportedProductColumn(linkedRowsRes.error); attempt++) {
            linkedRowsRes = await supabaseAdmin
              .from('products')
              .select(getProductColumns('list'))
              .in('id', affectedIds);
          }
          const addedSet = new Set(addedIds);
          const fbVariantUpdates: Record<string, string[] | null> = {};
          for (const lRow of (linkedRowsRes.data || []) as Array<Record<string, unknown>>) {
            const mergedL = mergeFallbackProductImagesRow(lRow, fbImgsSync, fbVarsSync, fbOfferSync, fbSareeSync, fbGstSync);
            const normL = normalizeServerProduct(mergedL);
            const nextVars = addedSet.has(normL.id)
              ? sanitizeColorVariantsList([...normL.color_variants, productId], normL.id)
              : normL.color_variants.filter((id) => id !== productId);
            if (nextVars.length === normL.color_variants.length && nextVars.every((v, i) => v === normL.color_variants[i])) {
              continue;
            }
            if (productsColorVariantsColumnSupported) {
              const { error: lUpdErr } = await supabaseAdmin
                .from('products')
                .update({ color_variants: nextVars, updated_at: new Date().toISOString() })
                .eq('id', normL.id);
              if (lUpdErr && isMissingColorVariantsColumnError(lUpdErr)) {
                productsColorVariantsColumnSupported = false;
              }
            }
            if (!productsColorVariantsColumnSupported) {
              fbVariantUpdates[normL.id] = nextVars;
            }
            const updatedTarget = {
              ...normL,
              color_variants: nextVars,
              hidden: visForSync.hiddenProducts.includes(normL.id),
            };
            applyProductWriteThrough('upsert', updatedTarget, Date.now());
            updatedLinkedProducts.push(updatedTarget);
          }
          if (Object.keys(fbVariantUpdates).length > 0) {
            await persistFallbackProductColorVariantsUpdates(fbVariantUpdates);
          }
        }
      }

      if (prevStockQty !== null) {
        const nextQty = Number(savedProduct.stock_quantity || 0);
        if (prevStockQty > 0 && nextQty <= 0) {
          void sendAdminWebPush({
            category: 'restock',
            severity: 'rose',
            badge: 'Out of Stock',
            title: `Out of Stock Alert · ${savedProduct.sku} ${savedProduct.title}`,
            body: `${savedProduct.category === 'saree' ? 'Saree' : 'Blouse'} stock reached 0. Tap to restock.`,
            tag: `oos-transition:${savedProduct.id}:${nextQty}`,
            productId: savedProduct.id,
            taskType: 'product_restock',
            url: `/admin.html?productId=${encodeURIComponent(savedProduct.id)}#inventory`,
          }).catch(() => {});
        } else if (prevStockQty > 1 && nextQty === 1) {
          void sendAdminWebPush({
            category: 'restock',
            severity: 'amber',
            badge: 'Low Stock',
            title: `Low Stock Alert · ${savedProduct.sku} ${savedProduct.title}`,
            body: `Only 1 unit remaining. Tap to update inventory.`,
            tag: `low-transition:${savedProduct.id}:${nextQty}`,
            productId: savedProduct.id,
            taskType: 'product_restock',
            url: `/admin.html?productId=${encodeURIComponent(savedProduct.id)}#inventory`,
          }).catch(() => {});
        }

        const nextSizesObj =
          savedProduct.size_stock && typeof savedProduct.size_stock === 'object'
            ? (savedProduct.size_stock as Record<string, number>)
            : {};
        const wasAvailable = !prevOutOfStock && prevStockQty > 0;
        const isNowOutOfStock = Boolean(savedProduct.out_of_stock) || nextQty <= 0;
        const becameOutOfStock = wasAvailable && isNowOutOfStock;
        const outOfStockSizes = Object.keys(prevSizeStock).filter(
          (sz) => Number(prevSizeStock[sz] || 0) > 0 && Number(nextSizesObj[sz] || 0) <= 0
        );
        const restockedSizes = Object.keys(nextSizesObj).filter(
          (sz) => Number(prevSizeStock[sz] || 0) <= 0 && Number(nextSizesObj[sz] || 0) > 0
        );
        const cameBackInStock = (prevStockQty <= 0 || prevOutOfStock) && !savedProduct.out_of_stock && nextQty > 0;
        const addedMoreStock =
          !savedProduct.out_of_stock &&
          nextQty > 0 &&
          (restockedSizes.length > 0 || (nextQty > prevStockQty && outOfStockSizes.length === 0));

        if (isProductHidden) {
          await removeCustomerStockNotificationsForProduct(savedProduct.id).catch(() => {});
        } else {
          if (becameOutOfStock) {
            await emitCustomerStoreNotification({
              category: 'out_of_stock',
              badge: 'Out of Stock',
              title: `Out of Stock · ${savedProduct.title}`,
              message: `${savedProduct.subcategory} (${savedProduct.sku}) is currently out of stock.`,
              productId: savedProduct.id,
              productSku: savedProduct.sku,
              productImage: savedProduct.image_url,
              targetUrl: `/product.html?id=${encodeURIComponent(savedProduct.id)}`,
              tag: `oos:${savedProduct.id}`,
            }).catch(() => {});
          } else if (isNowOutOfStock) {
            await removeCustomerStockNotificationsForProduct(savedProduct.id, [
              'new_stock',
              'restock',
            ]).catch(() => {});
          } else if (cameBackInStock || addedMoreStock) {
            const sizeHint =
              restockedSizes.length > 0 ? ` (Sizes: ${restockedSizes.join(', ')})` : '';
            const restockMessage = cameBackInStock
              ? `${savedProduct.subcategory} (${savedProduct.sku})${sizeHint} is back in stock now.`
              : `${savedProduct.subcategory} (${savedProduct.sku})${sizeHint} has been restocked and is available now.`;
            await emitCustomerStoreNotification({
              category: 'restock',
              badge: cameBackInStock ? 'Back in Stock' : 'Restocked',
              title: `${cameBackInStock ? 'Back in Stock' : 'Restock Update'} · ${savedProduct.title}`,
              message: restockMessage,
              productId: savedProduct.id,
              productSku: savedProduct.sku,
              productImage: savedProduct.image_url,
              targetUrl: `/product.html?id=${encodeURIComponent(savedProduct.id)}`,
              tag: `restock:${savedProduct.id}:${nextQty}`,
            }).catch(() => {});
          } else if (savedProduct.category === 'blouse' && outOfStockSizes.length > 0) {
            await emitCustomerStoreNotification({
              category: 'out_of_stock',
              badge: 'Size Out of Stock',
              title: `Size Out of Stock · ${savedProduct.title}`,
              message: `${savedProduct.subcategory} (${savedProduct.sku}) — ${outOfStockSizes.join(', ')} ${outOfStockSizes.length === 1 ? 'size is' : 'sizes are'} currently out of stock.`,
              productId: savedProduct.id,
              productSku: savedProduct.sku,
              productImage: savedProduct.image_url,
              targetUrl: `/product.html?id=${encodeURIComponent(savedProduct.id)}`,
              tag: `oos-size:${savedProduct.id}:${outOfStockSizes.join(',')}`,
            }).catch(() => {});
          }
        }
      }

      const justPublished = prevProductHidden && !isProductHidden;
      if (isProductHidden) {
        await removeCustomerStockNotificationsForProduct(savedProduct.id).catch(() => {});
      } else if (justPublished && !savedProduct.out_of_stock && Number(savedProduct.stock_quantity || 0) > 0) {
        const effPrice =
          savedProduct.discount_price !== null &&
          savedProduct.discount_price > 0 &&
          savedProduct.discount_price < savedProduct.price
            ? savedProduct.discount_price
            : savedProduct.price;
        await emitCustomerStoreNotification({
          category: 'new_stock',
          badge: 'New Arrival',
          title: `New Stock · ${savedProduct.title}`,
          message: `Fresh in ${savedProduct.subcategory} (${savedProduct.sku}) · ₹${Number(effPrice || 0).toLocaleString('en-IN')}`,
          productId: savedProduct.id,
          productSku: savedProduct.sku,
          productImage: savedProduct.image_url,
          targetUrl: `/product.html?id=${encodeURIComponent(savedProduct.id)}`,
          tag: `new-stock:${savedProduct.id}`,
        }).catch(() => {});
      }

      await flushR2CatalogSync();
      res.json({ ok: true, product: savedProduct, updatedLinkedProducts, storeVersion, adminVersion });
    } catch (err) {
      console.error('Update product failed:', err);
      res.status(500).json({ error: 'Could not update product in Supabase.' });
    }
  });

  app.delete('/api/admin/products/:id', requireConsoleAccess('inventory', 'write'), async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const productId = String(req.params.id || '').trim();
      const cachedProduct =
        adminBootstrapCache?.data.products.find((p) => p.id === productId) ||
        storeBootstrapCache?.data.products.find((p) => p.id === productId);
      const skipSettingsFetch = cachedProduct !== undefined && !cachedProduct.hidden;

      const prodImgCols = (productsImagesColumnSupported ? 'id, image_url, images' : 'id, image_url') as '*';
      let existingProdFetch = await supabaseAdmin
        .from('products')
        .select(prodImgCols)
        .eq('id', productId)
        .maybeSingle();
      if (existingProdFetch.error && isMissingImagesColumnError(existingProdFetch.error)) {
        productsImagesColumnSupported = false;
        existingProdFetch = await supabaseAdmin
          .from('products')
          .select('id, image_url' as '*')
          .eq('id', productId)
          .maybeSingle();
      }
      const existingProdRow = existingProdFetch.data as Record<string, unknown> | null;
      const targetImageUrls = new Set<string>();
      const addTargetImg = (val: unknown) => {
        const u = String(val || '').trim();
        if (u) targetImageUrls.add(u);
      };
      addTargetImg(existingProdRow?.image_url);
      if (Array.isArray(existingProdRow?.images)) {
        existingProdRow.images.forEach(addTargetImg);
      }
      addTargetImg(cachedProduct?.image_url);
      if (Array.isArray((cachedProduct as { images?: unknown } | undefined)?.images)) {
        ((cachedProduct as { images: unknown[] }).images).forEach(addTargetImg);
      }

      const [deleteRes, settingsRow] = await Promise.all([
        supabaseAdmin.from('products').delete().eq('id', productId),
        skipSettingsFetch &&
        productsImagesColumnSupported &&
        productsOfferZoneColumnSupported &&
        productsColorVariantsColumnSupported &&
        productsSareeLengthColumnSupported &&
        productsWithBlouseColumnSupported
          ? Promise.resolve(null)
          : getCachedAdminSettingsRow().catch(() => null),
      ]);
      if (deleteRes.error) throw deleteRes.error;

      if (settingsRow) {
        const fbMap = extractFallbackProductImagesMap(settingsRow);
        if (fbMap[productId]) {
          fbMap[productId].forEach(addTargetImg);
          await persistFallbackProductImagesUpdates({ [productId]: null });
        }
        const fbVarMap = extractFallbackProductColorVariantsMap(settingsRow);
        const fbVarUpdates: Record<string, string[] | null> = {};
        if (fbVarMap[productId]) fbVarUpdates[productId] = null;
        Object.entries(fbVarMap).forEach(([otherId, list]) => {
          if (otherId !== productId && list.includes(productId)) {
            fbVarUpdates[otherId] = list.filter((id) => id !== productId);
          }
        });
        if (Object.keys(fbVarUpdates).length > 0) {
          await persistFallbackProductColorVariantsUpdates(fbVarUpdates);
        }
        const fbOfferSet = extractFallbackOfferZoneSet(settingsRow);
        if (fbOfferSet.has(productId)) {
          await persistFallbackOfferZoneUpdates({ [productId]: false });
        }
        const fbSareeMap = extractFallbackSareeAttrsMap(settingsRow);
        if (fbSareeMap[productId]) {
          await persistFallbackSareeAttrsUpdates({ [productId]: null });
        }
        const fbCostMap = extractFallbackProductCostPricesMap(settingsRow);
        if (Object.prototype.hasOwnProperty.call(fbCostMap, productId)) {
          await persistFallbackProductCostPricesUpdates({ [productId]: null });
        }
        const fbGstMap = extractFallbackProductGstMap(settingsRow);
        if (Object.prototype.hasOwnProperty.call(fbGstMap, productId)) {
          await persistFallbackProductGstUpdates({ [productId]: null });
        }
        try {
          const vis = extractVisibilityFromSettingsRow(settingsRow);
          if (vis.hiddenProducts.includes(productId)) {
            await persistVisibilityUpdate(settingsRow, {
              hiddenCategories: vis.hiddenCategories,
              hiddenProducts: vis.hiddenProducts.filter((id) => id !== productId),
            });
          }
        } catch (_) {}
      }

      // Clean up dangling references to deleted product from any linked colour variants
      const referencingCached = (
        adminBootstrapCache?.data.products ||
        storeBootstrapCache?.data.products ||
        []
      ).filter((p) => p.id !== productId && Array.isArray(p.color_variants) && p.color_variants.includes(productId));
      for (const refProd of referencingCached) {
        const nextVars = refProd.color_variants.filter((id) => id !== productId);
        if (productsColorVariantsColumnSupported) {
          const { error: cleanErr } = await supabaseAdmin
            .from('products')
            .update({ color_variants: nextVars, updated_at: new Date().toISOString() })
            .eq('id', refProd.id);
          if (cleanErr && isMissingColorVariantsColumnError(cleanErr)) {
            productsColorVariantsColumnSupported = false;
          }
        }
        applyProductWriteThrough('upsert', { ...refProd, description: '', color_variants: nextVars }, Date.now());
      }

      const deletedR2Images =
        targetImageUrls.size > 0
          ? await deleteR2MediaUrlsIfUnused(Array.from(targetImageUrls)).catch(() => 0)
          : 0;

      applyProductWriteThrough('delete', productId);
      await removeCustomerStockNotificationsForProduct(productId).catch(() => {});
      await flushR2CatalogSync();
      res.json({ ok: true, deletedR2Images, storeVersion, adminVersion });
    } catch (err) {
      console.error('Delete product failed:', err);
      res.status(500).json({ error: 'Could not delete product from Supabase.' });
    }
  });

  app.post('/api/admin/products/restore-defaults', requireConsoleAccess('inventory', 'write'), async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const rawProducts: Array<Record<string, unknown>> = Array.isArray(req.body?.products)
        ? (req.body.products as Array<Record<string, unknown>>)
        : [];
      const normalized = rawProducts.map((p) => normalizeServerProduct(p));
      if (isR2Configured()) {
        for (const item of normalized) {
          const offloaded = await offloadProductGalleryToR2(item.id, item.images);
          item.images = offloaded.images;
          item.image_url = offloaded.image_url;
        }
      }
      if (normalized.length > 0) {
        const buildRows = () => normalized.map((item) => stripUnsupportedProductFields(item));
        let { error } = await supabaseAdmin
          .from('products')
          .upsert(buildRows(), { onConflict: 'id' });
        for (let attempt = 0; attempt < 10 && error && detectAndDisableUnsupportedProductColumn(error); attempt++) {
          const retry = await supabaseAdmin.from('products').upsert(buildRows(), { onConflict: 'id' });
          error = retry.error;
        }
        if (error) throw error;
        if (!productsImagesColumnSupported) {
          const fbUpdates: Record<string, string[] | null> = {};
          normalized.forEach((item) => {
            if (item.images.length > 1) fbUpdates[item.id] = item.images;
          });
          if (Object.keys(fbUpdates).length > 0) {
            await persistFallbackProductImagesUpdates(fbUpdates);
          }
        }
        if (!productsColorVariantsColumnSupported) {
          const fbVarUpdates: Record<string, string[] | null> = {};
          normalized.forEach((item) => {
            if (item.color_variants.length > 0) fbVarUpdates[item.id] = item.color_variants;
          });
          if (Object.keys(fbVarUpdates).length > 0) {
            await persistFallbackProductColorVariantsUpdates(fbVarUpdates);
          }
        }
        if (!productsSareeLengthColumnSupported || !productsWithBlouseColumnSupported) {
          const fbSareeUpdates: Record<string, { saree_length?: string; with_blouse?: boolean } | null> = {};
          normalized.forEach((item) => {
            if (item.category === 'saree') {
              fbSareeUpdates[item.id] = { saree_length: item.saree_length, with_blouse: item.with_blouse };
            }
          });
          if (Object.keys(fbSareeUpdates).length > 0) {
            await persistFallbackSareeAttrsUpdates(fbSareeUpdates);
          }
        }
        await Promise.all(normalized.map((item) => syncProductImagesTable(item.id, item.images)));
      }
      notifyStoreDataChanged('catalog-updated');
      await flushR2CatalogSync();
      res.json({ ok: true, count: normalized.length, storeVersion, adminVersion });
    } catch (err) {
      console.error('Restore defaults failed:', err);
      res.status(500).json({ error: 'Could not restore default products in Supabase.' });
    }
  });

  // Categories CRUD
  app.post('/api/admin/categories', requireConsoleAccess('inventory', 'write'), async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const type = req.body?.type === 'saree' ? 'saree' : 'blouse';
      const name = String(req.body?.name || '').trim();
      let imageUrl = String(req.body?.imageUrl || '').trim();
      const hasVisibilityArg = req.body?.hidden !== undefined || req.body?.published !== undefined;
      const isHidden =
        req.body?.hidden !== undefined
          ? Boolean(req.body.hidden)
          : req.body?.published !== undefined
            ? !Boolean(req.body.published)
            : false;
      if (!name) {
        res.status(400).json({ error: 'Category name is required.' });
        return;
      }
      const catId = slugifyId(`cat-${type}`, name);
      if (imageUrl.startsWith('data:image/') && isR2Configured()) {
        imageUrl = await offloadImageDataUriToR2(imageUrl, 'categories', catId);
      }
      const { error } = await supabaseAdmin.from('categories').upsert(
        {
          id: catId,
          type,
          name,
          image_url: imageUrl,
        },
        { onConflict: 'type,name' }
      );
      if (error) throw error;

      let nextHiddenCats: string[] | undefined;
      if (hasVisibilityArg) {
        const currentSettings = await getCachedAdminSettingsRow();
        const vis = extractVisibilityFromSettingsRow(currentSettings);
        const catKey = `${type}::${name}`;
        nextHiddenCats = isHidden
          ? sanitizeVisibilityList([...vis.hiddenCategories, catKey])
          : vis.hiddenCategories.filter((k) => k !== catKey);
        const visChanged =
          nextHiddenCats.length !== vis.hiddenCategories.length ||
          nextHiddenCats.some((k, idx) => k !== vis.hiddenCategories[idx]);
        if (visChanged) {
          await persistVisibilityUpdate(currentSettings, {
            hiddenCategories: nextHiddenCats,
            hiddenProducts: vis.hiddenProducts,
          });
        }
      }

      applyCategoryWriteThrough('upsert', {
        type,
        name,
        imageUrl,
        ...(nextHiddenCats ? { hiddenCategories: nextHiddenCats } : {}),
      });
      await flushR2CatalogSync();
      res.status(201).json({
        ok: true,
        imageUrl,
        ...(nextHiddenCats ? { hiddenCategories: nextHiddenCats } : {}),
        storeVersion,
        adminVersion,
      });
    } catch (err) {
      console.error('Create category failed:', err);
      res.status(500).json({ error: 'Could not save category in Supabase.' });
    }
  });

  app.patch('/api/admin/categories', requireConsoleAccess('inventory', 'write'), async (req, res) => {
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

      const [catRes, prodRes, currentSettings] = await Promise.all([
        supabaseAdmin
          .from('categories')
          .update({ name: newName })
          .eq('type', type)
          .eq('name', oldName),
        supabaseAdmin
          .from('products')
          .update({ subcategory: newName })
          .eq('category', type)
          .eq('subcategory', oldName),
        getCachedAdminSettingsRow().catch(() => null),
      ]);
      if (catRes.error) throw catRes.error;
      if (prodRes.error) throw prodRes.error;

      let nextHiddenCats: string[] | undefined;
      if (currentSettings) {
        try {
          const vis = extractVisibilityFromSettingsRow(currentSettings);
          const oldKey = `${type}::${oldName}`;
          const newKey = `${type}::${newName}`;
          if (vis.hiddenCategories.includes(oldKey)) {
            nextHiddenCats = sanitizeVisibilityList(
              vis.hiddenCategories.map((k) => (k === oldKey ? newKey : k))
            );
            await persistVisibilityUpdate(currentSettings, {
              hiddenCategories: nextHiddenCats,
              hiddenProducts: vis.hiddenProducts,
            });
          }
        } catch (_) {}
      }

      applyCategoryWriteThrough('rename', {
        type,
        oldName,
        newName,
        hiddenCategories: nextHiddenCats,
      });
      await flushR2CatalogSync();
      res.json({ ok: true, storeVersion, adminVersion });
    } catch (err) {
      console.error('Rename category failed:', err);
      res.status(500).json({ error: 'Could not rename category in Supabase.' });
    }
  });

  app.delete('/api/admin/categories', requireConsoleAccess('inventory', 'write'), async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const type = req.body?.type === 'saree' ? 'saree' : 'blouse';
      const name = String(req.body?.name || '').trim();
      const fallbackName = String(req.body?.fallbackName || '').trim();
      const deleteProducts = Boolean(req.body?.deleteProducts);
      if (!name) {
        res.status(400).json({ error: 'Category name is required.' });
        return;
      }

      // Inspect category image + (when deleting whole category) all products under it before deletion
      const catProdCols = (productsImagesColumnSupported ? 'id, image_url, images' : 'id, image_url') as '*';
      let [catImgRes, catProductsRes] = await Promise.all([
        supabaseAdmin
          .from('categories')
          .select('id, image_url')
          .eq('type', type)
          .eq('name', name)
          .limit(5),
        deleteProducts
          ? supabaseAdmin
              .from('products')
              .select(catProdCols)
              .eq('category', type)
              .eq('subcategory', name)
              .limit(1000)
          : Promise.resolve({ data: [] as Array<Record<string, unknown>>, error: null }),
      ]);
      if (catProductsRes.error && isMissingImagesColumnError(catProductsRes.error)) {
        productsImagesColumnSupported = false;
        catProductsRes = await supabaseAdmin
          .from('products')
          .select('id, image_url' as '*')
          .eq('category', type)
          .eq('subcategory', name)
          .limit(1000);
      }
      if (catImgRes.error) throw catImgRes.error;
      if (catProductsRes.error) throw catProductsRes.error;

      const candidateImageUrls: string[] = [];
      for (const row of catImgRes.data || []) {
        const u = String((row as Record<string, unknown>).image_url || '').trim();
        if (u) candidateImageUrls.push(u);
      }
      const deletedProductIds = new Set<string>();
      if (deleteProducts) {
        for (const row of catProductsRes.data || []) {
          const rec = row as Record<string, unknown>;
          const pid = String(rec.id || '').trim();
          if (pid) deletedProductIds.add(pid);
          const u = String(rec.image_url || '').trim();
          if (u) candidateImageUrls.push(u);
          if (Array.isArray(rec.images)) {
            rec.images.forEach((img) => {
              const clean = String(img || '').trim();
              if (clean) candidateImageUrls.push(clean);
            });
          }
        }
      }

      const [productsRes, deleteCatRes, currentSettings] = await Promise.all([
        deleteProducts
          ? supabaseAdmin
              .from('products')
              .delete()
              .eq('category', type)
              .eq('subcategory', name)
          : fallbackName && fallbackName !== name
            ? supabaseAdmin
                .from('products')
                .update({ subcategory: fallbackName })
                .eq('category', type)
                .eq('subcategory', name)
            : Promise.resolve({ error: null }),
        supabaseAdmin.from('categories').delete().eq('type', type).eq('name', name),
        getCachedAdminSettingsRow().catch(() => null),
      ]);
      if (productsRes.error) throw productsRes.error;
      if (deleteCatRes.error) throw deleteCatRes.error;

      let nextHiddenCats: string[] | undefined;
      if (currentSettings) {
        if (deleteProducts && deletedProductIds.size > 0) {
          const fbMap = extractFallbackProductImagesMap(currentSettings);
          const fbRemovals: Record<string, string[] | null> = {};
          deletedProductIds.forEach((pid) => {
            if (fbMap[pid]) {
              fbMap[pid].forEach((u) => {
                if (u) candidateImageUrls.push(u);
              });
              fbRemovals[pid] = null;
            }
          });
          if (Object.keys(fbRemovals).length > 0) {
            await persistFallbackProductImagesUpdates(fbRemovals);
          }
        }
        try {
          const vis = extractVisibilityFromSettingsRow(currentSettings);
          const catKey = `${type}::${name}`;
          const catWasHidden = vis.hiddenCategories.includes(catKey);
          const nextHiddenProds = deleteProducts && deletedProductIds.size > 0
            ? vis.hiddenProducts.filter((id) => !deletedProductIds.has(id))
            : vis.hiddenProducts;
          const prodVisChanged = nextHiddenProds.length !== vis.hiddenProducts.length;
          if (catWasHidden || prodVisChanged) {
            nextHiddenCats = vis.hiddenCategories.filter((k) => k !== catKey);
            await persistVisibilityUpdate(currentSettings, {
              hiddenCategories: nextHiddenCats,
              hiddenProducts: nextHiddenProds,
            });
          }
        } catch (_) {}
      }

      const deletedR2Images = await deleteR2MediaUrlsIfUnused(candidateImageUrls).catch(() => 0);

      applyCategoryWriteThrough('delete', {
        type,
        name,
        fallbackName,
        deleteProducts,
        hiddenCategories: nextHiddenCats,
      });
      if (deleteProducts) {
        notifyStoreDataChanged('catalog-updated', undefined, { skipR2Publish: true });
      }
      await flushR2CatalogSync();
      res.json({
        ok: true,
        deletedProductsCount: deletedProductIds.size,
        deletedR2Images,
        storeVersion,
        adminVersion,
      });
    } catch (err) {
      console.error('Delete category failed:', err);
      res.status(500).json({ error: 'Could not delete category from Supabase.' });
    }
  });

  app.put('/api/admin/categories/visibility', requireConsoleAccess('inventory', 'write'), async (req, res) => {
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
      const currentSettings = await getCachedAdminSettingsRow();
      const vis = extractVisibilityFromSettingsRow(currentSettings);
      const nextHiddenCats = hidden
        ? sanitizeVisibilityList([...vis.hiddenCategories, catKey])
        : vis.hiddenCategories.filter((k) => k !== catKey);
      const nextVis: StoreVisibilityState = {
        hiddenCategories: nextHiddenCats,
        hiddenProducts: vis.hiddenProducts,
      };
      await persistVisibilityUpdate(currentSettings, nextVis);

      applyCategoryWriteThrough('visibility', {
        type,
        name,
        hiddenCategories: nextVis.hiddenCategories,
      });
      await flushR2CatalogSync();
      res.json({ ok: true, hiddenCategories: nextVis.hiddenCategories, storeVersion, adminVersion });
    } catch (err) {
      console.error('Update category visibility failed:', err);
      res.status(500).json({ error: 'Could not update category visibility in Supabase.' });
    }
  });

  app.put('/api/admin/categories/image', requireConsoleAccess('inventory', 'write'), async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const type = req.body?.type === 'saree' ? 'saree' : 'blouse';
      const name = String(req.body?.name || '').trim();
      let imageUrl = String(req.body?.imageUrl || '').trim();
      if (!name) {
        res.status(400).json({ error: 'Category name is required.' });
        return;
      }

      const { data: existingCatRow } = await supabaseAdmin
        .from('categories')
        .select('id, image_url')
        .eq('type', type)
        .eq('name', name)
        .maybeSingle();
      const prevCatImageUrl = String((existingCatRow as Record<string, unknown> | null)?.image_url || '').trim();

      const catId = slugifyId(`cat-${type}`, name);
      if (imageUrl.startsWith('data:image/') && isR2Configured()) {
        imageUrl = await offloadImageDataUriToR2(imageUrl, 'categories', catId);
      }

      const { error } = await supabaseAdmin.from('categories').upsert(
        {
          id: catId,
          type,
          name,
          image_url: imageUrl,
        },
        { onConflict: 'type,name' }
      );
      if (error) throw error;

      const deletedR2Images =
        prevCatImageUrl && prevCatImageUrl !== imageUrl
          ? await deleteR2MediaUrlsIfUnused([prevCatImageUrl]).catch(() => 0)
          : 0;

      applyCategoryWriteThrough('upsert', { type, name, imageUrl });
      await flushR2CatalogSync();
      res.json({ ok: true, imageUrl, deletedR2Images, storeVersion, adminVersion });
    } catch (err) {
      console.error('Update category image failed:', err);
      res.status(500).json({ error: 'Could not save category image in Supabase.' });
    }
  });

  // Notices
  app.put('/api/admin/notices', requireConsoleAccess('settings_banners', 'write'), async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const list = Array.isArray(req.body?.notices)
        ? req.body.notices.map((n: unknown) => String(n || '').trim()).filter(Boolean)
        : [];
      const prevRes = await supabaseAdmin
        .from('notices')
        .select('message')
        .eq('is_active', true);
      const prevSet = new Set(
        ((prevRes.data || []) as Array<Record<string, unknown>>)
          .map((r) => String(r.message || '').trim().toLowerCase())
          .filter(Boolean)
      );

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

      const syncedNotifs = await replaceSyncedNoticeNotificationsInDb(supabaseAdmin, list);

      const newlyAddedNotices = list.filter((msg: string) => !prevSet.has(msg.toLowerCase()));
      if (newlyAddedNotices.length > 0) {
        const primaryNotice = newlyAddedNotices[0];
        const syncedItem =
          syncedNotifs.find((n) => n.category === 'notice' && n.message.toLowerCase() === primaryNotice.toLowerCase()) ||
          syncedNotifs.find((n) => n.category === 'notice');
        const extraSuffix =
          newlyAddedNotices.length > 1 ? ` (+${newlyAddedNotices.length - 1} more updates)` : '';
        void sendCustomerWebPush({
          id: syncedItem?.id || buildSyncedNoticeId(primaryNotice),
          category: 'notice',
          badge: 'Notice Board',
          title: 'Notice Board Announcement',
          body: `${primaryNotice.slice(0, 260)}${extraSuffix}`,
          tag: `notice:${Date.now()}`,
          url: '/index.html#running-notice-board',
          notification: syncedItem || undefined,
        }).catch(() => {});
      }

      notifyStoreDataChanged('catalog-updated');
      broadcastSse(storeSseClients, {
        type: 'customer-notification',
        storeVersion,
        notices: list,
      });
      await flushR2CatalogSync();
      res.json({ ok: true, notices: list, customerNotifications: syncedNotifs, storeVersion, adminVersion });
    } catch (err) {
      console.error('Update notices failed:', err);
      res.status(500).json({ error: 'Could not save notices in Supabase.' });
    }
  });

  const executeOrderUpdateWithSchemaFallback = async (
    targetOrderId: string,
    initialPayload: Record<string, unknown>
  ): Promise<{ data: Record<string, unknown> | null }> => {
    const candidate: Record<string, unknown> = { ...initialPayload };
    let lastErr: unknown = null;

    for (let attempt = 0; attempt < 4; attempt += 1) {
      const { data, error } = await supabaseAdmin!
        .from('orders')
        .update(candidate)
        .eq('id', targetOrderId)
        .select(getOrderAdminColumns() as '*')
        .maybeSingle();

      if (!error) {
        return { data: (data as Record<string, unknown> | null) || null };
      }
      if (detectAndDisableUnsupportedOrderColumn(error)) {
        if (!ordersPackingColumnsSupported) {
          delete candidate.to_be_packed;
          delete candidate.to_be_packed_at;
        }
        if (!ordersPackedReadyColumnsSupported) {
          delete candidate.packed_ready;
          delete candidate.packed_ready_at;
        }
        if (!ordersCreditNoteColumnsSupported) {
          delete candidate.customer_business_name;
          delete candidate.credit_note_number;
          delete candidate.credit_note_date;
          delete candidate.credit_note_reason;
          delete candidate.credit_note_breakdown;
        }
        if (!ordersGstColumnsSupported) {
          delete candidate.customer_gstin;
          delete candidate.seller_state;
          delete candidate.taxable_subtotal;
          delete candidate.cgst_total;
          delete candidate.sgst_total;
          delete candidate.igst_total;
          delete candidate.total_gst;
          delete candidate.gst_breakdown;
          delete candidate.invoice_number;
        }
        continue;
      }

      lastErr = error;
      const diag = getSupabaseDiagnostic(error);
      const msgLower = diag.rawMessage.toLowerCase();
      let adjusted = false;

      if (
        diag.code === '23514' ||
        msgLower.includes('check constraint') ||
        msgLower.includes('orders_order_status_check') ||
        msgLower.includes('orders_payment_status_check')
      ) {
        if (
          candidate.order_status === 'Refunded' &&
          (msgLower.includes('order_status') || !msgLower.includes('payment_status'))
        ) {
          candidate.order_status = 'Cancelled';
          adjusted = true;
        }
        if (
          candidate.payment_status === 'Refunded' &&
          (msgLower.includes('payment_status') || !adjusted)
        ) {
          candidate.payment_status = 'Paid';
          adjusted = true;
        }
      }

      if (
        diag.code === 'PGRST204' ||
        diag.code === '42703' ||
        (msgLower.includes('column') && (msgLower.includes('does not exist') || msgLower.includes('schema cache')))
      ) {
        for (const col of ['refund_details', 'refunded_at', 'cancelled_at', 'cancellation_reason']) {
          if (col in candidate && msgLower.includes(col)) {
            delete candidate[col];
            adjusted = true;
          }
        }
      }

      if (!adjusted || Object.keys(candidate).length === 0) {
        throw error;
      }
    }

    throw lastErr;
  };

  // Orders Management
  app.patch('/api/admin/orders/:id', requireConsoleAccess('staff_buckets', 'write'), async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const actor = (req as express.Request & { consoleActor?: ConsoleActor }).consoleActor!;
      const orderId = String(req.params.id || '').trim();
      const cachedOrder = adminBootstrapCache?.data.orders.find((o) => o.id === orderId) || null;
      const patch = req.body || {};

      let existingMappedOrder = cachedOrder;
      let existingPaidAt: unknown = cachedOrder?.paidAt ?? null;
      let existingOrderStatus: string = String(cachedOrder?.orderStatus || '');
      let existingPaymentStatus: string = String(cachedOrder?.paymentStatus || '');
      let existingToBePackedAt: unknown = cachedOrder?.toBePackedAt ?? null;
      let existingPackedReadyAt: unknown = cachedOrder?.packedReadyAt ?? null;
      let existingActivityLog: unknown[] = Array.isArray(cachedOrder?.activityLog)
        ? [...cachedOrder.activityLog]
        : [];
      let existingAssignedStaffId = String(
        cachedOrder?.assignedStaffId || cachedOrderAssignmentsFallback[orderId]?.assignedStaffId || ''
      ).trim();
      const wantsRefundPatch =
        patch.refundDetails !== undefined ||
        patch.orderStatus === 'Refunded' ||
        patch.paymentStatus === 'Refunded';
      if ((patch.paidAt !== undefined || patch.toBePacked !== undefined || patch.packedReady !== undefined || actor.role === 'staff' || wantsRefundPatch) && !cachedOrder) {
        let fetchRes = await supabaseAdmin
          .from('orders')
          .select(getOrderAdminColumns() as '*')
          .eq('id', orderId)
          .maybeSingle();
        if (fetchRes.error && detectAndDisableUnsupportedOrderColumn(fetchRes.error)) {
          fetchRes = await supabaseAdmin
            .from('orders')
            .select(getOrderAdminColumns() as '*')
            .eq('id', orderId)
            .maybeSingle();
        }
        if (fetchRes.error) throw fetchRes.error;
        if (!fetchRes.data) {
          res.status(404).json({ error: 'Order not found.' });
          return;
        }
        const existingRow = fetchRes.data as unknown as Record<string, unknown>;
        existingMappedOrder = mapOrderRowToClient(existingRow);
        existingPaidAt = existingRow.paid_at;
        existingOrderStatus = String(existingRow.order_status || '');
        existingPaymentStatus = String(existingRow.payment_status || '');
        existingToBePackedAt = existingRow.to_be_packed_at ?? null;
        existingPackedReadyAt = existingRow.packed_ready_at ?? null;
        existingActivityLog = Array.isArray(existingRow.activity_log) ? [...existingRow.activity_log] : [];
        existingAssignedStaffId = String(
          existingRow.assigned_staff_id || cachedOrderAssignmentsFallback[orderId]?.assignedStaffId || ''
        ).trim();
      }
      if (
        actor.role === 'staff' &&
        existingAssignedStaffId &&
        existingAssignedStaffId !== actor.actorId
      ) {
        res.status(403).json({
          error: 'This order is currently assigned to another staff member.',
        });
        return;
      }

      const dbUpdate: Record<string, unknown> = {};
      if (patch.orderStatus !== undefined) {
        const rawSt = String(patch.orderStatus);
        dbUpdate.order_status = rawSt === 'Paid' ? 'Confirmed' : rawSt;
        if (rawSt === 'Paid' && patch.paymentStatus === undefined) {
          dbUpdate.payment_status = 'Paid';
        }
        if (rawSt === 'Dispatched' || rawSt === 'Cancelled' || rawSt === 'Refunded') {
          if (ordersPackingColumnsSupported) {
            dbUpdate.to_be_packed = false;
            dbUpdate.to_be_packed_at = null;
          }
          if (ordersPackedReadyColumnsSupported) {
            dbUpdate.packed_ready = false;
            dbUpdate.packed_ready_at = null;
          }
        }
      }
      if (patch.paymentStatus !== undefined) {
        dbUpdate.payment_status = String(patch.paymentStatus);
        if (
          String(patch.paymentStatus) === 'Paid' &&
          dbUpdate.order_status === undefined
        ) {
          const curSt = String(cachedOrder?.orderStatus || existingOrderStatus || '');
          if (curSt !== 'Dispatched' && curSt !== 'Cancelled' && curSt !== 'Refunded') {
            dbUpdate.order_status = 'Confirmed';
          }
        }
        if (String(patch.paymentStatus) === 'Refunded') {
          if (ordersPackingColumnsSupported) {
            dbUpdate.to_be_packed = false;
            dbUpdate.to_be_packed_at = null;
          }
          if (ordersPackedReadyColumnsSupported) {
            dbUpdate.packed_ready = false;
            dbUpdate.packed_ready_at = null;
          }
        }
      }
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
      if (patch.toBePacked !== undefined) {
        const wantPack = Boolean(patch.toBePacked);
        const effSt = String(dbUpdate.order_status || existingOrderStatus || '');
        const effPay = String(dbUpdate.payment_status || existingPaymentStatus || '');
        const effPaid = effPay === 'Paid' || Boolean(existingPaidAt) || Boolean(dbUpdate.paid_at);
        if (wantPack) {
          if (!effPaid || effSt === 'Dispatched' || effSt === 'Cancelled' || effSt === 'Refunded' || effPay === 'Refunded') {
            res.status(400).json({
              error: 'Only Confirmed and Paid orders can be pushed to Yet to be packed.',
            });
            return;
          }
          const packTs = existingToBePackedAt || patch.toBePackedAt || new Date().toISOString();
          if (ordersPackingColumnsSupported) {
            dbUpdate.to_be_packed = true;
            dbUpdate.to_be_packed_at = packTs;
          }
          if (ordersPackedReadyColumnsSupported && patch.packedReady === undefined) {
            dbUpdate.packed_ready = false;
            dbUpdate.packed_ready_at = null;
          }
          if (!Array.isArray(patch.activityLog) && patch.packedReady === undefined) {
            dbUpdate.activity_log = [
              ...existingActivityLog,
              {
                id: `log-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
                timestamp: new Date().toISOString(),
                action: 'Pushed to Yet to be Packed',
                details: `Pushed manually by @${actor.username} for packing`,
              },
            ].slice(-60);
          }
        } else {
          if (ordersPackingColumnsSupported) {
            dbUpdate.to_be_packed = false;
            dbUpdate.to_be_packed_at = null;
          }
          if (!Array.isArray(patch.activityLog) && patch.orderStatus === undefined && patch.packedReady === undefined) {
            dbUpdate.activity_log = [
              ...existingActivityLog,
              {
                id: `log-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
                timestamp: new Date().toISOString(),
                action: 'Moved Back to Confirmed & Paid',
                details: `Removed from Yet to be packed by @${actor.username}`,
              },
            ].slice(-60);
          }
        }
      }
      if (patch.packedReady !== undefined) {
        const wantPackedReady = Boolean(patch.packedReady);
        const effSt = String(dbUpdate.order_status || existingOrderStatus || '');
        const effPay = String(dbUpdate.payment_status || existingPaymentStatus || '');
        const effPaid = effPay === 'Paid' || Boolean(existingPaidAt) || Boolean(dbUpdate.paid_at);
        if (wantPackedReady) {
          if (!effPaid || effSt === 'Dispatched' || effSt === 'Cancelled' || effSt === 'Refunded' || effPay === 'Refunded') {
            res.status(400).json({
              error: 'Only Paid and Confirmed orders can be pushed to Packed and Ready to Dispatch.',
            });
            return;
          }
          const readyTs = existingPackedReadyAt || patch.packedReadyAt || new Date().toISOString();
          if (ordersPackedReadyColumnsSupported) {
            dbUpdate.packed_ready = true;
            dbUpdate.packed_ready_at = readyTs;
          }
          if (ordersPackingColumnsSupported && patch.toBePacked === undefined) {
            dbUpdate.to_be_packed = false;
            dbUpdate.to_be_packed_at = null;
          }
          if (!Array.isArray(patch.activityLog)) {
            dbUpdate.activity_log = [
              ...existingActivityLog,
              {
                id: `log-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
                timestamp: new Date().toISOString(),
                action: 'Pushed to Packed and Ready to Dispatch',
                details: `Packed and pushed ready for dispatch by @${actor.username}`,
              },
            ].slice(-60);
          }
        } else {
          if (ordersPackedReadyColumnsSupported) {
            dbUpdate.packed_ready = false;
            dbUpdate.packed_ready_at = null;
          }
          if (!Array.isArray(patch.activityLog) && patch.orderStatus === undefined && patch.toBePacked === undefined) {
            dbUpdate.activity_log = [
              ...existingActivityLog,
              {
                id: `log-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
                timestamp: new Date().toISOString(),
                action: 'Removed from Packed and Ready to Dispatch',
                details: `Removed from Packed and Ready to Dispatch by @${actor.username}`,
              },
            ].slice(-60);
          }
        }
      }
      if (patch.dispatchDetails !== undefined) {
        if (patch.dispatchDetails && typeof patch.dispatchDetails === 'object') {
          const rawDispatch = { ...(patch.dispatchDetails as Record<string, unknown>) };
          const isSt = isStCourierOrderDispatch(rawDispatch);
          rawDispatch.courierCode = isSt ? 'ST_COURIER' : 'PORTAL_LINK';
          rawDispatch.trackingMode = isSt ? 'ST_COURIER' : 'PORTAL_LINK';
          if (isSt && !String(rawDispatch.trackingLink || '').trim()) {
            rawDispatch.trackingLink = ST_COURIER_FALLBACK_URL;
          }
          if (!isSt && 'stTracking' in rawDispatch) {
            delete rawDispatch.stTracking;
          }
          dbUpdate.dispatch_details = rawDispatch;
        } else {
          dbUpdate.dispatch_details = null;
        }
      }
      if (patch.dispatchedAt !== undefined) dbUpdate.dispatched_at = patch.dispatchedAt || null;
      if (patch.cancellationReason !== undefined) {
        dbUpdate.cancellation_reason = String(patch.cancellationReason || '');
      }
      if (patch.cancelledAt !== undefined) dbUpdate.cancelled_at = patch.cancelledAt || null;
      if (patch.refundedAt !== undefined) {
        dbUpdate.refunded_at = patch.refundedAt || null;
      } else if (
        patch.refundDetails &&
        typeof patch.refundDetails === 'object' &&
        (patch.refundDetails as Record<string, unknown>).refundedAt
      ) {
        dbUpdate.refunded_at = String((patch.refundDetails as Record<string, unknown>).refundedAt);
      } else if (patch.orderStatus === 'Refunded' || patch.paymentStatus === 'Refunded') {
        dbUpdate.refunded_at = new Date().toISOString();
      }
      if (wantsRefundPatch) {
        const rawRd =
          patch.refundDetails && typeof patch.refundDetails === 'object'
            ? { ...(patch.refundDetails as Record<string, unknown>) }
            : patch.refundDetails === null
              ? null
              : {};
        if (rawRd === null) {
          dbUpdate.refund_details = null;
        } else {
          const effRefundDate = String(
            dbUpdate.refunded_at || rawRd.creditNoteAt || rawRd.refundedAt || new Date().toISOString()
          );
          const cnNumber =
            String(patch.creditNoteNumber || rawRd.creditNoteNumber || '').trim() ||
            buildCreditNoteNumber(
              existingMappedOrder?.orderNumber || '',
              existingMappedOrder?.invoiceNumber || '',
              orderId
            );
          const rawReason = String(
            patch.creditNoteReason ?? rawRd.creditNoteReason ?? rawRd.notes ?? patch.cancellationReason ?? ''
          )
            .trim()
            .slice(0, 240);
          const isDamagedReturn = Boolean(
            patch.isDamagedReturn ?? rawRd.isDamagedReturn ?? /damag/i.test(rawReason)
          );
          const cnReason =
            rawReason || (isDamagedReturn ? 'Damaged Product Return' : 'Order Returned / Refunded');
          const refundAmt = Math.max(
            0,
            Number(rawRd.amount ?? existingMappedOrder?.subtotal ?? 0) || 0
          );
          const delivRefunded =
            rawRd.deliveryChargeRefunded !== undefined
              ? Math.max(0, Number(rawRd.deliveryChargeRefunded) || 0)
              : undefined;
          const cnBreakdown = existingMappedOrder?.gstBreakdown
            ? computeGstCreditNoteBreakdown({
                originalBreakdown: existingMappedOrder.gstBreakdown,
                refundAmount: refundAmt,
                deliveryChargeRefunded: delivRefunded,
              })
            : null;
          const enrichedRefundDetails: Record<string, unknown> = {
            ...rawRd,
            creditNoteNumber: cnNumber,
            creditNoteAt: effRefundDate,
            creditNoteReason: cnReason,
            isDamagedReturn,
            ...(cnBreakdown ? { creditNoteBreakdown: cnBreakdown } : {}),
          };
          dbUpdate.refund_details = enrichedRefundDetails;
          if (ordersCreditNoteColumnsSupported) {
            dbUpdate.credit_note_number = cnNumber;
            dbUpdate.credit_note_date = effRefundDate;
            dbUpdate.credit_note_reason = cnReason;
            if (cnBreakdown) {
              dbUpdate.credit_note_breakdown = cnBreakdown;
            }
          }
        }
      }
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

      const { data: updated } = await executeOrderUpdateWithSchemaFallback(orderId, dbUpdate);
      if (!updated) {
        res.status(404).json({ error: 'Order not found.' });
        return;
      }

      const rawUpdated = updated as Record<string, unknown>;
      const mergedRow: Record<string, unknown> = {
        ...rawUpdated,
        ...(dbUpdate.refund_details !== undefined && !rawUpdated.refund_details
          ? { refund_details: dbUpdate.refund_details }
          : {}),
        ...(dbUpdate.refunded_at !== undefined && !rawUpdated.refunded_at
          ? { refunded_at: dbUpdate.refunded_at }
          : {}),
        ...(patch.toBePacked !== undefined && rawUpdated.to_be_packed === undefined
          ? {
              to_be_packed: Boolean(patch.toBePacked),
              to_be_packed_at: Boolean(patch.toBePacked) ? (patch.toBePackedAt || existingToBePackedAt || new Date().toISOString()) : null,
            }
          : {}),
        ...(patch.packedReady !== undefined && rawUpdated.packed_ready === undefined
          ? {
              packed_ready: Boolean(patch.packedReady),
              packed_ready_at: Boolean(patch.packedReady) ? (patch.packedReadyAt || existingPackedReadyAt || new Date().toISOString()) : null,
            }
          : {}),
        ...(patch.orderStatus === 'Refunded' || patch.paymentStatus === 'Refunded'
          ? { order_status: 'Refunded', payment_status: 'Refunded' }
          : {}),
      };

      const clientOrder = mapOrderRowToClient(mergedRow);
      adminVersion += 1;
      if (adminBootstrapCache) {
        const nextOrders = adminBootstrapCache.data.orders.map((o) =>
          o.id === clientOrder.id ? clientOrder : o
        );
        rebuildAdminCacheFromData({ ...adminBootstrapCache.data, orders: nextOrders });
      }
      const updatedMs = toTsMs(rawUpdated.updated_at);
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

  app.post(
    '/api/admin/orders/:id/razorpay-refund',
    requireConsoleAccess('staff_buckets', 'write'),
    async (req, res) => {
      if (!supabaseAdmin) {
        res.status(503).json({ error: 'Supabase not configured on server.' });
        return;
      }
      const rzpStatus = getRazorpayConfigStatus();
      if (!rzpStatus.configured) {
        res.status(503).json({
          error: 'Razorpay API credentials (RAZORPAY_KEY_ID / RAZORPAY_KEY_SECRET) are not configured on the server.',
        });
        return;
      }

      try {
        const actor = (req as express.Request & { consoleActor?: ConsoleActor }).consoleActor!;
        const orderId = String(req.params.id || '').trim();
        if (!orderId) {
          res.status(400).json({ error: 'Order ID is required.' });
          return;
        }

        const existingRow = await findOrderRowById(orderId);
        if (!existingRow) {
          res.status(404).json({ error: 'Order not found.' });
          return;
        }

        const existingAssignedStaffId = String(
          existingRow.assigned_staff_id || cachedOrderAssignmentsFallback[orderId]?.assignedStaffId || ''
        ).trim();
        if (
          actor.role === 'staff' &&
          existingAssignedStaffId &&
          existingAssignedStaffId !== actor.actorId
        ) {
          res.status(403).json({
            error: 'This order is currently assigned to another staff member.',
          });
          return;
        }

        const mapped = mapOrderRowToClient(existingRow);
        if (
          mapped.orderStatus === 'Refunded' ||
          mapped.paymentStatus === 'Refunded' ||
          Boolean(mapped.refundedAt) ||
          Boolean(mapped.refundDetails && (mapped.refundDetails as Record<string, unknown>).razorpayRefundId)
        ) {
          res.status(409).json({
            error: 'A refund has already been initiated/completed for this order.',
          });
          return;
        }

        if (mapped.paymentStatus !== 'Paid' && !mapped.paidAt && !mapped.razorpayPaymentId) {
          res.status(400).json({
            error: 'Refund can only be triggered for orders that have been paid.',
          });
          return;
        }

        let paymentId = String(mapped.razorpayPaymentId || '').trim();
        if (!/^pay_[A-Za-z0-9]+$/.test(paymentId)) {
          const utrCandidate = String(mapped.paymentUtr || '').trim();
          if (/^pay_[A-Za-z0-9]+$/.test(utrCandidate)) {
            paymentId = utrCandidate;
          }
        }
        if (!/^pay_[A-Za-z0-9]+$/.test(paymentId) && /^order_[A-Za-z0-9]+$/.test(mapped.razorpayOrderId)) {
          try {
            const orderPayments = await razorpayApiRequest<{
              items?: Array<{ id?: string; status?: string }>;
            }>('GET', `/orders/${encodeURIComponent(mapped.razorpayOrderId)}/payments`);
            const items = Array.isArray(orderPayments.items) ? orderPayments.items : [];
            const captured =
              items.find((it) => String(it?.status || '').toLowerCase() === 'captured' && it?.id) ||
              items.find((it) => String(it?.status || '').toLowerCase() === 'authorized' && it?.id) ||
              null;
            if (captured?.id) {
              paymentId = String(captured.id).trim();
            }
          } catch {
            // Fall through to missing payment ID error below
          }
        }

        if (!/^pay_[A-Za-z0-9]+$/.test(paymentId)) {
          res.status(400).json({
            error:
              'No Razorpay Payment ID was found on this order. Use Manual Refund recording for offline/cash orders.',
          });
          return;
        }

        const paymentEntity = await razorpayApiRequest<{
          id: string;
          status?: string;
          amount?: number;
          amount_refunded?: number;
          currency?: string;
        }>('GET', `/payments/${encodeURIComponent(paymentId)}`);

        const paymentStatusLower = String(paymentEntity.status || '').toLowerCase();
        if (paymentStatusLower === 'refunded') {
          res.status(409).json({
            error: 'This payment is already marked as fully refunded on Razorpay.',
          });
          return;
        }
        if (paymentStatusLower !== 'captured') {
          res.status(400).json({
            error: `Razorpay payment ${paymentId} is currently "${paymentEntity.status || 'unknown'}" and cannot be refunded yet.`,
          });
          return;
        }

        const paidPaise = Number(paymentEntity.amount || 0);
        const alreadyRefundedPaise = Number(paymentEntity.amount_refunded || 0);
        const remainingPaise = Math.max(0, paidPaise - alreadyRefundedPaise);
        if (remainingPaise < 100) {
          res.status(409).json({
            error: 'No remaining refundable balance is available on this Razorpay payment.',
          });
          return;
        }

        const body = (req.body || {}) as Record<string, unknown>;
        const rawSpeed = String(body.speed || 'normal').trim().toLowerCase();
        if (rawSpeed !== 'normal' && rawSpeed !== 'instant' && rawSpeed !== 'optimum') {
          res.status(400).json({ error: 'Refund speed must be either "normal" or "instant".' });
          return;
        }
        const speedChoice: 'normal' | 'instant' =
          rawSpeed === 'instant' || rawSpeed === 'optimum' ? 'instant' : 'normal';
        const rzpSpeed: 'normal' | 'optimum' = speedChoice === 'instant' ? 'optimum' : 'normal';
        const includeDeliveryCharge = body.includeDeliveryCharge !== false;

        const deliveryCharge = Math.max(0, Math.round(Number(mapped.deliveryCharge) || 0));
        const totalPaidInr = Math.max(0, Math.round(Number(mapped.subtotal) || Math.round(paidPaise / 100)));
        const itemsAmount =
          mapped.itemsSubtotal > 0
            ? Math.round(Number(mapped.itemsSubtotal))
            : Math.max(0, totalPaidInr - deliveryCharge);
        const maxRefundableInr = Math.floor(remainingPaise / 100);

        const defaultInr = Math.min(
          maxRefundableInr,
          includeDeliveryCharge ? itemsAmount + deliveryCharge : itemsAmount
        );
        const rawRequestedAmount = body.refundAmount;
        let refundAmountInr = defaultInr;
        if (rawRequestedAmount !== undefined && rawRequestedAmount !== null && String(rawRequestedAmount).trim() !== '') {
          const parsed = Number(rawRequestedAmount);
          if (!Number.isFinite(parsed) || parsed < 1) {
            res.status(400).json({ error: 'Refund amount must be at least ₹1.' });
            return;
          }
          if (parsed > maxRefundableInr) {
            res.status(400).json({
              error: `Refund amount (₹${parsed}) exceeds Razorpay refundable balance (₹${maxRefundableInr}).`,
            });
            return;
          }
          refundAmountInr = Math.round(parsed * 100) / 100;
        }

        const amountPaise = Math.round(refundAmountInr * 100);
        if (amountPaise < 100 || amountPaise > remainingPaise) {
          res.status(400).json({
            error: `Refund amount must be between ₹1 and ₹${maxRefundableInr}.`,
          });
          return;
        }

        const deliveryChargeRefunded = includeDeliveryCharge
          ? Math.min(
              deliveryCharge,
              refundAmountInr >= itemsAmount + deliveryCharge
                ? deliveryCharge
                : Math.max(0, Math.round((refundAmountInr - itemsAmount) * 100) / 100)
            )
          : 0;
        const itemsRefunded = Math.max(
          0,
          Math.round((refundAmountInr - deliveryChargeRefunded) * 100) / 100
        );

        const isDamagedReturn = Boolean(body.isDamagedReturn);
        const rawCnReason = String(body.creditNoteReason ?? body.reason ?? '').trim().slice(0, 240);
        const creditNoteReason =
          rawCnReason || (isDamagedReturn ? 'Damaged Product Return' : 'Order Cancelled & Refunded');
        const creditNoteNumber = buildCreditNoteNumber(
          mapped.orderNumber,
          mapped.invoiceNumber,
          mapped.id
        );
        const creditNoteBreakdown = computeGstCreditNoteBreakdown({
          originalBreakdown: mapped.gstBreakdown,
          refundAmount: refundAmountInr,
          deliveryChargeRefunded,
        });

        const rzpRefund = await razorpayApiRequest<{
          id: string;
          entity?: string;
          amount?: number;
          currency?: string;
          payment_id?: string;
          status?: string;
          speed_requested?: string;
          speed_processed?: string;
          receipt?: string;
        }>('POST', `/payments/${encodeURIComponent(paymentId)}/refund`, {
          amount: amountPaise,
          speed: rzpSpeed,
          receipt: `${mapped.orderNumber || mapped.id}-RFND-${Date.now().toString(36).toUpperCase()}`.slice(0, 40),
          notes: {
            order_id: mapped.id,
            order_number: mapped.orderNumber,
            credit_note_number: creditNoteNumber,
            credit_note_reason: creditNoteReason.slice(0, 120),
            is_damaged_return: isDamagedReturn || /damag/i.test(creditNoteReason) ? 'yes' : 'no',
            refund_speed: speedChoice,
            include_delivery_charge: includeDeliveryCharge ? 'yes' : 'no',
            delivery_charge_refunded: String(deliveryChargeRefunded),
            initiated_by: actor.username || actor.role,
          },
        });

        const refundedAtIso = new Date().toISOString();
        const speedProcessed = String(rzpRefund.speed_processed || (speedChoice === 'instant' ? 'instant' : 'normal'));
        const speedRequested = String(rzpRefund.speed_requested || rzpSpeed);
        const modeLabel =
          speedChoice === 'instant' ? 'Razorpay Instant Refund' : 'Razorpay Normal Refund';
        const refundDetails = {
          amount: refundAmountInr,
          itemsAmount: itemsRefunded,
          deliveryChargeRefunded,
          includeDeliveryCharge,
          speed: speedChoice,
          speedRequested,
          speedProcessed,
          mode: modeLabel,
          refNumber: String(rzpRefund.id || paymentId),
          razorpayRefundId: String(rzpRefund.id || ''),
          razorpayPaymentId: paymentId,
          razorpayStatus: String(rzpRefund.status || 'processed'),
          refundedAt: refundedAtIso,
          creditNoteNumber,
          creditNoteAt: refundedAtIso,
          creditNoteReason,
          isDamagedReturn: isDamagedReturn || /damag/i.test(creditNoteReason),
          creditNoteBreakdown,
          notes: creditNoteReason,
        };

        const existingLog = Array.isArray(existingRow.activity_log) ? [...existingRow.activity_log] : [];
        existingLog.push({
          id: `log-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
          timestamp: refundedAtIso,
          action:
            speedChoice === 'instant'
              ? 'Razorpay Instant Refund & GST Credit Note Issued'
              : 'Razorpay Normal Refund & GST Credit Note Issued',
          details: `Credit Note: ${creditNoteNumber} (${creditNoteReason}) · Amount: ₹${refundAmountInr.toLocaleString('en-IN')} (Items ₹${itemsRefunded.toLocaleString('en-IN')} + Delivery ₹${deliveryChargeRefunded.toLocaleString('en-IN')}) · GST Reversed: ₹${creditNoteBreakdown.totals.totalGst.toLocaleString('en-IN')} · Mode: ${modeLabel} · Speed: ${speedProcessed} · Ref No: ${refundDetails.refNumber} · Status: ${refundDetails.razorpayStatus} · By: ${actor.username}`,
        });

        const dbUpdate: Record<string, unknown> = {
          order_status: 'Refunded',
          payment_status: 'Refunded',
          refund_details: refundDetails,
          refunded_at: refundedAtIso,
          activity_log: existingLog,
          ...(ordersCreditNoteColumnsSupported
            ? {
                credit_note_number: creditNoteNumber,
                credit_note_date: refundedAtIso,
                credit_note_reason: creditNoteReason,
                credit_note_breakdown: creditNoteBreakdown,
              }
            : {}),
        };
        if (ordersRazorpayColumnsSupported && !existingRow.razorpay_payment_id) {
          dbUpdate.razorpay_payment_id = paymentId;
        }

        const { data: updated } = await executeOrderUpdateWithSchemaFallback(orderId, dbUpdate);
        const rawUpdated = (updated || existingRow) as Record<string, unknown>;
        const mergedRow: Record<string, unknown> = {
          ...rawUpdated,
          order_status: 'Refunded',
          payment_status: 'Refunded',
          refund_details: refundDetails,
          refunded_at: refundedAtIso,
          credit_note_number: creditNoteNumber,
          credit_note_date: refundedAtIso,
          credit_note_reason: creditNoteReason,
          credit_note_breakdown: creditNoteBreakdown,
          activity_log: existingLog,
        };

        const clientOrder = mapOrderRowToClient(mergedRow);
        adminVersion += 1;
        if (adminBootstrapCache) {
          const nextOrders = adminBootstrapCache.data.orders.map((o) =>
            o.id === clientOrder.id ? clientOrder : o
          );
          rebuildAdminCacheFromData({ ...adminBootstrapCache.data, orders: nextOrders });
        }
        const updatedMs = toTsMs(rawUpdated.updated_at);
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

        res.json({
          ok: true,
          order: clientOrder,
          razorpayRefund: {
            id: refundDetails.razorpayRefundId,
            paymentId,
            status: refundDetails.razorpayStatus,
            speedRequested,
            speedProcessed,
            amount: refundAmountInr,
            amountPaise,
            itemsAmount: itemsRefunded,
            deliveryChargeRefunded,
          },
          adminVersion,
        });
      } catch (err) {
        const msg = err instanceof Error && err.message ? err.message : 'Could not initiate Razorpay refund.';
        console.error('Razorpay refund initiation error:', err);
        res.status(400).json({ error: msg });
      }
    }
  );

  app.post(
    '/api/admin/orders/:id/assign',
    requireConsoleAccess('staff_buckets', 'write'),
    async (req, res) => {
      if (!supabaseAdmin) {
        res.status(503).json({ error: 'Supabase not configured on server.' });
        return;
      }
      try {
        const actor = (req as express.Request & { consoleActor?: ConsoleActor }).consoleActor!;
        const orderId = String(req.params.id || '').trim();
        const action = String(req.body?.action || '').trim().toLowerCase();
        const requestedStaffId = String(req.body?.staffId || '').trim();

        if (!orderId) {
          res.status(400).json({ error: 'Order ID is required.' });
          return;
        }
        if (action !== 'assign_to_me' && action !== 'unassign' && action !== 'assign_to_staff') {
          res.status(400).json({ error: 'Unsupported assignment action.' });
          return;
        }

        let existingRes = await supabaseAdmin
          .from('orders')
          .select(getOrderAdminColumns() as '*')
          .eq('id', orderId)
          .maybeSingle();
        if (existingRes.error && detectAndDisableUnsupportedOrderColumn(existingRes.error)) {
          existingRes = await supabaseAdmin
            .from('orders')
            .select(getOrderAdminColumns() as '*')
            .eq('id', orderId)
            .maybeSingle();
        }
        if (existingRes.error) throw existingRes.error;
        if (!existingRes.data) {
          res.status(404).json({ error: 'Order not found.' });
          return;
        }

        const existingRow = existingRes.data as Record<string, unknown>;
        const existingAssignedId = String(
          existingRow.assigned_staff_id || cachedOrderAssignmentsFallback[orderId]?.assignedStaffId || ''
        ).trim();

        let nextStaffId = '';
        let nextStaffUsername = '';
        let nextAssignedAt: string | null = null;
        let logAction = 'Order Assigned';
        let logNote = '';

        if (action === 'assign_to_me') {
          if (actor.role === 'staff' && existingAssignedId && existingAssignedId !== actor.actorId) {
            res.status(409).json({
              error: 'This order is already assigned to another staff member.',
            });
            return;
          }
          nextStaffId = actor.actorId;
          nextStaffUsername = actor.username;
          nextAssignedAt = new Date().toISOString();
          logNote = `Assigned to @${actor.username} (${actor.role === 'admin' ? 'Admin' : 'Staff'}) via Assign to Me`;
        } else if (action === 'unassign') {
          if (actor.role === 'staff' && existingAssignedId && existingAssignedId !== actor.actorId) {
            res.status(403).json({
              error: 'Only an admin or the assigned staff member can unassign this order.',
            });
            return;
          }
          nextStaffId = '';
          nextStaffUsername = '';
          nextAssignedAt = null;
          logAction = 'Order Unassigned';
          logNote = `Returned to Unassigned bucket by @${actor.username}`;
        } else {
          if (actor.role !== 'admin') {
            res.status(403).json({
              error: 'Only an administrator can assign an order to another staff member.',
            });
            return;
          }
          if (!requestedStaffId) {
            nextStaffId = '';
            nextStaffUsername = '';
            nextAssignedAt = null;
            logAction = 'Order Unassigned';
            logNote = `Returned to Unassigned bucket by @${actor.username}`;
          } else {
            const staffStore = await readStaffAuthStore();
            const targetStaff = staffStore.staffs.find((s) => s.id === requestedStaffId);
            if (!targetStaff) {
              res.status(404).json({ error: 'Selected staff account was not found.' });
              return;
            }
            nextStaffId = targetStaff.id;
            nextStaffUsername = targetStaff.username;
            nextAssignedAt = new Date().toISOString();
            logNote = `Assigned to @${targetStaff.username} by @${actor.username}`;
          }
        }

        const existingLog = Array.isArray(existingRow.activity_log) ? existingRow.activity_log : [];
        const nextLog = [
          ...existingLog,
          {
            id: `log-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
            timestamp: new Date().toISOString(),
            action: logAction,
            details: logNote,
          },
        ].slice(-60);

        const updatePayload: Record<string, unknown> = {
          activity_log: nextLog,
          ...(ordersAssignmentColumnsSupported
            ? {
                assigned_staff_id: nextStaffId,
                assigned_staff_username: nextStaffUsername,
                assigned_at: nextAssignedAt,
              }
            : {}),
        };

        let updateRes = await supabaseAdmin
          .from('orders')
          .update(updatePayload)
          .eq('id', orderId)
          .select(getOrderAdminColumns() as '*')
          .maybeSingle();
        if (updateRes.error && detectAndDisableUnsupportedOrderColumn(updateRes.error)) {
          delete updatePayload.assigned_staff_id;
          delete updatePayload.assigned_staff_username;
          delete updatePayload.assigned_at;
          updateRes = await supabaseAdmin
            .from('orders')
            .update(updatePayload)
            .eq('id', orderId)
            .select(getOrderAdminColumns() as '*')
            .maybeSingle();
        }
        if (updateRes.error) throw updateRes.error;
        if (!updateRes.data) {
          res.status(404).json({ error: 'Order not found.' });
          return;
        }

        if (!ordersAssignmentColumnsSupported) {
          await persistFallbackOrderAssignment(
            orderId,
            nextStaffId
              ? {
                  assignedStaffId: nextStaffId,
                  assignedStaffUsername: nextStaffUsername,
                  assignedAt: nextAssignedAt,
                }
              : null
          );
        } else if (!nextStaffId && cachedOrderAssignmentsFallback[orderId]) {
          await persistFallbackOrderAssignment(orderId, null);
        }

        const rawUpdated = updateRes.data as Record<string, unknown>;
        const clientOrder = mapOrderRowToClient({
          ...rawUpdated,
          assigned_staff_id: ordersAssignmentColumnsSupported ? rawUpdated.assigned_staff_id ?? nextStaffId : nextStaffId,
          assigned_staff_username: ordersAssignmentColumnsSupported
            ? rawUpdated.assigned_staff_username ?? nextStaffUsername
            : nextStaffUsername,
          assigned_at: ordersAssignmentColumnsSupported ? rawUpdated.assigned_at ?? nextAssignedAt : nextAssignedAt,
        });

        adminVersion += 1;
        if (adminBootstrapCache) {
          const nextOrders = adminBootstrapCache.data.orders.map((o) =>
            o.id === clientOrder.id ? clientOrder : o
          );
          rebuildAdminCacheFromData({ ...adminBootstrapCache.data, orders: nextOrders });
        }
        const updatedMs = toTsMs(rawUpdated.updated_at);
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
        console.error('Assign order failed:', err);
        res.status(500).json({ error: 'Could not update order assignment.' });
      }
    }
  );

  app.delete('/api/admin/orders/:id', requireConsoleAccess('order_deletion', 'write'), async (req, res) => {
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
  app.post('/api/admin/couriers', requireConsoleAccess('settings_delivery', 'write'), async (req, res) => {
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
      const rawTrackingLink = String(req.body?.trackingLink || req.body?.trackingUrlTemplate || '').trim();
      const isSt = isStCourierPartnerInfo(name, rawTrackingLink, req.body?.courierCode, req.body?.trackingMode);
      const trackingUrlTemplate = rawTrackingLink || (isSt ? ST_COURIER_FALLBACK_URL : '');
      const baseRow: Record<string, unknown> = {
        id,
        name,
        tracking_url_template: trackingUrlTemplate,
        address: String(req.body?.address || '').trim(),
        customer_care_phone: String(req.body?.customerCarePhone || '').trim(),
      };
      const saveRes = await supabaseAdmin
        .from('couriers')
        .upsert(baseRow, { onConflict: 'id' })
        .select(getCourierColumns())
        .single();
      if (saveRes.error) throw saveRes.error;
      notifyAdminDataChanged('orders-updated');
      const mapped = mapCourierRowToClient((saveRes.data || baseRow) as unknown as Record<string, unknown>);
      res.status(201).json({
        ok: true,
        courier: mapped,
        adminVersion,
      });
    } catch (err) {
      console.error('Save courier failed:', err);
      res.status(500).json({ error: 'Could not save courier in Supabase.' });
    }
  });

  app.delete('/api/admin/couriers/:id', requireConsoleAccess('settings_delivery', 'write'), async (req, res) => {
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
  app.put(
    '/api/admin/settings',
    requireConsoleAccess(['settings_banners', 'settings_delivery', 'order_deletion'], 'write'),
    async (req, res) => {
    const actor = (req as express.Request & { consoleActor?: ConsoleActor }).consoleActor!;
    const body = req.body || {};
    if (!actor.isPermanent) {
      if (
        body.orderDeletionLocked !== undefined &&
        !hasFeatureAccess(actor.permissions, 'order_deletion', 'write')
      ) {
        res.status(403).json({
          error: 'Your account does not have edit permission for Order Deletion Control settings.',
        });
        return;
      }
      const hasBannerKeys =
        body.homeBanners !== undefined ||
        body.youtubeShorts !== undefined ||
        body.socialLinks !== undefined ||
        body.whatsappNumber !== undefined;
      if (hasBannerKeys && !hasFeatureAccess(actor.permissions, 'settings_banners', 'write')) {
        res.status(403).json({
          error: 'Your account does not have edit permission for Banners, Shorts & Social settings.',
        });
        return;
      }
      if (
        (body.deliveryCharges !== undefined ||
          body.sellerTaxProfile !== undefined ||
          body.shippingGstRule !== undefined) &&
        !hasFeatureAccess(actor.permissions, 'settings_delivery', 'write')
      ) {
        res.status(403).json({
          error: 'Your account does not have edit permission for Delivery, Payment & Tax settings.',
        });
        return;
      }
    }
    let validatedShippingGstRule: ShippingGstRule | null = null;
    if (body.shippingGstRule !== undefined) {
      if (!body.shippingGstRule || typeof body.shippingGstRule !== 'object') {
        res.status(400).json({ error: 'Invalid Shipping GST rule payload.' });
        return;
      }
      const rawRule = body.shippingGstRule as Record<string, unknown>;
      const rawMode = String(rawRule.mode || '').trim().toLowerCase();
      if (rawMode !== 'highest_item_rate' && rawMode !== 'custom') {
        res.status(400).json({
          error: 'Shipping GST rule mode must be either highest_item_rate or custom.',
        });
        return;
      }
      const rawCustomRate = Number(rawRule.customRate ?? rawRule.custom_rate ?? rawRule.rate);
      if (
        rawMode === 'custom' &&
        (!Number.isFinite(rawCustomRate) || rawCustomRate < 0 || rawCustomRate > 100)
      ) {
        res.status(400).json({ error: 'Custom Shipping GST % must be between 0 and 100.' });
        return;
      }
      validatedShippingGstRule = normalizeShippingGstRule(rawRule);
      latestKnownShippingGstRule = validatedShippingGstRule;
    }
    if (!supabaseAdmin) {
      if (validatedShippingGstRule) {
        notifyStoreDataChanged('catalog-updated');
      }
      res.json({
        ok: true,
        localOnly: true,
        ...(validatedShippingGstRule ? { shippingGstRule: validatedShippingGstRule } : {}),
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

      let nextYoutubeShorts: StoreYoutubeShort[] | null = null;
      if (body.youtubeShorts !== undefined) {
        nextYoutubeShorts = sanitizeYoutubeShorts(body.youtubeShorts);
        writeYoutubeShortsFallbackFile(nextYoutubeShorts);
        if (storeSettingsYoutubeShortsColumnSupported) {
          dbUpdate.youtube_shorts = nextYoutubeShorts;
        }
        void Promise.allSettled(nextYoutubeShorts.map((s) => resolveAndCacheYoutubeThumb(s.videoId)));
      }

      const prevHomeBanners = extractHomeBannersFromSettingsRow(currentSettings);
      let nextHomeBanners: StoreHomeBanner[] | null = null;
      if (body.homeBanners !== undefined) {
        const sanitizedBanners = sanitizeHomeBanners(body.homeBanners);
        nextHomeBanners = await offloadHomeBannersToR2(sanitizedBanners);
        writeHomeBannersFallbackFile(nextHomeBanners);
        if (storeSettingsHomeBannersColumnSupported) {
          dbUpdate.home_banners = nextHomeBanners;
        }
      }

      let nextSellerTaxProfile: SellerTaxProfile | null = null;
      let prevSignatureImageUrl = '';
      if (body.sellerTaxProfile && typeof body.sellerTaxProfile === 'object') {
        const rawStp = body.sellerTaxProfile as Record<string, unknown>;
        const gstinRes = sanitizeOptionalGstin(rawStp.gstin);
        if (!gstinRes.valid) {
          res.status(400).json({ error: 'Invalid Seller GSTIN format (must be 15 characters).' });
          return;
        }
        const rawStpState = String(rawStp.state || '').trim();
        const canonStpState = canonicalizeIndianStateName(rawStpState);
        if (rawStpState && !canonStpState) {
          res.status(400).json({ error: 'Please select a valid Seller State / UT.' });
          return;
        }
        const existingProfile = extractSellerTaxProfileFromSettingsRow(currentSettings);
        prevSignatureImageUrl = existingProfile.signatureImageUrl || '';
        const nextState = canonStpState || existingProfile.state || SELLER_DEFAULT_STATE;
        const rawPan = String(rawStp.pan ?? existingProfile.pan ?? '')
          .trim()
          .toUpperCase()
          .replace(/[^A-Z0-9]/g, '')
          .slice(0, 10);
        const derivedPan = rawPan || (gstinRes.gstin.length >= 12 ? gstinRes.gstin.slice(2, 12) : '');
        const nextStateCode =
          String(rawStp.stateCode ?? '').trim().replace(/\D/g, '').slice(0, 2) ||
          getIndianStateGstCode(nextState) ||
          existingProfile.stateCode ||
          '33';
        let nextSignatureImageUrl = existingProfile.signatureImageUrl || '';
        if (rawStp.signatureImageUrl !== undefined) {
          nextSignatureImageUrl = sanitizeSignatureImageUrl(rawStp.signatureImageUrl);
          if (nextSignatureImageUrl && nextSignatureImageUrl.startsWith('data:image/') && isR2Configured()) {
            nextSignatureImageUrl = await offloadImageDataUriToR2(
              nextSignatureImageUrl,
              'signatures',
              'seller-signature',
              true
            );
          }
        }
        nextSellerTaxProfile = {
          legalName: String(rawStp.legalName || existingProfile.legalName).trim().slice(0, 120) || existingProfile.legalName,
          tradeName: String(rawStp.tradeName || rawStp.legalName || existingProfile.tradeName).trim().slice(0, 120) || existingProfile.tradeName,
          gstin: gstinRes.gstin,
          pan: derivedPan,
          phone: String(rawStp.phone ?? existingProfile.phone ?? '').trim().slice(0, 40),
          email: String(rawStp.email ?? existingProfile.email ?? '').trim().slice(0, 120),
          address: String(rawStp.address ?? existingProfile.address).trim().slice(0, 240),
          shipFromAddress: String(rawStp.shipFromAddress ?? existingProfile.shipFromAddress ?? '').trim().slice(0, 240),
          state: nextState,
          stateCode: nextStateCode,
          bankName: String(rawStp.bankName ?? existingProfile.bankName ?? '').trim().slice(0, 100),
          bankAccountNo: String(rawStp.bankAccountNo ?? existingProfile.bankAccountNo ?? '').trim().slice(0, 50),
          bankIfsc: String(rawStp.bankIfsc ?? existingProfile.bankIfsc ?? '').trim().toUpperCase().slice(0, 20),
          bankBranch: String(rawStp.bankBranch ?? existingProfile.bankBranch ?? '').trim().slice(0, 100),
          termsAndConditions:
            String(rawStp.termsAndConditions ?? existingProfile.termsAndConditions ?? DEFAULT_SELLER_TAX_PROFILE.termsAndConditions)
              .trim()
              .slice(0, 1000) || DEFAULT_SELLER_TAX_PROFILE.termsAndConditions,
          signatureImageUrl: nextSignatureImageUrl,
        };
      }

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
          const preservedMeta = extractInternalStatePriceMeta(existingMap);
          const nextMap: Record<string, unknown> = { ...preservedMeta, ...cleanMap };
          if (nextSocialLinks) {
            nextMap.__socialLinks = nextSocialLinks;
          }
          if (nextYoutubeShorts !== null) {
            nextMap.__youtubeShorts = nextYoutubeShorts;
          }
          if (nextHomeBanners !== null) {
            nextMap.__homeBanners = nextHomeBanners;
          }
          if (nextSellerTaxProfile !== null) {
            nextMap.__sellerTaxProfile = nextSellerTaxProfile;
          }
          if (validatedShippingGstRule !== null) {
            nextMap.__shippingGstRule = validatedShippingGstRule;
          }
          dbUpdate.delivery_state_prices = nextMap;
        }
      }

      if (
        (nextYoutubeShorts !== null ||
          nextHomeBanners !== null ||
          nextSellerTaxProfile !== null ||
          validatedShippingGstRule !== null) &&
        !dbUpdate.delivery_state_prices
      ) {
        const cleanExisting = extractCleanStatePrices(currentSettings.delivery_state_prices);
        const preservedMeta = extractInternalStatePriceMeta(existingMap);
        dbUpdate.delivery_state_prices = {
          ...preservedMeta,
          ...cleanExisting,
          ...(nextSocialLinks ? { __socialLinks: nextSocialLinks } : {}),
          ...(nextYoutubeShorts !== null ? { __youtubeShorts: nextYoutubeShorts } : {}),
          ...(nextHomeBanners !== null ? { __homeBanners: nextHomeBanners } : {}),
          ...(nextSellerTaxProfile !== null ? { __sellerTaxProfile: nextSellerTaxProfile } : {}),
          ...(validatedShippingGstRule !== null ? { __shippingGstRule: validatedShippingGstRule } : {}),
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

      if (
        error &&
        (/social_links/i.test(String(error.message || '')) ||
          isMissingYoutubeShortsColumnError(error) ||
          isMissingHomeBannersColumnError(error))
      ) {
        const fallbackUpdate = { ...dbUpdate };
        if (/social_links/i.test(String(error.message || ''))) {
          delete fallbackUpdate.social_links;
        }
        if (isMissingYoutubeShortsColumnError(error)) {
          storeSettingsYoutubeShortsColumnSupported = false;
          delete fallbackUpdate.youtube_shorts;
        }
        if (isMissingHomeBannersColumnError(error)) {
          storeSettingsHomeBannersColumnSupported = false;
          delete fallbackUpdate.home_banners;
        }
        if (
          (nextSocialLinks ||
            nextYoutubeShorts !== null ||
            nextHomeBanners !== null ||
            nextSellerTaxProfile !== null ||
            validatedShippingGstRule !== null) &&
          !fallbackUpdate.delivery_state_prices
        ) {
          const cleanExisting = extractCleanStatePrices(currentSettings.delivery_state_prices);
          const preservedMeta = extractInternalStatePriceMeta(existingMap);
          fallbackUpdate.delivery_state_prices = {
            ...preservedMeta,
            ...cleanExisting,
            ...(nextSocialLinks ? { __socialLinks: nextSocialLinks } : {}),
            ...(nextYoutubeShorts !== null ? { __youtubeShorts: nextYoutubeShorts } : {}),
            ...(nextHomeBanners !== null ? { __homeBanners: nextHomeBanners } : {}),
            ...(nextSellerTaxProfile !== null ? { __sellerTaxProfile: nextSellerTaxProfile } : {}),
            ...(validatedShippingGstRule !== null ? { __shippingGstRule: validatedShippingGstRule } : {}),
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

      if (nextHomeBanners !== null) {
        const nextBannerImgs = new Set(nextHomeBanners.map((b) => String(b.imageUrl || '').trim()).filter(Boolean));
        const removedBannerImgs = prevHomeBanners
          .map((b) => String(b.imageUrl || '').trim())
          .filter((u) => u && !nextBannerImgs.has(u));
        if (removedBannerImgs.length > 0) {
          await deleteR2MediaUrlsIfUnused(removedBannerImgs).catch(() => {});
        }
      }

      if (nextSellerTaxProfile !== null && prevSignatureImageUrl && prevSignatureImageUrl !== nextSellerTaxProfile.signatureImageUrl) {
        await deleteR2MediaUrlsIfUnused([prevSignatureImageUrl]).catch(() => {});
      }

      notifyStoreDataChanged('catalog-updated');
      await flushR2CatalogSync();
      res.json({
        ok: true,
        storeVersion,
        adminVersion,
        ...(nextHomeBanners !== null ? { homeBanners: nextHomeBanners } : {}),
        ...(validatedShippingGstRule !== null ? { shippingGstRule: validatedShippingGstRule } : {}),
        ...(nextSellerTaxProfile !== null ? { sellerTaxProfile: nextSellerTaxProfile } : {}),
      });
    } catch (err) {
      console.error('Update store settings failed:', err);
      res.status(500).json({ error: 'Could not update store settings in Supabase.' });
    }
  });

  function validateGstCategoryInput(
    raw: Record<string, unknown>,
    existingRules: GstCategoryRule[],
    existingId?: string
  ): { ok: true; rule: GstCategoryRule } | { ok: false; error: string } {
    const name = String(raw.name || '').trim().slice(0, 100);
    if (!name || name.length < 2) {
      return { ok: false, error: 'GST rule / category name must be at least 2 characters.' };
    }
    const hsnCode = String(raw.hsn_code ?? raw.hsnCode ?? '')
      .trim()
      .toUpperCase()
      .replace(/[^A-Z0-9]/g, '')
      .slice(0, 16);
    if (!hsnCode || hsnCode.length < 2) {
      return { ok: false, error: 'Please enter a valid HSN code (e.g. 5007, 5605, 6206).' };
    }
    const rawType = String(raw.rule_type ?? raw.ruleType ?? 'fixed').trim().toLowerCase();
    if (rawType !== 'fixed' && rawType !== 'threshold') {
      return { ok: false, error: 'Tax rule type must be either fixed or threshold.' };
    }
    const ruleType: 'fixed' | 'threshold' = rawType;

    let fixedRate: number | null = null;
    let thresholdAmount = 2500;
    let lowRate = 5;
    let highRate = 18;

    if (ruleType === 'fixed') {
      const parsedFixed = Number(raw.fixed_rate ?? raw.fixedRate);
      if (!Number.isFinite(parsedFixed) || parsedFixed < 0 || parsedFixed > 100) {
        return { ok: false, error: 'Fixed GST rate must be a percentage between 0 and 100.' };
      }
      fixedRate = Number(parsedFixed.toFixed(2));
      lowRate = fixedRate;
      highRate = fixedRate;
      const rawThresh = Number(raw.threshold_amount ?? raw.thresholdAmount);
      thresholdAmount = Number.isFinite(rawThresh) && rawThresh >= 0 ? Math.round(rawThresh) : 2500;
    } else {
      const parsedThresh = Number(raw.threshold_amount ?? raw.thresholdAmount);
      const parsedLow = Number(raw.low_rate ?? raw.lowRate);
      const parsedHigh = Number(raw.high_rate ?? raw.highRate);
      if (!Number.isFinite(parsedThresh) || parsedThresh < 0) {
        return { ok: false, error: 'Threshold amount must be ₹0 or higher.' };
      }
      if (!Number.isFinite(parsedLow) || parsedLow < 0 || parsedLow > 100) {
        return { ok: false, error: 'Low slab GST rate must be between 0% and 100%.' };
      }
      if (!Number.isFinite(parsedHigh) || parsedHigh < 0 || parsedHigh > 100) {
        return { ok: false, error: 'High slab GST rate must be between 0% and 100%.' };
      }
      thresholdAmount = Math.round(parsedThresh);
      lowRate = Number(parsedLow.toFixed(2));
      highRate = Number(parsedHigh.toFixed(2));
      fixedRate = null;
    }

    const maxSort = existingRules.reduce((m, r) => Math.max(m, Number(r.sort_order) || 0), 0);
    const rawSort = raw.sort_order ?? raw.sortOrder;
    const sortOrder =
      rawSort !== undefined && rawSort !== null && String(rawSort).trim() !== '' && Number.isFinite(Number(rawSort))
        ? Math.max(0, Math.min(9999, Math.round(Number(rawSort))))
        : existingId
          ? (existingRules.find((r) => r.id === existingId)?.sort_order ?? maxSort + 1)
          : maxSort + 1;

    let id = existingId || '';
    if (!id) {
      const baseSlug = slugifyId(`gst-${hsnCode.toLowerCase()}`, name).slice(0, 56);
      const usedIds = new Set(existingRules.map((r) => r.id));
      id = usedIds.has(baseSlug) ? `${baseSlug.slice(0, 48)}-${crypto.randomBytes(2).toString('hex')}` : baseSlug;
    }

    return {
      ok: true,
      rule: {
        id,
        name,
        rule_type: ruleType,
        hsn_code: hsnCode,
        fixed_rate: fixedRate,
        threshold_amount: thresholdAmount,
        low_rate: lowRate,
        high_rate: highRate,
        sort_order: sortOrder,
      },
    };
  }

  async function seedMissingDefaultGstCategoriesIfNeeded(existingRules: GstCategoryRule[]): Promise<void> {
    if (!supabaseAdmin || !gstCategoriesTableSupported) return;
    const { data, error } = await supabaseAdmin.from('gst_categories').select('id').limit(5);
    if (error) {
      if (isMissingTableNamedError(error, 'gst_categories')) {
        gstCategoriesTableSupported = false;
      }
      return;
    }
    if (!Array.isArray(data) || data.length === 0) {
      const seedRows = existingRules.length > 0 ? existingRules : DEFAULT_GST_CATEGORIES;
      await supabaseAdmin.from('gst_categories').upsert(seedRows, { onConflict: 'id' });
    }
  }

  app.get('/api/admin/gst-categories', requireConsoleAccess('settings_delivery', 'view'), async (_req, res) => {
    try {
      const gstCategories = await fetchGstCategories(supabaseAdmin);
      res.setHeader('Cache-Control', PRIVATE_ADMIN_CACHE_CONTROL);
      res.json({ ok: true, gstCategories });
    } catch (err) {
      console.error('Fetch GST categories failed:', err);
      res.status(500).json({ error: 'Could not load GST tax categories.' });
    }
  });

  app.post('/api/admin/gst-categories', requireConsoleAccess('settings_delivery', 'write'), async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const existing = await fetchGstCategories(supabaseAdmin);
      const validation = validateGstCategoryInput((req.body || {}) as Record<string, unknown>, existing);
      if (!validation.ok) {
        res.status(400).json({ error: (validation as { ok: false; error: string }).error });
        return;
      }
      const nextRule = validation.rule;

      await seedMissingDefaultGstCategoriesIfNeeded(existing);
      let savedViaTable = false;
      if (gstCategoriesTableSupported) {
        const { error } = await supabaseAdmin.from('gst_categories').insert([nextRule]);
        if (error) {
          if (isMissingTableNamedError(error, 'gst_categories')) {
            gstCategoriesTableSupported = false;
          } else {
            throw error;
          }
        } else {
          savedViaTable = true;
        }
      }

      if (!savedViaTable) {
        const nextList = sortGstCategoryRules([...existing, nextRule]);
        await persistFallbackGstCategories(nextList);
      }

      const gstCategories = await fetchGstCategories(supabaseAdmin);
      latestKnownGstCategories = gstCategories;
      notifyStoreDataChanged('catalog-updated');
      await flushR2CatalogSync();
      res.status(201).json({
        ok: true,
        gstCategory: nextRule,
        gstCategories,
        storeVersion,
        adminVersion,
      });
    } catch (err) {
      console.error('Create GST category failed:', err);
      res.status(500).json({ error: 'Could not save GST tax category.' });
    }
  });

  app.patch('/api/admin/gst-categories/:id', requireConsoleAccess('settings_delivery', 'write'), async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const ruleId = String(req.params.id || '').trim();
      const existing = await fetchGstCategories(supabaseAdmin);
      const currentRule = existing.find((r) => r.id === ruleId);
      if (!currentRule) {
        res.status(404).json({ error: 'GST tax category not found.' });
        return;
      }
      const body = (req.body || {}) as Record<string, unknown>;
      const validation = validateGstCategoryInput(body, existing, ruleId);
      if (!validation.ok) {
        res.status(400).json({ error: (validation as { ok: false; error: string }).error });
        return;
      }
      const updatedRule = validation.rule;
      const syncMappedProductsHsn = Boolean(body.syncMappedProductsHsn);

      await seedMissingDefaultGstCategoriesIfNeeded(existing);
      let savedViaTable = false;
      if (gstCategoriesTableSupported) {
        const { error } = await supabaseAdmin
          .from('gst_categories')
          .upsert(updatedRule, { onConflict: 'id' });
        if (error) {
          if (isMissingTableNamedError(error, 'gst_categories')) {
            gstCategoriesTableSupported = false;
          } else {
            throw error;
          }
        } else {
          savedViaTable = true;
        }
      }

      if (!savedViaTable) {
        const nextList = sortGstCategoryRules(
          existing.map((r) => (r.id === ruleId ? updatedRule : r))
        );
        await persistFallbackGstCategories(nextList);
      }

      let updatedProductCount = 0;
      if (syncMappedProductsHsn && updatedRule.hsn_code) {
        if (productsGstCategoryColumnSupported && productsHsnCodeColumnSupported) {
          const { data: updatedProdRows, error: prodErr } = await supabaseAdmin
            .from('products')
            .update({ hsn_code: updatedRule.hsn_code, updated_at: new Date().toISOString() })
            .eq('gst_category_id', ruleId)
            .select('id');
          if (!prodErr && Array.isArray(updatedProdRows)) {
            updatedProductCount = updatedProdRows.length;
          }
        } else {
          const settingsForSync = await getCachedAdminSettingsRow().catch(() => null);
          const fbGstMap = extractFallbackProductGstMap(settingsForSync);
          const cachedProds =
            adminBootstrapCache?.data.products ||
            storeBootstrapCache?.data.products ||
            [];
          const fbUpdates: Record<string, { gst_category_id?: string; hsn_code?: string }> = {};
          cachedProds.forEach((p) => {
            if (p.gst_category_id === ruleId) {
              fbUpdates[p.id] = { gst_category_id: ruleId, hsn_code: updatedRule.hsn_code };
            }
          });
          Object.entries(fbGstMap).forEach(([pid, meta]) => {
            if (meta && meta.gst_category_id === ruleId) {
              fbUpdates[pid] = { gst_category_id: ruleId, hsn_code: updatedRule.hsn_code };
            }
          });
          updatedProductCount = Object.keys(fbUpdates).length;
          if (updatedProductCount > 0) {
            await persistFallbackProductGstUpdates(fbUpdates);
          }
        }
      }

      const gstCategories = await fetchGstCategories(supabaseAdmin);
      latestKnownGstCategories = gstCategories;
      notifyStoreDataChanged('catalog-updated');
      await flushR2CatalogSync();
      res.json({
        ok: true,
        gstCategory: updatedRule,
        gstCategories,
        updatedProductCount,
        storeVersion,
        adminVersion,
      });
    } catch (err) {
      console.error('Update GST category failed:', err);
      res.status(500).json({ error: 'Could not update GST tax category.' });
    }
  });

  app.delete('/api/admin/gst-categories/:id', requireConsoleAccess('settings_delivery', 'write'), async (req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    try {
      const ruleId = String(req.params.id || '').trim();
      const existing = await fetchGstCategories(supabaseAdmin);
      const target = existing.find((r) => r.id === ruleId);
      if (!target) {
        res.status(404).json({ error: 'GST tax category not found.' });
        return;
      }
      if (existing.length <= 1) {
        res.status(400).json({ error: 'At least one GST tax category must remain configured.' });
        return;
      }

      const reassignToId = String((req.body && req.body.reassignToId) || req.query.reassignToId || '').trim();
      const syncReassignedHsn = req.body?.syncReassignedHsn !== false;
      const replacementRule = reassignToId ? existing.find((r) => r.id === reassignToId && r.id !== ruleId) : undefined;

      let mappedProductIds: string[] = [];
      if (productsGstCategoryColumnSupported) {
        const { data: mappedRows, error: mappedErr } = await supabaseAdmin
          .from('products')
          .select('id')
          .eq('gst_category_id', ruleId)
          .limit(500);
        if (!mappedErr && Array.isArray(mappedRows)) {
          mappedProductIds = mappedRows.map((r) => String((r as Record<string, unknown>).id || '').trim()).filter(Boolean);
        }
      } else {
        const settingsForCheck = await getCachedAdminSettingsRow().catch(() => null);
        const fbGstMap = extractFallbackProductGstMap(settingsForCheck);
        const cachedProds = adminBootstrapCache?.data.products || storeBootstrapCache?.data.products || [];
        const idSet = new Set<string>(
          cachedProds.filter((p) => p.gst_category_id === ruleId).map((p) => p.id)
        );
        Object.entries(fbGstMap).forEach(([pid, meta]) => {
          if (meta && meta.gst_category_id === ruleId) idSet.add(pid);
        });
        mappedProductIds = Array.from(idSet);
      }

      if (mappedProductIds.length > 0 && !replacementRule) {
        res.status(409).json({
          error: `${mappedProductIds.length} product(s) are mapped to "${target.name}". Select a replacement GST category to reassign them before deleting.`,
          code: 'GST_CATEGORY_IN_USE',
          mappedCount: mappedProductIds.length,
        });
        return;
      }

      let reassignedCount = 0;
      if (mappedProductIds.length > 0 && replacementRule) {
        if (productsGstCategoryColumnSupported) {
          const updateObj: Record<string, unknown> = {
            gst_category_id: replacementRule.id,
            updated_at: new Date().toISOString(),
          };
          if (syncReassignedHsn && productsHsnCodeColumnSupported && replacementRule.hsn_code) {
            updateObj.hsn_code = replacementRule.hsn_code;
          }
          const { data: movedRows, error: moveErr } = await supabaseAdmin
            .from('products')
            .update(updateObj)
            .eq('gst_category_id', ruleId)
            .select('id');
          if (moveErr) throw moveErr;
          reassignedCount = Array.isArray(movedRows) ? movedRows.length : mappedProductIds.length;
        } else {
          const fbUpdates: Record<string, { gst_category_id?: string; hsn_code?: string }> = {};
          mappedProductIds.forEach((pid) => {
            fbUpdates[pid] = {
              gst_category_id: replacementRule.id,
              ...(syncReassignedHsn && replacementRule.hsn_code ? { hsn_code: replacementRule.hsn_code } : {}),
            };
          });
          await persistFallbackProductGstUpdates(fbUpdates);
          reassignedCount = mappedProductIds.length;
        }
      }

      await seedMissingDefaultGstCategoriesIfNeeded(existing);
      let deletedViaTable = false;
      if (gstCategoriesTableSupported) {
        const { error } = await supabaseAdmin.from('gst_categories').delete().eq('id', ruleId);
        if (error) {
          if (isMissingTableNamedError(error, 'gst_categories')) {
            gstCategoriesTableSupported = false;
          } else {
            throw error;
          }
        } else {
          deletedViaTable = true;
        }
      }

      if (!deletedViaTable) {
        const nextList = existing.filter((r) => r.id !== ruleId);
        await persistFallbackGstCategories(nextList);
      }

      const gstCategories = await fetchGstCategories(supabaseAdmin);
      latestKnownGstCategories = gstCategories;
      notifyStoreDataChanged('catalog-updated');
      await flushR2CatalogSync();
      res.json({
        ok: true,
        gstCategories,
        reassignedCount,
        storeVersion,
        adminVersion,
      });
    } catch (err) {
      console.error('Delete GST category failed:', err);
      res.status(500).json({ error: 'Could not delete GST tax category.' });
    }
  });

  // Notifications
  app.patch('/api/admin/notifications/read-all', requireConsoleAccess('notifications', 'write'), async (_req, res) => {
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

  app.delete('/api/admin/notifications', requireConsoleAccess('notifications', 'write'), async (_req, res) => {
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

  // Web Push Notifications (Background / Closed-Browser Alerts)
  app.get('/api/admin/push/config', requireConsoleAccess('notifications', 'view'), async (req, res) => {
    try {
      const [vapid, subs] = await Promise.all([
        getOrInitVapidConfig(),
        readAllPushSubscriptions(),
      ]);
      const requestedEndpoint =
        typeof req.query?.endpoint === 'string' ? req.query.endpoint.trim() : '';
      const endpointRegistered = requestedEndpoint
        ? subs.some((s) => s.endpoint === requestedEndpoint)
        : undefined;
      res.json({
        ok: true,
        supported: true,
        configured: Boolean(vapid.publicKey && vapid.privateKey),
        publicKey: vapid.publicKey,
        subscriptionCount: subs.length,
        ...(endpointRegistered !== undefined ? { endpointRegistered } : {}),
        vapidSource: vapid.source,
      });
    } catch (err) {
      console.error('Web Push config fetch failed:', err);
      res.status(500).json({ error: 'Could not load Web Push configuration.' });
    }
  });

  app.post('/api/admin/push/subscribe', requireConsoleAccess('notifications', 'write'), async (req, res) => {
    try {
      const actor = (req as express.Request & { consoleActor?: ConsoleActor }).consoleActor!;
      const validSub = validateIncomingPushSubscription(req.body?.subscription);
      if (!validSub) {
        res.status(400).json({ error: 'Invalid browser push subscription payload.' });
        return;
      }
      const userAgent = String(req.get('user-agent') || '');
      const subscriptionCount = await upsertPushSubscription(validSub, actor.username, userAgent);
      res.json({ ok: true, subscriptionCount });
    } catch (err) {
      console.error('Web Push subscribe failed:', err);
      res.status(500).json({ error: 'Could not save push subscription.' });
    }
  });

  app.post('/api/admin/push/unsubscribe', requireConsoleAccess('notifications', 'write'), async (req, res) => {
    try {
      const endpoint = typeof req.body?.endpoint === 'string' ? req.body.endpoint.trim() : '';
      if (!endpoint) {
        res.status(400).json({ error: 'Subscription endpoint is required.' });
        return;
      }
      const subscriptionCount = await deletePushSubscriptionsByEndpoints([endpoint]);
      res.json({ ok: true, subscriptionCount });
    } catch (err) {
      console.error('Web Push unsubscribe failed:', err);
      res.status(500).json({ error: 'Could not remove push subscription.' });
    }
  });

  app.post('/api/admin/push/test', requireConsoleAccess('notifications', 'write'), async (req, res) => {
    try {
      const rawDelay = Number(req.body?.delayMs || 0);
      const delayMs = Number.isFinite(rawDelay) ? Math.max(0, Math.min(8000, Math.round(rawDelay))) : 0;
      const requestedEndpoint =
        typeof req.body?.endpoint === 'string' && req.body.endpoint.startsWith('https://')
          ? req.body.endpoint.trim()
          : '';
      if (delayMs > 0) {
        await new Promise((resolve) => setTimeout(resolve, delayMs));
      }
      const customTag =
        typeof req.body?.tag === 'string' && /^[a-z0-9:_-]{3,80}$/i.test(req.body.tag.trim())
          ? req.body.tag.trim()
          : `nc-push-test-${Date.now()}`;
      const targetList = requestedEndpoint ? [requestedEndpoint] : undefined;
      const result = await sendAdminWebPush(
        {
          id: customTag,
          category: 'order',
          severity: 'primary',
          badge: delayMs > 0 ? 'Background Web Push' : 'Test Web Push',
          title: 'Test Order Push · NC-ORD-TEST',
          body: 'True Web Push delivered through browser push service. Alerts now work even when minimized or closed.',
          tag: customTag,
          renotify: false,
          url: '/admin.html#notifications',
        },
        targetList
      );
      if (result.attempted === 0) {
        res.status(404).json({
          error: 'No active push subscription found for this device. Enable Web Push first.',
          ...result,
        });
        return;
      }
      if (result.sent === 0) {
        res.status(502).json({
          error: 'Push service rejected delivery. Try disabling and re-enabling Web Push on this device.',
          ...result,
        });
        return;
      }
      res.json({ ok: true, ...result });
    } catch (err) {
      console.error('Web Push test failed:', err);
      res.status(500).json({ error: 'Could not dispatch test Web Push notification.' });
    }
  });

  // One-Time Local Data -> Supabase Push Helper
  app.post('/api/admin/migrate-local', requireConsoleAccess('settings_system', 'write'), async (req, res) => {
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
          const catId = slugifyId(`cat-${type}`, clean);
          catRows.push({
            id: catId,
            type,
            name: clean,
            image_url: String(catImages[`${type}::${clean}`] || ''),
            sort_order: idx + 1,
          });
        });
      });
      if (isR2Configured()) {
        for (const catRow of catRows) {
          const img = String(catRow.image_url || '');
          if (img.startsWith('data:image/')) {
            catRow.image_url = await offloadImageDataUriToR2(img, 'categories', String(catRow.id));
          }
        }
      }
      if (catRows.length > 0) {
        const { error } = await supabaseAdmin.from('categories').upsert(catRows, { onConflict: 'type,name' });
        if (error) throw error;
        importedCategories = catRows.length;
      }

      // 2. Products
      if (Array.isArray(body.products) && body.products.length > 0) {
        const usedSkus = new Set<string>();
        const rawImportProducts = body.products as Array<Record<string, unknown>>;
        const prodRows = rawImportProducts.map((p) => {
          const item = normalizeServerProduct(p, usedSkus);
          if (usedSkus.has(item.sku)) {
            item.sku = generateUniqueServerSku(item.category, item.subcategory, item.title, usedSkus);
          }
          usedSkus.add(item.sku);
          return item;
        });
        if (isR2Configured()) {
          for (const item of prodRows) {
            const offloaded = await offloadProductGalleryToR2(item.id, item.images);
            item.images = offloaded.images;
            item.image_url = offloaded.image_url;
          }
        }
        const buildRows = () => prodRows.map((item) => stripUnsupportedProductFields(item));
        let { error } = await supabaseAdmin
          .from('products')
          .upsert(buildRows(), { onConflict: 'id' });
        for (let attempt = 0; attempt < 10 && error && detectAndDisableUnsupportedProductColumn(error); attempt++) {
          const retry = await supabaseAdmin.from('products').upsert(buildRows(), { onConflict: 'id' });
          error = retry.error;
        }
        if (error) throw error;
        if (!productsImagesColumnSupported) {
          const fbUpdates: Record<string, string[] | null> = {};
          prodRows.forEach((item) => {
            if (item.images.length > 1) fbUpdates[item.id] = item.images;
          });
          if (Object.keys(fbUpdates).length > 0) {
            await persistFallbackProductImagesUpdates(fbUpdates);
          }
        }
        if (!productsColorVariantsColumnSupported) {
          const fbVarUpdates: Record<string, string[] | null> = {};
          prodRows.forEach((item) => {
            if (item.color_variants.length > 0) fbVarUpdates[item.id] = item.color_variants;
          });
          if (Object.keys(fbVarUpdates).length > 0) {
            await persistFallbackProductColorVariantsUpdates(fbVarUpdates);
          }
        }
        if (!productsOfferZoneColumnSupported) {
          const fbOfferUpdates: Record<string, boolean> = {};
          prodRows.forEach((item) => {
            if (item.offer_zone) fbOfferUpdates[item.id] = true;
          });
          if (Object.keys(fbOfferUpdates).length > 0) {
            await persistFallbackOfferZoneUpdates(fbOfferUpdates);
          }
        }
        if (!productsSareeLengthColumnSupported || !productsWithBlouseColumnSupported) {
          const fbSareeUpdates: Record<string, { saree_length?: string; with_blouse?: boolean } | null> = {};
          prodRows.forEach((item) => {
            if (item.category === 'saree') {
              fbSareeUpdates[item.id] = { saree_length: item.saree_length, with_blouse: item.with_blouse };
            }
          });
          if (Object.keys(fbSareeUpdates).length > 0) {
            await persistFallbackSareeAttrsUpdates(fbSareeUpdates);
          }
        }
        if (!productsCostPriceColumnSupported || !productsCostGstModeColumnSupported) {
          const fbCostUpdates: Record<string, number | null> = {};
          const fbModeUpdates: Record<string, 'inclusive' | 'exclusive' | null> = {};
          prodRows.forEach((item) => {
            if (!productsCostPriceColumnSupported && item.cost_price !== null) fbCostUpdates[item.id] = item.cost_price;
            if (!productsCostGstModeColumnSupported) fbModeUpdates[item.id] = item.cost_gst_mode;
          });
          if (Object.keys(fbCostUpdates).length > 0 || Object.keys(fbModeUpdates).length > 0) {
            await persistFallbackProductCostPricesUpdates(fbCostUpdates, fbModeUpdates);
          }
        }
        await Promise.all(prodRows.map((item) => syncProductImagesTable(item.id, item.images)));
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
          items: Array.isArray(o.items)
            ? o.items.map((it: unknown) => {
                if (!it || typeof it !== 'object') return it;
                const rec = it as Record<string, unknown>;
                const img = String(rec.image_url || '');
                return img.startsWith('data:') ? { ...rec, image_url: '' } : rec;
              })
            : [],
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
          refunded_at:
            o.refundedAt ||
            (o.refundDetails && typeof o.refundDetails === 'object'
              ? (o.refundDetails as Record<string, unknown>).refundedAt || null
              : null),
          activity_log: Array.isArray(o.activityLog) ? o.activityLog : [],
          created_at: o.createdAt || new Date().toISOString(),
        }));
        let { error } = await supabaseAdmin.from('orders').upsert(orderRows, { onConflict: 'id' });
        if (error) {
          const diag = getSupabaseDiagnostic(error);
          const msgLower = diag.rawMessage.toLowerCase();
          if (
            diag.code === '23514' ||
            msgLower.includes('check constraint') ||
            msgLower.includes('orders_order_status_check') ||
            msgLower.includes('orders_payment_status_check')
          ) {
            const fallbackRows = orderRows.map((row: Record<string, unknown>) => ({
              ...row,
              order_status: row.order_status === 'Refunded' ? 'Cancelled' : row.order_status,
              payment_status: row.payment_status === 'Refunded' ? 'Paid' : row.payment_status,
            }));
            const retry = await supabaseAdmin.from('orders').upsert(fallbackRows, { onConflict: 'id' });
            error = retry.error;
          }
        }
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
        const preservedMeta = extractInternalStatePriceMeta(existingMap);
        const youtubeShorts =
          s.youtubeShorts !== undefined
            ? sanitizeYoutubeShorts(s.youtubeShorts)
            : extractYoutubeShortsFromSettingsRow(existingRow);
        if (s.youtubeShorts !== undefined) {
          writeYoutubeShortsFallbackFile(youtubeShorts);
          void Promise.allSettled(youtubeShorts.map((item) => resolveAndCacheYoutubeThumb(item.videoId)));
        }
        const homeBanners =
          s.homeBanners !== undefined
            ? await offloadHomeBannersToR2(sanitizeHomeBanners(s.homeBanners))
            : extractHomeBannersFromSettingsRow(existingRow);
        if (s.homeBanners !== undefined) {
          writeHomeBannersFallbackFile(homeBanners);
        }
        const preservedStateMap: Record<string, unknown> = {
          ...preservedMeta,
          ...cleanStatePrices,
          __youtubeShorts: youtubeShorts,
          __homeBanners: homeBanners,
        };
        const updatePayload: Record<string, unknown> = {
          whatsapp_number: socialLinks.whatsapp || waNum,
          delivery_default_price: Math.max(0, Math.round(Number(delivery.defaultPrice) || 0)),
          delivery_state_prices: preservedStateMap,
          social_links: socialLinks,
          ...(storeSettingsYoutubeShortsColumnSupported ? { youtube_shorts: youtubeShorts } : {}),
          ...(storeSettingsHomeBannersColumnSupported ? { home_banners: homeBanners } : {}),
          order_deletion_locked: s.orderDeletionLocked !== false,
        };
        let { error } = await supabaseAdmin
          .from('store_settings')
          .update(updatePayload)
          .eq('id', 'default');
        if (
          error &&
          (/social_links/i.test(String(error.message || '')) ||
            isMissingYoutubeShortsColumnError(error) ||
            isMissingHomeBannersColumnError(error))
        ) {
          if (/social_links/i.test(String(error.message || ''))) {
            delete updatePayload.social_links;
          }
          if (isMissingYoutubeShortsColumnError(error)) {
            storeSettingsYoutubeShortsColumnSupported = false;
            delete updatePayload.youtube_shorts;
          }
          if (isMissingHomeBannersColumnError(error)) {
            storeSettingsHomeBannersColumnSupported = false;
            delete updatePayload.home_banners;
          }
          updatePayload.delivery_state_prices = {
            ...preservedStateMap,
            __socialLinks: socialLinks,
            __youtubeShorts: youtubeShorts,
            __homeBanners: homeBanners,
          };
          const retry = await supabaseAdmin
            .from('store_settings')
            .update(updatePayload)
            .eq('id', 'default');
          error = retry.error;
        }
        if (error) throw error;
      }

      notifyStoreDataChanged('catalog-updated');
      await flushR2CatalogSync();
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

  // Cloudflare R2 Media Offload & Catalog Snapshot Routes
  app.get(
    '/api/admin/r2/status',
    requireConsoleAccess(['inventory', 'settings_banners', 'settings_delivery'], 'view'),
    async (req, res) => {
    const configured = isR2Configured();
    let stats: { base64Products: number; base64Categories: number; base64Orders: number } | undefined;
    if (req.query.scan === '1' && supabaseAdmin) {
      try {
        const scanCols = (productsImagesColumnSupported ? 'id, image_url, images' : 'id, image_url') as '*';
        let pRes = await supabaseAdmin
          .from('products')
          .select(scanCols)
          .limit(500);
        if (pRes.error && isMissingImagesColumnError(pRes.error)) {
          productsImagesColumnSupported = false;
          pRes = await supabaseAdmin.from('products').select('id, image_url' as '*').limit(500);
        }
        const [cRes, oRes] = await Promise.all([
          supabaseAdmin.from('categories').select('id, image_url').like('image_url', 'data:image/%').limit(200),
          supabaseAdmin.from('orders').select('id, items').order('created_at', { ascending: false }).limit(200),
        ]);
        const base64Products = (pRes.data || []).filter((row) => {
          const rec = row as Record<string, unknown>;
          if (String(rec.image_url || '').startsWith('data:image/')) return true;
          if (Array.isArray(rec.images)) {
            return rec.images.some((u) => String(u || '').startsWith('data:image/'));
          }
          return false;
        }).length;
        const base64Orders = (oRes.data || []).filter((row) => {
          const items = Array.isArray((row as Record<string, unknown>).items)
            ? ((row as Record<string, unknown>).items as Array<Record<string, unknown>>)
            : [];
          return items.some((it) => String(it?.image_url || '').startsWith('data:'));
        }).length;
        stats = {
          base64Products,
          base64Categories: (cRes.data || []).length,
          base64Orders,
        };
      } catch {
        // ignore scan failures
      }
    }
    res.json({
      ok: true,
      configured,
      bucketName: configured ? R2_BUCKET_NAME : '',
      publicBaseUrl: configured ? R2_PUBLIC_BASE_URL : '',
      ...(stats ? { stats } : {}),
    });
  });

  app.get(
    '/api/admin/razorpay/status',
    requireConsoleAccess(['settings_delivery', 'staff_buckets'], 'view'),
    (_req, res) => {
    const status = getRazorpayConfigStatus();
    res.set('Cache-Control', 'no-store');
    res.json({
      ok: true,
      configured: status.configured,
      webhookConfigured: status.webhookConfigured,
      mode: status.mode,
      maskedKeyId: status.maskedKeyId,
    });
  });

  app.get(
    '/api/admin/seller-signature/image',
    requireConsoleAccess('settings_delivery', 'view'),
    async (_req, res) => {
      if (!supabaseAdmin) {
        res.status(404).json({ error: 'Signature preview unavailable in local mode.' });
        return;
      }
      try {
        const settingsRow = await fetchStoreSettingsRow(supabaseAdmin, 'public').catch(() => null);
        const profile = extractSellerTaxProfileFromSettingsRow(settingsRow as Record<string, unknown>);
        if (!profile.signatureImageUrl) {
          res.status(404).json({ error: 'No signature or stamp image configured.' });
          return;
        }
        const media = await fetchSafeSignatureMedia(profile.signatureImageUrl);
        if (!media) {
          res.status(404).json({ error: 'Could not load stored signature image.' });
          return;
        }
        res.setHeader('Content-Type', media.contentType);
        res.setHeader('Cache-Control', 'no-store');
        res.send(media.buffer);
      } catch {
        res.status(500).json({ error: 'Failed to load signature image.' });
      }
    }
  );

  app.post(
    '/api/admin/r2/presign',
    requireConsoleAccess(['inventory', 'offers', 'settings_banners', 'settings_delivery'], 'write'),
    async (req, res) => {
    if (!isR2Configured()) {
      res.status(503).json({
        error: 'Cloudflare R2 environment variables are not configured on the server.',
        r2Configured: false,
      });
      return;
    }
    try {
      const rawScope = String(req.body?.scope || '').trim();
      const scope =
        rawScope === 'category'
          ? 'categories'
          : rawScope === 'banner'
            ? 'banners'
            : rawScope === 'signature'
              ? 'signatures'
              : 'products';
      const entityId = String(req.body?.entityId || `${scope}-${Date.now()}`).trim();
      const rawType = String(req.body?.contentType || '').trim();
      const byteSize = Number(req.body?.byteSize);
      const fmt = resolveAllowedImageFormat(rawType);
      if (!fmt) {
        res.status(400).json({ error: 'Unsupported image format. Use JPEG, PNG, WebP, AVIF, or GIF.' });
        return;
      }
      if (!Number.isFinite(byteSize) || byteSize <= 0 || byteSize > MAX_R2_IMAGE_BYTES) {
        res.status(400).json({ error: 'Image file size must be between 1 byte and 5 MB.' });
        return;
      }
      const safeName = sanitizeR2EntitySegment(
        entityId,
        scope === 'products'
          ? 'item'
          : scope === 'banners'
            ? 'banner'
            : scope === 'signatures'
              ? 'seller-signature'
              : 'category'
      );
      const rand8 = crypto.randomBytes(4).toString('hex');
      const key = `${scope}/${safeName}-${rand8}.${fmt.ext}`;
      const { uploadUrl, publicUrl } = createR2PresignedPutUrl(key, 300);
      res.json({
        ok: true,
        uploadUrl,
        publicUrl,
        contentType: fmt.contentType,
        cacheControl: 'public, max-age=31536000, immutable',
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Could not create Cloudflare R2 upload URL.';
      console.error('[R2] Presign failed:', msg);
      res.status(400).json({ error: msg });
    }
  });

  app.post(
    '/api/admin/r2/upload-binary',
    requireConsoleAccess(['inventory', 'offers', 'settings_banners', 'settings_delivery'], 'write'),
    express.raw({ type: ['image/*', 'application/octet-stream'], limit: '5500kb' }),
    async (req, res) => {
      if (!isR2Configured()) {
        res.status(503).json({
          error: 'Cloudflare R2 environment variables are not configured on the server.',
          r2Configured: false,
        });
        return;
      }
      try {
        const buffer = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
        if (buffer.length === 0 || buffer.length > MAX_R2_IMAGE_BYTES) {
          res.status(400).json({ error: 'Image must be between 1 byte and 5 MB.' });
          return;
        }
        const rawType = String(req.get('x-r2-content-type') || req.get('content-type') || '');
        const fmt = resolveAllowedImageFormat(rawType);
        if (!fmt) {
          res.status(400).json({ error: 'Unsupported image format. Use JPEG, PNG, WebP, AVIF, or GIF.' });
          return;
        }
        const rawScope = String(req.get('x-r2-scope') || '').trim();
        const scope =
          rawScope === 'category'
            ? 'categories'
            : rawScope === 'banner'
              ? 'banners'
              : rawScope === 'signature'
                ? 'signatures'
                : 'products';
        const entityId = String(req.get('x-r2-entity-id') || `${scope}-${Date.now()}`).trim();
        const safeName = sanitizeR2EntitySegment(
          entityId,
          scope === 'products'
            ? 'item'
            : scope === 'banners'
              ? 'banner'
              : scope === 'signatures'
                ? 'seller-signature'
                : 'category'
        );
        const hash8 = sha256Hex(buffer).slice(0, 8);
        const key = `${scope}/${safeName}-${hash8}.${fmt.ext}`;
        const url = await r2PutObject(key, buffer, fmt.contentType, 'public, max-age=31536000, immutable');
        res.json({ ok: true, url });
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Could not upload image to Cloudflare R2.';
        console.error('[R2] Binary upload failed:', msg);
        res.status(400).json({ error: msg });
      }
    }
  );

  app.post(
    '/api/admin/r2/upload',
    requireConsoleAccess(['inventory', 'offers', 'settings_banners', 'settings_delivery'], 'write'),
    async (req, res) => {
    if (!isR2Configured()) {
      res.status(503).json({
        error: 'Cloudflare R2 environment variables are not configured on the server.',
        r2Configured: false,
      });
      return;
    }
    try {
      const dataUrl = typeof req.body?.dataUrl === 'string' ? req.body.dataUrl.trim() : '';
      const rawScope = String(req.body?.scope || '').trim();
      const scope =
        rawScope === 'category'
          ? 'categories'
          : rawScope === 'banner'
            ? 'banners'
            : rawScope === 'signature'
              ? 'signatures'
              : 'products';
      const entityId = String(req.body?.entityId || `${scope}-${Date.now()}`).trim();
      if (!dataUrl.startsWith('data:image/')) {
        res.status(400).json({ error: 'Valid base64 image data URI is required.' });
        return;
      }
      const url = await offloadImageDataUriToR2(dataUrl, scope, entityId, true);
      res.json({ ok: true, url });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Could not upload image to Cloudflare R2.';
      console.error('[R2] Direct upload failed:', msg);
      res.status(400).json({ error: msg });
    }
  });

  app.post(
    '/api/admin/r2/delete-unused',
    requireConsoleAccess(['inventory', 'offers', 'settings_banners', 'settings_delivery'], 'write'),
    async (req, res) => {
    if (!isR2Configured()) {
      res.json({ ok: true, deleted: 0 });
      return;
    }
    try {
      const rawUrls = Array.isArray(req.body?.urls)
        ? req.body.urls
        : typeof req.body?.url === 'string'
          ? [req.body.url]
          : [];
      const deleted = await deleteR2MediaUrlsIfUnused(rawUrls.map((u: unknown) => String(u || '')));
      res.json({ ok: true, deleted });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Could not delete R2 image.';
      console.warn('[R2] Delete-unused failed:', msg);
      res.status(500).json({ error: msg });
    }
  });

  app.post('/api/admin/r2/migrate-existing', requireConsoleAccess('settings_system', 'write'), async (_req, res) => {
    if (!supabaseAdmin) {
      res.status(503).json({ error: 'Supabase not configured on server.' });
      return;
    }
    if (!isR2Configured()) {
      res.status(503).json({
        error: 'Cloudflare R2 environment variables are not configured on the server.',
      });
      return;
    }
    try {
      let migratedProducts = 0;
      let migratedCategories = 0;
      let cleanedOrders = 0;
      const migratedProdUrlById = new Map<string, string>();

      const migCols = (productsImagesColumnSupported ? 'id, image_url, images' : 'id, image_url') as '*';
      let prodFetch = await supabaseAdmin
        .from('products')
        .select(migCols)
        .limit(500);
      if (prodFetch.error && isMissingImagesColumnError(prodFetch.error)) {
        productsImagesColumnSupported = false;
        prodFetch = await supabaseAdmin.from('products').select('id, image_url' as '*').limit(500);
      }
      if (prodFetch.error) throw prodFetch.error;

      for (const raw of prodFetch.data || []) {
        const row = raw as Record<string, unknown>;
        const id = String(row.id || '').trim();
        const primary = String(row.image_url || '').trim();
        const gallery = Array.isArray(row.images)
          ? row.images.map((u) => String(u || '').trim()).filter(Boolean)
          : [];
        const combined = gallery.length > 0 ? gallery : primary ? [primary] : [];
        if (!id || combined.length === 0) continue;
        const hasInline = combined.some((u) => u.startsWith('data:image/'));
        if (!hasInline) {
          migratedProdUrlById.set(id, combined[0]);
          continue;
        }
        const offloaded = await offloadProductGalleryToR2(id, combined, true);
        const updatePayload: Record<string, unknown> = productsImagesColumnSupported
          ? { image_url: offloaded.image_url, images: offloaded.images }
          : { image_url: offloaded.image_url };
        const { error: upErr } = await supabaseAdmin.from('products').update(updatePayload).eq('id', id);
        if (upErr) throw upErr;
        await syncProductImagesTable(id, offloaded.images);
        migratedProdUrlById.set(id, offloaded.image_url);
        migratedProducts += 1;
      }

      const { data: catRows, error: catErr } = await supabaseAdmin
        .from('categories')
        .select('id, image_url')
        .limit(200);
      if (catErr) throw catErr;

      for (const raw of catRows || []) {
        const row = raw as Record<string, unknown>;
        const id = String(row.id || '').trim();
        const img = String(row.image_url || '').trim();
        if (!id || !img.startsWith('data:image/')) continue;
        const r2Url = await offloadImageDataUriToR2(img, 'categories', id, true);
        const { error: upErr } = await supabaseAdmin
          .from('categories')
          .update({ image_url: r2Url })
          .eq('id', id);
        if (upErr) throw upErr;
        migratedCategories += 1;
      }

      const { data: orderRows, error: ordErr } = await supabaseAdmin
        .from('orders')
        .select('id, items')
        .order('created_at', { ascending: false })
        .limit(500);
      if (ordErr) throw ordErr;

      for (const raw of orderRows || []) {
        const row = raw as Record<string, unknown>;
        const id = String(row.id || '').trim();
        const items = Array.isArray(row.items) ? (row.items as Array<Record<string, unknown>>) : [];
        let changed = false;
        const nextItems = items.map((it) => {
          const img = String(it?.image_url || '').trim();
          if (!img.startsWith('data:')) return it;
          changed = true;
          const prodId = String(it?.id || it?.productId || '').trim();
          const replacement = prodId && migratedProdUrlById.has(prodId)
            ? migratedProdUrlById.get(prodId)!
            : '';
          return { ...it, image_url: replacement };
        });
        if (changed && id) {
          const { error: upErr } = await supabaseAdmin
            .from('orders')
            .update({ items: nextItems })
            .eq('id', id);
          if (upErr) throw upErr;
          cleanedOrders += 1;
        }
      }

      notifyStoreDataChanged('catalog-updated', undefined, { skipR2Publish: true });
      await scheduleR2CatalogRefresh();

      res.json({
        ok: true,
        migratedProducts,
        migratedCategories,
        cleanedOrders,
        storeVersion,
        adminVersion,
      });
    } catch (err) {
      const diag = getSupabaseDiagnostic(err);
      console.error('[R2] Existing data migration failed:', diag.rawMessage);
      res.status(500).json({ error: diag.friendlyMessage || 'Could not migrate images to Cloudflare R2.' });
    }
  });

  // =========================================================================
  // SEARCH ENGINE ROBOTS & SITEMAP ROUTES
  // =========================================================================
  app.get(['/robots.txt', '/api/robots.txt'], (req, res) => {
    const origin = resolveOriginFromRequest(req);
    const sitemapLine = origin ? `\nSitemap: ${origin}/sitemap.xml\n` : '\nSitemap: /sitemap.xml\n';
    res
      .status(200)
      .set('Cache-Control', 'public, max-age=3600')
      .type('text/plain; charset=utf-8')
      .send(
        [
          'User-agent: *',
          'Allow: /',
          'Disallow: /admin.html',
          'Disallow: /admin-login.html',
          'Disallow: /staff.html',
          'Disallow: /staff-login.html',
          'Disallow: /my-account.html',
          'Disallow: /customer-login.html',
          'Disallow: /api/',
          sitemapLine.trimEnd(),
        ].join('\n') + '\n'
      );
  });

  app.get(['/sitemap.xml', '/api/sitemap.xml'], async (req, res) => {
    const origin = resolveOriginFromRequest(req) || 'https://www.neydhalclothing.in';
    const xmlEscape = (str: string) =>
      str
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&apos;');

    const entries: Array<{ loc: string; changefreq: string; priority: string }> = [
      { loc: `${origin}/`, changefreq: 'daily', priority: '1.0' },
      { loc: `${origin}/category.html`, changefreq: 'daily', priority: '0.9' },
      { loc: `${origin}/search.html`, changefreq: 'daily', priority: '0.9' },
      { loc: `${origin}/products.html`, changefreq: 'daily', priority: '0.8' },
    ];

    if (supabaseAdmin) {
      try {
        const entry = await Promise.race([
          fetchAndBuildStoreBootstrap(false),
          new Promise<null>((resolve) => setTimeout(() => resolve(null), 2500)),
        ]);
        if (entry) {
          const hiddenCats = new Set(entry.data.hiddenCategories || []);
          const seenLocs = new Set(entries.map((e) => e.loc));
          (['saree', 'blouse'] as const).forEach((type) => {
            (entry.data.categories[type] || []).forEach((cat) => {
              if (hiddenCats.has(`${type}::${cat}`)) return;
              const loc = `${origin}/products.html?type=${encodeURIComponent(type)}&category=${encodeURIComponent(cat)}`;
              if (!seenLocs.has(loc)) {
                seenLocs.add(loc);
                entries.push({ loc, changefreq: 'daily', priority: '0.8' });
              }
            });
          });
          (entry.data.products || []).slice(0, 250).forEach((prod) => {
            if (prod.hidden) return;
            const catKey = `${prod.category === 'saree' ? 'saree' : 'blouse'}::${prod.subcategory || ''}`;
            if (hiddenCats.has(catKey)) return;
            const loc = `${origin}/product.html?id=${encodeURIComponent(prod.id)}`;
            if (!seenLocs.has(loc)) {
              seenLocs.add(loc);
              entries.push({ loc, changefreq: 'weekly', priority: '0.7' });
            }
          });
          (entry.data.settings?.youtubeShorts || []).slice(0, 30).forEach((sh) => {
            if (!sh?.id) return;
            const loc = `${origin}/short.html?id=${encodeURIComponent(sh.id)}`;
            if (!seenLocs.has(loc)) {
              seenLocs.add(loc);
              entries.push({ loc, changefreq: 'weekly', priority: '0.7' });
            }
          });
          (entry.data.settings?.homeBanners || []).slice(0, 15).forEach((bn) => {
            if (!bn?.id) return;
            const loc = `${origin}/banner.html?id=${encodeURIComponent(bn.id)}`;
            if (!seenLocs.has(loc)) {
              seenLocs.add(loc);
              entries.push({ loc, changefreq: 'weekly', priority: '0.8' });
            }
          });
        }
      } catch {
        // Return core page sitemap entries cleanly if Supabase is busy
      }
    }

    const xml =
      '<?xml version="1.0" encoding="UTF-8"?>\n' +
      '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' +
      entries
        .map(
          (item) =>
            `  <url>\n    <loc>${xmlEscape(item.loc)}</loc>\n    <changefreq>${item.changefreq}</changefreq>\n    <priority>${item.priority}</priority>\n  </url>`
        )
        .join('\n') +
      '\n</urlset>\n';

    res
      .status(200)
      .set('Cache-Control', 'public, max-age=1800')
      .type('application/xml; charset=utf-8')
      .send(xml);
  });

  // ST Courier Shipment Tracking API (server-side scraping + DB caching)
  app.get('/api/tracking/:awb', async (req, res) => {
    const cleanAwb = normalizeStAwb(req.params.awb);
    if (!ST_AWB_REGEX.test(cleanAwb)) {
      res.status(400).json({
        error: 'Invalid AWB format. Expected an 8 to 15 digit ST Courier AWB number.',
      });
      return;
    }

    const forceRefresh = req.query.refresh === '1' || req.query.force === '1';
    const stored = await getStoredStTracking(cleanAwb);

    if (stored && (stored.isDelivered || (!forceRefresh && isStTrackingCacheFresh(stored)))) {
      res.set('Cache-Control', 'no-store');
      res.json({
        ...stored,
        cached: true,
        fallbackUrl: ST_COURIER_FALLBACK_URL,
      });
      return;
    }

    try {
      const live = await fetchAndPersistStTracking(cleanAwb);
      res.set('Cache-Control', 'no-store');
      res.json({
        ...live,
        cached: false,
        fallbackUrl: ST_COURIER_FALLBACK_URL,
        ...(live.timeline.length === 0
          ? {
              warning:
                'No tracking checkpoints returned by ST Courier yet. You can check directly on ST Courier.',
            }
          : {}),
      });
    } catch (err) {
      console.warn(
        `[ST Courier Tracking] Live scrape failed for AWB ${cleanAwb}:`,
        err instanceof Error ? err.message : err
      );
      res.set('Cache-Control', 'no-store');
      if (stored) {
        res.json({
          ...stored,
          cached: true,
          stale: true,
          warning: 'ST Courier is temporarily unreachable. Showing last saved tracking update.',
          fallbackUrl: ST_COURIER_FALLBACK_URL,
        });
        return;
      }

      res.json({
        awb: cleanAwb,
        headingText: '',
        currentStatus: 'Unavailable',
        currentLocation: '',
        isDelivered: false,
        timeline: [],
        checkedAt: new Date().toISOString(),
        cached: false,
        stale: true,
        warning:
          'Unable to fetch live checkpoints from ST Courier right now. Please try Track on ST Courier.',
        fallbackUrl: ST_COURIER_FALLBACK_URL,
      });
    }
  });

  // Periodic background refresh endpoint (protected by CRON_SECRET)
  app.get('/api/cron/refresh-tracking', async (req, res) => {
    if (!isValidCronBearerToken(req.headers.authorization)) {
      res.status(401).json({ error: 'Unauthorized' });
      return;
    }

    try {
      const summary = await refreshActiveStCourierShipments();
      res.set('Cache-Control', 'no-store');
      res.json({
        ok: true,
        ...summary,
      });
    } catch (err) {
      console.error('[ST Courier Cron] Refresh failed:', err);
      res.status(500).json({ error: 'Failed to refresh active shipments.' });
    }
  });

  app.get('/collection.html', (req, res) => {
    const qsIndex = req.originalUrl.indexOf('?');
    const qs = qsIndex >= 0 ? req.originalUrl.slice(qsIndex) : '';
    res.redirect(301, `/search.html${qs}`);
  });

  app.use('/api', (err: unknown, _req: express.Request, res: express.Response, next: express.NextFunction) => {
    if (res.headersSent) {
      next(err);
      return;
    }
    const errObj = err as { status?: number; statusCode?: number; message?: string } | null;
    const rawStatus = errObj?.status ?? errObj?.statusCode;
    const status = typeof rawStatus === 'number' && rawStatus >= 400 && rawStatus < 600 ? rawStatus : 500;
    const message =
      err instanceof Error && err.message
        ? err.message
        : 'Server could not process this API request.';
    res.status(status).json({ error: message });
  });

  return app;
}

const HTML_PAGE_FILE_BY_PATH: Record<string, string> = {
  '/': 'index.html',
  '/index.html': 'index.html',
  '/banner.html': 'banner.html',
  '/category.html': 'category.html',
  '/short.html': 'short.html',
  '/offer-zone.html': 'offer-zone.html',
  '/new-arrivals.html': 'new-arrivals.html',
  '/best-sellers.html': 'best-sellers.html',
  '/search.html': 'search.html',
  '/products.html': 'products.html',
  '/product.html': 'product.html',
  '/place-order.html': 'place-order.html',
  '/tax-invoice.html': 'tax-invoice.html',
  '/wishlist.html': 'wishlist.html',
  '/my-orders.html': 'my-orders.html',
  '/my-account.html': 'my-account.html',
  '/customer-login.html': 'customer-login.html',
  '/staff-login.html': 'staff-login.html',
  '/staff.html': 'staff.html',
  '/admin-login.html': 'admin-login.html',
  '/admin.html': 'admin.html',
};

function resolveOriginFromRequest(req: express.Request): string {
  const forwardedHost = String(req.get('x-forwarded-host') || '')
    .split(',')[0]
    .trim();
  const host = forwardedHost || String(req.get('host') || '').trim();
  if (host) {
    const forwardedProto = String(req.get('x-forwarded-proto') || '')
      .split(',')[0]
      .trim()
      .toLowerCase();
    const proto = forwardedProto || (req.protocol ? req.protocol.toLowerCase() : 'https');
    return `${proto === 'http' || proto === 'https' ? proto : 'https'}://${host}`;
  }
  const fallbackAppUrl = String(process.env.APP_URL || '').trim().replace(/\/+$/, '');
  return /^https?:\/\//i.test(fallbackAppUrl) ? fallbackAppUrl : '';
}

function rewriteHtmlSocialUrls(html: string, origin: string): string {
  const siteOrigin = origin.replace(/\/+$/, '');
  if (!siteOrigin || !/^https?:\/\//i.test(siteOrigin)) {
    return html;
  }
  const rewritten = html
    .replace(
      /(<link\s+rel="canonical"\s+href=")(\/[^"]*)(")/gi,
      (_m, p1, p2, p3) => `${p1}${siteOrigin}${p2}${p3}`
    )
    .replace(
      /(<meta\s+property="og:(?:url|image|image:secure_url)"\s+content=")(\/[^"]*)(")/gi,
      (_m, p1, p2, p3) => `${p1}${siteOrigin}${p2}${p3}`
    )
    .replace(
      /(<meta\s+name="twitter:image"\s+content=")(\/[^"]*)(")/gi,
      (_m, p1, p2, p3) => `${p1}${siteOrigin}${p2}${p3}`
    )
    .replace(
      /("(?:logo|image)":\s*")(\/assets\/[^"]*)(")/g,
      (_m, p1, p2, p3) => `${p1}${siteOrigin}${p2}${p3}`
    );
  if (!/<link\s+rel="canonical"/i.test(rewritten)) {
    const ogUrlMatch = rewritten.match(/<meta\s+property="og:url"\s+content="([^"]+)"/i);
    if (ogUrlMatch && ogUrlMatch[1]) {
      return rewritten.replace(
        /<meta\s+property="og:site_name"/i,
        `<link rel="canonical" href="${ogUrlMatch[1]}" />\n    <meta property="og:site_name"`
      );
    }
  }
  return rewritten;
}

function escapeHtmlAttrValue(raw: string): string {
  return String(raw || '')
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

async function maybeInjectProductSocialMeta(
  html: string,
  req: express.Request,
  origin: string
): Promise<string> {
  if (req.path !== '/product.html') return html;
  const rawIdOrSku = String(req.query.id || req.query.sku || '').trim().slice(0, 100);
  if (!rawIdOrSku || !supabaseAdmin) return html;
  const siteOrigin = origin.replace(/\/+$/, '');
  try {
    let byId = await supabaseAdmin
      .from('products')
      .select('id, sku, title, image_url, images')
      .eq('id', rawIdOrSku)
      .limit(1);
    let row = (byId.data && byId.data[0]) as Record<string, unknown> | undefined;
    if (!row) {
      const bySku = await supabaseAdmin
        .from('products')
        .select('id, sku, title, image_url, images')
        .ilike('sku', rawIdOrSku)
        .limit(1);
      row = (bySku.data && bySku.data[0]) as Record<string, unknown> | undefined;
    }
    if (!row) return html;
    const prodId = String(row.id || rawIdOrSku).trim();
    const prodSku = String(row.sku || '').trim();
    const prodTitle = String(row.title || 'Product Details').trim();
    const imgs = Array.isArray(row.images) ? row.images : [];
    const rawImg = String(row.image_url || imgs[0] || '').trim();
    let publicImgUrl = '';
    if (/^https?:\/\//i.test(rawImg)) {
      publicImgUrl = rawImg;
    } else if (rawImg.startsWith('/') && siteOrigin) {
      publicImgUrl = `${siteOrigin}${rawImg}`;
    } else if (rawImg.startsWith('data:image/') && siteOrigin && prodId) {
      publicImgUrl = `${siteOrigin}/api/store/products/${encodeURIComponent(prodId)}/image`;
    }
    if (!publicImgUrl) return html;
    const displayTitle = escapeHtmlAttrValue(prodSku ? `[${prodSku}] ${prodTitle} — Neydhal Clothing` : `${prodTitle} — Neydhal Clothing`);
    const safeImg = escapeHtmlAttrValue(publicImgUrl);
    return html
      .replace(/<meta\s+property="og:title"\s+content="[^"]*"\s*\/?>/i, `<meta property="og:title" content="${displayTitle}" />`)
      .replace(/<meta\s+property="og:image"\s+content="[^"]*"\s*\/?>/i, `<meta property="og:image" content="${safeImg}" />`)
      .replace(/<meta\s+property="og:image:secure_url"\s+content="[^"]*"\s*\/?>/i, `<meta property="og:image:secure_url" content="${safeImg}" />`)
      .replace(/<meta\s+name="twitter:title"\s+content="[^"]*"\s*\/?>/i, `<meta name="twitter:title" content="${displayTitle}" />`)
      .replace(/<meta\s+name="twitter:image"\s+content="[^"]*"\s*\/?>/i, `<meta name="twitter:image" content="${safeImg}" />`);
  } catch {
    return html;
  }
}

async function startServer(): Promise<void> {
  const app = createApiApp();
  const htmlRoutePaths = Object.keys(HTML_PAGE_FILE_BY_PATH);

  let viteServer: { close: () => Promise<void> } | null = null;

  if (isProduction) {
    const distDir = path.resolve(__dirname, 'dist');
    app.get(htmlRoutePaths, async (req, res, next) => {
      const fileName = HTML_PAGE_FILE_BY_PATH[req.path];
      if (!fileName) {
        next();
        return;
      }
      const filePath = path.join(distDir, fileName);
      if (!fs.existsSync(filePath)) {
        next();
        return;
      }
      try {
        const origin = resolveOriginFromRequest(req);
        const rawHtml = fs.readFileSync(filePath, 'utf8');
        const withSocialUrls = rewriteHtmlSocialUrls(rawHtml, origin);
        const finalHtml = await maybeInjectProductSocialMeta(withSocialUrls, req, origin);
        res
          .status(200)
          .set({
            'Content-Type': 'text/html; charset=utf-8',
            'Cache-Control': 'public, max-age=0, must-revalidate',
          })
          .end(finalHtml);
      } catch {
        next();
      }
    });
    app.use(express.static(distDir));
  } else {
    const viteModuleName = 'vite';
    const { createServer: createViteServer } = (await import(
      /* @vite-ignore */ viteModuleName
    )) as typeof import('vite');
    const disableHmr = process.env.DISABLE_HMR === 'true';
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        ...(disableHmr ? { hmr: false, ws: false, watch: null } : {}),
      },
      appType: 'mpa',
    });
    viteServer = vite;
    app.get(htmlRoutePaths, async (req, res, next) => {
      if (Object.prototype.hasOwnProperty.call(req.query, 'html-proxy')) {
        next();
        return;
      }
      const fileName = HTML_PAGE_FILE_BY_PATH[req.path];
      if (!fileName) {
        next();
        return;
      }
      const filePath = path.join(__dirname, fileName);
      if (!fs.existsSync(filePath)) {
        next();
        return;
      }
      try {
        const origin = resolveOriginFromRequest(req);
        const rawHtml = fs.readFileSync(filePath, 'utf8');
        const transformed = await vite.transformIndexHtml(req.originalUrl, rawHtml);
        const withSocialUrls = rewriteHtmlSocialUrls(transformed, origin);
        const finalHtml = await maybeInjectProductSocialMeta(withSocialUrls, req, origin);
        res.status(200).set({ 'Content-Type': 'text/html; charset=utf-8' }).end(finalHtml);
      } catch (err) {
        vite.ssrFixStacktrace(err as Error);
        next(err);
      }
    });
    app.use(vite.middlewares);
  }

  let refreshTimer: ReturnType<typeof setInterval> | null = null;
  const httpServer = app.listen(PORT, HOST, () => {
    console.log(`Server listening on http://${HOST}:${PORT}`);

    // Background periodic refresh for active ST Courier shipments in persistent server mode
    refreshTimer = setInterval(() => {
      if (stPeriodicRefreshRunning) return;
      stPeriodicRefreshRunning = true;
      refreshActiveStCourierShipments()
        .catch((err) => {
          console.warn('[ST Courier Background Refresh] Error:', err);
        })
        .finally(() => {
          stPeriodicRefreshRunning = false;
        });
    }, ST_TRACKING_CACHE_TTL_MS);
    refreshTimer.unref();
  });

  httpServer.on('error', (err: NodeJS.ErrnoException) => {
    console.error('HTTP server error:', err);
    if (err.code === 'EADDRINUSE' || err.code === 'EACCES') {
      process.exit(1);
    }
  });

  let shuttingDown = false;
  const shutdown = (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    if (refreshTimer) {
      clearInterval(refreshTimer);
      refreshTimer = null;
    }
    const forceExitTimer = setTimeout(() => {
      process.exit(0);
    }, 3000);
    forceExitTimer.unref();

    Promise.allSettled([
      new Promise<void>((resolve) => httpServer.close(() => resolve())),
      viteServer ? viteServer.close() : Promise.resolve(),
    ]).finally(() => {
      clearTimeout(forceExitTimer);
      console.log(`Server shut down cleanly (${signal}).`);
      process.exit(0);
    });
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

if (!isVercel) {
  process.on('unhandledRejection', (reason) => {
    console.error('[Process] Unhandled promise rejection:', reason);
  });
  process.on('uncaughtException', (err: NodeJS.ErrnoException) => {
    console.error('[Process] Uncaught exception:', err);
    if (err?.code === 'EADDRINUSE' || err?.code === 'EACCES') {
      process.exit(1);
    }
  });

  startServer().catch((err) => {
    console.error('Failed to start server:', err);
    process.exit(1);
  });
}
