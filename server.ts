import express from 'express';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import dotenv from 'dotenv';
import { createServer as createViteServer } from 'vite';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const isProduction = process.env.NODE_ENV === 'production';
const PORT = 3000;

const DATA_DIR = path.resolve(__dirname, '.data');
const AUTH_STORE_FILE = path.resolve(DATA_DIR, 'admin-auth.json');
const SESSION_COOKIE_NAME = 'nc_admin_session';
const SESSION_TTL_SECONDS = 60 * 60 * 12; // 12 hours

// In-memory signing secret fallback when SESSION_SECRET env var is not provided
const SESSION_SIGNING_SECRET =
  (process.env.SESSION_SECRET && process.env.SESSION_SECRET.trim()) ||
  crypto.randomBytes(32).toString('hex');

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
}

interface RateLimitBucket {
  count: number;
  resetAt: number;
}

const authRateLimits = new Map<string, RateLimitBucket>();

function ensureDataDir(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function readAuthStore(): AdminAuthStore {
  ensureDataDir();
  if (!fs.existsSync(AUTH_STORE_FILE)) {
    return { admins: [], resetPasscode: null };
  }
  try {
    const raw = fs.readFileSync(AUTH_STORE_FILE, 'utf8');
    const parsed = JSON.parse(raw) as Partial<AdminAuthStore>;
    return {
      admins: Array.isArray(parsed.admins) ? parsed.admins : [],
      resetPasscode: parsed.resetPasscode || null,
    };
  } catch {
    return { admins: [], resetPasscode: null };
  }
}

function writeAuthStore(store: AdminAuthStore): void {
  ensureDataDir();
  const tempFile = `${AUTH_STORE_FILE}.${process.pid}.tmp`;
  fs.writeFileSync(tempFile, JSON.stringify(store, null, 2), { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tempFile, AUTH_STORE_FILE);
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

function getAuthenticatedAdmin(req: express.Request): AdminUserRecord | null {
  const cookies = parseCookies(req.headers.cookie);
  const authHeader = req.get('authorization');
  const bearerToken =
    authHeader && authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : undefined;
  const token = cookies[SESSION_COOKIE_NAME] || bearerToken;
  const verified = verifySessionToken(token);
  if (!verified) return null;

  const store = readAuthStore();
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

async function startServer(): Promise<void> {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '64kb' }));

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

  // Public auth status check
  app.get('/api/admin/auth/status', (req, res) => {
    const store = readAuthStore();
    const envPasscode = getConfiguredEnvPasscode();
    const admin = getAuthenticatedAdmin(req);
    res.json({
      needsSetup: store.admins.length === 0,
      authenticated: Boolean(admin),
      username: admin ? admin.username : null,
      hasResetPasscode: Boolean(envPasscode || store.resetPasscode),
      envPasscodeActive: Boolean(envPasscode),
    });
  });

  // One-time first-run admin bootstrap (locks permanently after first admin is created)
  app.post('/api/admin/auth/setup', (req, res) => {
    const store = readAuthStore();
    if (store.admins.length > 0) {
      res.status(409).json({ error: 'Admin access is already configured. Please sign in.' });
      return;
    }

    const username = normalizeUsername(req.body?.username);
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const resetPasscode = typeof req.body?.resetPasscode === 'string' ? req.body.resetPasscode.trim() : '';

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

    const nextStore: AdminAuthStore = {
      admins: [
        {
          id: `adm-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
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
    writeAuthStore(nextStore);
    setSessionCookie(req, res, username);
    res.status(201).json({ ok: true, username });
  });

  // Admin Login
  app.post('/api/admin/auth/login', (req, res) => {
    const clientIp = req.ip || 'unknown';
    if (!checkRateLimit(`login:${clientIp}`)) {
      res.status(429).json({ error: 'Too many login attempts. Please wait a few minutes and try again.' });
      return;
    }

    const store = readAuthStore();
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
  });

  // Admin Logout
  app.post('/api/admin/auth/logout', (req, res) => {
    clearSessionCookie(req, res);
    res.json({ ok: true });
  });

  // Reset Admin Password using Defined Passcode (or ADMIN_RESET_PASSCODE env override)
  app.post('/api/admin/auth/reset-password', (req, res) => {
    const clientIp = req.ip || 'unknown';
    if (!checkRateLimit(`reset:${clientIp}`)) {
      res.status(429).json({ error: 'Too many reset attempts. Please wait a few minutes and try again.' });
      return;
    }

    const store = readAuthStore();
    if (store.admins.length === 0) {
      res.status(400).json({ error: 'No admin account configured yet.' });
      return;
    }

    const username = normalizeUsername(req.body?.username);
    const resetPasscode = typeof req.body?.resetPasscode === 'string' ? req.body.resetPasscode.trim() : '';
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
    store.admins[idx] = {
      ...store.admins[idx],
      passwordHash: nextPw.hash,
      salt: nextPw.salt,
      updatedAt: new Date().toISOString(),
    };
    writeAuthStore(store);

    res.json({ ok: true, username: store.admins[idx].username });
  });

  // Require valid admin session for admin account & passcode management endpoints
  function requireAdmin(req: express.Request, res: express.Response, next: express.NextFunction): void {
    const admin = getAuthenticatedAdmin(req);
    if (!admin) {
      res.status(401).json({ error: 'Admin sign-in required.' });
      return;
    }
    (req as express.Request & { adminUser?: AdminUserRecord }).adminUser = admin;
    next();
  }

  app.get('/api/admin/accounts', requireAdmin, (req, res) => {
    const adminUser = (req as express.Request & { adminUser?: AdminUserRecord }).adminUser!;
    const store = readAuthStore();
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
  });

  app.post('/api/admin/accounts', requireAdmin, (req, res) => {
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

    const store = readAuthStore();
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
    store.admins.push(created);
    writeAuthStore(store);

    res.status(201).json({
      ok: true,
      admin: {
        id: created.id,
        username: created.username,
        createdAt: created.createdAt,
        updatedAt: created.updatedAt,
      },
    });
  });

  app.delete('/api/admin/accounts/:id', requireAdmin, (req, res) => {
    const adminUser = (req as express.Request & { adminUser?: AdminUserRecord }).adminUser!;
    const targetId = String(req.params.id || '');
    const store = readAuthStore();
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
    store.admins = store.admins.filter((a) => a.id !== targetId);
    writeAuthStore(store);
    res.json({ ok: true, removedUsername: target.username });
  });

  app.put('/api/admin/reset-passcode', requireAdmin, (req, res) => {
    const resetPasscode = typeof req.body?.resetPasscode === 'string' ? req.body.resetPasscode.trim() : '';
    if (resetPasscode.length < 4 || resetPasscode.length > 64) {
      res.status(400).json({ error: 'Password reset passcode must be 4–64 characters.' });
      return;
    }
    const store = readAuthStore();
    const now = new Date().toISOString();
    const hashed = hashSecret(resetPasscode);
    store.resetPasscode = {
      hash: hashed.hash,
      salt: hashed.salt,
      updatedAt: now,
    };
    writeAuthStore(store);
    res.json({ ok: true, resetPasscodeUpdatedAt: now });
  });

  if (isProduction) {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
  } else {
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

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
