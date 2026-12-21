#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const ROOT_DIR = process.cwd();
const SRC_IMAGES_DIR = path.resolve(ROOT_DIR, 'src/assets/images');
const DRY_RUN = process.argv.includes('--dry-run');
const DELETE_LOCAL = process.argv.includes('--delete-local');

// Load .env / .env.local without overwriting existing environment variables
for (const envName of ['.env.local', '.env']) {
  const envPath = path.resolve(ROOT_DIR, envName);
  if (!fs.existsSync(envPath)) continue;
  const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    const rawVal = trimmed.slice(eqIdx + 1).trim();
    const val = rawVal.replace(/^(['"])(.*)\1$/, '$2');
    if (!process.env[key]) process.env[key] = val;
  }
}

const stripQuotes = (v) => String(v || '').trim().replace(/^(['"])(.*)\1$/, '$2');
const R2_ACCOUNT_ID = stripQuotes(process.env.R2_ACCOUNT_ID);
const R2_ACCESS_KEY_ID = stripQuotes(process.env.R2_ACCESS_KEY_ID);
const R2_SECRET_ACCESS_KEY = stripQuotes(process.env.R2_SECRET_ACCESS_KEY);
const R2_BUCKET_NAME = stripQuotes(process.env.R2_BUCKET_NAME);
const R2_PUBLIC_BASE_URL = stripQuotes(process.env.R2_PUBLIC_BASE_URL).replace(/\/+$/, '');

const MIME_BY_EXT = {
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.png': 'image/png',
  '.webp': 'image/webp',
  '.avif': 'image/avif',
  '.gif': 'image/gif',
};

const sha256Hex = (data) => crypto.createHash('sha256').update(data).digest('hex');
const hmacSha256 = (key, data) => crypto.createHmac('sha256', key).update(data, 'utf8').digest();

function encodeR2ObjectKey(rawKey) {
  return rawKey
    .replace(/^\/+/, '')
    .split('/')
    .filter(Boolean)
    .map((seg) => encodeURIComponent(seg))
    .join('/');
}

function getTargetObjectKey(fileName) {
  if (fileName.startsWith('hero_')) return `banners/${fileName}`;
  return `products/${fileName}`;
}

async function putObjectToR2(objectKey, body, contentType) {
  const host = `${R2_ACCOUNT_ID}.r2.cloudflarestorage.com`;
  const encodedKey = encodeR2ObjectKey(objectKey);
  const canonicalUri = `/${encodeURIComponent(R2_BUCKET_NAME)}/${encodedKey}`;
  const amzDate = new Date().toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = sha256Hex(body);
  const cacheControl = 'public, max-age=31536000, immutable';
  const region = 'auto';
  const service = 's3';

  const canonicalHeaders =
    `cache-control:${cacheControl}\n` +
    `content-type:${contentType}\n` +
    `host:${host}\n` +
    `x-amz-content-sha256:${payloadHash}\n` +
    `x-amz-date:${amzDate}\n`;
  const signedHeaders = 'cache-control;content-type;host;x-amz-content-sha256;x-amz-date';
  const canonicalRequest = ['PUT', canonicalUri, '', canonicalHeaders, signedHeaders, payloadHash].join('\n');
  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, credentialScope, sha256Hex(canonicalRequest)].join('\n');

  const kDate = hmacSha256(`AWS4${R2_SECRET_ACCESS_KEY}`, dateStamp);
  const kRegion = hmacSha256(kDate, region);
  const kService = hmacSha256(kRegion, service);
  const kSigning = hmacSha256(kService, 'aws4_request');
  const signature = crypto.createHmac('sha256', kSigning).update(stringToSign, 'utf8').digest('hex');

  const authorization =
    `AWS4-HMAC-SHA256 Credential=${R2_ACCESS_KEY_ID}/${credentialScope}, ` +
    `SignedHeaders=${signedHeaders}, Signature=${signature}`;

  const resp = await fetch(`https://${host}${canonicalUri}`, {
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
    signal: AbortSignal.timeout(20000),
  });

  if (!resp.ok) {
    const errText = await resp.text().catch(() => '');
    throw new Error(`Upload failed for ${objectKey} (${resp.status}): ${errText.slice(0, 200) || resp.statusText}`);
  }
  return `${R2_PUBLIC_BASE_URL}/${encodedKey}`;
}

function collectSourceFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === 'dist' || entry.name === '.git' || entry.name === 'scripts') {
      continue;
    }
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectSourceFiles(full, out);
    } else if (/\.(html|ts|tsx|js|mjs|sql|json)$/i.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}

async function main() {
  if (!fs.existsSync(SRC_IMAGES_DIR)) {
    console.log('Nothing to migrate: src/assets/images does not exist.');
    return;
  }

  const files = fs
    .readdirSync(SRC_IMAGES_DIR)
    .filter((f) => MIME_BY_EXT[path.extname(f).toLowerCase()])
    .sort();

  if (files.length === 0) {
    console.log('Nothing to migrate: no image files found in src/assets/images.');
    return;
  }

  const baseForPlan = R2_PUBLIC_BASE_URL || 'https://media.neydhalclothing.in';
  const mappings = files.map((fileName) => {
    const objectKey = getTargetObjectKey(fileName);
    const publicUrl = `${baseForPlan}/${encodeR2ObjectKey(objectKey)}`;
    return {
      fileName,
      localPath: path.join(SRC_IMAGES_DIR, fileName),
      oldRef: `/src/assets/images/${fileName}`,
      objectKey,
      publicUrl,
      contentType: MIME_BY_EXT[path.extname(fileName).toLowerCase()],
    };
  });

  if (DRY_RUN) {
    console.log('Dry run — planned R2 uploads:');
    for (const m of mappings) {
      const kb = (fs.statSync(m.localPath).size / 1024).toFixed(1);
      console.log(`  ${m.oldRef} (${kb} KB) -> ${m.publicUrl}`);
    }
    return;
  }

  const missing = [];
  if (!R2_ACCOUNT_ID) missing.push('R2_ACCOUNT_ID');
  if (!R2_ACCESS_KEY_ID) missing.push('R2_ACCESS_KEY_ID');
  if (!R2_SECRET_ACCESS_KEY) missing.push('R2_SECRET_ACCESS_KEY');
  if (!R2_BUCKET_NAME) missing.push('R2_BUCKET_NAME');
  if (!R2_PUBLIC_BASE_URL || !/^https:\/\//i.test(R2_PUBLIC_BASE_URL)) missing.push('R2_PUBLIC_BASE_URL (must start with https://)');

  if (missing.length > 0) {
    console.error('Missing Cloudflare R2 environment variables:', missing.join(', '));
    console.error('Add them to .env (or export them) and re-run: node scripts/migrate-src-images-to-r2.mjs --delete-local');
    process.exit(1);
  }

  console.log(`Uploading ${mappings.length} images to Cloudflare R2 bucket "${R2_BUCKET_NAME}"...`);
  for (const m of mappings) {
    const buf = fs.readFileSync(m.localPath);
    const url = await putObjectToR2(m.objectKey, buf, m.contentType);
    m.publicUrl = url;
    const head = await fetch(url, { method: 'HEAD', signal: AbortSignal.timeout(10000) });
    if (!head.ok) {
      throw new Error(`Verification HEAD failed (${head.status}) for ${url}. Aborting before rewriting files.`);
    }
    console.log(`  OK (${head.status}) -> ${url}`);
  }

  // Rewrite code & seed references only after every upload verified 200 OK
  const sourceFiles = collectSourceFiles(ROOT_DIR);
  let updatedFiles = 0;
  for (const filePath of sourceFiles) {
    const original = fs.readFileSync(filePath, 'utf8');
    if (!original.includes('/src/assets/images/')) continue;
    let next = original;
    for (const m of mappings) {
      next = next.split(m.oldRef).join(m.publicUrl);
    }
    if (next !== original) {
      fs.writeFileSync(filePath, next, 'utf8');
      updatedFiles++;
      console.log(`  Updated ${path.relative(ROOT_DIR, filePath)}`);
    }
  }

  if (DELETE_LOCAL) {
    fs.rmSync(SRC_IMAGES_DIR, { recursive: true, force: true });
    console.log('Deleted local src/assets/images/ directory.');
  } else {
    console.log('Kept local src/assets/images/. Pass --delete-local once you verify everything looks good.');
  }

  console.log(`\nDone! Uploaded ${mappings.length} images and updated ${updatedFiles} files.`);
  console.log('\nRun this SQL once in Supabase SQL Editor to update existing database rows:');
  for (const m of mappings) {
    const escOld = m.oldRef.replace(/'/g, "''");
    const escNew = m.publicUrl.replace(/'/g, "''");
    console.log(`UPDATE public.categories SET image_url = '${escNew}' WHERE image_url = '${escOld}';`);
    console.log(`UPDATE public.products SET image_url = '${escNew}' WHERE image_url = '${escOld}';`);
    console.log(`UPDATE public.products SET images = replace(images::text, '${escOld}', '${escNew}')::jsonb WHERE images::text LIKE '%${escOld}%';`);
    console.log(`UPDATE public.product_images SET image_url = '${escNew}' WHERE image_url = '${escOld}';`);
  }
  console.log(
    `-- If any hero banners in public.store_settings.home_banners reference /src/assets/images/:\n` +
      mappings
        .filter((m) => m.fileName.startsWith('hero_'))
        .map(
          (m) =>
            `UPDATE public.store_settings SET home_banners = replace(home_banners::text, '${m.oldRef.replace(/'/g, "''")}', '${m.publicUrl.replace(/'/g, "''")}')::jsonb WHERE home_banners::text LIKE '%${m.oldRef.replace(/'/g, "''")}%';`
        )
        .join('\n')
  );
}

main().catch((err) => {
  console.error(err.message || err);
  process.exit(1);
});
