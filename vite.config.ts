import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import fs from 'fs';
import path from 'path';
import {defineConfig} from 'vite';

const MODULE_DIR = import.meta.dirname;
const ROOT_DIR =
  MODULE_DIR && fs.existsSync(path.resolve(MODULE_DIR, 'index.html'))
    ? MODULE_DIR
    : process.cwd();

export default defineConfig(() => {
  const disableHmr = process.env.DISABLE_HMR === 'true';
  return {
    plugins: [
      react(),
      tailwindcss(),
      // Copies src/assets into dist/ so root-relative URLs like
      // "/src/assets/images/..." (e.g. generate_image output) still resolve
      // in production builds. Do not remove.
      {
        name: 'copy-unbundled-src-assets',
        apply: 'build',
        closeBundle(error?: Error): void {
          if (error) {
            return;
          }
          const distDir = path.resolve(ROOT_DIR, 'dist');
          const srcAssets = path.resolve(ROOT_DIR, 'src/assets');
          const distAssets = path.resolve(distDir, 'src/assets');
          if (fs.existsSync(distDir) && fs.existsSync(srcAssets)) {
            fs.cpSync(srcAssets, distAssets, {recursive: true, force: true});
          }
        },
      },
      {
        name: 'resolve-absolute-social-metadata',
        apply: 'build',
        transformIndexHtml: {
          order: 'post',
          handler(html: string): string {
            const rawOrigin =
              process.env.APP_URL ||
              (process.env.VERCEL_PROJECT_PRODUCTION_URL
                ? `https://${process.env.VERCEL_PROJECT_PRODUCTION_URL}`
                : '') ||
              (process.env.VERCEL_URL ? `https://${process.env.VERCEL_URL}` : '') ||
              'https://www.neydhalclothing.in';
            const siteOrigin = String(rawOrigin || '')
              .trim()
              .replace(/\/+$/, '');
            if (!siteOrigin || !/^https?:\/\//i.test(siteOrigin)) {
              return html;
            }
            const rewritten = html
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
          },
        },
      },
    ],
    build: {
      rollupOptions: {
        input: {
          main: path.resolve(ROOT_DIR, 'index.html'),
          category: path.resolve(ROOT_DIR, 'category.html'),
          short: path.resolve(ROOT_DIR, 'short.html'),
          banner: path.resolve(ROOT_DIR, 'banner.html'),
          offerZone: path.resolve(ROOT_DIR, 'offer-zone.html'),
          newArrivals: path.resolve(ROOT_DIR, 'new-arrivals.html'),
          bestSellers: path.resolve(ROOT_DIR, 'best-sellers.html'),
          search: path.resolve(ROOT_DIR, 'search.html'),
          products: path.resolve(ROOT_DIR, 'products.html'),
          product: path.resolve(ROOT_DIR, 'product.html'),
          placeOrder: path.resolve(ROOT_DIR, 'place-order.html'),
          taxInvoice: path.resolve(ROOT_DIR, 'tax-invoice.html'),
          wishlist: path.resolve(ROOT_DIR, 'wishlist.html'),
          myOrders: path.resolve(ROOT_DIR, 'my-orders.html'),
          myAccount: path.resolve(ROOT_DIR, 'my-account.html'),
          policies: path.resolve(ROOT_DIR, 'policies.html'),
          customerLogin: path.resolve(ROOT_DIR, 'customer-login.html'),
          staffLogin: path.resolve(ROOT_DIR, 'staff-login.html'),
          staff: path.resolve(ROOT_DIR, 'staff.html'),
          adminLogin: path.resolve(ROOT_DIR, 'admin-login.html'),
          admin: path.resolve(ROOT_DIR, 'admin.html'),
        },
      },
    },
    resolve: {
      alias: {
        '@': path.resolve(ROOT_DIR, '.'),
      },
    },
    server: {
      host: '0.0.0.0',
      port: 3000,
      allowedHosts: true as const,
      // HMR is disabled in AI Studio via DISABLE_HMR env var.
      // Do not modify—file watching is disabled to prevent flickering during agent edits.
      hmr: !disableHmr,
      ...(disableHmr ? {ws: false as const} : {}),
      // Disable file watching when DISABLE_HMR is true to save CPU during agent edits.
      watch: disableHmr ? null : {},
    },
  };
});
