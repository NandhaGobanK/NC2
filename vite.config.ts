import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import fs from 'fs';
import path from 'path';
import {defineConfig} from 'vite';

export default defineConfig(() => {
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
          const distDir = path.resolve(__dirname, 'dist');
          const srcAssets = path.resolve(__dirname, 'src/assets');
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
          main: path.resolve(__dirname, 'index.html'),
          category: path.resolve(__dirname, 'category.html'),
          short: path.resolve(__dirname, 'short.html'),
          banner: path.resolve(__dirname, 'banner.html'),
          offerZone: path.resolve(__dirname, 'offer-zone.html'),
          newArrivals: path.resolve(__dirname, 'new-arrivals.html'),
          bestSellers: path.resolve(__dirname, 'best-sellers.html'),
          search: path.resolve(__dirname, 'search.html'),
          products: path.resolve(__dirname, 'products.html'),
          product: path.resolve(__dirname, 'product.html'),
          placeOrder: path.resolve(__dirname, 'place-order.html'),
          taxInvoice: path.resolve(__dirname, 'tax-invoice.html'),
          wishlist: path.resolve(__dirname, 'wishlist.html'),
          myOrders: path.resolve(__dirname, 'my-orders.html'),
          myAccount: path.resolve(__dirname, 'my-account.html'),
          customerLogin: path.resolve(__dirname, 'customer-login.html'),
          staffLogin: path.resolve(__dirname, 'staff-login.html'),
          staff: path.resolve(__dirname, 'staff.html'),
          adminLogin: path.resolve(__dirname, 'admin-login.html'),
          admin: path.resolve(__dirname, 'admin.html'),
        },
      },
    },
    resolve: {
      alias: {
        '@': path.resolve(__dirname, '.'),
      },
    },
    server: {
      host: '0.0.0.0',
      port: 3000,
      allowedHosts: true as const,
      // HMR is disabled in AI Studio via DISABLE_HMR env var.
      // Do not modify—file watching is disabled to prevent flickering during agent edits.
      hmr: process.env.DISABLE_HMR !== 'true',
      // Disable file watching when DISABLE_HMR is true to save CPU during agent edits.
      watch: process.env.DISABLE_HMR === 'true' ? null : {},
    },
  };
});
