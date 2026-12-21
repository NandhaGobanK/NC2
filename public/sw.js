/* Neydhal Clothing Customer Storefront Service Worker (scope: '/') */
const STORE_CACHE_NAME = 'neydhal-store-pwa-v26';
const DEFAULT_ICON = '/pwa-192x192.png';
const DEFAULT_BADGE = '/push-badge-96x96.png';
const STORE_PRECACHE_URLS = [
  '/',
  '/index.html',
  '/category.html',
  '/short.html',
  '/banner.html',
  '/offer-zone.html',
  '/new-arrivals.html',
  '/best-sellers.html',
  '/search.html',
  '/products.html',
  '/product.html',
  '/place-order.html',
  '/wishlist.html',
  '/my-orders.html',
  '/policies.html',
  '/favicon.ico',
  '/manifest.webmanifest',
  '/storefront-pwa.js',
  '/storefront-wishlist.js',
  '/storefront-nav-drawer.js',
  '/pwa-192x192.png',
  '/pwa-512x512.png',
  '/pwa-maskable-512x512.png',
  '/apple-touch-icon.png',
  '/push-badge-96x96.png',
];

function sanitizeCustomerPath(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    return '/index.html';
  }
  try {
    const parsed = new URL(rawUrl, self.location.origin);
    if (parsed.origin !== self.location.origin) {
      return '/index.html';
    }
    if (parsed.pathname.startsWith('/admin')) {
      return '/index.html';
    }
    return `${parsed.pathname}${parsed.search}${parsed.hash || ''}`;
  } catch {
    return '/index.html';
  }
}

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches
      .open(STORE_CACHE_NAME)
      .then((cache) =>
        Promise.all(
          STORE_PRECACHE_URLS.map((url) =>
            cache.add(new Request(url, { cache: 'reload' })).catch(() => {})
          )
        )
      )
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter((k) => k.startsWith('neydhal-store-pwa-') && k !== STORE_CACHE_NAME)
            .map((k) => caches.delete(k))
        )
      )
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (!req || req.method !== 'GET') return;

  let parsedUrl;
  try {
    parsedUrl = new URL(req.url);
  } catch {
    return;
  }

  if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') return;
  if (parsedUrl.origin !== self.location.origin) return;

  const pathname = parsedUrl.pathname;
  if (
    pathname === '/admin' ||
    pathname.startsWith('/admin.') ||
    pathname.startsWith('/admin-') ||
    pathname === '/staff' ||
    pathname.startsWith('/staff.') ||
    pathname.startsWith('/staff-') ||
    pathname.startsWith('/customer-login') ||
    pathname.startsWith('/my-account') ||
    pathname.startsWith('/auth/')
  ) {
    return;
  }
  if (pathname.startsWith('/api/admin/') || pathname.startsWith('/api/staff/') || pathname.startsWith('/api/customer/')) {
    return;
  }
  if (pathname === '/api/store/events' || pathname.startsWith('/api/store/push')) return;

  // Network-first with cache fallback for public store read APIs (skip ?fresh=1 or ?v=)
  if (
    pathname === '/api/store/bootstrap' ||
    pathname === '/api/store/notifications' ||
    pathname === '/api/store/policies' ||
    pathname.startsWith('/api/store/products')
  ) {
    if (parsedUrl.searchParams.get('fresh') === '1' || parsedUrl.searchParams.has('v')) return;
    event.respondWith(
      fetch(req, { cache: 'no-cache' })
        .then((res) => {
          if (res && res.ok) {
            const clone = res.clone();
            caches.open(STORE_CACHE_NAME).then((cache) => cache.put(req, clone)).catch(() => {});
          }
          return res;
        })
        .catch(async () => {
          const cached = await caches.match(req);
          if (cached) return cached;
          return new Response(JSON.stringify({ ok: false, offline: true }), {
            status: 503,
            headers: { 'Content-Type': 'application/json; charset=utf-8' },
          });
        })
    );
    return;
  }

  if (pathname.startsWith('/api/')) return;

  // Navigation requests: network-first (bypassing HTTP cache), falling back to cached page or /index.html
  if (req.mode === 'navigate') {
    event.respondWith(
      fetch(req, { cache: 'no-cache' })
        .then((res) => {
          if (res && res.ok && res.type === 'basic') {
            const clone = res.clone();
            caches.open(STORE_CACHE_NAME).then((cache) => cache.put(req, clone)).catch(() => {});
          }
          return res;
        })
        .catch(async () => {
          const direct = await caches.match(req);
          if (direct) return direct;
          const byPath = await caches.match(pathname);
          if (byPath) return byPath;
          const home = await caches.match('/index.html');
          if (home) return home;
          return new Response('You are offline. Reconnect to load Neydhal Clothing.', {
            status: 503,
            headers: { 'Content-Type': 'text/plain; charset=utf-8' },
          });
        })
    );
    return;
  }

  // Storefront PWA script & manifest: always network-first so UI updates appear immediately
  if (pathname === '/storefront-pwa.js' || pathname === '/storefront-wishlist.js' || pathname === '/manifest.webmanifest') {
    event.respondWith(
      fetch(req, { cache: 'no-cache' })
        .then((res) => {
          if (res && res.ok && res.type === 'basic') {
            const clone = res.clone();
            caches.open(STORE_CACHE_NAME).then((cache) => cache.put(req, clone)).catch(() => {});
          }
          return res;
        })
        .catch(async () => {
          const cached = await caches.match(req, { ignoreSearch: true });
          return cached || new Response('', { status: 504 });
        })
    );
    return;
  }

  // Same-origin static assets & cached YouTube HD thumbnails: stale-while-revalidate
  if (
    pathname.startsWith('/api/store/youtube-thumb/') ||
    pathname.startsWith('/assets/') ||
    pathname.endsWith('.png') ||
    pathname.endsWith('.webp') ||
    pathname.endsWith('.jpg') ||
    pathname.endsWith('.svg')
  ) {
    event.respondWith(
      caches.open(STORE_CACHE_NAME).then(async (cache) => {
        const cached = await cache.match(req);
        const fetchPromise = fetch(req)
          .then((res) => {
            if (res && res.ok && res.type === 'basic') {
              cache.put(req, res.clone()).catch(() => {});
            }
            return res;
          })
          .catch(() => null);
        if (cached) return cached;
        const freshRes = await fetchPromise;
        return freshRes || new Response('', { status: 504 });
      })
    );
  }
});

self.addEventListener('push', (event) => {
  let payload = {};
  if (event.data) {
    try {
      payload = event.data.json() || {};
    } catch {
      try {
        payload = { body: event.data.text() };
      } catch {
        payload = {};
      }
    }
  }

  const title = String(payload.title || 'Neydhal Clothing · Store Update');
  const body = String(payload.body || payload.message || 'Check latest stock and notice board updates.');
  const tag = String(payload.tag || payload.id || `nc-cust-push-${Date.now()}`);
  const targetUrl = sanitizeCustomerPath(payload.url);

  const notifData = {
    id: payload.id ? String(payload.id) : '',
    category: payload.category ? String(payload.category) : 'notice',
    badge: payload.badge ? String(payload.badge) : 'Store Update',
    title,
    message: body,
    url: targetUrl,
    notification: payload.notification || null,
  };

  const options = {
    body,
    icon: DEFAULT_ICON,
    badge: DEFAULT_BADGE,
    ...(typeof payload.image === 'string' && payload.image.startsWith('http') ? { image: payload.image } : {}),
    tag,
    renotify: Boolean(payload.renotify),
    requireInteraction: notifData.category === 'order',
    vibrate: [180, 80, 180],
    timestamp: Date.now(),
    data: notifData,
  };

  const showPromise = self.registration.showNotification(title, options).catch(() =>
    self.registration.showNotification(title, {
      body,
      tag,
      data: notifData,
    })
  );

  const notifyClientsPromise = self.clients
    .matchAll({ type: 'window', includeUncontrolled: true })
    .then((clientList) => {
      for (let i = 0; i < clientList.length; i += 1) {
        const client = clientList[i];
        if (client && client.url && client.url.indexOf('/admin') === -1 && typeof client.postMessage === 'function') {
          client.postMessage({ type: 'CUSTOMER_PUSH_RECEIVED', data: notifData });
        }
      }
    })
    .catch(() => {});

  event.waitUntil(Promise.all([showPromise, notifyClientsPromise]));
});

self.addEventListener('notificationclick', (event) => {
  const notif = event.notification;
  const payload = (notif && notif.data) || {};
  if (notif) notif.close();

  const targetUrl = sanitizeCustomerPath(payload.url);

  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clientList) => {
      for (let i = 0; i < clientList.length; i += 1) {
        const client = clientList[i];
        if (client.url && client.url.indexOf('/admin') === -1 && 'focus' in client) {
          return client.focus().then((focused) => {
            if (focused && typeof focused.navigate === 'function') {
              return focused.navigate(targetUrl).catch(() => focused);
            }
            if (focused && typeof focused.postMessage === 'function') {
              focused.postMessage({ type: 'CUSTOMER_NOTIFICATION_CLICK', data: payload });
            }
            return focused;
          });
        }
      }
      if (self.clients.openWindow) {
        return self.clients.openWindow(targetUrl);
      }
      return undefined;
    })
  );
});

self.addEventListener('pushsubscriptionchange', (event) => {
  event.waitUntil(
    (async () => {
      try {
        const appKey = event.oldSubscription && event.oldSubscription.options
          ? event.oldSubscription.options.applicationServerKey
          : null;
        if (!appKey) return;
        const newSub = await self.registration.pushManager.subscribe({
          userVisibleOnly: true,
          applicationServerKey: appKey,
        });
        await fetch('/api/store/push/subscribe', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Requested-With': 'XMLHttpRequest',
          },
          body: JSON.stringify({ subscription: newSub.toJSON() }),
        });
      } catch {
        // Subscription will refresh next time customer visits
      }
    })()
  );
});
