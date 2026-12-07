/* Service worker dedicated to OS-level Web Push & background admin notifications (no fetch interception). */
const DEFAULT_ICON = '/pwa-192x192.png';
const DEFAULT_BADGE = '/push-badge-96x96.png';

function sanitizeAdminPath(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    return '/admin.html#notifications';
  }
  try {
    const parsed = new URL(rawUrl, self.location.origin);
    if (parsed.origin !== self.location.origin) {
      return '/admin.html#notifications';
    }
    if (!parsed.pathname.endsWith('/admin.html') && parsed.pathname !== '/admin.html') {
      return '/admin.html#notifications';
    }
    return `${parsed.pathname}${parsed.search}${parsed.hash || '#notifications'}`;
  } catch {
    return '/admin.html#notifications';
  }
}

self.addEventListener('install', (event) => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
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

  const title = String(payload.title || 'Neydhal Clothing · Admin Alert');
  const body = String(payload.body || payload.message || 'Open Admin Console to view details.');
  const tag = String(payload.tag || payload.dedupeKey || payload.id || `nc-push-${Date.now()}`);
  const targetUrl = sanitizeAdminPath(payload.url);

  const notifData = {
    id: payload.id ? String(payload.id) : '',
    category: payload.category ? String(payload.category) : 'order',
    severity: payload.severity ? String(payload.severity) : 'primary',
    badge: payload.badge ? String(payload.badge) : 'New Alert',
    taskType: payload.taskType ? String(payload.taskType) : '',
    orderId: payload.orderId ? String(payload.orderId) : null,
    productId: payload.productId ? String(payload.productId) : null,
    title,
    message: body,
    tag,
    url: targetUrl,
  };

  const options = {
    body,
    icon: DEFAULT_ICON,
    badge: DEFAULT_BADGE,
    tag,
    renotify: payload.renotify === true,
    requireInteraction: notifData.category !== 'restock',
    vibrate: [220, 100, 220, 100, 220],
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
        if (client && client.url && client.url.indexOf('admin.html') !== -1 && typeof client.postMessage === 'function') {
          client.postMessage({ type: 'ADMIN_PUSH_RECEIVED', data: notifData });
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

  let targetUrl = sanitizeAdminPath(payload.url);
  if (payload.orderId && targetUrl.indexOf('orderId=') === -1) {
    const sep = targetUrl.indexOf('?') === -1 ? '?' : '&';
    const hashIdx = targetUrl.indexOf('#');
    const basePart = hashIdx === -1 ? targetUrl : targetUrl.slice(0, hashIdx);
    const hashPart = hashIdx === -1 ? '#orders' : targetUrl.slice(hashIdx);
    targetUrl = `${basePart}${sep}orderId=${encodeURIComponent(String(payload.orderId))}${hashPart}`;
  } else if (payload.productId && targetUrl.indexOf('productId=') === -1) {
    const sep = targetUrl.indexOf('?') === -1 ? '?' : '&';
    const hashIdx = targetUrl.indexOf('#');
    const basePart = hashIdx === -1 ? targetUrl : targetUrl.slice(0, hashIdx);
    const hashPart = hashIdx === -1 ? '#inventory' : targetUrl.slice(hashIdx);
    targetUrl = `${basePart}${sep}productId=${encodeURIComponent(String(payload.productId))}${hashPart}`;
  }

  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clientList) => {
      for (let i = 0; i < clientList.length; i += 1) {
        const client = clientList[i];
        if (client.url && client.url.indexOf('admin.html') !== -1 && 'focus' in client) {
          return client.focus().then((focusedClient) => {
            if (focusedClient && typeof focusedClient.postMessage === 'function') {
              focusedClient.postMessage({ type: 'ADMIN_NOTIFICATION_CLICK', data: payload });
            }
            return focusedClient;
          });
        }
      }
      if (clientList.length > 0 && 'focus' in clientList[0]) {
        const first = clientList[0];
        return first.focus().then((focusedClient) => {
          if (focusedClient && typeof focusedClient.postMessage === 'function') {
            focusedClient.postMessage({ type: 'ADMIN_NOTIFICATION_CLICK', data: payload });
          }
          return focusedClient;
        });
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
        await fetch('/api/admin/push/subscribe', {
          method: 'POST',
          credentials: 'same-origin',
          headers: {
            'Content-Type': 'application/json',
            'X-Requested-With': 'XMLHttpRequest',
          },
          body: JSON.stringify({ subscription: newSub.toJSON(), source: 'sw-rotation' }),
        });
      } catch {
        // Subscription will refresh next time admin opens the console
      }
    })()
  );
});
