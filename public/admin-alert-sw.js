/* Service worker dedicated to OS-level background admin alert notifications (no fetch interception). */
self.addEventListener('install', (event) => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('notificationclick', (event) => {
  const notif = event.notification;
  const payload = (notif && notif.data) || {};
  notif.close();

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
        return self.clients.openWindow('/admin.html#notifications');
      }
      return undefined;
    })
  );
});
