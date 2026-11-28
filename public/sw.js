/* إشعارات منصة المدرسة الوطنية الأهلية */
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('push', e => {
  e.waitUntil((async () => {
    let list = [];
    try {
      const sub = await self.registration.pushManager.getSubscription();
      if (sub) {
        const r = await fetch('/api/push/peek?e=' + encodeURIComponent(sub.endpoint), { cache: 'no-store' });
        const d = await r.json();
        list = d.items || [];
      }
    } catch (_) {}
    if (!list.length) list = [{ tag: 'school', title: 'المدرسة الوطنية الأهلية', body: 'لديك رسالة جديدة في منصة المدرسة', url: '/' }];
    for (const n of list) {
      await self.registration.showNotification(n.title, {
        body: n.body, icon: '/icon-192.png', badge: '/favicon.png', dir: 'rtl', lang: 'ar',
        tag: n.tag, data: { url: n.url || '/' }, vibrate: [120, 60, 120]
      });
    }
  })());
});
self.addEventListener('notificationclick', e => {
  e.notification.close();
  const url = (e.notification.data && e.notification.data.url) || '/';
  e.waitUntil((async () => {
    const cs = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const c of cs) { if ('focus' in c) { try { await c.focus(); c.postMessage({ type: 'open-inbox' }); } catch (_) {} return; } }
    await self.clients.openWindow(url + (url.includes('?') ? '&' : '?') + 'inbox=1');
  })());
});
