/* منصة المدرسة الوطنية الأهلية: الإشعارات + العمل بدون إنترنت */
const SHELL_CACHE = 'wataniya-shell-v1';
const SHELL = ['/', '/manifest.webmanifest', '/icon-192.png', '/icon-512.png', '/favicon.png', '/apple-touch-icon.png'];
self.addEventListener('install', e => {
  e.waitUntil(caches.open(SHELL_CACHE).then(c => c.addAll(SHELL)).catch(() => {}).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => e.waitUntil((async () => {
  const keys = await caches.keys();
  await Promise.all(keys.filter(k => k.startsWith('wataniya-shell-') && k !== SHELL_CACHE).map(k => caches.delete(k)));
  await self.clients.claim();
})()));
self.addEventListener('fetch', e => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  // خطوط Google: تُحفظ في الجهاز بعد أول مرة (تظهر فوراً حتى مع نت ضعيف أو بدون نت)
  if (url.hostname === 'fonts.googleapis.com' || url.hostname === 'fonts.gstatic.com') {
    e.respondWith(caches.open('wataniya-fonts-v1').then(async c => {
      const hit = await c.match(req);
      if (hit) return hit;
      const r = await fetch(req);
      if (r && (r.ok || r.type === 'opaque')) c.put(req, r.clone());
      return r;
    }));
    return;
  }
  if (url.origin !== self.location.origin || url.pathname.startsWith('/api/')) return;
  if (req.mode === 'navigate') {
    // الصفحة: من الشبكة إذا كانت سريعة، وإلا من نسخة الجهاز (تفتح حتى بدون إنترنت)
    e.respondWith((async () => {
      const cache = await caches.open(SHELL_CACHE);
      const cached = await cache.match('/');
      const net = fetch(req).then(r => { if (r && r.ok && r.type === 'basic') cache.put('/', r.clone()); return r; });
      e.waitUntil(net.catch(() => {}));
      if (!cached) return net.catch(() => new Response('<meta charset="utf-8"><p style="font:18px sans-serif;text-align:center;margin-top:40vh">لا يوجد اتصال بالإنترنت. افتح المنصة مرة واحدة على الأقل وأنت متصل.</p>', { headers: { 'content-type': 'text/html; charset=utf-8' } }));
      return Promise.race([net.catch(() => cached), new Promise(r => setTimeout(() => r(cached), 4000))]);
    })());
    return;
  }
  if (SHELL.includes(url.pathname) || /\.(png|jpg|webp|svg|ico|webmanifest)$/.test(url.pathname)) {
    e.respondWith(caches.open(SHELL_CACHE).then(async c => {
      const hit = await c.match(req);
      const net = fetch(req).then(r => { if (r && r.ok) c.put(req, r.clone()); return r; });
      if (hit) { e.waitUntil(net.catch(() => {})); return hit; }
      return net;
    }));
  }
});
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
