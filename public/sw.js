/* CleanImageOS v4.0 Zero-Dependency Offline-Resilient Service Worker
 * Uses Network-First for HTML navigations so fresh per-request CSP nonces are always
 * served online, and Stale-While-Revalidate for static JS/CSS/8K visual assets.
 */
const CACHE_NAME = 'cleanimage-os-v5';
const CORE_ASSETS = [
  '/',
  '/styles.css',
  '/enterprise.css',
  '/bedrock-shell.js',
  '/app.js',
  '/quantum-gpu-engine.js',
  '/bedrock.html',
  '/bedrock.js',
  '/dashboard.html',
  '/dashboard.js',
  '/telemetry.html',
  '/telemetry.js',
  '/portal.html',
  '/portal.js',
  '/investors.html',
  '/investors.js',
  '/runbooks.html',
  '/runbooks.js',
  '/legal.html',
  '/manifest.webmanifest',
  '/assets/cleanimage_os_wallpaper.jpg',
  '/assets/quantum_fortress_core.jpg',
  '/assets/reputation_shield_emblem.jpg',
  '/assets/vulkan_quantum_mesh_8k.jpg',
  '/assets/cyber_fortress_waf_8k.jpg',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(CORE_ASSETS)).then(() => self.skipWaiting()),
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))),
    ).then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== 'GET' || url.pathname.startsWith('/api/') || url.pathname === '/metrics') return;

  const isLiveCodeOrHtml =
    event.request.mode === 'navigate' ||
    url.pathname === '/' ||
    url.pathname.endsWith('.html') ||
    url.pathname.endsWith('.css') ||
    url.pathname.endsWith('.js');

  if (isLiveCodeOrHtml) {
    // Network-First for HTML pages guarantees fresh per-request CSP nonces while online
    event.respondWith(
      fetch(event.request)
        .then((res) => {
          if (res.ok && res.type === 'basic') {
            const clone = res.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(event.request, clone));
          }
          return res;
        })
        .catch(() => caches.match(event.request)),
    );
    return;
  }

  event.respondWith(
    caches.match(event.request).then((cached) => {
      const networkFetch = fetch(event.request)
        .then((res) => {
          if (res.ok && res.type === 'basic') {
            const clone = res.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(event.request, clone));
          }
          return res;
        })
        .catch(() => cached);
      return cached || networkFetch;
    }),
  );
});
