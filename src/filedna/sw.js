const CACHE = "filedna-v11";
const ASSETS = [
  "/",
  "/favicon.svg",
  "/manifest.json",
  "/web/css/styles.css",
  "/web/js/app.js",
  "/web/js/utils.js",
  "/web/js/storage.js",
  "/web/js/api.js",
  "/web/js/upload.js",
  "/web/js/integrity.js",
  "/web/js/batch.js",
  "/web/js/comparison.js",
  "/web/js/imaging.js",
  "/web/js/hexviewer.js",
  "/web/js/search.js",
  "/web/js/reports.js",
  "/web/js/cases.js",
  "/web/js/localization.js",
  "/web/workers/search.worker.js",
  "/web/workers/entropy.worker.js",
  "/api/rules",
];

self.addEventListener("install", (e) => {
  e.waitUntil(
    caches.open(CACHE).then(async (c) => {
      const results = await Promise.allSettled(ASSETS.map((url) => c.add(url)));
      results.forEach((res, i) => {
        if (res.status === "rejected") {
          console.warn("[FileDNA SW] Failed to cache:", ASSETS[i], res.reason);
        }
      });
    })
  );
  self.skipWaiting();
});

self.addEventListener("activate", (e) => {
  e.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))
    )
  );
  self.clients.claim();
});

self.addEventListener("fetch", (e) => {
  if (e.request.method !== "GET") {
    e.respondWith(
      fetch(e.request).catch(
        () =>
          new Response(
            JSON.stringify({
              error: "Offline mode: this operation requires the FileDNA backend.",
              offline: true,
            }),
            { status: 503, headers: { "Content-Type": "application/json" } }
          )
      )
    );
    return;
  }
  e.respondWith(
    fetch(e.request)
      .then((res) => {
        if (res.ok && e.request.url.startsWith(self.location.origin)) {
          const copy = res.clone();
          caches.open(CACHE).then((c) => c.put(e.request, copy));
        }
        return res;
      })
      .catch(() =>
        caches.match(e.request).then((r) => {
          if (r) return r;
          if (e.request.mode === "navigate") return caches.match("/");
          return new Response(
            JSON.stringify({ error: "Offline: resource not cached." }),
            { status: 503, headers: { "Content-Type": "application/json" } }
          );
        })
      )
  );
});
