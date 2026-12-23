// SOCkit service worker: caches every page and asset of this build so the site works offline,
// for example on a locked-down jump box. It only ever fetches SOCkit's own files; tools still never send your data anywhere.
// build.mjs fills in VERSION and FILES.

const VERSION = "{{version}}";
const CACHE = `sockit-${VERSION}`;
const FILES = {{files}};

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE)
      .then((cache) => cache.addAll(FILES.map((f) => new Request(new URL(f, self.registration.scope), { cache: "reload" }))))
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((k) => k.startsWith("sockit-") && k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET" || new URL(req.url).origin !== self.location.origin) return;
  event.respondWith(
    caches.open(CACHE).then(async (cache) => {
      const url = new URL(req.url);
      url.search = "";
      url.hash = "";
      // Pages are cached as ".../"; a request for ".../index.html" or a bare ".../tools/x" finds the same entry.
      const keys = [url.href, url.href.replace(/index\.html$/, ""), url.href.endsWith("/") ? null : `${url.href}/`].filter(Boolean);
      for (const k of keys) {
        const hit = await cache.match(k);
        if (hit) return hit;
      }
      try {
        return await fetch(req);
      } catch {
        return (await cache.match(new URL("404.html", self.registration.scope).href)) ?? Response.error();
      }
    }),
  );
});
