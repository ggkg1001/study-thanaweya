const C="qimma-ios-v33";
const A=["./","./index.html","./manifest.webmanifest","./icon-192.png","./icon-512.png","./apple-touch-icon.png"];
self.addEventListener("install",e=>{
  e.waitUntil(caches.open(C).then(c=>Promise.allSettled(A.map(u=>c.add(u))))
    .then(()=>self.skipWaiting()));
});
self.addEventListener("activate",e=>{
  e.waitUntil(caches.keys()
    .then(k=>Promise.all(k.filter(x=>x!==C).map(x=>caches.delete(x))))
    .then(()=>self.clients.claim()));
});
self.addEventListener("fetch",e=>{
  if(e.request.method!=="GET")return;
  const u=new URL(e.request.url);
  if(u.origin!==location.origin)return;
  // Network first with a short timeout: slow network falls back to the
  // cached copy instead of hanging the open; only successful (200)
  // full responses are cached, keyed without the query string so the
  // cache cannot grow without bound.
  const cacheKey=new Request(u.origin+u.pathname);
  const network=fetch(e.request).then(r=>{
    if(r&&r.status===200&&r.type!=="opaque"){
      const cp=r.clone();
      caches.open(C).then(c=>c.put(cacheKey,cp)).catch(()=>{});
    }
    return r;
  });
  const timeout=new Promise((_,rej)=>setTimeout(()=>rej(new Error("slow")),3500));
  e.respondWith(Promise.race([network,timeout])
    .catch(()=>caches.match(cacheKey).then(hit=>hit||network)));
});
