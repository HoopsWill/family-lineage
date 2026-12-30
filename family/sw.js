/* The family's door (tools/family_site.py). Everything under this folder is
   kept locked; this small worker, once the password has been given on this
   device, fetches a locked file, opens it and hands it to the page as if it
   had been there all along. Without the key it does nothing, and the sign-in
   page is what a visitor gets. The key never leaves the device. */
"use strict";
var DB = "lineage-family", KEYS = null, BASE = new URL("./", self.location).pathname;
self.addEventListener("install", function(){ self.skipWaiting(); });
self.addEventListener("activate", function(e){ e.waitUntil(self.clients.claim()); });
self.addEventListener("message", function(e){ if(e.data === "forget") KEYS = null; });
function store(mode, fn){
  return new Promise(function(ok, no){
    var q = indexedDB.open(DB, 1);
    q.onupgradeneeded = function(){ q.result.createObjectStore("k"); };
    q.onerror = function(){ no(q.error); };
    q.onsuccess = function(){ var t = q.result.transaction("k", mode), r = fn(t.objectStore("k")); t.oncomplete = function(){ q.result.close(); ok(r && r.result); }; t.onerror = function(){ no(t.error); }; };
  });
}
function keys(){ return KEYS ? Promise.resolve(KEYS) : store("readonly", function(s){ return s.get("keys"); }).then(function(k){ return KEYS = k || null; }, function(){ return null; }); }
function hex(b){ return Array.prototype.map.call(new Uint8Array(b), function(x){ return (x < 16 ? "0" : "") + x.toString(16); }).join(""); }
var text = new TextEncoder();
/* a locked file: twelve bytes that start the lock, then the rest; its own name is part of it, so no two can be exchanged */
function unlock(k, name, fresh){
  return crypto.subtle.sign("HMAC", k.mac, text.encode("name:" + name)).then(function(h){
    return fetch(BASE + "k/" + hex(h).slice(0, 24) + ".bin", fresh ? {cache:"no-cache"} : {}); }).then(function(r){
    if(!r.ok) throw new Error("missing " + r.status);
    return r.arrayBuffer(); }).then(function(b){
    return crypto.subtle.decrypt({name:"AES-GCM", iv:new Uint8Array(b, 0, 12), additionalData:text.encode(name)}, k.aes, new Uint8Array(b, 12)); });
}
function page(k){
  if(typeof DecompressionStream === "undefined") return unlock(k, "index.html", true);
  return unlock(k, "index.html.gz", true).then(function(b){ return new Response(new Blob([b]).stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer(); });
}
self.addEventListener("fetch", function(e){
  var u = new URL(e.request.url); if(e.request.method !== "GET" || u.origin !== self.location.origin || u.pathname.indexOf(BASE) !== 0) return;
  var at = decodeURIComponent(u.pathname.slice(BASE.length));
  if(e.request.mode === "navigate" && (at === "" || at === "index.html")){
    e.respondWith(keys().then(function(k){
      if(!k) return fetch(e.request);
      return page(k).catch(function(){ KEYS = null; return keys().then(function(n){ if(!n) throw new Error("no key"); return page(n); }); })      /* the password may have been changed since this worker read it */
        .then(function(b){ return new Response(b, {headers:{"content-type":"text/html; charset=utf-8", "cache-control":"no-store"}}); },
        /* the password has changed, or there is no connection: the door says which */
        function(){ return fetch(e.request); });
    }));
  } else if(/^photos\/[\w.-]+$/.test(at)){
    e.respondWith(keys().then(function(k){
      if(!k) return new Response("", {status:403});
      return unlock(k, at).then(function(b){ return new Response(b, {headers:{"content-type":"image/jpeg", "cache-control":"private, max-age=31536000"}}); }, function(){ return new Response("", {status:404}); });
    }));
  }
});
