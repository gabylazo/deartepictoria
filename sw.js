// sw.js · La caja fuerte de la web de Emilio (Covalente, 23/12/2026). La web está subida cifrada (AES-256-GCM) en c/; este guion, ya en
// el navegador de quien entró con la clave, abre cada fichero al pedirlo y lo sirve como si estuviera en claro. Sin la llave, no hace nada
// y el servidor solo enseña la entrada. La llave vive en este navegador (IndexedDB) 30 días, como la galleta de la puerta de antes.
const PUBLICO = /^\/(sw\.js|caja\.js|llave\.json|robots\.txt|\.nojekyll|c\/.*|fuentes\/commissioner-\d+\.ttf|img\/icono-pared-a\/.*)$/;
const CABECERAS = {
  'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Robots-Tag': 'noindex, nofollow, noarchive',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()'
};
const CSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'";
let llave = null, mapa = null, leido = 0;

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
// La llave llega por mensaje desde la entrada (24/12/2026, 13:2x: en un iPhone la contraseña valía y volvía a pedirla; Safari no
// siempre deja leer aquí una CryptoKey guardada por la página). Ahora van los octetos: se guardan en IndexedDB y, por si acaso, en Cache
// Storage, y se contesta si con ellos se abre el mapa de verdad. La entrada no recarga hasta tener ese sí.
self.addEventListener('message', e => {
  if (e.data === 'recarga' || e.data === 'olvida') { llave = null; mapa = null; return; }
  if (!e.data || !e.data.llave) return;
  const di = x => e.ports[0] && e.ports[0].postMessage(x);
  e.waitUntil((async () => {
    let paso = 'importar';
    try {
      const v = { k: new Uint8Array(e.data.llave), hasta: e.data.hasta };
      llave = await importa(v.k); mapa = null;
      paso = 'guardar'; await Promise.allSettled([guardaIdb(v), guardaCache(v)]);
      paso = 'mapa'; await leeMapa(true); di({ ok: true });
    } catch (err) { di({ ok: false, paso, error: String(err && err.name || err).slice(0, 40) }); }
  })());
});
const importa = k => (k instanceof CryptoKey ? k : crypto.subtle.importKey('raw', k, 'AES-GCM', false, ['decrypt']));
async function guardaIdb(v) { const db = await idb(); return new Promise((ok, mal) => { const t = db.transaction('k', 'readwrite'); t.objectStore('k').put(v, 'llave'); t.oncomplete = ok; t.onerror = () => mal(t.error); }); }
async function guardaCache(v) { const c = await caches.open('caja-llave'); await c.put('/caja-llave', new Response(v.k, { headers: { 'x-hasta': String(v.hasta) } })); }

function idb() {
  return new Promise((ok, mal) => { const r = indexedDB.open('caja', 1); r.onupgradeneeded = () => r.result.createObjectStore('k'); r.onsuccess = () => ok(r.result); r.onerror = () => mal(r.error); });
}
async function leeLlave() {
  if (llave) return llave;
  const vale = v => v && v.k && Date.now() < v.hasta;
  try {
    const db = await idb();
    const v = await new Promise(ok => { const q = db.transaction('k').objectStore('k').get('llave'); q.onsuccess = () => ok(q.result); q.onerror = () => ok(null); });
    if (vale(v)) return (llave = await importa(v.k));
  } catch (e) { /* se prueba con la otra copia */ }
  const r = await (await caches.open('caja-llave')).match('/caja-llave');
  if (r) { const v = { k: new Uint8Array(await r.arrayBuffer()), hasta: +r.headers.get('x-hasta') }; if (vale(v)) return (llave = await importa(v.k)); }
  return null;
}
async function abre(url, modo) {
  const r = await fetch(url, { cache: modo || 'default' });
  if (!r.ok) throw new Error('sin ' + url);
  const b = new Uint8Array(await r.arrayBuffer());
  return crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.slice(0, 12) }, await leeLlave(), b.slice(12));
}
async function leeMapa(nuevo) {                                    // en cada página se pregunta si hay mapa nuevo (un cuadro añadido)
  if (mapa && (!nuevo || Date.now() - leido < 60000)) return mapa;      // recién leído (al entrar): no se vuelve a pedir
  try { mapa = JSON.parse(new TextDecoder().decode(await abre('/c/m', 'no-cache'))); leido = Date.now(); return mapa; } catch (e) { if (mapa) return mapa; throw e; }
}
function respuesta(cuerpo, tipo, estado, extra) {
  const h = new Headers(Object.assign({ 'Content-Type': tipo, 'Cache-Control': 'no-store' }, CABECERAS, extra || {}));
  if (tipo.startsWith('text/html')) h.set('Content-Security-Policy', CSP);
  return new Response(cuerpo, { status: estado || 200, headers: h });
}
async function sirve(req, otra) {
  const u = new URL(req.url);
  let p = decodeURIComponent(u.pathname);
  const m = await leeMapa(otra || req.mode === 'navigate');
  if (m.r[p]) return Response.redirect(new URL(m.r[p] + u.search, u.origin).href, 301);
  if (p.endsWith('/')) p += 'index.html';
  let f = m.f[p];
  if (!f && m.f[p + '/index.html']) return Response.redirect(new URL(p + '/' + u.search, u.origin).href, 301);
  if (!f) {
    const n = m.f['/404.html'];
    return n ? respuesta(await abre('/c/' + n[0]), n[1], 404) : respuesta('No está', 'text/plain; charset=utf-8', 404);
  }
  const datos = await abre('/c/' + f[0]);
  const rango = req.headers.get('Range');
  if (rango) {                                                     // el audio y el vídeo piden trozos
    const t = datos.byteLength, x = /bytes=(\d*)-(\d*)/.exec(rango);
    let a = x && x[1] ? +x[1] : 0, b = x && x[2] ? +x[2] : t - 1;
    if (x && !x[1] && x[2]) { a = Math.max(0, t - +x[2]); b = t - 1; }
    b = Math.min(b, t - 1);
    return respuesta(datos.slice(a, b + 1), f[1], 206, { 'Content-Range': `bytes ${a}-${b}/${t}`, 'Accept-Ranges': 'bytes' });
  }
  return respuesta(datos, f[1], 200, { 'Accept-Ranges': 'bytes' });
}
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (u.origin !== location.origin || e.request.method !== 'GET' || PUBLICO.test(u.pathname)) return;
  e.respondWith((async () => {
    if (await leeLlave().catch(() => null)) {
      try { return await sirve(e.request); } catch (err) { /* acaba de publicarse algo: se lee el mapa nuevo y se repite */ }
      leido = 0;
      try { return await sirve(e.request, true); } catch (err) { /* sin llave buena: la entrada */ }
    }
    return fetch(e.request);
  })());
});
