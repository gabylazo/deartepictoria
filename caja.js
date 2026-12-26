// caja.js · La entrada de la caja fuerte (Covalente, 23/12/2026). Con la clave, el navegador saca la llave de llave.json (PBKDF2 de
// 600.000 vueltas y AES-GCM), la guarda aquí 30 días y deja que sw.js abra la web. La clave no sale de este navegador ni se guarda.
(() => {
  const DIAS = 30, f = document.querySelector('.llave'), campo = document.getElementById('clave'), b = document.getElementById('entrar'), aviso = document.getElementById('aviso');
  const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const idb = () => new Promise((ok, mal) => { const r = indexedDB.open('caja', 1); r.onupgradeneeded = () => r.result.createObjectStore('k'); r.onsuccess = () => ok(r.result); r.onerror = () => mal(r.error); });
  const guarda = async v => { const db = await idb(); await new Promise((ok, mal) => { const t = db.transaction('k', 'readwrite'); t.objectStore('k').put(v, 'llave'); t.oncomplete = ok; t.onerror = () => mal(t.error); }); };
  const lee = async () => { const db = await idb(); return new Promise(ok => { const q = db.transaction('k').objectStore('k').get('llave'); q.onsuccess = () => ok(q.result); q.onerror = () => ok(null); }); };
  const di = t => { aviso.textContent = t; aviso.hidden = false; campo.focus(); };
  if (!('serviceWorker' in navigator) || !window.crypto || !crypto.subtle) { di('Este navegador no puede abrir la galería. Inténtelo con uno más reciente.'); b.disabled = true; return; }
  const sw = navigator.serviceWorker.register('/sw.js', { scope: '/', updateViaCache: 'none' });
  const espera = (ms, v) => new Promise(ok => setTimeout(() => ok(v), ms));
  // el guion que abre la web, ya activo y en su última versión
  // (se pide al cargar la entrada, mientras se escribe la clave: al pulsar ya está)
  const habia = navigator.serviceWorker.getRegistration('/').catch(() => null);
  async function prepara() {
    const antes = await habia, r = await sw; if (antes && antes.active) await Promise.race([r.update().catch(() => {}), espera(4000)]);
    const n = r.installing || r.waiting;
    if (n && n.state !== 'activated') await Promise.race([new Promise(ok => n.addEventListener('statechange', () => { if (n.state === 'activated') ok(); })), espera(8000)]);
    return r.active || (await navigator.serviceWorker.ready).active;
  }
  const listo = prepara(); listo.catch(() => {}); const activo = () => listo.catch(() => prepara());
  fetch('/llave.json').catch(() => {}); fetch('/c/m').catch(() => {});      // ya bajados cuando hagan falta
  // 24/12/2026: mientras se abre, la casilla no se queda ahí vacía: parecía que volvía a pedir la clave. Se va, y pone «Abriendo la galería…»
  const abriendo = document.createElement('p'); abriendo.className = 'abriendo'; abriendo.setAttribute('role', 'status'); f.after(abriendo);
  const est = document.createElement('style'); est.textContent = '.abriendo{margin:2.2rem 0 0;padding:.2em 0 .35em;line-height:1.4;overflow:visible;text-align:center;font-size:1.125rem;letter-spacing:.02em;color:#EDEAE4;animation:late 1.6s ease-in-out infinite alternate}.abriendo:empty{display:none}@keyframes late{from{opacity:.55}to{opacity:1}}@media (prefers-reduced-motion:reduce){.abriendo{animation:none}}'; document.head.append(est);
  const espero = si => { f.hidden = si; f.style.display = si ? 'none' : ''; abriendo.textContent = si ? 'Abriendo la galería…' : ''; };
  // le da la llave y espera a que diga que con ella abre la web
  async function entrega(k, hasta) {
    const a = await activo(), canal = new MessageChannel();
    const resp = new Promise(ok => { canal.port1.onmessage = e => ok(e.data); });
    a.postMessage({ llave: k, hasta }, [canal.port2]);
    const r = await Promise.race([resp, espera(15000, { ok: false, paso: 'sin respuesta' })]);
    if (r.ok && !navigator.serviceWorker.controller) await Promise.race([new Promise(ok => navigator.serviceWorker.addEventListener('controllerchange', ok, { once: true })), espera(3000)]);
    return r;
  }
  // 24/12/2026: quien acaba de poner la clave ya ha visto la firma y ha pulsado «Entrar en la galería»: la portada de la web no se lo repite. Con
  // ?desde=clave entra directo (plantilla.html, el umbral, que quita el parámetro al momento). Se perdió al pasar de la puerta del servidor a la caja.
  const dentro = () => { if (!/^\/(index\.html)?$/.test(location.pathname)) { location.reload(); return; } const q = new URLSearchParams(location.search); q.set('desde', 'clave'); location.replace('/?' + q + location.hash); };
  const veces = () => +(sessionStorage.getItem('caja-veces') || 0), suma = () => { try { sessionStorage.setItem('caja-veces', veces() + 1); } catch (e) { /* sin memoria de sesión */ } };
  // ya entró en este navegador y aun así ha salido la entrada: se le vuelve a dar la llave y se abre sola, dos veces como mucho
  lee().then(async v => {
    if (!v || !v.k || !(Date.now() < v.hasta) || v.k instanceof CryptoKey) return;
    if (veces() > 1) { sessionStorage.removeItem('caja-veces'); return di('La clave es correcta, pero este navegador no ha podido abrir la galería (recarga). Inténtelo con Safari o Chrome, sin modo privado.'); }
    suma(); espero(true); const r = await entrega(v.k, v.hasta); if (r.ok) dentro(); else espero(false);
  }).catch(() => espero(false));
  f.addEventListener('submit', async ev => {
    ev.preventDefault(); aviso.hidden = true; b.disabled = true;
    try {
      const L = await (await fetch('/llave.json', { cache: 'no-store' })).json();
      const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(campo.value.normalize('NFC').trim().replace(/\s+/g, ' ').toLowerCase()), 'PBKDF2', false, ['deriveKey']);
      const kek = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt: b64(L.sal), iterations: L.it, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
      let crudo;
      try { crudo = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64(L.iv) }, kek, b64(L.k)); }
      catch (e) { b.disabled = false; return di('Clave incorrecta. Inténtelo de nuevo.'); }
      espero(true);      // la clave es buena
      const k = new Uint8Array(crudo), hasta = Date.now() + DIAS * 864e5;
      await guarda({ k, hasta }).catch(() => {});
      const r = await entrega(k, hasta);
      if (!r.ok) { espero(false); b.disabled = false; return di('La clave es correcta, pero este navegador no ha podido abrir la galería (' + r.paso + (r.error ? ', ' + r.error : '') + '). Inténtelo con Safari o Chrome, sin modo privado.'); }
      try { sessionStorage.setItem('caja-veces', '1'); } catch (e) { /* da igual */ }
      dentro();
    } catch (e) { espero(false); b.disabled = false; di('No se ha podido abrir la galería. Inténtelo de nuevo en unos segundos.'); }
  });
})();
