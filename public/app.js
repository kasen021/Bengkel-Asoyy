'use strict';
/* BengkelMarket — frontend. Tanpa framework. Semua teks pengguna di-escape (anti XSS). */
const $ = (s, r = document) => r.querySelector(s);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const rp = (n) => 'Rp ' + Number(n).toLocaleString('id-ID');
const app = $('#app');
const enc = new TextEncoder();
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const LS = { get: (k) => { try { return localStorage.getItem(k); } catch { return null; } }, set: (k, v) => { try { localStorage.setItem(k, v); } catch {} }, del: (k) => { try { localStorage.removeItem(k); } catch {} } };

let token = null, me = null, timers = [], map = null, cart = {}, userPos = null, meta = { categories: [], today: '' };
const clearTimers = () => { timers.forEach(clearInterval); timers = []; };

function toast(msg, err) {
  const t = $('#toast'); t.textContent = msg; t.className = 'toast' + (err ? ' err' : '');
  clearTimeout(toast.h); toast.h = setTimeout(() => t.classList.add('hidden'), 3500);
}
async function api(path, method = 'GET', body, retried) {
  const r = await fetch(path, { method, headers: { 'content-type': 'application/json', ...(token ? { authorization: 'Bearer ' + token } : {}) }, body: body ? JSON.stringify(body) : undefined });
  const j = await r.json().catch(() => ({}));
  if (r.status === 401 && !retried && token && LS.get('bk.priv') && !path.startsWith('/api/auth/')) { await login(); return api(path, method, body, true); }
  if (!r.ok) throw new Error((j.error || 'Kesalahan ' + r.status) + (j.detail ? ' — ' + j.detail : ''));
  return j;
}
const guard = (fn) => async (...a) => { try { return await fn(...a); } catch (e) { toast(e.message, true); } };

/* ------------------------------------------------------------ kripto akun (RSA-4096 = 2048 x 2) */
async function solvePow(nonce, bits) {
  for (let c = 0; ; c++) {
    const h = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(nonce + c)));
    let z = 0;
    for (const x of h) { if (!x) { z += 8; continue; } z += Math.clz32(x) - 24; break; }
    if (z >= bits) return c;
    if (c % 3000 === 2999) await new Promise((r) => setTimeout(r));
  }
}
async function signNonce(nonce) {
  const k = await crypto.subtle.importKey('pkcs8', unb64(LS.get('bk.priv')), { name: 'RSA-PSS', hash: 'SHA-256' }, false, ['sign']);
  return b64(await crypto.subtle.sign({ name: 'RSA-PSS', saltLength: 32 }, k, enc.encode(nonce)));
}
async function createAccount(setMsg) {
  setMsg('Membuat akun Anda… (bisa 5–30 detik)');
  const kp = await crypto.subtle.generateKey({ name: 'RSA-PSS', modulusLength: 4096, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
  LS.set('bk.priv', b64(await crypto.subtle.exportKey('pkcs8', kp.privateKey)));
  LS.set('bk.pub', b64(await crypto.subtle.exportKey('spki', kp.publicKey)));
  setMsg('Menyelesaikan pendaftaran…');
  const ch = await api('/api/challenge');
  const counter = await solvePow(ch.nonce, ch.bits);
  const r = await api('/api/auth/register', 'POST', { publicKey: LS.get('bk.pub'), cid: ch.cid, counter, sig: await signNonce(ch.nonce) });
  LS.set('bk.uid', r.userId); token = r.token; me = r.userId;
}
async function login() {
  if (!LS.get('bk.priv') || !LS.get('bk.uid')) return false;
  token = null;
  try {
    const ch = await api('/api/challenge');
    const r = await api('/api/auth/login', 'POST', { userId: LS.get('bk.uid'), cid: ch.cid, sig: await signNonce(ch.nonce) });
    token = r.token; me = r.userId; return true;
  } catch (e) {
    if (e.message !== 'Login gagal') throw e;
    // akun hilang dari server (data pernah tertimpa): daftarkan ulang kunci yang sama, ID akun tetap
    toast('Memulihkan akun…');
    const ch = await api('/api/challenge'); const counter = await solvePow(ch.nonce, ch.bits);
    const r = await api('/api/auth/register', 'POST', { publicKey: LS.get('bk.pub'), cid: ch.cid, counter, sig: await signNonce(ch.nonce) });
    token = r.token; me = r.userId; LS.set('bk.uid', r.userId); toast('Akun dipulihkan ✔'); return true;
  }
}
async function requireLogin() {
  if (token) return true;
  if (LS.get('bk.priv')) { await login(); return true; }
  toast('Buat/impor akun dulu di menu Akun', true); location.hash = '#/account'; return false;
}
let myShops = [], notif = [], seen = {}, notifInit = false;
try { seen = JSON.parse(LS.get('bk.seen') || '{}'); } catch { seen = {}; }
const markSeen = (k, n) => { if ((seen[k] || 0) < n) { seen[k] = n; LS.set('bk.seen', JSON.stringify(seen)); } };
const isNew = (i) => i.k === 'achat' ? i.from === 'buyer' && i.n > (seen['c' + i.tid] || 0)
  : i.k === 'bchat' ? i.from === 'admin' && i.n > (seen['c' + i.tid] || 0)
  : i.k === 'aorders' ? i.fresh > 0 && i.n > (seen['o' + i.shopId] || 0) : false;
const unseenCount = () => notif.filter(isNew).length;
function renderNav() {
  const nav = $('#nav'); if (!nav) return;
  const un = unseenCount();
  const items = [['#/', 'Bengkel']];
  if (me) items.push(myShops.length ? ['#/dash/' + myShops[0].id, '🔧 Bengkel saya'] : ['#/orders', '🛒 Pesanan saya']);
  if (me) items.push(['#/inbox', '🔔 Kotak masuk' + (un ? ` <span class="dot">${un}</span>` : '')]);
  items.push(['#/account', me ? '👤 ' + me.slice(0, 6) : 'Masuk / Daftar']);
  nav.innerHTML = items.map(([h, l]) => `<a href="${h}">${l}</a>`).join('');
}
function ding() {
  try { const c = new (window.AudioContext || window.webkitAudioContext)(), o = c.createOscillator(), g = c.createGain(); o.connect(g); g.connect(c.destination); o.frequency.value = 880; g.gain.setValueAtTime(0.08, c.currentTime); g.gain.exponentialRampToValueAtTime(0.001, c.currentTime + 0.35); o.start(); o.stop(c.currentTime + 0.35); } catch {}
  try { navigator.vibrate && navigator.vibrate(150); } catch {}
}
async function pollNotify() {
  if (!me || !token || document.hidden) return;
  try {
    const [items, mine] = await Promise.all([api('/api/notify'), api('/api/me')]);
    const key = (i) => i.k + (i.tid || i.shopId) + ':' + i.n;
    const before = new Set(notif.filter(isNew).map(key));
    notif = items; myShops = mine.shops;
    const fresh = notif.filter(isNew).filter((i) => !before.has(key(i)));
    if (notifInit && fresh.length) {
      const i = fresh[0];
      toast(i.k === 'aorders' ? '🛒 Pesanan baru di ' + i.shopName : i.k === 'achat' ? `💬 Chat baru dari ${i.who}: ${i.text}` : `💬 Balasan dari ${i.shopName}: ${i.text}`); ding();
    }
    notifInit = true; renderNav();
  } catch {}
}
function updateNav() { renderNav(); pollNotify(); }

/* ------------------------------------------------------------ helpers tampilan */
const stBadge = (s) => `<span class="badge b-${esc(s)}">${s === 'online' ? '● online' : s === 'busy' ? '● sibuk' : '○ offline'}</span>`;
const payBadge = (p) => p === 'both' ? '<span class="badge b-cod">COD</span> <span class="badge b-online-pay">Online</span>' : p === 'cod' ? '<span class="badge b-cod">COD</span>' : '<span class="badge b-online-pay">Online</span>';
const fmtDate = (d) => d === meta.today ? 'Hari ini' : d;
const fmtTime = (t) => new Date(t).toLocaleString('id-ID', { hour: '2-digit', minute: '2-digit', day: '2-digit', month: 'short' });
const stars = (n) => { const f = Math.round(n); return `<span class="stars" aria-label="${n} dari 5">${'★'.repeat(f)}<i>${'★'.repeat(5 - f)}</i></span>`; };
const ratingLine = (r) => r && r.count ? `<span class="rt">★ ${r.avg.toFixed(1)}</span> <span class="mut">(${r.count} ulasan)</span>` : '<span class="mut">Belum ada ulasan</span>';
const soldTxt = (n) => n >= 1000 ? Math.floor(n / 100) / 10 + 'rb+' : String(n);
const hasLeaflet = () => typeof L !== 'undefined';
function getPos() {
  return new Promise((res) => navigator.geolocation ? navigator.geolocation.getCurrentPosition((p) => res({ lat: p.coords.latitude, lng: p.coords.longitude }), () => res(null), { timeout: 8000 }) : res(null));
}
async function geocode(q) { // pencarian alamat real-time (OpenStreetMap Nominatim)
  const r = await fetch('https://nominatim.openstreetmap.org/search?format=json&limit=5&countrycodes=id&q=' + encodeURIComponent(q));
  return r.json();
}
const gmapsOpen = (s) => `https://www.google.com/maps/search/?api=1&query=${s.lat},${s.lng}`;
const gmapsRoute = (s) => `https://www.google.com/maps/dir/?api=1&destination=${s.lat},${s.lng}`;
function shrinkPhoto(file, max = 360) { // kecilkan foto di perangkat (JPEG ~20 KB) sebelum dikirim
  return new Promise((res, rej) => {
    const fr = new FileReader();
    fr.onerror = () => rej(new Error('Gagal membaca foto'));
    fr.onload = () => {
      const img = new Image();
      img.onerror = () => rej(new Error('Berkas bukan gambar'));
      img.onload = () => {
        const k = Math.min(1, max / Math.max(img.width, img.height));
        const c = document.createElement('canvas'); c.width = Math.max(1, Math.round(img.width * k)); c.height = Math.max(1, Math.round(img.height * k));
        c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);
        let q = 0.72, d = c.toDataURL('image/jpeg', q);
        while (d.length > 40000 && q > 0.3) { q -= 0.1; d = c.toDataURL('image/jpeg', q); }
        d.length > 44000 ? rej(new Error('Foto terlalu besar, coba foto lain')) : res(d);
      };
      img.src = fr.result;
    };
    fr.readAsDataURL(file);
  });
}
const phHtml = (p) => p.photo ? `<img class="ph" src="${esc(p.photo)}" alt="${esc(p.name)}">` : '<div class="ph none">🔩</div>';
function mkMap(el, lat, lng, zoom) {
  if (map) { map.remove(); map = null; }
  map = L.map(el).setView([lat, lng], zoom);
  L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', { maxZoom: 19, attribution: '© OpenStreetMap', referrerPolicy: 'origin' }).addTo(map);
  return map;
}

/* ------------------------------------------------------------ router */
async function route() {
  clearTimers();
  const [, view, a, b, c] = location.hash.replace(/^#/, '').split('/');
  try {
    if (!view) await viewHome();
    else if (view === 'shop') await viewShop(a, b);
    else if (view === 'inbox') await viewInbox();
    else if (view === 'account') await viewAccount();
    else if (view === 'new-shop') await viewNewShop();
    else if (view === 'dash') await viewDash(a, b, c);
    else if (view === 'orders') await viewMyOrders();
    else app.innerHTML = '<p>Halaman tidak ada.</p>';
  } catch (e) { toast(e.message, true); }
}
window.addEventListener('hashchange', route);

/* ------------------------------------------------------------ beranda: peta + daftar */
async function viewHome() {
  app.innerHTML = `<section class="hero"><h1>Cari bengkel & sparepart motor terdekat</h1>
  <p class="lead">Lihat bengkel di peta, cek jualan hari ini, lalu chat atau pesan. Tanpa email dan tanpa nomor HP.</p>
  <div class="two">
   <div class="card pick"><h3>🛒 Saya pembeli</h3><ol class="steps">
    <li>Klik <b>Akun → Buat akun baru</b>. Tunggu sebentar sampai akun jadi di HP/browser Anda, lalu simpan cadangannya.</li>
    <li>Cari bengkel di bawah atau tekan <b>📍 Lokasi saya</b>.</li>
    <li>Buka bengkel → pilih barang → <b>Kirim pesanan</b> atau <b>💬 Chat bengkel</b>.</li></ol>
    <a href="#/account" class="btn">Buat akun pembeli</a></div>
   <div class="card pick"><h3>🔧 Saya penjual / pemilik bengkel</h3><ol class="steps">
    <li>Klik <b>Akun → Buat akun baru</b> (sama seperti pembeli).</li>
    <li>Klik <b>Daftarkan bengkel</b>: isi nama, cari alamat, geser titik di peta.</li>
    <li>Buka <b>Dasbor</b> → tambah jualan (foto, harga, stok) → set status <b>Online</b>. Balas chat & pesanan di sana.</li></ol>
    <a href="#/new-shop" class="btn">Daftarkan bengkel</a></div>
  </div></section>
  <h2>Bengkel di sekitar Anda</h2>
  <div class="row card"><input id="q" placeholder="Cari bengkel / alamat / barang (mis. knalpot)" class="grow"><button id="go">Cari</button><button class="sec" id="loc">📍 Lokasi saya</button></div>
  <div class="chips sortbar"><span class="mut">Urutkan:</span><button class="sec on" data-sort="">Terdekat / terbaru</button><button class="sec" data-sort="rating">⭐ Rating tertinggi</button><button class="sec" data-sort="sold">🔥 Terlaris</button></div>
  <div id="map" class="map big"></div><div id="list" class="grid"></div>`;
  let shops = [], sort = '';
  const load = async () => {
    const p = new URLSearchParams({ q: $('#q').value, sort });
    if (userPos) { p.set('lat', userPos.lat); p.set('lng', userPos.lng); }
    shops = await api('/api/shops?' + p);
    $('#list').innerHTML = shops.length ? shops.map((s) => `<div class="card shopcard"><a href="#/shop/${s.id}"><h3>🏍️ ${esc(s.name)}</h3></a>
      <div class="shoprate">${ratingLine(s.rating)}<span class="sep">|</span><span>Terjual ${soldTxt(s.rating.sold)}</span></div><div class="mut">📍 ${esc(s.address)}</div><div class="row">
      ${s.distanceKm != null ? `<span class="badge">${s.distanceKm} km dari Anda</span>` : ''}
      <span class="badge">${s.productsToday} jualan hari ini</span>${s.adminsOnline ? '<span class="badge b-online">admin online</span>' : '<span class="badge b-offline">admin offline</span>'}</div>
      <div class="row"><a class="btn" href="#/shop/${s.id}">Lihat & chat</a><a class="btn sec" target="_blank" rel="noopener" href="${gmapsRoute(s)}">🧭 Rute</a></div></div>`).join('') : '<p class="mut">Belum ada bengkel. Jadilah yang pertama mendaftar!</p>';
    if (hasLeaflet()) {
      const c = userPos || (shops[0] ? { lat: shops[0].lat, lng: shops[0].lng } : { lat: -2.5, lng: 118 });
      mkMap('map', c.lat, c.lng, userPos || shops.length ? 13 : 5);
      if (shops.length > 1) map.fitBounds(shops.map((x) => [x.lat, x.lng]).concat(userPos ? [[userPos.lat, userPos.lng]] : []), { padding: [30, 30], maxZoom: 15 });
      shops.forEach((s) => L.marker([s.lat, s.lng]).addTo(map).bindPopup(`<b>${esc(s.name)}</b><br>${esc(s.address)}<br>${s.productsToday} jualan hari ini<br><a href="#/shop/${s.id}">Buka bengkel</a> · <a target="_blank" rel="noopener" href="${gmapsRoute(s)}">Rute</a>`));
      if (userPos) L.circleMarker([userPos.lat, userPos.lng], { radius: 8 }).addTo(map).bindPopup('Lokasi Anda');
    } else $('#map').outerHTML = '<p class="mut">Peta tidak termuat (butuh internet ke unpkg/OSM). Daftar bengkel tetap bisa dipakai.</p>';
  };
  document.querySelectorAll('[data-sort]').forEach((b) => b.onclick = guard(async () => { sort = b.dataset.sort; document.querySelectorAll('[data-sort]').forEach((x) => x.classList.toggle('on', x === b)); await load(); }));
  $('#go').onclick = guard(load);
  $('#q').onkeydown = (e) => e.key === 'Enter' && load().catch((x) => toast(x.message, true));
  $('#loc').onclick = guard(async () => { userPos = await getPos(); if (!userPos) return toast('Lokasi tidak diizinkan', true); await load(); });
  await load();
}

/* ------------------------------------------------------------ detail bengkel + beli + chat */
async function viewShop(id, auto) {
  const s = await api('/api/shops/' + id);
  const todays = s.products.filter((p) => p.date === meta.today);
  const shareText = () => `🏍️ ${s.name} — jualan ${fmtDate(meta.today)} (${meta.today})\n` + (todays.length ? todays.map((p) => `• ${p.name} — ${rp(p.price)} (${p.payment === 'both' ? 'COD/Online' : p.payment.toUpperCase()})`).join('\n') : '(belum ada jualan hari ini)') + `\n📍 ${s.address}\n💬 Chat tanpa nomor: ${location.origin}/#/shop/${s.id}`;
  app.innerHTML = `<div class="row"><h1>${esc(s.name)}</h1></div>
  <div class="statbar"><div id="gorev" class="lk"><b>★ ${s.rating.count ? s.rating.avg.toFixed(1) : '–'}</b><span>${s.rating.count} ulasan</span></div><div><b>${soldTxt(s.rating.sold)}</b><span>Terjual</span></div><div><b>${s.products.length}</b><span>Produk</span></div><div><b>${s.admins.filter((a) => a.status === 'online').length ? 'Online' : 'Offline'}</b><span>Admin</span></div></div>
  <p>${esc(s.description)}</p>
  <div class="card loc"><h3>📍 Lokasi bengkel</h3><div>${esc(s.address)}</div><div class="mut">Titik peta: ${(+s.lat).toFixed(5)}, ${(+s.lng).toFixed(5)}</div>
   <div class="row"><a class="btn" target="_blank" rel="noopener" href="${gmapsOpen(s)}">Buka di Google Maps</a><a class="btn sec" target="_blank" rel="noopener" href="${gmapsRoute(s)}">🧭 Rute ke sini</a></div>
   <div id="smap" class="map small"></div></div>
  <div class="row"><button id="share" class="sec">📤 Bagikan jualan hari ini</button>${s.isAdmin ? `<a href="#/dash/${s.id}"><button>Dasbor bengkel</button></a>` : ''}</div>
  <div class="split"><div>
    <h2>Jualan</h2>${s.isAdmin ? '' : '<div class="howto">🛒 <b>Cara pesan:</b> ① tekan <b>+ Keranjang</b> pada barang ② isi alamat di bagian <b>Keranjang</b> ③ tekan <b>Kirim pesanan</b>. Mau tanya dulu? Pakai tombol <b>💬 Chat</b>.</div>'}<div class="row"><label><input type="checkbox" id="onlyToday" checked class="auto"> hanya hari ini (${esc(meta.today)})</label></div>
    <div id="prods"></div></div>
  <div><h2>Admin & chat</h2><div class="card" id="admins"><p class="mut">Tidak perlu nomor HP: tekan tombol chat di bawah.</p>${s.admins.map((a) => `<div class="row"><b>${esc(a.label)}</b> ${stBadge(a.status)}${a.wa ? ` <a class="btn sec wa" target="_blank" rel="noopener" href="https://wa.me/${esc(a.wa)}?text=${encodeURIComponent('Halo ' + s.name + ', saya lihat di BengkelMarket. ')}">💬 WhatsApp</a>` : ''}</div>`).join('')}${s.contact ? `<p class="mut">Kontak lain dari pemilik: ${esc(s.contact)}</p>` : ''}</div>
    <div id="chatbox"></div>
    <h2>Keranjang</h2><div class="card" id="cart"></div></div></div>
  <h2 id="rev">Ulasan pembeli</h2><div id="revs" class="card"><span class="mut">Memuat ulasan…</span></div>`;
  const loadRevs = async () => {
    const r = await api(`/api/shops/${s.id}/reviews`);
    const mx = Math.max(1, ...r.dist);
    $('#revs').innerHTML = (r.count ? `<div class="revsum"><div class="big"><b>${r.avg.toFixed(1)}</b><span>dari 5</span>${stars(r.avg)}<div class="mut">${r.count} ulasan</div></div><div class="bars">${[5, 4, 3, 2, 1].map((n) => `<div class="bar"><span>${n} ★</span><div><i style="width:${Math.round(r.dist[n - 1] / mx * 100)}%"></i></div><span>${r.dist[n - 1]}</span></div>`).join('')}</div></div>` : '<p class="mut">Belum ada ulasan. Ulasan muncul setelah pembeli menyelesaikan pesanan.</p>') +
      r.list.map((v) => `<div class="rev"><div class="row"><b>${esc(v.alias)}</b><span class="vf">✔ Pembelian terverifikasi</span><span class="mut">${esc(fmtTime(v.t))}</span></div>${stars(v.rating)}<div class="mut">Dibeli: ${esc(v.items.join(', '))}</div>${v.text ? `<p>${esc(v.text)}</p>` : ''}
        ${v.reply ? `<div class="reply"><b>💬 Balasan penjual</b><br>${esc(v.reply)}</div>` : ''}${r.isAdmin ? `<button class="sec" data-reply="${esc(v.id)}">${v.reply ? 'Ubah balasan' : 'Balas'}</button>` : ''}</div>`).join('');
    document.querySelectorAll('[data-reply]').forEach((b) => b.onclick = guard(async () => { const t = prompt('Balasan untuk pembeli (kosongkan untuk menghapus):'); if (t === null) return; await api(`/api/shops/${s.id}/reviews/${b.dataset.reply}/reply`, 'POST', { text: t }); await loadRevs(); }));
  };
  $('#gorev').onclick = () => $('#rev').scrollIntoView({ behavior: 'smooth' });
  loadRevs().catch(() => { $('#revs').innerHTML = '<span class="mut">Ulasan belum bisa dimuat.</span>'; });
  const renderProds = () => {
    const only = $('#onlyToday').checked;
    const list = s.products.filter((p) => !only || p.date === meta.today);
    $('#prods').innerHTML = list.length ? list.map((p) => `<div class="card prod">${phHtml(p)}<div class="pb"><div class="row"><h3>${esc(p.name)}</h3><span class="badge">${esc(p.category)}</span></div>
      <div><span class="price">${rp(p.price)}</span></div>
      <div class="prate">${p.rcount ? `<span class="rt">★ ${p.ravg.toFixed(1)}</span>` : '<span class="mut">Baru</span>'}<span class="sep">|</span><span>Terjual ${soldTxt(p.sold)}</span></div>
      <div>${payBadge(p.payment)} <span class="badge">${esc(fmtDate(p.date))}</span></div>
      <div class="mut">Stok ${p.stock}${p.note ? ' • ' + esc(p.note) : ''}</div>
      ${p.stock > 0 && !s.isAdmin ? `<button data-add="${p.id}">+ Keranjang</button>` : '<span class="mut">habis</span>'}</div></div>`).join('') : (s.products.length ? `<p class="mut">Tidak ada jualan hari ini. Ada ${s.products.length} jualan di hari lain: hilangkan centang "hanya hari ini".</p>` : '<p class="mut">Bengkel ini belum memasang jualan. Anda tetap bisa bertanya lewat 💬 Chat.</p>');
    document.querySelectorAll('[data-add]').forEach((b) => b.onclick = () => { cart[s.id] = cart[s.id] || {}; cart[s.id][b.dataset.add] = (cart[s.id][b.dataset.add] || 0) + 1; renderCart(); toast('✅ Masuk keranjang. Pilih pembayaran dan titik temu / alamat, lalu tekan Kirim pesanan'); $('#cart').scrollIntoView({ behavior: 'smooth', block: 'center' }); });
  };
  const ord = { meet: 'shop', pt: null, me: null, delivery: 'antar', addr: '', dest: null, label: '', map: null };
  const drawPick = (mt) => { // peta kecil untuk memilih titik COD
    if (ord.map) { ord.map.remove(); ord.map = null; }
    const info = () => {
      if (!ord.pt) { $('#mtinfo').innerHTML = '<span class="mut">Belum ada titik. Tekan tombol di atas atau ketuk peta.</span>'; return; }
      const dS = km(ord.pt, s), dM = ord.me ? km(ord.pt, ord.me) : null;
      $('#mtinfo').innerHTML = `📍 <b>${ord.pt.lat.toFixed(5)}, ${ord.pt.lng.toFixed(5)}</b> · <a target="_blank" rel="noopener" href="${gmapsOpen(ord.pt)}">buka di Google Maps</a><br><span class="mut">Dari bengkel ±${dS.toFixed(1)} km${dM != null ? ' · dari Anda ±' + dM.toFixed(1) + ' km' : ''}${mt === 'mid' && dM != null ? ' (sama-sama dekat)' : ''}</span>`;
    };
    const setPt = (lat, lng) => { ord.pt = { lat, lng }; info(); };
    const useGps = guard(async () => {
      $('#gps').disabled = true; try { ord.me = await getPos(); } finally { $('#gps').disabled = false; }
      if (mt === 'mid') setPt((ord.me.lat + s.lat) / 2, (ord.me.lng + s.lng) / 2); else setPt(ord.me.lat, ord.me.lng);
      if (ord.map) { ord.map.setView([ord.pt.lat, ord.pt.lng], 15); ord.mk.setLatLng([ord.pt.lat, ord.pt.lng]); }
    });
    $('#gps').onclick = useGps;
    if (hasLeaflet()) {
      const c = ord.pt || { lat: s.lat, lng: s.lng };
      ord.map = L.map('pickmap').setView([c.lat, c.lng], 15);
      L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', { maxZoom: 19, attribution: '© OpenStreetMap', referrerPolicy: 'origin' }).addTo(ord.map);
      L.marker([s.lat, s.lng], { opacity: 0.6 }).addTo(ord.map).bindPopup('Bengkel ' + esc(s.name));
      ord.mk = L.marker([c.lat, c.lng], { draggable: true }).addTo(ord.map);
      ord.mk.on('dragend', () => { const p = ord.mk.getLatLng(); setPt(p.lat, p.lng); });
      ord.map.on('click', (e) => { ord.mk.setLatLng(e.latlng); setPt(e.latlng.lat, e.latlng.lng); });
    } else $('#pickmap').outerHTML = '<p class="mut">Peta tidak termuat — pakai tombol lokasi di atas.</p>';
    info();
  };
  const drawOpt = () => {
    if (ord.map) { ord.map.remove(); ord.map = null; }
    const pay = $('#pay').value, box = $('#payopt');
    if (pay === 'cod') {
      const opt = (v, ic, t, d) => `<label class="opt"><input type="radio" name="mt" value="${v}"${ord.meet === v ? ' checked' : ''}><span>${ic} <b>${t}</b><br><span class="mut">${d}</span></span></label>`;
      box.innerHTML = '<label>Di mana COD-nya?</label><div class="opts">' +
        opt('shop', '🔧', 'Di bengkel', 'Anda datang ke ' + esc(s.address)) +
        opt('mid', '🤝', 'Titik tengah', 'Sama-sama hemat bensin: dihitung dari lokasi Anda dan bengkel') +
        opt('other', '📌', 'Tempat lain', 'Pilih sendiri di peta (mis. minimarket, SPBU)') + '</div><div id="mtbox"></div>';
      const drawMt = () => {
        const mb = $('#mtbox');
        if (ord.meet === 'shop') { mb.innerHTML = `<div class="mut">📍 <a target="_blank" rel="noopener" href="${gmapsOpen(s)}">Lihat lokasi bengkel</a> · <a target="_blank" rel="noopener" href="${gmapsRoute(s)}">Rute</a></div>`; return; }
        mb.innerHTML = `<button class="sec" id="gps">📡 ${ord.meet === 'mid' ? 'Hitung titik tengah dari lokasi saya' : 'Pakai lokasi saya sekarang'}</button><p class="mut">${ord.meet === 'mid' ? 'Titik tengah bisa digeser kalau jatuh di tempat yang tidak cocok.' : 'Atau ketuk peta / geser pin ke tempat yang diinginkan.'}</p><div id="pickmap" class="minimap"></div><div id="mtinfo"></div><label>Nama tempat / patokan${ord.meet === 'other' ? '' : ' (opsional)'}</label><input id="mtlabel" maxlength="100" placeholder="mis. depan Indomaret Jl. Merdeka" value="${esc(ord.label)}">`;
        $('#mtlabel').oninput = (e) => { ord.label = e.target.value; };
        drawPick(ord.meet);
      };
      box.querySelectorAll('[name=mt]').forEach((r) => r.onchange = () => { ord.meet = r.value; ord.pt = null; drawMt(); });
      drawMt();
    } else {
      box.innerHTML = `<label>Pengiriman</label><div class="opts">
        <label class="opt"><input type="radio" name="dl" value="antar"${ord.delivery === 'antar' ? ' checked' : ''}><span>🚚 <b>Diantar bengkel ke alamat saya</b><br><span class="mut">Barang diantar oleh pihak bengkel. Ongkir disepakati lewat chat.</span></span></label>
        <label class="opt"><input type="radio" name="dl" value="ambil"${ord.delivery === 'ambil' ? ' checked' : ''}><span>🏪 <b>Ambil sendiri di bengkel</b><br><span class="mut">Tanpa ongkir. Alamat bengkel: ${esc(s.address)}</span></span></label></div><div id="dlbox"></div>`;
      const drawDl = () => {
        const d = $('#dlbox');
        if (ord.delivery === 'ambil') { d.innerHTML = ''; return; }
        d.innerHTML = `<label>Alamat pengiriman <b>(wajib)</b></label><textarea id="addr" maxlength="200" placeholder="Jalan, nomor rumah, RT/RW, kelurahan, kecamatan, patokan">${esc(ord.addr)}</textarea>
          <button class="sec" id="gps">📍 Sertakan titik GPS saya (opsional, membantu kurir)</button><div id="mtinfo" class="mut">${ord.dest ? '✅ Titik GPS disertakan' : ''}</div>`;
        $('#addr').oninput = (e) => { ord.addr = e.target.value; };
        $('#gps').onclick = guard(async () => { ord.dest = await getPos(); $('#mtinfo').textContent = '✅ Titik GPS disertakan (±' + Math.round(ord.dest.acc || 0) + ' m)'; });
      };
      box.querySelectorAll('[name=dl]').forEach((r) => r.onchange = () => { ord.delivery = r.value; drawDl(); });
      drawDl();
    }
  };
  const renderCart = () => {
    if (ord.map) { ord.map.remove(); ord.map = null; }
    const items = Object.entries(cart[s.id] || {}).map(([pid, q]) => ({ p: s.products.find((x) => x.id === pid), q })).filter((x) => x.p);
    if (!items.length) { $('#cart').innerHTML = '<span class="mut">Kosong</span>'; return; }
    const allow = (m) => items.every((x) => x.p.payment === 'both' || x.p.payment === m);
    const total = items.reduce((t, x) => t + x.p.price * x.q, 0);
    $('#cart').innerHTML = items.map((x) => `<div class="row">${esc(x.p.name)} × ${x.q} <button class="sec" data-dec="${x.p.id}">−</button></div>`).join('') + `<p><b>Total ${rp(total)}</b></p>
      <label>Pembayaran</label><select id="pay">${allow('cod') ? '<option value="cod">COD (bayar di tempat)</option>' : ''}${allow('online') ? '<option value="online">Online (transfer)</option>' : ''}</select>
      <div id="payopt"></div><label>Catatan (opsional)</label><textarea id="note" maxlength="300"></textarea>
      <button id="order">Kirim pesanan</button><p class="mut">Pesanan baru <b>selesai</b> setelah Anda menekan “Sudah diterima” — bengkel tidak bisa menyelesaikannya sendiri. Pembayaran online di prototipe ini hanya dicatat.</p>`;
    document.querySelectorAll('[data-dec]').forEach((b) => b.onclick = () => { const k = b.dataset.dec; cart[s.id][k]--; if (cart[s.id][k] <= 0) delete cart[s.id][k]; renderCart(); });
    if (!$('#pay')) return;
    $('#pay').onchange = drawOpt; drawOpt();
    $('#order').onclick = guard(async () => {
      if (!(await requireLogin())) return;
      const pay = $('#pay').value; if (!pay) return toast('Barang di keranjang tidak punya metode bayar yang sama', true);
      const req = { items: items.map((x) => ({ productId: x.p.id, qty: x.q })), payment: pay, note: $('#note').value };
      if (pay === 'cod') {
        if (ord.meet !== 'shop' && !ord.pt) return toast('Tentukan titik COD dulu (tombol lokasi atau ketuk peta)', true);
        if (ord.meet === 'other' && ord.label.trim().length < 3) return toast('Tulis nama / patokan tempat COD', true);
        req.meet = ord.meet === 'shop' ? { kind: 'shop' } : { kind: ord.meet, lat: ord.pt.lat, lng: ord.pt.lng, label: ord.label.trim() };
      } else {
        req.delivery = ord.delivery;
        if (ord.delivery === 'antar') {
          if (ord.addr.trim().length < 8) return toast('Alamat pengiriman wajib diisi (jalan, nomor, kelurahan)', true);
          req.address = ord.addr; if (ord.dest) req.dest = { lat: ord.dest.lat, lng: ord.dest.lng };
        }
      }
      const r = await api(`/api/shops/${s.id}/orders`, 'POST', req);
      cart[s.id] = {}; ord.pt = null; ord.dest = null; ord.addr = ''; ord.label = '';
      toast('Pesanan terkirim! Total ' + rp(r.total)); window.justOrdered = true; location.hash = '#/orders';
    });
  };
  $('#onlyToday').onchange = renderProds; renderProds(); renderCart();
  if (hasLeaflet()) { mkMap('smap', s.lat, s.lng, 16); L.marker([s.lat, s.lng]).addTo(map).bindPopup(esc(s.name)); } else $('#smap').outerHTML = '<p class="mut">Peta tidak termuat, pakai tombol Google Maps.</p>';
  $('#share').onclick = guard(async () => {
    const t = shareText();
    if (navigator.share) { try { await navigator.share({ text: t }); return; } catch { /* batal */ } }
    await navigator.clipboard.writeText(t); toast('Teks jualan hari ini disalin — tempel ke WhatsApp/Telegram/dll');
  });
  /* chat */
  const box = $('#chatbox');
  if (s.isAdmin) { box.innerHTML = '<p class="mut">Kelola chat dari dasbor bengkel.</p>'; return; }
  box.innerHTML = '<button id="openchat" class="big">💬 Chat bengkel sekarang</button>';
  $('#openchat').onclick = guard(async () => {
    if (!(await requireLogin())) return;
    const t = await api(`/api/shops/${s.id}/chat`, 'POST', {});
    chatUI(box, s.id, t.tid, 'buyer', s.admins);
  });
  if (auto === 'chat') $('#openchat').click();
}

/* ---- bantu: lokasi, jarak, status pesanan ---- */
function getPos() {
  return new Promise((res, rej) => {
    if (!navigator.geolocation) return rej(new Error('Perangkat ini tidak mendukung lokasi'));
    navigator.geolocation.getCurrentPosition((p) => res({ lat: +p.coords.latitude.toFixed(6), lng: +p.coords.longitude.toFixed(6), acc: p.coords.accuracy }),
      (e) => rej(new Error(e.code === 1 ? 'Izin lokasi ditolak. Aktifkan lokasi untuk situs ini.' : 'Lokasi belum terdeteksi, coba lagi di tempat terbuka')), { enableHighAccuracy: true, timeout: 15000, maximumAge: 10000 });
  });
}
function km(a, b) {
  const R = 6371, r = (x) => x * Math.PI / 180, dl = r(b.lat - a.lat), dg = r(b.lng - a.lng);
  const h = Math.sin(dl / 2) ** 2 + Math.cos(r(a.lat)) * Math.cos(r(b.lat)) * Math.sin(dg / 2) ** 2;
  return 2 * R * Math.asin(Math.sqrt(h));
}
const MODE = { cod: '🤝 COD (bayar di tempat)', antar: '🚚 Online — diantar bengkel', ambil: '🏪 Online — ambil di bengkel' };
const stLabel = (o) => ({ baru: 'Menunggu bengkel', diproses: 'Diproses', dikirim: o.mode === 'antar' ? 'Sedang diantar' : o.mode === 'ambil' ? 'Siap diambil' : 'Siap bertemu (COD)', selesai: 'Selesai ✓ (dikonfirmasi pembeli)', ditolak: 'Ditolak bengkel', dibatalkan: 'Dibatalkan pembeli' }[o.status] || o.status);
const lnk = (p, t, f) => `<a target="_blank" rel="noopener" href="${f(p)}">${t}</a>`;
const orderInfo = (o) => `<div class="mut">${MODE[o.mode] || (o.payment === 'cod' ? MODE.cod : '💳 Online')}</div>` +
  (o.meet ? `<div class="mut">📍 ${esc(o.meet.label)} · ${lnk(o.meet, 'Peta', gmapsOpen)} · ${lnk(o.meet, 'Rute', gmapsRoute)}</div>` : '') +
  (o.mode === 'antar' ? `<div class="mut">🏠 Alamat antar: ${esc(o.address)}${o.dest ? ' · ' + lnk(o.dest, 'Titik GPS', gmapsOpen) + ' · ' + lnk(o.dest, 'Rute', gmapsRoute) : ''}</div>` : '') +
  (!o.mode && o.address ? `<div class="mut">📍 ${esc(o.address)}</div>` : '') + (o.note ? `<div class="mut">📝 ${esc(o.note)}</div>` : '');

/* UI chat bersama (pembeli & admin) */
function chatUI(box, sid, tid, role, admins) {
  box.innerHTML = `<div class="card"><div class="row"><b id="peer"></b><span id="peerst"></span></div><div class="chat" id="msgs"></div>${role === 'buyer' ? '<div class="chips"><button class="sec" data-q="Apakah barangnya masih ada?">Masih ada?</button><button class="sec" data-q="Saya mau pesan ">Saya mau pesan…</button><button class="sec" data-q="Bisa COD? Berapa ongkirnya?">Bisa COD?</button></div>' : ''}
    <div class="row"><input id="txt" maxlength="1000" placeholder="Tulis pesan…" class="grow"><button class="sec" id="loc" title="Kirim lokasi saya">📍</button><button class="sec" id="vn" title="Rekam pesan suara (maks 14 detik)">🎤</button><button id="send">Kirim</button></div>
    <div class="row${admins.length > 1 ? '' : ' hidden'}"><select id="xfer"><option value="">Alihkan ke admin lain…</option>${admins.map((a) => `<option value="${esc(a.alias)}">${esc(a.label)} (${esc(a.status)})</option>`).join('')}</select><button class="sec" id="xgo">Alihkan</button></div>
    <p class="mut">📍 kirim lokasi · 🎤 pesan suara (maks 14 detik). Identitas Anda hanya tampil sebagai alias.</p></div>`;
  let last = 0; const msgs = $('#msgs', box);
  const node = (m) => {
    const d = document.createElement('div');
    d.className = 'msg ' + (m.from === 'system' ? 'sys' : m.from === role ? 'me' : '');
    if (m.kind === 'loc') d.innerHTML = `📍 <b>Lokasi dibagikan</b>${m.label ? '<br>' + esc(m.label) : ''}<br>${lnk(m, 'Buka peta', gmapsOpen)} · ${lnk(m, 'Rute ke sini', gmapsRoute)}`;
    else if (m.kind === 'vn') { if (m.audio) d.innerHTML = `🎤 ${esc(m.dur)} dtk<br><audio controls preload="none" src="${esc(m.audio)}"></audio>`; else d.textContent = '🎤 Pesan suara sudah kedaluwarsa'; }
    else d.textContent = m.text;
    return d;
  };
  const poll = async () => {
    const r = await api(`/api/shops/${sid}/chat/${tid}?after=${last}`);
    $('#peer', box).textContent = role === 'buyer' ? (r.admin?.label || '—') : r.buyerAlias; $('#peerst', box).innerHTML = role === 'buyer' && r.admin ? stBadge(r.admin.status) : '';
    for (const m of r.messages) { last = m.n; msgs.appendChild(node(m)); }
    if (r.messages.length) msgs.scrollTop = msgs.scrollHeight;
    if (last) { markSeen('c' + tid, last); renderNav(); }
  };
  const post = async (b) => { await api(`/api/shops/${sid}/chat/${tid}/messages`, 'POST', b); await poll(); };
  const send = guard(async () => { const v = $('#txt', box).value.trim(); if (!v) return; $('#txt', box).value = ''; await post({ text: v }); });
  box.querySelectorAll('[data-q]').forEach((b) => b.onclick = () => { $('#txt', box).value = b.dataset.q; $('#txt', box).focus(); });
  $('#send', box).onclick = send; $('#txt', box).onkeydown = (e) => e.key === 'Enter' && send();
  $('#loc', box).onclick = guard(async () => {
    if (!confirm('Kirim lokasi Anda saat ini ke lawan chat?')) return;
    const p = await getPos(); await post({ kind: 'loc', lat: p.lat, lng: p.lng, label: '' });
  });
  let rec = null;
  $('#vn', box).onclick = guard(async () => {
    const btn = $('#vn', box);
    if (rec) { rec.stop(); return; }
    if (!navigator.mediaDevices || !window.MediaRecorder) throw new Error('Perekam suara tidak didukung di browser ini');
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true }).catch(() => { throw new Error('Izin mikrofon ditolak. Aktifkan mikrofon untuk situs ini.'); });
    const mt = ['audio/webm;codecs=opus', 'audio/mp4', 'audio/ogg;codecs=opus'].find((t) => MediaRecorder.isTypeSupported(t));
    const r = new MediaRecorder(stream, mt ? { mimeType: mt, audioBitsPerSecond: 12000 } : { audioBitsPerSecond: 12000 });
    const chunks = [], t0 = Date.now(); rec = r;
    const tick = setInterval(() => { const sec = Math.floor((Date.now() - t0) / 1000); btn.textContent = '⏹ ' + sec; if (sec >= 14) r.stop(); }, 300);
    btn.textContent = '⏹ 0'; btn.classList.add('rec');
    const cancel = () => { r.cancelled = true; if (r.state !== 'inactive') r.stop(); }; window.addEventListener('hashchange', cancel, { once: true });
    r.ondataavailable = (e) => { if (e.data.size) chunks.push(e.data); };
    r.onstop = async () => {
      clearInterval(tick); stream.getTracks().forEach((t) => t.stop()); rec = null; btn.textContent = '🎤'; btn.classList.remove('rec');
      if (r.cancelled) return;
      const dur = Math.max(1, Math.round((Date.now() - t0) / 1000));
      const url = await new Promise((ok) => { const f = new FileReader(); f.onload = () => ok(f.result); f.readAsDataURL(new Blob(chunks, { type: r.mimeType || mt || 'audio/webm' })); });
      if (url.length > 56000) return toast('Rekaman terlalu panjang, coba lebih singkat (maks 14 detik)', true);
      try { await post({ kind: 'vn', audio: url, dur }); } catch (e) { toast(e.message, true); }
    };
    r.start();
  });
  $('#xgo', box).onclick = guard(async () => { const v = $('#xfer', box).value; if (!v) return; const a = await api(`/api/shops/${sid}/chat/${tid}/transfer`, 'POST', { alias: v }); toast('Dialihkan ke ' + a.label); await poll(); });
  poll().catch((e) => toast(e.message, true)); timers.push(setInterval(() => poll().catch(() => {}), 5000));
}

/* ------------------------------------------------------------ akun */
async function viewAccount() {
  const has = !!LS.get('bk.priv');
  app.innerHTML = `<h1>Akun saya</h1><div class="card"><p><b>Cara kerja:</b> tekan <b>Buat akun baru</b>, tunggu sampai selesai (bisa sampai satu menit). Tidak ada email atau password: akun Anda tersimpan di perangkat ini. Setelah itu <b>unduh cadangan</b> supaya bisa masuk dari perangkat lain. Satu akun bisa jadi pembeli sekaligus pemilik bengkel.</p></div><div class="card">
  <p>Tanpa email, tanpa nomor telepon. Data akun hanya ada di perangkat Anda dan tidak pernah dikirim ke server.</p>
  ${has ? `<p>ID akun (bagikan ke pemilik bengkel bila ingin dijadikan admin):</p><pre class="key">${esc(LS.get('bk.uid'))}</pre>
  <div class="row"><button id="login">Login</button><button class="sec" id="exp">⬇ Cadangkan akun</button><button class="danger" id="del">Hapus dari perangkat</button></div>
  <p class="mut">⚠ Akun tersimpan di browser ini. Simpan cadangan; bila hilang, akun tidak bisa dipulihkan.</p>`
    : `<div class="row"><button id="create">Buat akun baru</button><label class="row"><span>atau impor cadangan:</span><input type="file" id="imp" accept=".json"></label></div><p id="msg" class="mut"></p>`}
  </div>`;
  if (has && me) app.insertAdjacentHTML('beforeend', `<div class="card"><h3>Menu akun</h3><div class="row"><a class="btn sec" href="#/orders">🛒 Pesanan saya (sebagai pembeli)</a><a class="btn sec" href="#/new-shop">➕ Daftarkan bengkel baru</a></div>${myShops.length ? '<p class="mut">Bengkel Anda:</p><div class="row">' + myShops.map((x) => `<a class="btn" href="#/dash/${esc(x.id)}">🔧 ${esc(x.name)}</a>`).join('') + '</div>' : ''}</div>`);
  if (has) {
    $('#login').onclick = guard(async () => { await login(); updateNav(); toast('Login berhasil'); });
    $('#exp').onclick = () => { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([JSON.stringify({ uid: LS.get('bk.uid'), pub: LS.get('bk.pub'), priv: LS.get('bk.priv') })], { type: 'application/json' })); a.download = 'bengkelmarket-akun.json'; a.click(); };
    $('#del').onclick = () => { if (confirm('Hapus akun dari perangkat ini? Pastikan sudah punya cadangan.')) { ['bk.priv', 'bk.pub', 'bk.uid'].forEach(LS.del); token = me = null; updateNav(); viewAccount(); } };
  } else {
    $('#create').onclick = guard(async () => { $('#create').disabled = true; try { await createAccount((m) => $('#msg').textContent = m); updateNav(); toast('Akun dibuat'); viewAccount(); } finally { $('#create') && ($('#create').disabled = false); } });
    $('#imp').onchange = guard(async (e) => { const j = JSON.parse(await e.target.files[0].text()); if (!j.priv || !j.pub || !j.uid) throw new Error('Berkas tidak valid'); LS.set('bk.priv', j.priv); LS.set('bk.pub', j.pub); LS.set('bk.uid', j.uid); await login(); updateNav(); viewAccount(); });
  }
}

/* ------------------------------------------------------------ daftar bengkel baru (lokasi real-time) */
async function viewNewShop() {
  app.innerHTML = `<h1>Daftarkan bengkel</h1><p class="mut">Perlu akun dulu (menu Akun). Isi nama, cari alamat di kolom pencarian, lalu geser titik di peta sampai pas di depan bengkel.</p><div class="split"><div class="card">
  <label>Nama bengkel</label><input id="n" maxlength="60"><label>Deskripsi singkat</label><input id="d" maxlength="300">
  <label>Kontak tambahan (opsional, mis. jam buka / Instagram)</label><input id="ct" maxlength="120">
  <label>Cari alamat (real-time, OpenStreetMap)</label><div class="row"><input id="sq" placeholder="mis. Jl. Asia Afrika Bandung" class="grow"><button class="sec" id="sgo">Cari</button><button class="sec" id="sloc">📍</button></div>
  <div id="res"></div><label>Alamat lengkap</label><input id="a" maxlength="200">
  <div class="row"><div><label>Lat</label><input id="lat"></div><div><label>Lng</label><input id="lng"></div></div>
  <p class="mut">Klik peta untuk menggeser titik lokasi.</p><button id="save">Daftarkan</button></div>
  <div><div id="pmap" class="map small"></div></div></div>`;
  let marker = null;
  const setPt = (lat, lng, addr) => {
    $('#lat').value = (+lat).toFixed(6); $('#lng').value = (+lng).toFixed(6); if (addr) $('#a').value = addr;
    if (hasLeaflet()) { if (marker) marker.setLatLng([lat, lng]); else marker = L.marker([lat, lng]).addTo(map); map.setView([lat, lng], 16); }
  };
  if (hasLeaflet()) { mkMap('pmap', -2.5, 118, 5); map.on('click', (e) => setPt(e.latlng.lat, e.latlng.lng)); }
  else $('#pmap').outerHTML = '<p class="mut">Peta tidak termuat — isi Lat/Lng manual.</p>';
  $('#sgo').onclick = guard(async () => {
    const r = await geocode($('#sq').value);
    $('#res').innerHTML = r.length ? r.map((x, i) => `<div class="card"><a href="#" data-i="${i}">${esc(x.display_name)}</a></div>`).join('') : '<p class="mut">Tidak ketemu</p>';
    document.querySelectorAll('[data-i]').forEach((a) => a.onclick = (e) => { e.preventDefault(); const x = r[+a.dataset.i]; setPt(+x.lat, +x.lon, x.display_name.slice(0, 200)); $('#res').innerHTML = ''; });
  });
  $('#sloc').onclick = guard(async () => { const p = await getPos(); if (!p) return toast('Lokasi tidak diizinkan', true); setPt(p.lat, p.lng); });
  $('#save').onclick = guard(async () => {
    if (!(await requireLogin())) return;
    const r = await api('/api/shops', 'POST', { name: $('#n').value, description: $('#d').value, contact: $('#ct').value, address: $('#a').value, lat: parseFloat($('#lat').value), lng: parseFloat($('#lng').value) });
    toast('Bengkel terdaftar'); location.hash = '#/dash/' + r.id;
  });
}

/* ------------------------------------------------------------ dasbor bengkel (admin) */
async function viewDash(id, t0, tid0) {
  if (!(await requireLogin())) return;
  await pollNotify();
  const hasNew = (k) => notif.filter((i) => isNew(i) && i.shopId === id && i.k === k).length;
  let tab = { chat: 'chat', orders: 'ord', admins: 'adm' }[t0] || (hasNew('achat') ? 'chat' : hasNew('aorders') ? 'ord' : 'prod');
  const draw = async () => {
    const s = await api('/api/shops/' + id);
    if (!s.isAdmin) { app.innerHTML = '<p>Anda bukan admin bengkel ini.</p>'; return; }
    const mine = s.admins; // status sendiri: ambil dari /api/me tidak memuat status, jadi tampilkan tombol set
    app.innerHTML = `<h1>Dasbor: ${esc(s.name)}</h1><div class="row"><a href="#/shop/${id}">← halaman publik</a>
      <span class="mut">Status saya:</span><button class="sec" data-st="online">● Online</button><button class="sec" data-st="busy">● Sibuk</button><button class="sec" data-st="offline">○ Offline</button></div>
      <div class="tabs">${[['prod', 'Produk', 0], ['ord', 'Pesanan', hasNew('aorders')], ['chat', 'Chat', hasNew('achat')], ['adm', 'Admin', 0]].map(([k, l, c]) => `<button data-tab="${k}" class="${tab === k ? 'on' : ''}">${l}${c ? ` <span class="dot">${c}</span>` : ''}</button>`).join('')}</div><div id="pane"></div>`;
    document.querySelectorAll('[data-st]').forEach((b) => b.onclick = guard(async () => { await api(`/api/shops/${id}/status`, 'POST', { status: b.dataset.st }); toast('Status: ' + b.dataset.st); draw(); }));
    document.querySelectorAll('[data-tab]').forEach((b) => b.onclick = () => { tab = b.dataset.tab; clearTimers(); draw(); });
    const pane = $('#pane');
    if (tab === 'prod') await paneProd(pane, s, draw);
    if (tab === 'ord') await paneOrders(pane, id);
    if (tab === 'chat') await paneChat(pane, id, s, t0 === 'chat' ? tid0 : null);
    if (tab === 'adm') paneAdmins(pane, s, draw);
  };
  await draw();
}
async function paneProd(pane, s, redraw) {
  pane.innerHTML = `<div class="card"><h3>Tambah jualan</h3><div class="grid">
  <div><label>Nama barang</label><input id="pn" maxlength="80"></div>
  <div><label>Kategori</label><select id="pc">${meta.categories.map((c) => `<option>${esc(c)}</option>`).join('')}</select></div>
  <div><label>Harga (Rp)</label><input id="pp" type="number" min="0"></div><div><label>Stok</label><input id="ps" type="number" min="0" value="1"></div>
  <div><label>Pembayaran</label><select id="py"><option value="both">COD & Online</option><option value="cod">COD saja</option><option value="online">Online saja</option></select></div>
  <div><label>Tanggal jual</label><input id="pd" type="date" value="${esc(meta.today)}"></div></div>
  <label>Catatan</label><input id="pt" maxlength="200">
  <label>Foto barang (opsional, otomatis dikecilkan; maks 20 produk berfoto)</label><input id="pf" type="file" accept="image/*"><div id="pprev"></div><p><button id="padd">Tambah</button></p></div>
  <table>${s.products.map((p) => `<tr><td class="thumbc">${phHtml(p)}</td><td><b>${esc(p.name)}</b><div class="mut">${esc(p.category)} • ${esc(fmtDate(p.date))}</div></td><td>${rp(p.price)}</td><td>${payBadge(p.payment)}</td>
  <td><input type="number" min="0" value="${p.stock}" data-stock="${p.id}"></td><td><button class="danger" data-del="${p.id}">Hapus</button></td></tr>`).join('')}</table>`;
  $('#pf').onchange = guard(async () => { const f = $('#pf').files[0]; $('#pprev').innerHTML = ''; if (!f) return; const d = await shrinkPhoto(f); $('#pprev').innerHTML = `<img class="ph prev" src="${d}" alt=""><span class="mut"> ${Math.round(d.length / 1024)} KB</span>`; });
  $('#padd').onclick = guard(async () => {
    const photo = $('#pf').files[0] ? await shrinkPhoto($('#pf').files[0]) : '';
    await api(`/api/shops/${s.id}/products`, 'POST', { name: $('#pn').value, category: $('#pc').value, price: parseInt($('#pp').value, 10), stock: parseInt($('#ps').value, 10), payment: $('#py').value, date: $('#pd').value, note: $('#pt').value, photo });
    toast('Produk ditambahkan'); redraw();
  });
  document.querySelectorAll('[data-del]').forEach((b) => b.onclick = guard(async () => { await api(`/api/shops/${s.id}/products/${b.dataset.del}`, 'DELETE'); redraw(); }));
  document.querySelectorAll('[data-stock]').forEach((i) => i.onchange = guard(async () => { await api(`/api/shops/${s.id}/products/${i.dataset.stock}`, 'POST', { stock: parseInt(i.value, 10) }); toast('Stok diperbarui'); }));
}
let inlineTimer = -1;
async function toggleChat(btn, shopId, role, admins) {
  const box = document.getElementById('oc-' + btn.dataset.oc);
  const wasOpen = box.dataset.open;
  document.querySelectorAll('[data-open]').forEach((b) => { b.innerHTML = ''; delete b.dataset.open; });
  if (inlineTimer >= 0) { clearInterval(timers[inlineTimer]); inlineTimer = -1; }
  if (wasOpen) return;
  let tid = btn.dataset.tid;
  if (!tid && role === 'buyer') tid = (await api(`/api/shops/${shopId}/chat`, 'POST', {})).tid;
  if (!tid) { toast('Belum ada percakapan untuk pesanan ini', true); return; }
  box.dataset.open = '1'; chatUI(box, shopId, tid, role, admins); inlineTimer = timers.length - 1;
  box.scrollIntoView({ behavior: 'smooth', block: 'center' });
}
async function paneOrders(pane, id) {
  const list = await api(`/api/shops/${id}/orders`);
  const shopInfo = await api('/api/shops/' + id);
  markSeen('o' + id, list.length); renderNav();
  const nextLbl = (o) => o.mode === 'antar' ? '🚚 Mulai antar' : o.mode === 'ambil' ? '🏪 Siap diambil' : '🤝 Siap bertemu (COD)';
  pane.innerHTML = list.length ? list.map((o) => `<div class="card"><div class="row"><b>#${esc(o.id)}</b><span class="badge">${esc(o.buyerAlias)}</span>${payBadge(o.payment)}<span class="badge b-${esc(o.status)}">${esc(stLabel(o))}</span><span class="mut">${esc(fmtTime(o.created))}</span></div>
    <div>${o.items.map((i) => `${esc(i.name)} × ${i.qty}`).join(', ')}</div><div class="price">${rp(o.total)}</div>
    ${orderInfo(o)}
    <div class="row">${o.status === 'baru' ? `<button data-o="${o.id}" data-s="diproses">✅ Terima & proses</button>` : ''}${o.status === 'diproses' ? `<button data-o="${o.id}" data-s="dikirim">${nextLbl(o)}</button>` : ''}${o.status === 'baru' || o.status === 'diproses' ? `<button class="danger" data-o="${o.id}" data-s="ditolak">Tolak</button>` : ''}${o.status === 'dikirim' ? '<span class="mut">⏳ Menunggu pembeli menekan “Sudah diterima”. Selesai hanya dikonfirmasi pembeli.</span>' : ''}</div>
    <div class="row"><button class="sec" data-oc="${o.id}" data-tid="${esc(o.tid)}">💬 Chat dengan ${esc(o.buyerAlias)} tentang pesanan ini</button></div><div id="oc-${o.id}"></div></div>`).join('') : '<p class="mut">Belum ada pesanan.</p>';
  document.querySelectorAll('[data-oc]').forEach((b) => b.onclick = guard(() => toggleChat(b, id, 'admin', shopInfo.admins)));
  document.querySelectorAll('[data-o]').forEach((b) => b.onclick = guard(async () => { if (b.dataset.s === 'ditolak' && !confirm('Tolak pesanan ini? Stok dikembalikan.')) return; await api(`/api/shops/${id}/orders/${b.dataset.o}/status`, 'POST', { status: b.dataset.s }); toast('Status pesanan diubah'); paneOrders(pane, id); }));
}
async function paneChat(pane, id, s, tid0) {
  pane.innerHTML = '<div class="split"><div id="tlist"></div><div id="cbox"></div></div>';
  let prev = -1, chatTimer = -1;
  const openT = (tid) => {
    if (chatTimer >= 0) clearInterval(timers[chatTimer]);
    chatUI($('#cbox'), id, tid, 'admin', s.admins); chatTimer = timers.length - 1;
  };
  const draw = async () => {
    const th = await api(`/api/shops/${id}/threads`);
    if (prev >= 0 && th.length > prev) toast('💬 Chat baru masuk!');
    prev = th.length;
    $('#tlist').innerHTML = th.length ? th.map((t) => `<div class="card"><div class="row"><b>${esc(t.buyerAlias)}</b><span class="badge">${esc(t.admin?.label || '')}</span></div><div class="mut">${esc(t.last ? t.last.text.slice(0, 60) : '')}</div><button class="sec" data-t="${t.tid}">Buka</button></div>`).join('') : '<p class="mut">Belum ada chat masuk. Daftar ini diperbarui otomatis.</p>';
    document.querySelectorAll('[data-t]').forEach((b) => b.onclick = () => openT(b.dataset.t));
  };
  await draw();
  if (tid0) openT(tid0);
  timers.push(setInterval(() => draw().catch(() => {}), 8000));
}
function paneAdmins(pane, s, redraw) {
  pane.innerHTML = `<div class="card">${s.admins.map((a) => `<div class="row"><b>${esc(a.label)}</b> ${stBadge(a.status)} ${s.isOwner && a.label !== 'Pemilik' ? `<button class="danger" data-rm="${esc(a.alias)}">Hapus</button>` : ''}</div>`).join('')}</div>
  ${s.isOwner ? `<div class="card"><h3>Tambah admin</h3><p class="mut">Minta calon admin membuat akun, lalu salin ID akunnya dari menu Akun. Dengan 2+ admin, pembeli bisa dialihkan antar admin tanpa melihat nomor siapa pun.</p>
  <label>ID akun admin</label><input id="au" maxlength="32"><label>Nama tampilan</label><input id="al" maxlength="30">
  <label>Nomor WhatsApp admin (opsional, mis. 0812xxxxxxx)</label><input id="aw" maxlength="20" inputmode="tel"><p class="mut">Jika diisi, tombol WhatsApp tampil publik di halaman bengkel (tautan wa.me gratis). Kosongkan bila ingin tetap tanpa nomor.</p><p><button id="aadd">Tambah</button></p></div>` : ''}
  <div class="card"><h3>Nomor WhatsApp saya (opsional)</h3><input id="mw" maxlength="20" inputmode="tel" placeholder="0812xxxxxxx, kosongkan untuk menghapus"><p><button class="sec" id="mwsave">Simpan nomor</button></p></div>`;
  $('#mwsave').onclick = guard(async () => { const r = await api(`/api/shops/${s.id}/wa`, 'POST', { wa: $('#mw').value }); toast(r.wa ? 'Nomor tersimpan: +' + r.wa : 'Nomor dihapus'); redraw(); });
  if (s.isOwner) {
    $('#aadd').onclick = guard(async () => { await api(`/api/shops/${s.id}/admins`, 'POST', { userId: $('#au').value.trim(), label: $('#al').value, wa: $('#aw').value }); toast('Admin ditambahkan'); redraw(); });
    document.querySelectorAll('[data-rm]').forEach((b) => b.onclick = guard(async () => { await api(`/api/shops/${s.id}/admins/${b.dataset.rm}`, 'DELETE'); redraw(); }));
  }
}

/* ------------------------------------------------------------ kotak masuk */
async function viewInbox() {
  if (!(await requireLogin())) return;
  const draw = () => {
    const rows = notif.filter((i) => i.k !== 'aorders' || i.n > 0).sort((a, b) => isNew(b) - isNew(a));
    $('#inbox').innerHTML = rows.length ? rows.map((i) => {
      const href = i.k === 'achat' ? `#/dash/${i.shopId}/chat/${i.tid}` : i.k === 'bchat' ? `#/shop/${i.shopId}/chat` : `#/dash/${i.shopId}/orders`;
      const title = i.k === 'aorders' ? `🛒 ${i.fresh} pesanan baru · total ${i.n}` : i.k === 'achat' ? `💬 ${esc(i.who)}: ${esc(i.text)}` : `💬 ${i.from === 'admin' ? 'Balasan: ' : 'Anda: '}${esc(i.text)}`;
      return `<a class="card inb ${isNew(i) ? 'new' : ''}" href="${href}"><b>${title}</b><div class="mut">${esc(i.shopName)}${isNew(i) ? ' · <span class="dot">baru</span>' : ''}</div></a>`;
    }).join('') : '<p class="mut">Belum ada pesan atau pesanan.</p>';
  };
  app.innerHTML = '<h1>🔔 Kotak masuk</h1><p class="mut">Semua chat dan pesanan masuk di sini, diperbarui otomatis.</p><div id="inbox"></div>';
  await pollNotify(); draw();
  timers.push(setInterval(async () => { await pollNotify(); draw(); }, 10000));
}

/* ------------------------------------------------------------ pesanan saya */
async function viewMyOrders() {
  if (!(await requireLogin())) return;
  const list = await api('/api/my/orders');
  const render = (list) => {
    app.innerHTML = '<h1>Pesanan saya</h1>' + (list.length ? list.map((o) => `<div class="card"><div class="row"><b>${esc(o.shopName)}</b><span class="badge b-${esc(o.status)}">${esc(stLabel(o))}</span>${payBadge(o.payment)}<span class="mut">${esc(fmtTime(o.created))}</span></div>
    <div>${o.items.map((i) => `${esc(i.name)} × ${i.qty}`).join(', ')}</div><div class="price">${rp(o.total)}</div>${orderInfo(o)}
    <div class="row">${o.status === 'dikirim' ? `<button data-ok="${o.id}" data-shop="${esc(o.shopId)}">✅ Sudah diterima</button>` : ''}${o.status === 'baru' ? `<button class="danger" data-cx="${o.id}" data-shop="${esc(o.shopId)}">Batalkan pesanan</button>` : ''}${o.status === 'diproses' ? '<span class="mut">Bengkel sedang memproses. Tombol “Sudah diterima” muncul saat barang diantar / siap.</span>' : ''}</div>
    ${o.status === 'selesai' ? (o.review ? `<div class="reply"><b>Ulasan Anda</b> ${stars(o.review.rating)}${o.review.text ? '<br>' + esc(o.review.text) : ''}${o.review.reply ? `<br><b>💬 Balasan penjual:</b> ${esc(o.review.reply)}` : ''}</div>` : `<div class="row"><button data-rv="${o.id}" data-shop="${esc(o.shopId)}">⭐ Beri ulasan</button></div><div id="rv-${o.id}"></div>`) : ''}
    <div class="row"><button class="sec" data-oc="${o.id}" data-tid="${esc(o.tid)}" data-shop="${esc(o.shopId)}">💬 Chat bengkel tentang pesanan ini</button><a class="btn sec" href="#/shop/${esc(o.shopId)}">Lihat bengkel</a></div><div id="oc-${o.id}"></div></div>`).join('') : '<p class="mut">Belum ada pesanan.</p>');
    document.querySelectorAll('[data-oc]').forEach((b) => b.onclick = guard(() => toggleChat(b, b.dataset.shop, 'buyer', [])));
    document.querySelectorAll('[data-rv]').forEach((b) => b.onclick = () => {
      const box = $('#rv-' + b.dataset.rv); if (box.innerHTML) { box.innerHTML = ''; return; }
      let rate = 5;
      box.innerHTML = `<div class="rvform"><div class="pick5">${[1, 2, 3, 4, 5].map((n) => `<button type="button" data-n="${n}" class="star on">★</button>`).join('')}<span class="mut" id="rvlbl">Sangat puas</span></div><textarea id="rvt" maxlength="500" placeholder="Ceritakan kualitas barang dan pelayanan bengkel…"></textarea><button id="rvgo">Kirim ulasan</button></div>`;
      const lbl = ['', 'Sangat kecewa', 'Kurang puas', 'Cukup', 'Puas', 'Sangat puas'];
      box.querySelectorAll('[data-n]').forEach((st) => st.onclick = () => { rate = +st.dataset.n; box.querySelectorAll('[data-n]').forEach((x) => x.classList.toggle('on', +x.dataset.n <= rate)); $('#rvlbl').textContent = lbl[rate]; });
      $('#rvgo').onclick = guard(async () => { await api(`/api/shops/${b.dataset.shop}/orders/${b.dataset.rv}/review`, 'POST', { rating: rate, text: $('#rvt').value }); toast('Terima kasih atas ulasan Anda!'); render(await api('/api/my/orders')); });
    });
    document.querySelectorAll('[data-ok]').forEach((b) => b.onclick = guard(async () => { if (!confirm('Pastikan barang sudah benar-benar Anda terima (dan sudah dibayar bila COD). Lanjut tandai selesai?')) return; await api(`/api/shops/${b.dataset.shop}/orders/${b.dataset.ok}/confirm`, 'POST', {}); toast('Pesanan selesai. Terima kasih!'); render(await api('/api/my/orders')); }));
    document.querySelectorAll('[data-cx]').forEach((b) => b.onclick = guard(async () => { if (!confirm('Batalkan pesanan ini?')) return; await api(`/api/shops/${b.dataset.shop}/orders/${b.dataset.cx}/cancel`, 'POST', {}); toast('Pesanan dibatalkan'); render(await api('/api/my/orders')); }));
    if (window.justOrdered && list.length) { window.justOrdered = false; document.querySelector('[data-oc]').click(); }
  };
  render(list);
}

/* ------------------------------------------------------------ start */
(async () => {
  try { meta = await api('/api/meta'); } catch {}
  try { await login(); } catch {}
  updateNav(); route();
  setInterval(pollNotify, 15000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) pollNotify(); });
  $('#toast').onclick = () => { location.hash = '#/inbox'; };
})();
