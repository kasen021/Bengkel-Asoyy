'use strict';
/**
 * BengkelMarket — prototipe marketplace bengkel / sparepart / modifikasi motor.
 * Tanpa dependensi (Node >= 18). Jalankan: node server.js
 *
 * - Akun = kunci publik RSA-4096 (2048 x 2). Tanpa email / nomor telepon.
 * - Login = tanda tangan RSA-PSS atas nonce (challenge-response, anti-replay).
 * - Data tiap bengkel disimpan di folder terpisah; pesanan & chat dienkripsi ARIA-256-GCM
 *   dengan kunci unik per-bengkel (HKDF dari master key).
 * - Alias pembeli/admin diturunkan per-bengkel (HMAC) sehingga identitas tak bisa dilacak lintas bengkel.
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = +process.env.PORT || 3000;
const HOST = process.env.HOST || '127.0.0.1';
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
const DATA = path.resolve(process.env.DATA_DIR || path.join(__dirname, 'data'));
const PUB = path.join(__dirname, '..', 'public');
const POW_BITS = +process.env.POW_BITS || 16; // biaya komputasi pendaftaran (anti bot massal)
const MIN_RSA_BITS = 4096;

const KV = process.env.STORE === 'kv' || !!process.env.VERCEL; // mode serverless: data di Upstash
if (!KV) fs.mkdirSync(path.join(DATA, 'shops'), { recursive: true });

/* ------------------------------------------------------------------ kunci master */
let MASTER;
const mkPath = path.join(DATA, 'master.key');
if (process.env.MASTER_KEY) MASTER = Buffer.from(process.env.MASTER_KEY, 'hex');
else if (KV) throw new Error('MASTER_KEY wajib diisi pada mode serverless');
else if (fs.existsSync(mkPath)) MASTER = Buffer.from(fs.readFileSync(mkPath, 'utf8').trim(), 'hex');
else { MASTER = crypto.randomBytes(32); fs.writeFileSync(mkPath, MASTER.toString('hex'), { mode: 0o600 }); }
if (MASTER.length !== 32) throw new Error('MASTER_KEY harus 32 byte (64 hex)');

/* ------------------------------------------------------------------ ARIA-256-GCM */
const shopKey = (id) => Buffer.from(crypto.hkdfSync('sha256', MASTER, id, 'bengkel-aria256gcm-v1', 32));
function seal(key, obj, aad) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aria-256-gcm', key, iv);
  c.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([c.update(JSON.stringify(obj), 'utf8'), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), ct]).toString('base64');
}
function unseal(key, b64, aad) {
  const b = Buffer.from(b64, 'base64');
  const d = crypto.createDecipheriv('aria-256-gcm', key, b.subarray(0, 12));
  d.setAAD(Buffer.from(aad));
  d.setAuthTag(b.subarray(12, 28));
  return JSON.parse(Buffer.concat([d.update(b.subarray(28)), d.final()]).toString('utf8'));
}
const hmac = (...parts) => crypto.createHmac('sha256', MASTER).update(parts.join('|')).digest('hex');
const buyerAlias = (shopId, uid) => 'P-' + hmac('buy', shopId, uid).slice(0, 6);
const adminAlias = (shopId, uid) => 'A-' + hmac('adm', shopId, uid).slice(0, 6);

/* ------------------------------------------------------------------ penyimpanan */
const mirror = require('./_mirror');
const kv = require('./_kvstore');
const ID_RE = /^[a-f0-9]{16}$/;
const FILES = new Map(); const dirty = new Set(); // mode KV: salinan data selama satu permintaan
const rd = (rel) => {
  if (KV) return FILES.get(rel);
  try { return fs.readFileSync(path.join(DATA, rel), 'utf8'); } catch { return undefined; }
};
const wr = (rel, s) => {
  if (KV) { FILES.set(rel, s); dirty.add(rel); return; }
  const p = path.join(DATA, rel);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  const t = p + '.tmp'; fs.writeFileSync(t, s); fs.renameSync(t, p);
  mirror.put(DATA, p, s);
};
const readJson = (rel, def) => { const s = rd(rel); if (s === undefined) return def; try { return JSON.parse(s); } catch { return def; } };
const sRel = (id, name) => `shops/${id}/${name}`;
const encRead = (id, name, def) => { const s = rd(sRel(id, name + '.enc')); return s === undefined ? def : unseal(shopKey(id), s, id + '/' + name); };
const encWrite = (id, name, obj) => wr(sRel(id, name + '.enc'), seal(shopKey(id), obj, id + '/' + name));
const plainRead = (id, name, def) => readJson(sRel(id, name + '.json'), def);
const plainWrite = (id, name, obj) => wr(sRel(id, name + '.json'), JSON.stringify(obj));

let users = {};
const saveUsers = () => wr('users.json', JSON.stringify(users));
const shops = new Map();
function rebuild() {
  users = readJson('users.json', {});
  shops.clear();
  const ids = KV
    ? [...FILES.keys()].filter((k) => k.startsWith('shops/') && k.endsWith('/shop.json')).map((k) => k.split('/')[1])
    : (fs.existsSync(path.join(DATA, 'shops')) ? fs.readdirSync(path.join(DATA, 'shops')) : []);
  for (const id of ids) {
    if (!ID_RE.test(id)) continue;
    const m = plainRead(id, 'shop', null);
    if (m) shops.set(id, m);
  }
}
rebuild();
let loadedAt = 0;
async function load(force) {
  if (force || !(Date.now() - loadedAt < 3000 && FILES.size)) {
    const arr = await kv.hgetall();
    FILES.clear();
    for (let i = 0; i + 1 < arr.length; i += 2) FILES.set(arr[i], arr[i + 1]);
    loadedAt = Date.now();
  }
  rebuild();
}

async function flush() {
  if (!dirty.size) return;
  const flat = [];
  for (const k of dirty) flat.push(k, FILES.get(k));
  dirty.clear();
  await kv.hset(flat);
}

let chain = Promise.resolve();
const withLock = (fn) => {
  const r = chain.then(fn);
  chain = r.catch(() => {});
  return r;
};

/* ------------------------------------------------------------------ util */
class HttpError extends Error { constructor(status, msg) { super(msg); this.status = status; } }
const bad = (m) => new HttpError(400, m);
const str = (v, max, min = 0) => {
  if (typeof v !== 'string') throw bad('Input teks tidak valid');
  const s = v.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').trim();
  if (s.length < min || s.length > max) throw bad(`Panjang teks harus ${min}-${max} karakter`);
  return s;
};
const num = (v, min, max, int = false) => {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < min || v > max || (int && !Number.isInteger(v))) throw bad('Angka tidak valid');
  return v;
};
const todayWIB = () => new Date(Date.now() + 7 * 3600e3).toISOString().slice(0, 10);
const rid = (n = 6) => crypto.randomBytes(n).toString('hex');
const CATEGORIES = ['Knalpot', 'Velg & Ban', 'Lampu', 'Suspensi', 'Mesin & Performa', 'Kelistrikan', 'Body & Aksesoris', 'Oli & Cairan', 'Rem', 'Lainnya'];
const ORDER_STATUS = ['baru', 'diproses', 'dikirim', 'selesai', 'ditolak', 'dibatalkan'];
const ADMIN_STATUS = ['online', 'busy', 'offline'];

function haversine(a, b, c, d) {
  const R = 6371, t = (x) => (x * Math.PI) / 180;
  const dLat = t(c - a), dLon = t(d - b);
  const h = Math.sin(dLat / 2) ** 2 + Math.cos(t(a)) * Math.cos(t(c)) * Math.sin(dLon / 2) ** 2;
  return 2 * R * Math.asin(Math.sqrt(h));
}

/* rate limit sederhana (jendela tetap) */
const buckets = new Map();
function allow(key, max, perMs) {
  const now = Date.now();
  let b = buckets.get(key);
  if (!b || now - b.t > perMs) { b = { t: now, n: 0 }; buckets.set(key, b); }
  return ++b.n <= max;
}
setInterval(() => { const n = Date.now(); for (const [k, b] of buckets) if (n - b.t > 3700e3) buckets.delete(k); }, 60e3).unref();

/* ------------------------------------------------------------------ autentikasi */
// Challenge & sesi TANPA status di server (aman untuk serverless):
//   cid   = kedaluwarsa(8 hex) + acak(24 hex); nonce = HMAC(master, cid); sekali pakai dicatat (SET NX)
//   token = userId(32) + kedaluwarsa(8) + HMAC(24)
const usedLocal = new Map();
setInterval(() => { const n = Date.now(); for (const [k, e] of usedLocal) if (e < n) usedLocal.delete(k); }, 30e3).unref();
async function claim(cid) {
  if (KV) return kv.claim(cid, 150);
  if (usedLocal.has(cid)) return false;
  usedLocal.set(cid, Date.now() + 150e3); return true;
}

function parsePub(b64) {
  if (typeof b64 !== 'string' || b64.length > 2000) throw bad('Kunci publik tidak valid');
  let key;
  try { key = crypto.createPublicKey({ key: Buffer.from(b64, 'base64'), format: 'der', type: 'spki' }); } catch { throw bad('Kunci publik tidak valid'); }
  if (key.asymmetricKeyType !== 'rsa' && key.asymmetricKeyType !== 'rsa-pss') throw bad('Harus kunci RSA');
  if (key.asymmetricKeyDetails.modulusLength < MIN_RSA_BITS) throw bad(`Kunci minimal RSA-${MIN_RSA_BITS} (2048 x 2)`);
  return key;
}
function verifySig(key, nonce, sigB64) {
  try {
    return crypto.verify('sha256', Buffer.from(nonce), { key, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, Buffer.from(String(sigB64), 'base64'));
  } catch { return false; }
}
async function takeChallenge(cid) {
  if (typeof cid !== 'string' || !/^[a-f0-9]{32}$/.test(cid)) throw new HttpError(401, 'Challenge tidak valid');
  const exp = parseInt(cid.slice(0, 8), 16) * 1000;
  if (exp < Date.now() || exp > Date.now() + 130e3) throw new HttpError(401, 'Challenge kedaluwarsa, ulangi');
  if (!(await claim(cid))) throw new HttpError(401, 'Challenge sudah dipakai, ulangi'); // sekali pakai -> anti replay
  return { nonce: hmac('nonce', cid) };
}
function powOk(nonce, counter) {
  if (!Number.isInteger(counter) || counter < 0 || counter > 1e12) return false;
  const h = crypto.createHash('sha256').update(nonce + counter).digest();
  let bits = 0;
  for (const byte of h) { if (byte === 0) { bits += 8; continue; } bits += Math.clz32(byte) - 24; break; }
  return bits >= POW_BITS;
}
function newSession(uid) {
  const e = (Math.floor(Date.now() / 1000) + 12 * 3600).toString(16).padStart(8, '0');
  return uid + e + hmac('sess', uid, e).slice(0, 24);
}
function sessionUid(tok) {
  const uid = tok.slice(0, 32), e = tok.slice(32, 40), mac = Buffer.from(tok.slice(40));
  const ok = Buffer.from(hmac('sess', uid, e).slice(0, 24));
  if (mac.length !== ok.length || !crypto.timingSafeEqual(mac, ok)) return null;
  return parseInt(e, 16) * 1000 > Date.now() ? uid : null;
}

/* ------------------------------------------------------------------ router */
const routes = [];
const R = (method, p, handler, auth = false) =>
  routes.push({ method, re: new RegExp('^' + p.replace(/:(\w+)/g, '(?<$1>[^/]+)') + '$'), handler, auth });

const shopOf = (id) => {
  if (!ID_RE.test(id) || !shops.has(id)) throw new HttpError(404, 'Bengkel tidak ditemukan');
  return shops.get(id);
};
const admins = (id) => plainRead(id, 'admins', {});
const isAdmin = (id, uid) => !!uid && (shops.get(id).ownerId === uid || !!admins(id)[uid]);
const needAdmin = (id, uid) => { if (!isAdmin(id, uid)) throw new HttpError(403, 'Khusus admin bengkel'); };
const needOwner = (id, uid) => { if (shopOf(id).ownerId !== uid) throw new HttpError(403, 'Khusus pemilik bengkel'); };
function waOf(v) {
  v = String(v ?? '').replace(/[^0-9+]/g, '').replace(/^\+/, '');
  if (!v) return '';
  if (v.startsWith('0')) v = '62' + v.slice(1);
  if (!/^[1-9][0-9]{8,14}$/.test(v)) throw bad('Nomor WhatsApp tidak valid (contoh 0812xxxxxxx)');
  return v;
}
const publicAdmins = (id) => Object.entries(admins(id)).map(([uid, a]) => ({ alias: adminAlias(id, uid), label: a.label, status: a.status, wa: a.wa || '' }));
const sendAdmin = (id, uid) => { const a = admins(id)[uid]; return a ? { alias: adminAlias(id, uid), label: a.label, status: a.status, wa: a.wa || '' } : null; };

/* --- auth --- */
R('GET', '/api/challenge', () => {
  const cid = Math.floor((Date.now() + 120e3) / 1000).toString(16).padStart(8, '0') + rid(12);
  return { cid, nonce: hmac('nonce', cid), bits: POW_BITS };
});
R('POST', '/api/auth/register', async ({ body, ip }) => {
  if (!allow('reg:' + ip, 10, 3600e3)) throw new HttpError(429, 'Terlalu banyak pendaftaran dari IP ini');
  const key = parsePub(body.publicKey);
  const ch = await takeChallenge(body.cid);
  if (!powOk(ch.nonce, body.counter)) throw bad('Bukti kerja (proof-of-work) salah');
  if (!verifySig(key, ch.nonce, body.sig)) throw new HttpError(401, 'Tanda tangan tidak valid');
  const der = key.export({ type: 'spki', format: 'der' });
  const uid = crypto.createHash('sha256').update(der).digest('hex').slice(0, 32);
  if (!users[uid]) { users[uid] = { pub: der.toString('base64'), created: Date.now() }; saveUsers(); }
  return { token: newSession(uid), userId: uid };
});
R('POST', '/api/auth/login', async ({ body, ip }) => {
  if (!allow('login:' + ip, 30, 600e3)) throw new HttpError(429, 'Terlalu banyak percobaan login');
  const uid = str(body.userId, 32, 32);
  const ch = await takeChallenge(body.cid);
  const u = users[uid];
  if (!u || !verifySig(parsePub(u.pub), ch.nonce, body.sig)) throw new HttpError(401, 'Login gagal');
  return { token: newSession(uid), userId: uid };
});
R('GET', '/api/me', ({ uid }) => ({
  userId: uid,
  shops: [...shops.entries()].filter(([id]) => isAdmin(id, uid)).map(([id, m]) => ({ id, name: m.name, owner: m.ownerId === uid })),
}), true);

/* --- bengkel --- */
/* --- cek kesehatan sistem (tanpa rahasia): buka /api/health --- */
R('GET', '/api/health', async () => {
  const out = { mode: KV ? 'kv(Upstash)' : 'disk', waktu: new Date().toISOString(), tanggal_wib: todayWIB(), file_data: FILES.size, bengkel: shops.size, akun: Object.keys(users).length, enkripsi: {} };
  if (KV) { try { await kv.claim('health' + Date.now(), 5); out.upstash = 'OK (baca+tulis)'; } catch (e) { out.upstash = 'GAGAL: ' + String((e && e.message) || e).slice(0, 200); } }
  for (const [id] of shops) for (const f of ['orders', 'chats']) {
    try { encRead(id, f, null); out.enkripsi[id + '/' + f] = 'ok'; } catch (e) { out.enkripsi[id + '/' + f] = 'RUSAK: ' + String((e && e.message) || e).slice(0, 80); }
  }
  return out;
});
R('GET', '/api/meta', () => ({ categories: CATEGORIES, today: todayWIB() }));
/* --- ulasan, rating, terjual (data publik, hanya alias pembeli) --- */
const revDb = (id) => { const d = plainRead(id, 'reviews', null); return d && Array.isArray(d.list) ? d : { sold: {}, list: [] }; };
function revSummary(db) {
  const c = db.list.length, dist = [0, 0, 0, 0, 0];
  for (const r of db.list) dist[r.rating - 1]++;
  return { avg: c ? +(db.list.reduce((a, r) => a + r.rating, 0) / c).toFixed(1) : 0, count: c, dist, sold: Object.values(db.sold).reduce((a, b) => a + b, 0) };
}
R('GET', '/api/shops', ({ url }) => {
  const q = (url.searchParams.get('q') || '').toLowerCase().slice(0, 60);
  const lat = parseFloat(url.searchParams.get('lat')), lng = parseFloat(url.searchParams.get('lng'));
  const geo = Number.isFinite(lat) && Number.isFinite(lng);
  const today = todayWIB();
  let list = [...shops.entries()].map(([id, m]) => {
    const prods = plainRead(id, 'products', []);
    const todays = prods.filter((p) => p.date === today && p.stock > 0);
    return {
      id, name: m.name, address: m.address, lat: m.lat, lng: m.lng, description: m.description,
      productsToday: todays.length, rating: revSummary(revDb(id)),
      adminsOnline: Object.values(admins(id)).filter((a) => a.status === 'online').length,
      distanceKm: geo ? +haversine(lat, lng, m.lat, m.lng).toFixed(2) : null,
      _hay: (m.name + ' ' + m.address + ' ' + prods.map((p) => p.name).join(' ')).toLowerCase(),
    };
  });
  if (q) list = list.filter((s) => s._hay.includes(q));
  list.forEach((s) => delete s._hay);
  const sort = url.searchParams.get('sort');
  if (sort === 'rating') list.sort((a, b) => b.rating.avg - a.rating.avg || b.rating.count - a.rating.count);
  else if (sort === 'sold') list.sort((a, b) => b.rating.sold - a.rating.sold);
  else list.sort((a, b) => (geo ? a.distanceKm - b.distanceKm : b.productsToday - a.productsToday));
  return list.slice(0, 200);
});
R('POST', '/api/shops', ({ body, uid, ip }) => {
  if (!allow('shop:' + ip, 5, 3600e3)) throw new HttpError(429, 'Batas pendaftaran bengkel tercapai');
  if ([...shops.values()].filter((s) => s.ownerId === uid).length >= 3) throw bad('Maksimal 3 bengkel per akun');
  const id = rid(8);
  const meta = {
    id, ownerId: uid, created: Date.now(),
    name: str(body.name, 60, 3), address: str(body.address, 200, 3),
    description: str(body.description ?? '', 300), contact: str(body.contact ?? '', 120),
    lat: num(body.lat, -90, 90), lng: num(body.lng, -180, 180),
  };
  plainWrite(id, 'shop', meta);
  plainWrite(id, 'products', []);
  plainWrite(id, 'admins', { [uid]: { label: 'Pemilik', status: 'online', added: Date.now() } });
  encWrite(id, 'orders', { orders: [] });
  encWrite(id, 'chats', { threads: {} });
  shops.set(id, meta);
  return { id };
}, true);
R('GET', '/api/shops/:id', ({ params, uid }) => {
  const m = shopOf(params.id), rv = revDb(m.id);
  const products = plainRead(m.id, 'products', []).map((p) => {
    const rs = rv.list.filter((r) => r.items.some((i) => i.id === p.id));
    return { ...p, sold: rv.sold[p.id] || 0, rcount: rs.length, ravg: rs.length ? +(rs.reduce((a, r) => a + r.rating, 0) / rs.length).toFixed(1) : 0 };
  });
  return {
    id: m.id, name: m.name, address: m.address, description: m.description, contact: m.contact || '', lat: m.lat, lng: m.lng,
    products, rating: revSummary(rv), admins: publicAdmins(m.id),
    isAdmin: isAdmin(m.id, uid), isOwner: m.ownerId === uid, today: todayWIB(),
  };
});

/* --- produk / jualan hari ini --- */
function photoOf(v) {
  if (v == null || v === '') return '';
  if (typeof v !== 'string' || v.length > 45000 || !/^data:image\/jpeg;base64,[A-Za-z0-9+/]+=*$/.test(v)) throw bad('Foto harus JPEG kecil (maks ~30 KB)');
  return v;
}
function productFrom(body) {
  const payment = body.payment;
  if (!['cod', 'online', 'both'].includes(payment)) throw bad('Pembayaran harus cod / online / both');
  if (!CATEGORIES.includes(body.category)) throw bad('Kategori tidak valid');
  const date = str(body.date ?? todayWIB(), 10, 10);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || Number.isNaN(Date.parse(date))) throw bad('Tanggal tidak valid');
  return {
    name: str(body.name, 80, 2), category: body.category, price: num(body.price, 0, 1e9, true),
    stock: num(body.stock, 0, 9999, true), payment, date, note: str(body.note ?? '', 200), photo: photoOf(body.photo),
  };
}
R('POST', '/api/shops/:id/products', ({ params, body, uid }) => {
  needAdmin(params.id, uid);
  const prods = plainRead(params.id, 'products', []);
  if (prods.length >= 300) throw bad('Maksimal 300 produk');
  const p = { id: rid(4), ...productFrom(body) };
  if (p.photo && prods.filter((x) => x.photo).length >= 20) throw bad('Maksimal 20 produk berfoto per bengkel');
  prods.push(p); plainWrite(params.id, 'products', prods);
  return p;
}, true);
R('POST', '/api/shops/:id/products/:pid', ({ params, body, uid }) => {
  needAdmin(params.id, uid);
  const prods = plainRead(params.id, 'products', []);
  const i = prods.findIndex((p) => p.id === params.pid);
  if (i < 0) throw new HttpError(404, 'Produk tidak ditemukan');
  prods[i] = { id: prods[i].id, ...productFrom({ ...prods[i], ...body }) };
  plainWrite(params.id, 'products', prods);
  return prods[i];
}, true);
R('DELETE', '/api/shops/:id/products/:pid', ({ params, uid }) => {
  needAdmin(params.id, uid);
  plainWrite(params.id, 'products', plainRead(params.id, 'products', []).filter((p) => p.id !== params.pid));
  return { ok: true };
}, true);

/* --- admin bengkel --- */
R('POST', '/api/shops/:id/admins', ({ params, body, uid }) => {
  needOwner(params.id, uid);
  const target = str(body.userId, 32, 32);
  if (!users[target]) throw bad('Akun belum terdaftar (minta ia membuat akun dulu)');
  const a = admins(params.id);
  if (Object.keys(a).length >= 10) throw bad('Maksimal 10 admin');
  a[target] = { label: str(body.label, 30, 2), status: 'offline', added: Date.now(), wa: waOf(body.wa) };
  plainWrite(params.id, 'admins', a);
  return { alias: adminAlias(params.id, target) };
}, true);
R('POST', '/api/shops/:id/wa', ({ params, body, uid }) => {
  needAdmin(params.id, uid);
  const a = admins(params.id);
  if (!a[uid]) a[uid] = { label: 'Pemilik', status: 'online', added: Date.now() };
  a[uid].wa = waOf(body.wa); plainWrite(params.id, 'admins', a);
  return { wa: a[uid].wa };
}, true);
R('DELETE', '/api/shops/:id/admins/:alias', ({ params, uid }) => {
  needOwner(params.id, uid);
  const a = admins(params.id);
  const target = Object.keys(a).find((u) => adminAlias(params.id, u) === params.alias);
  if (!target) throw new HttpError(404, 'Admin tidak ditemukan');
  if (target === shops.get(params.id).ownerId) throw bad('Pemilik tidak bisa dihapus');
  delete a[target]; plainWrite(params.id, 'admins', a);
  return { ok: true };
}, true);
R('POST', '/api/shops/:id/status', ({ params, body, uid }) => {
  needAdmin(params.id, uid);
  if (!ADMIN_STATUS.includes(body.status)) throw bad('Status harus online / busy / offline');
  const a = admins(params.id);
  if (!a[uid]) a[uid] = { label: 'Pemilik', added: Date.now() };
  a[uid].status = body.status; plainWrite(params.id, 'admins', a);
  return sendAdmin(params.id, uid);
}, true);

/* --- pesanan (terenkripsi ARIA-256-GCM) --- */
const MAPLINK = (p) => `https://www.google.com/maps/search/?api=1&query=${p.lat},${p.lng}`;
const pointOf = (p) => {
  if (!p || typeof p !== 'object') throw bad('Titik lokasi tidak valid');
  return { lat: +num(p.lat, -90, 90).toFixed(6), lng: +num(p.lng, -180, 180).toFixed(6), label: p.label == null ? '' : str(String(p.label), 100) };
};
const sysMsg = (th, text, extra = {}) => th.msgs.push({ n: (th.msgs.at(-1)?.n || 0) + 1, from: 'system', t: Date.now(), text: String(text).slice(0, 900), ...extra });
function noteChat(id, o, text) { // catatan sistem ke chat pesanan agar pesanan & chat menyatu
  const cdb = encRead(id, 'chats', { threads: {} });
  const th = (o.tid && cdb.threads[o.tid]) || Object.values(cdb.threads).find((x) => x.buyerId === o.buyerId);
  if (!th) return;
  sysMsg(th, text); encWrite(id, 'chats', cdb);
}
function restock(id, o) {
  const prods = plainRead(id, 'products', []);
  for (const it of o.items) { const p = prods.find((x) => x.id === it.productId); if (p) p.stock += it.qty; }
  plainWrite(id, 'products', prods);
}
R('POST', '/api/shops/:id/orders', ({ params, body, uid }) => {
  const id = params.id, sm = shopOf(id);
  if (isAdmin(id, uid)) throw bad('Admin tidak bisa memesan di bengkelnya sendiri');
  if (!Array.isArray(body.items) || !body.items.length || body.items.length > 20) throw bad('Item pesanan tidak valid');
  if (!['cod', 'online'].includes(body.payment)) throw bad('Pilih pembayaran cod / online');
  const prods = plainRead(id, 'products', []);
  const items = []; let total = 0;
  for (const it of body.items) {
    const p = prods.find((x) => x.id === it.productId);
    if (!p) throw bad('Produk tidak ditemukan');
    const qty = num(it.qty, 1, 99, true);
    if (p.stock < qty) throw bad(`Stok "${p.name}" tidak cukup`);
    if (p.payment !== 'both' && p.payment !== body.payment) throw bad(`"${p.name}" tidak tersedia untuk pembayaran ${body.payment.toUpperCase()}`);
    items.push({ productId: p.id, name: p.name, price: p.price, qty });
    total += p.price * qty;
  }
  const note = str(body.note ?? '', 300);
  let mode, meet = null, dest = null, address = '';
  if (body.payment === 'cod') {
    mode = 'cod';
    const k = body.meet && body.meet.kind;
    if (k === 'shop') meet = { kind: 'shop', lat: sm.lat, lng: sm.lng, label: 'Di bengkel: ' + sm.name };
    else if (k === 'mid' || k === 'other') {
      const p = pointOf(body.meet);
      if (k === 'other' && p.label.length < 3) throw bad('Tulis nama / patokan tempat COD (mis. depan Indomaret Jl. Merdeka)');
      meet = { kind: k, lat: p.lat, lng: p.lng, label: p.label || 'Titik tengah' };
    } else throw bad('Pilih titik COD: di bengkel, titik tengah, atau tempat lain');
    address = meet.label;
  } else if (body.delivery === 'ambil') {
    mode = 'ambil'; meet = { kind: 'shop', lat: sm.lat, lng: sm.lng, label: 'Ambil di bengkel: ' + sm.name };
  } else {
    mode = 'antar';
    if (typeof body.address !== 'string' || body.address.trim().length < 8) throw bad('Bayar online: alamat pengiriman wajib diisi (minimal 8 huruf: jalan, nomor, kelurahan)');
    address = str(body.address, 200, 8);
    if (body.dest) dest = pointOf(body.dest);
  }
  for (const it of items) prods.find((x) => x.id === it.productId).stock -= it.qty;
  plainWrite(id, 'products', prods);
  const db = encRead(id, 'orders', { orders: [] });
  const order = { id: rid(6), buyerId: uid, items, total, payment: body.payment, mode, meet, dest, address, note, status: 'baru', created: Date.now() };
  const cdb = encRead(id, 'chats', { threads: {} });
  let th = Object.values(cdb.threads).find((x) => x.buyerId === uid);
  if (!th) { th = { id: rid(6), buyerId: uid, adminId: pickAdmin(id), msgs: [], created: Date.now() }; cdb.threads[th.id] = th; }
  const how = mode === 'cod' ? ' — COD, titik temu: ' + meet.label : mode === 'antar' ? ' — ONLINE, diantar bengkel ke: ' + address : ' — ONLINE, diambil sendiri di bengkel';
  sysMsg(th, '🛒 Pesanan #' + order.id + ': ' + items.map((i) => i.name + ' ×' + i.qty).join(', ') + ' — Rp ' + total + how + (note ? '. Catatan: ' + note : ''));
  const pin = mode === 'cod' && meet.kind !== 'shop' ? meet : mode === 'antar' ? dest : null;
  if (pin) th.msgs.push({ n: th.msgs.at(-1).n + 1, from: 'buyer', t: Date.now(), kind: 'loc', lat: pin.lat, lng: pin.lng, label: mode === 'cod' ? pin.label : 'Titik antar' + (address ? ': ' + address.slice(0, 60) : ''), text: '📍 Lokasi dibagikan' });
  encWrite(id, 'chats', cdb);
  order.tid = th.id;
  db.orders.push(order); encWrite(id, 'orders', db);
  return { id: order.id, total, status: order.status, tid: th.id, mode };
}, true);
R('GET', '/api/shops/:id/orders', ({ params, uid }) => {
  needAdmin(params.id, uid);
  const byBuyer = {}; for (const t of Object.values(encRead(params.id, 'chats', { threads: {} }).threads)) byBuyer[t.buyerId] = t.id;
  return encRead(params.id, 'orders', { orders: [] }).orders.slice().reverse()
    .map((o) => ({ ...o, tid: o.tid || byBuyer[o.buyerId] || '', buyerId: undefined, buyerAlias: buyerAlias(params.id, o.buyerId) }));
}, true);
R('POST', '/api/shops/:id/orders/:oid/status', ({ params, body, uid }) => {
  needAdmin(params.id, uid);
  if (body.status === 'selesai') throw bad('Status "selesai" hanya bisa dikonfirmasi pembeli setelah barang benar-benar diterima');
  if (!['diproses', 'dikirim', 'ditolak'].includes(body.status)) throw bad('Status pesanan tidak valid');
  const db = encRead(params.id, 'orders', { orders: [] });
  const o = db.orders.find((x) => x.id === params.oid);
  if (!o) throw new HttpError(404, 'Pesanan tidak ditemukan');
  if (['selesai', 'ditolak', 'dibatalkan'].includes(o.status)) throw bad('Pesanan sudah ' + o.status + ', status tidak bisa diubah lagi');
  if (body.status === 'dikirim' && o.status === 'baru') throw bad('Terima / proses pesanan dulu sebelum menandai dikirim');
  if (body.status === o.status) return { ok: true };
  if (body.status === 'ditolak') restock(params.id, o);
  o.status = body.status; encWrite(params.id, 'orders', db);
  const t = { diproses: '✅ Bengkel menerima pesanan #' + o.id + ' dan sedang memprosesnya.', ditolak: '❌ Bengkel menolak pesanan #' + o.id + '. Stok dikembalikan.',
    dikirim: o.mode === 'antar' ? '🚚 Pesanan #' + o.id + ' sedang diantar bengkel ke alamat pembeli. Pembeli: tekan "Sudah diterima" setelah barang sampai.'
      : o.mode === 'ambil' ? '🏪 Pesanan #' + o.id + ' siap diambil di bengkel. Pembeli: tekan "Sudah diterima" setelah barang di tangan.'
      : '🤝 Bengkel siap bertemu di titik COD untuk pesanan #' + o.id + '. Pembeli: tekan "Sudah diterima" setelah barang diterima dan dibayar.' }[body.status];
  noteChat(params.id, o, t);
  return { ok: true };
}, true);
function buyerOrder(params, uid) {
  shopOf(params.id);
  const db = encRead(params.id, 'orders', { orders: [] });
  const o = db.orders.find((x) => x.id === params.oid);
  if (!o || o.buyerId !== uid) throw new HttpError(404, 'Pesanan tidak ditemukan');
  return { db, o };
}
R('POST', '/api/shops/:id/orders/:oid/confirm', ({ params, uid }) => {
  const { db, o } = buyerOrder(params, uid);
  if (o.status === 'selesai') return { ok: true };
  if (o.status !== 'dikirim') throw bad('Belum bisa dikonfirmasi: bengkel belum menandai barang dikirim / siap diserahkan');
  o.status = 'selesai'; o.doneAt = Date.now(); encWrite(params.id, 'orders', db);
  const rv = revDb(params.id); for (const it of o.items) rv.sold[it.productId] = (rv.sold[it.productId] || 0) + it.qty; plainWrite(params.id, 'reviews', rv);
  noteChat(params.id, { ...o, buyerId: uid }, '🎉 Pembeli mengonfirmasi barang sudah diterima. Pesanan #' + o.id + ' selesai.');
  return { ok: true };
}, true);
R('POST', '/api/shops/:id/orders/:oid/cancel', ({ params, uid }) => {
  const { db, o } = buyerOrder(params, uid);
  if (o.status !== 'baru') throw bad('Pesanan sudah ' + o.status + ' — hubungi bengkel lewat chat bila ingin membatalkan');
  restock(params.id, o);
  o.status = 'dibatalkan'; encWrite(params.id, 'orders', db);
  noteChat(params.id, { ...o, buyerId: uid }, '🚫 Pembeli membatalkan pesanan #' + o.id + '.');
  return { ok: true };
}, true);
R('GET', '/api/shops/:id/reviews', ({ params, uid }) => {
  shopOf(params.id);
  const rv = revDb(params.id);
  return { ...revSummary(rv), isAdmin: isAdmin(params.id, uid), list: rv.list.slice(-100).reverse().map((r) => ({ id: r.id, alias: r.alias, rating: r.rating, text: r.text, items: r.items.map((i) => i.name), t: r.t, reply: r.reply, replyT: r.replyT })) };
});
R('POST', '/api/shops/:id/orders/:oid/review', ({ params, body, uid }) => {
  if (!allow('rev:' + uid, 30, 3600e3)) throw new HttpError(429, 'Terlalu banyak ulasan, coba lagi nanti');
  const { o } = buyerOrder(params, uid);
  if (o.status !== 'selesai') throw bad('Ulasan hanya bisa diberikan setelah pesanan selesai (setelah Anda menekan "Sudah diterima")');
  const rating = num(body.rating, 1, 5, true), text = str(body.text ?? '', 500);
  const rv = revDb(params.id);
  if (rv.list.some((r) => r.oid === o.id)) throw bad('Pesanan ini sudah Anda ulas');
  if (rv.list.length >= 3000) rv.list.shift();
  rv.list.push({ id: rid(4), oid: o.id, alias: buyerAlias(params.id, uid), rating, text, items: o.items.map((i) => ({ id: i.productId, name: i.name })), t: Date.now(), reply: '', replyT: 0 });
  plainWrite(params.id, 'reviews', rv);
  return { ok: true };
}, true);
R('POST', '/api/shops/:id/reviews/:rid/reply', ({ params, body, uid }) => {
  needAdmin(params.id, uid);
  const rv = revDb(params.id), r = rv.list.find((x) => x.id === params.rid);
  if (!r) throw new HttpError(404, 'Ulasan tidak ditemukan');
  r.reply = str(body.text ?? '', 300); r.replyT = r.reply ? Date.now() : 0;
  plainWrite(params.id, 'reviews', rv);
  return { ok: true };
}, true);
R('GET', '/api/my/orders', ({ uid }) => {
  const out = [];
  for (const [id, m] of shops) {
    const mine = encRead(id, 'orders', { orders: [] }).orders.filter((o) => o.buyerId === uid);
    const rl = mine.length ? revDb(id).list : [];
    for (const o of mine) {
      const rr = rl.find((r) => r.oid === o.id);
      out.push({ ...o, tid: o.tid || '', buyerId: undefined, shopId: id, shopName: m.name, review: rr ? { rating: rr.rating, text: rr.text, reply: rr.reply } : null });
    }
  }
  return out.sort((a, b) => b.created - a.created);
}, true);

/* --- chat privat tanpa nomor (pembeli <-> admin, bisa dialihkan ke admin lain) --- */
function pickAdmin(id) {
  const a = admins(id);
  const threads = encRead(id, 'chats', { threads: {} }).threads;
  const load = (u) => Object.values(threads).filter((t) => t.adminId === u).length;
  for (const st of ['online', 'busy', 'offline']) {
    const c = Object.keys(a).filter((u) => a[u].status === st).sort((x, y) => load(x) - load(y));
    if (c.length) return c[0];
  }
  return shops.get(id).ownerId;
}
function loadThread(id, tid, uid) {
  const db = encRead(id, 'chats', { threads: {} });
  const t = db.threads[tid];
  if (!t) throw new HttpError(404, 'Percakapan tidak ditemukan');
  const buyer = t.buyerId === uid;
  if (!buyer && !(t.adminId === uid || shops.get(id).ownerId === uid)) throw new HttpError(403, 'Bukan percakapan Anda');
  return { db, t, role: buyer ? 'buyer' : 'admin' };
}
R('POST', '/api/shops/:id/chat', ({ params, uid }) => {
  const id = params.id; shopOf(id);
  if (isAdmin(id, uid)) throw bad('Admin membuka chat dari dasbor');
  const db = encRead(id, 'chats', { threads: {} });
  let t = Object.values(db.threads).find((x) => x.buyerId === uid);
  if (!t) {
    if (Object.keys(db.threads).length > 5000) throw new HttpError(503, 'Bengkel sedang penuh');
    t = { id: rid(6), buyerId: uid, adminId: pickAdmin(id), msgs: [], created: Date.now() };
    db.threads[t.id] = t; encWrite(id, 'chats', db);
  }
  return { tid: t.id, admin: sendAdmin(id, t.adminId) };
}, true);
R('GET', '/api/shops/:id/chat/:tid', ({ params, url, uid }) => {
  const { t, role } = loadThread(params.id, params.tid, uid);
  const after = parseInt(url.searchParams.get('after') || '0', 10) || 0;
  return {
    role, admin: sendAdmin(params.id, t.adminId), buyerAlias: buyerAlias(params.id, t.buyerId),
    messages: t.msgs.filter((m) => m.n > after),
  };
}, true);
const VN_RE = /^data:audio\/(webm|ogg|mp4|mpeg|aac|x-m4a)(;codecs=[A-Za-z0-9.,]+)?;base64,[A-Za-z0-9+/=]+$/;
function pruneVN(db) { // batasi VN: 4 terakhir per percakapan, total ~450 KB per bengkel
  const all = [];
  for (const th of Object.values(db.threads)) {
    const v = th.msgs.filter((x) => x.audio);
    v.slice(0, -4).forEach((x) => { delete x.audio; x.expired = true; });
    all.push(...th.msgs.filter((x) => x.audio));
  }
  let tot = all.reduce((s, x) => s + x.audio.length, 0);
  all.sort((a, b) => a.t - b.t);
  for (const x of all) { if (tot <= 450000) break; tot -= x.audio.length; delete x.audio; x.expired = true; }
}
R('POST', '/api/shops/:id/chat/:tid/messages', ({ params, body, uid }) => {
  const { db, t, role } = loadThread(params.id, params.tid, uid);
  if (t.msgs.length >= 1000) throw bad('Percakapan penuh');
  const m = { n: (t.msgs.at(-1)?.n || 0) + 1, from: role, t: Date.now() };
  if (body.kind === 'loc') {
    const p = pointOf(body); m.kind = 'loc'; m.lat = p.lat; m.lng = p.lng; m.label = p.label;
    m.text = '📍 Lokasi dibagikan' + (p.label ? ': ' + p.label : '');
  } else if (body.kind === 'vn') {
    const a = body.audio;
    if (typeof a !== 'string' || a.length > 56000 || !VN_RE.test(a)) throw bad('Pesan suara tidak valid atau terlalu panjang (maks 14 detik)');
    m.kind = 'vn'; m.audio = a; m.dur = Math.round(num(body.dur, 1, 30)); m.text = '🎤 Pesan suara (' + m.dur + ' dtk)';
  } else m.text = str(body.text, 1000, 1);
  t.msgs.push(m); pruneVN(db); encWrite(params.id, 'chats', db);
  return { ...m, audio: undefined };
}, true);
R('POST', '/api/shops/:id/chat/:tid/transfer', ({ params, body, uid }) => {
  const { db, t } = loadThread(params.id, params.tid, uid);
  const a = admins(params.id);
  const target = Object.keys(a).find((u) => adminAlias(params.id, u) === body.alias);
  if (!target) throw new HttpError(404, 'Admin tidak ditemukan');
  t.adminId = target;
  t.msgs.push({ n: (t.msgs.at(-1)?.n || 0) + 1, from: 'system', text: `Percakapan dialihkan ke ${a[target].label}`, t: Date.now() });
  encWrite(params.id, 'chats', db);
  return sendAdmin(params.id, target);
}, true);
/* --- kotak masuk: ringkasan chat & pesanan baru untuk akun ini --- */
R('GET', '/api/notify', ({ uid }) => {
  const out = [];
  for (const [id, m] of shops) {
    const adm = isAdmin(id, uid), owner = m.ownerId === uid;
    for (const t of Object.values(encRead(id, 'chats', { threads: {} }).threads)) {
      const last = t.msgs.at(-1); if (!last) continue;
      const base = { shopId: id, shopName: m.name, tid: t.id, n: last.n, from: last.from, text: last.text.slice(0, 60) };
      if (t.buyerId === uid) out.push({ k: 'bchat', ...base });
      else if (adm && (owner || t.adminId === uid)) out.push({ k: 'achat', who: buyerAlias(id, t.buyerId), ...base });
    }
    if (adm) { const os = encRead(id, 'orders', { orders: [] }).orders; out.push({ k: 'aorders', shopId: id, shopName: m.name, n: os.length, fresh: os.filter((o) => o.status === 'baru').length }); }
  }
  return out;
}, true);
R('GET', '/api/shops/:id/threads', ({ params, uid }) => {
  needAdmin(params.id, uid);
  const owner = shops.get(params.id).ownerId === uid;
  return Object.values(encRead(params.id, 'chats', { threads: {} }).threads)
    .filter((t) => owner || t.adminId === uid)
    .map((t) => ({
      tid: t.id, buyerAlias: buyerAlias(params.id, t.buyerId), admin: sendAdmin(params.id, t.adminId),
      count: t.msgs.length, last: t.msgs.at(-1) || null,
    })).sort((a, b) => (b.last?.t || 0) - (a.last?.t || 0));
}, true);

/* ------------------------------------------------------------------ HTTP server */
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon' };
function secHeaders(res) {
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' https://unpkg.com; style-src 'self' https://unpkg.com; img-src 'self' data: https://tile.openstreetmap.org https://*.tile.openstreetmap.org https://unpkg.com; connect-src 'self' https://nominatim.openstreetmap.org; media-src 'self' data: blob:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'geolocation=(self), camera=(), microphone=(self)');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
}
function serveStatic(req, res, pathname) {
  if (req.method !== 'GET' && req.method !== 'HEAD') throw new HttpError(405, 'Method tidak diizinkan');
  let rel;
  try { rel = decodeURIComponent(pathname); } catch { throw bad('Path tidak valid'); }
  if (rel === '/' || rel === '') rel = '/index.html';
  const file = path.normalize(path.join(PUB, rel));
  if (!file.startsWith(PUB + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) throw new HttpError(404, 'Tidak ditemukan');
  res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-cache' });
  if (req.method === 'HEAD') return res.end();
  fs.createReadStream(file).pipe(res);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let n = 0, over = false; const chunks = [];
    req.on('data', (c) => {
      n += c.length;
      if (over) return; // buang sisa data (dibatasi requestTimeout), jangan simpan
      if (n > (/\/products/.test(req.url || '') ? 65536 : /\/messages/.test(req.url || '') ? 98304 : 32768)) { over = true; chunks.length = 0; reject(new HttpError(413, 'Body terlalu besar')); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      if (over) return;
      if (!chunks.length) return resolve({});
      try {
        const o = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (o === null || typeof o !== 'object' || Array.isArray(o)) throw 0;
        resolve(o);
      } catch { reject(bad('JSON tidak valid')); }
    });
    req.on('error', reject);
  });
}
const send = (res, status, obj) => {
  const b = JSON.stringify(obj);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(b);
};

async function handle(req, res) {
  secHeaders(res);
  try {
    const ip = ((TRUST_PROXY || process.env.VERCEL) && String(req.headers['x-forwarded-for'] || '').split(',')[0].trim()) || req.socket.remoteAddress || '?';
    const url = new URL(req.url, 'http://localhost');
    if (!url.pathname.startsWith('/api/')) return serveStatic(req, res, url.pathname);
    if (!allow('g:' + ip, 300, 60e3)) throw new HttpError(429, 'Terlalu banyak permintaan, pelan-pelan');
    const route = routes.find((r) => r.method === req.method && r.re.test(url.pathname));
    if (!route) throw new HttpError(404, 'Endpoint tidak ada');
    const params = { ...url.pathname.match(route.re).groups };
    const body = req.method === 'POST' ? await readBody(req) : {};
    const tok = /^Bearer ([a-f0-9]{64})$/.exec(req.headers.authorization || '');
    const run = async () => {
      if (KV) await load(req.method !== 'GET');
      const uid = tok ? sessionUid(tok[1]) : null;
      if (route.auth) {
        if (!uid) throw new HttpError(401, 'Silakan login dengan kunci Anda');
        if (!allow('u:' + uid, 240, 60e3)) throw new HttpError(429, 'Terlalu banyak permintaan akun ini');
      }
      try {
        const out = await route.handler({ params, body, url, uid, ip });
        if (KV) await flush();
        return out;
      } catch (e) { if (KV) { dirty.clear(); loadedAt = 0; } throw e; }
    };
    send(res, 200, await (KV ? withLock(run) : run()));
  } catch (e) {
    if (e instanceof HttpError) {
      if (res.headersSent) return res.destroy();
      return send(res, e.status, { error: e.message });
    }
    console.error('[ERR]', e);
    if (!res.headersSent) send(res, 500, { error: 'Kesalahan server', detail: String((e && e.message) || e).slice(0, 160) });
  }
}
const server = http.createServer(handle);
server.headersTimeout = 10e3;
server.requestTimeout = 15e3;
server.keepAliveTimeout = 5e3;
server.maxHeadersCount = 50;

if (require.main === module) {
  server.listen(PORT, HOST, () => console.log(`BengkelMarket jalan di http://${HOST}:${PORT}  (data: ${DATA})`));
}
module.exports = { server, handle };
