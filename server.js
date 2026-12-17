const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 3000;

// ---------- DB layer: Postgres if DATABASE_URL, else local SQLite (dev only) ----------
let db;
if (process.env.DATABASE_URL) {
  const { Pool } = require('pg');
  const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });
  db = {
    async q(sql, params = []) {
      let i = 0; const text = sql.replace(/\?/g, () => '$' + (++i));
      const r = await pool.query(text, params); return r.rows;
    }
  };
} else {
  const { DatabaseSync } = require('node:sqlite');
  const sqlite = new DatabaseSync(path.join(__dirname, 'kartat.db'));
  db = {
    async q(sql, params = []) {
      const stmt = sqlite.prepare(sql);
      if (/^\s*(select|pragma)/i.test(sql)) return stmt.all(...params);
      const r = stmt.run(...params);
      return [{ id: Number(r.lastInsertRowid) }];
    }
  };
}

async function initDb() {
  await db.q(`CREATE TABLE IF NOT EXISTS users (id SERIAL PRIMARY KEY, username TEXT UNIQUE NOT NULL, pass_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'employee', permissions TEXT NOT NULL DEFAULT '{}', active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL)`.replace('SERIAL', process.env.DATABASE_URL ? 'SERIAL' : 'INTEGER'));
  await db.q(`CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, created_at TEXT NOT NULL)`);
  await db.q(`CREATE TABLE IF NOT EXISTS login_attempts (key TEXT PRIMARY KEY, fails INTEGER NOT NULL DEFAULT 0, locked_until TEXT DEFAULT '')`);
  await db.q(`CREATE TABLE IF NOT EXISTS kartas (id ${process.env.DATABASE_URL ? 'SERIAL' : 'INTEGER'} PRIMARY KEY, company TEXT NOT NULL, client TEXT DEFAULT '', supplier TEXT DEFAULT '', date TEXT NOT NULL, gross REAL DEFAULT 0, tare REAL DEFAULT 0, net REAL DEFAULT 0, price_per_kg REAL DEFAULT 0, discount REAL DEFAULT 0, total REAL DEFAULT 0, notes TEXT DEFAULT '', image TEXT DEFAULT '', created_by TEXT DEFAULT '', created_at TEXT NOT NULL)`);
  await db.q(`CREATE TABLE IF NOT EXISTS payments (id ${process.env.DATABASE_URL ? 'SERIAL' : 'INTEGER'} PRIMARY KEY, party_type TEXT NOT NULL, party TEXT NOT NULL, direction TEXT NOT NULL DEFAULT 'in', amount REAL NOT NULL, method TEXT NOT NULL DEFAULT 'cash', ref_number TEXT DEFAULT '', ref_date TEXT DEFAULT '', date TEXT NOT NULL, notes TEXT DEFAULT '', image TEXT DEFAULT '', created_by TEXT DEFAULT '', created_at TEXT NOT NULL)`);
}

// ---------- helpers ----------
const now = () => new Date().toISOString();
const hashPass = (p) => { const s = crypto.randomBytes(16).toString('hex'); return s + ':' + crypto.scryptSync(p, s, 64).toString('hex'); };
const checkPass = (p, stored) => { const [s, h] = String(stored).split(':'); if (!s || !h) return false; return crypto.timingSafeEqual(Buffer.from(h, 'hex'), crypto.scryptSync(p, s, 64)); };
const tokenHash = (t) => crypto.createHash('sha256').update(t).digest('hex');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const num = (v) => { const n = parseFloat(v); return isFinite(n) ? n : 0; };
const validImage = (v) => typeof v === 'string' && v.length < 3000000 && /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(v) ? v : '';

let pendingCookie = null;
function sessionCookie(token) { return 'kartat_session=' + token + '; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=' + (7*24*3600); }
function send(res, code, body, type = 'application/json; charset=utf-8') {
  const data = type.startsWith('application/json') ? JSON.stringify(body) : body;
  const headers = { 'Content-Type': type, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer', 'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'", 'Strict-Transport-Security': 'max-age=31536000; includeSubDomains' };
  if (pendingCookie) { headers['Set-Cookie'] = pendingCookie; pendingCookie = null; }
  res.writeHead(code, headers);
  res.end(data);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > 8 * 1024 * 1024) { reject(new Error('too large')); req.destroy(); } chunks.push(c); });
    req.on('end', () => { try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : {}); } catch { resolve({}); } });
    req.on('error', reject);
  });
}
async function currentUser(req) {
  const auth = req.headers.authorization || '';
  const cookie = /(?:^|;\s*)kartat_session=([a-f0-9]+)/.exec(req.headers.cookie || '');
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : (cookie ? cookie[1] : '');
  if (!token) return null;
  const rows = await db.q('SELECT u.*, s.created_at AS session_created FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?', [tokenHash(token)]);
  if (rows[0] && Date.now() - new Date(rows[0].session_created).getTime() > 7*24*3600*1000) { await db.q('DELETE FROM sessions WHERE token_hash = ?', [tokenHash(token)]); return null; }
  const u = rows[0];
  if (!u || !u.active) return null;
  u.permissions = JSON.parse(u.permissions || '{}');
  return u;
}
const can = (u, perm) => u.role === 'owner' || !!u.permissions[perm];
async function makeSession(userId) {
  const token = crypto.randomBytes(32).toString('hex');
  await db.q('INSERT INTO sessions (token_hash, user_id, created_at) VALUES (?, ?, ?)', [tokenHash(token), userId, now()]);
  return token;
}
const publicUser = (u) => ({ id: u.id, username: u.username, role: u.role, permissions: typeof u.permissions === 'string' ? JSON.parse(u.permissions || '{}') : u.permissions, active: !!u.active });

// ---------- API ----------
async function api(req, res, url) {
  const p = url.pathname;
  if (req.method === 'POST' && req.headers['x-kartat'] !== '1') return send(res, 403, { error: 'طلب مرفوض' });
  if (p === '/api/health') return send(res, 200, { ok: true, db: process.env.DATABASE_URL ? 'postgres' : 'sqlite-local' });
  if (p === '/api/auth-status') {
    const rows = await db.q('SELECT COUNT(*) AS c FROM users');
    return send(res, 200, { needsSetup: Number(rows[0].c) === 0, aiEnabled: !!process.env.GEMINI_API_KEY });
  }
  if (p === '/api/setup-owner' && req.method === 'POST') {
    const rows = await db.q('SELECT COUNT(*) AS c FROM users');
    if (Number(rows[0].c) > 0) return send(res, 400, { error: 'حساب المالك اتعمل خلاص' });
    const b = await readBody(req);
    if (!b.username || !b.password || b.password.length < 6) return send(res, 400, { error: 'اكتب اسم دخول وباسورد 6 حروف على الأقل' });
    const r = await db.q('INSERT INTO users (username, pass_hash, role, permissions, created_at) VALUES (?, ?, ?, ?, ?) RETURNING id'.replace(' RETURNING id', process.env.DATABASE_URL ? ' RETURNING id' : ''),
      [String(b.username).trim(), hashPass(b.password), 'owner', '{}', now()]);
    let id = r[0] && r[0].id;
    if (!id) { const u = await db.q('SELECT id FROM users WHERE username = ?', [String(b.username).trim()]); id = u[0].id; }
    const token = await makeSession(id); pendingCookie = sessionCookie(token);
    return send(res, 200, { token, user: { id, username: b.username, role: 'owner', permissions: {} } });
  }
  if (p === '/api/login' && req.method === 'POST') {
    const b = await readBody(req);
    const lockKey = String(b.username || '').trim().toLowerCase() + '|' + (req.socket.remoteAddress || '');
    const att = (await db.q('SELECT * FROM login_attempts WHERE key = ?', [lockKey]))[0];
    if (att && att.locked_until && new Date(att.locked_until).getTime() > Date.now()) return send(res, 429, { error: 'محاولات كتير غلط، استنى 15 دقيقة وحاول تاني' });
    const rows = await db.q('SELECT * FROM users WHERE username = ?', [String(b.username || '').trim()]);
    const u = rows[0];
    if (!u || !u.active || !checkPass(String(b.password || ''), u.pass_hash)) {
      const fails = (att ? Number(att.fails) : 0) + 1;
      const locked = fails >= 5 ? new Date(Date.now() + 15*60*1000).toISOString() : '';
      await db.q('DELETE FROM login_attempts WHERE key = ?', [lockKey]);
      await db.q('INSERT INTO login_attempts (key, fails, locked_until) VALUES (?, ?, ?)', [lockKey, locked ? 0 : fails, locked]);
      await new Promise(r => setTimeout(r, 800));
      return send(res, 401, { error: 'اسم الدخول أو الباسورد غلط' });
    }
    await db.q('DELETE FROM login_attempts WHERE key = ?', [lockKey]);
    const token = await makeSession(u.id); pendingCookie = sessionCookie(token);
    return send(res, 200, { token, user: publicUser(u) });
  }

  const user = await currentUser(req);
  if (!user) return send(res, 401, { error: 'سجل دخول الأول' });

  if (p === '/api/me') return send(res, 200, { user: publicUser(user) });
  if (p === '/api/logout' && req.method === 'POST') {
    const ck = /(?:^|;\s*)kartat_session=([a-f0-9]+)/.exec(req.headers.cookie || '');
    await db.q('DELETE FROM sessions WHERE token_hash = ?', [tokenHash((req.headers.authorization || '').slice(7) || (ck ? ck[1] : ''))]);
    pendingCookie = 'kartat_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0';
    return send(res, 200, { ok: true });
  }
  if (p === '/api/change-password' && req.method === 'POST') {
    const b = await readBody(req);
    if (!checkPass(String(b.current || ''), user.pass_hash)) return send(res, 400, { error: 'الباسورد الحالي غلط' });
    if (!b.next || b.next.length < 6) return send(res, 400, { error: 'الباسورد الجديد 6 حروف على الأقل' });
    await db.q('UPDATE users SET pass_hash = ? WHERE id = ?', [hashPass(b.next), user.id]);
    await db.q('DELETE FROM sessions WHERE user_id = ? AND token_hash != ?', [user.id, tokenHash((req.headers.authorization || '').slice(7))]);
    return send(res, 200, { ok: true });
  }

  // Users (owner only)
  if (p === '/api/users' && req.method === 'GET') {
    if (user.role !== 'owner') return send(res, 403, { error: 'للمالك بس' });
    const rows = await db.q('SELECT * FROM users ORDER BY id');
    return send(res, 200, { users: rows.map(publicUser) });
  }
  if (p === '/api/users' && req.method === 'POST') {
    if (user.role !== 'owner') return send(res, 403, { error: 'للمالك بس' });
    const b = await readBody(req);
    if (!b.username || !b.password || b.password.length < 6) return send(res, 400, { error: 'اكتب اسم دخول وباسورد 6 حروف على الأقل' });
    try {
      await db.q('INSERT INTO users (username, pass_hash, role, permissions, created_at) VALUES (?, ?, ?, ?, ?)',
        [String(b.username).trim(), hashPass(b.password), 'employee', JSON.stringify(b.permissions || {}), now()]);
    } catch { return send(res, 400, { error: 'اسم الدخول ده موجود قبل كده' }); }
    return send(res, 200, { ok: true });
  }
  if (p === '/api/users/update' && req.method === 'POST') {
    if (user.role !== 'owner') return send(res, 403, { error: 'للمالك بس' });
    const b = await readBody(req);
    await db.q('UPDATE users SET permissions = ?, active = ? WHERE id = ? AND role != ?', [JSON.stringify(b.permissions || {}), b.active ? 1 : 0, b.id, 'owner']);
    if (b.password && b.password.length >= 6) { await db.q('UPDATE users SET pass_hash = ? WHERE id = ?', [hashPass(b.password), b.id]); await db.q('DELETE FROM sessions WHERE user_id = ?', [b.id]); }
    return send(res, 200, { ok: true });
  }

  // Kartas
  if (p === '/api/kartas' && req.method === 'GET') {
    if (!can(user, 'kartas')) return send(res, 403, { error: 'مفيش صلاحية كرتات' });
    const rows = await db.q('SELECT * FROM kartas ORDER BY date DESC, id DESC LIMIT 500');
    const out = rows.map(r => user.role === 'owner' ? r : { ...r, price_per_kg: null, total: null, discount: null });
    return send(res, 200, { kartas: out });
  }
  if (p === '/api/kartas' && req.method === 'POST') {
    if (!can(user, 'kartas')) return send(res, 403, { error: 'مفيش صلاحية كرتات' });
    const b = await readBody(req);
    if (!b.company) return send(res, 400, { error: 'اكتب اسم الشركة' });
    const gross = num(b.gross), tare = num(b.tare);
    const net = b.net !== undefined && b.net !== '' ? num(b.net) : Math.max(gross - tare, 0);
    const price = num(b.price_per_kg), discount = num(b.discount);
    const total = Math.max(net * price - discount, 0);
    const image = validImage(b.image);
    await db.q('INSERT INTO kartas (company, client, supplier, date, gross, tare, net, price_per_kg, discount, total, notes, image, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      [b.company, b.client || '', b.supplier || '', b.date || now().slice(0, 10), gross, tare, net, price, discount, total, b.notes || '', image, user.username, now()]);
    return send(res, 200, { ok: true, net, total: user.role === 'owner' ? total : null });
  }
  if (p === '/api/kartas/delete' && req.method === 'POST') {
    if (user.role !== 'owner') return send(res, 403, { error: 'للمالك بس' });
    const b = await readBody(req);
    await db.q('DELETE FROM kartas WHERE id = ?', [b.id]);
    return send(res, 200, { ok: true });
  }

  // Payments
  if (p === '/api/payments' && req.method === 'GET') {
    if (!can(user, 'payments')) return send(res, 403, { error: 'مفيش صلاحية دفعات' });
    const rows = await db.q('SELECT * FROM payments ORDER BY date DESC, id DESC LIMIT 500');
    return send(res, 200, { payments: rows });
  }
  if (p === '/api/payments' && req.method === 'POST') {
    if (!can(user, 'payments')) return send(res, 403, { error: 'مفيش صلاحية دفعات' });
    const b = await readBody(req);
    if (!b.party || !(num(b.amount) > 0)) return send(res, 400, { error: 'اكتب الاسم والمبلغ' });
    if ((b.method === 'check' || b.method === 'transfer') && !b.ref_number) return send(res, 400, { error: b.method === 'check' ? 'اكتب رقم الشيك وتاريخه' : 'اكتب رقم التحويل وتاريخه' });
    const image = validImage(b.image);
    await db.q('INSERT INTO payments (party_type, party, direction, amount, method, ref_number, ref_date, date, notes, image, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      [b.party_type || 'company', b.party, b.direction || 'in', num(b.amount), b.method || 'cash', b.ref_number || '', b.ref_date || '', b.date || now().slice(0, 10), b.notes || '', image, user.username, now()]);
    return send(res, 200, { ok: true });
  }
  if (p === '/api/payments/delete' && req.method === 'POST') {
    if (user.role !== 'owner') return send(res, 403, { error: 'للمالك بس' });
    const b = await readBody(req);
    await db.q('DELETE FROM payments WHERE id = ?', [b.id]);
    return send(res, 200, { ok: true });
  }

  // Dashboard
  if (p === '/api/dashboard') {
    if (!can(user, 'dashboard')) return send(res, 403, { error: 'مفيش صلاحية داشبورد' });
    const kartas = await db.q('SELECT company, SUM(net) AS weight, SUM(total) AS amount, COUNT(*) AS c FROM kartas GROUP BY company ORDER BY amount DESC');
    const pays = await db.q("SELECT party, SUM(amount) AS paid FROM payments WHERE direction = 'in' GROUP BY party");
    const paidMap = {}; pays.forEach(r => paidMap[r.party] = num(r.paid));
    const companies = kartas.map(r => ({
      company: r.company, weight: num(r.weight), count: Number(r.c),
      amount: user.role === 'owner' ? num(r.amount) : null,
      paid: user.role === 'owner' ? (paidMap[r.company] || 0) : null,
      remaining: user.role === 'owner' ? num(r.amount) - (paidMap[r.company] || 0) : null
    }));
    const totals = {
      weight: companies.reduce((s, c) => s + c.weight, 0),
      amount: user.role === 'owner' ? companies.reduce((s, c) => s + c.amount, 0) : null,
      paid: user.role === 'owner' ? companies.reduce((s, c) => s + c.paid, 0) : null,
      remaining: user.role === 'owner' ? companies.reduce((s, c) => s + c.remaining, 0) : null
    };
    return send(res, 200, { companies, totals });
  }

  // AI analyze (optional)
  if (p === '/api/analyze' && req.method === 'POST') {
    if (!process.env.GEMINI_API_KEY) return send(res, 400, { error: 'تحليل الصورة بالـAI واقف على مفتاح API، الإدخال اليدوي شغال عادي' });
    const b = await readBody(req);
    const m = /^data:(image\/[a-z]+);base64,(.+)$/.exec(b.image || '');
    if (!m) return send(res, 400, { error: 'الصورة مش سليمة' });
    const resp = await fetch('https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-goog-api-key': process.env.GEMINI_API_KEY },
      body: JSON.stringify({ contents: [{ parts: [
        { text: 'دي صورة كرتة ميزان. طلع JSON بس من غير شرح: {"company":"","date":"YYYY-MM-DD","gross":0,"tare":0,"net":0} الأوزان بالكيلو. اللي مش واضح خليه فاضي أو صفر.' },
        { inline_data: { mime_type: m[1], data: m[2] } }
      ] }] })
    });
    if (!resp.ok) return send(res, 502, { error: 'التحليل فشل، دخّل البيانات يدوي' });
    const j = await resp.json();
    const text = j.candidates?.[0]?.content?.parts?.map(x => x.text).join('') || '';
    const match = text.match(/\{[\s\S]*\}/);
    if (!match) return send(res, 502, { error: 'التحليل ما طلعش بيانات، دخّل يدوي' });
    return send(res, 200, { fields: JSON.parse(match[0]) });
  }

  if (p === '/api/backup') {
    if (user.role !== 'owner') return send(res, 403, { error: 'للمالك بس' });
    const kartas = await db.q('SELECT * FROM kartas ORDER BY id');
    const payments = await db.q('SELECT * FROM payments ORDER BY id');
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Disposition': 'attachment; filename="kartat-backup.json"', 'Cache-Control': 'no-store' });
    return res.end(JSON.stringify({ exported_at: now(), kartas, payments }, null, 2));
  }

  // Excel export (SpreadsheetML .xls, formatted)
  if (p === '/api/export') {
    if (!can(user, 'export')) return send(res, 403, { error: 'مفيش صلاحية تصدير' });
    const from = url.searchParams.get('from') || '0000-01-01';
    const to = url.searchParams.get('to') || '9999-12-31';
    const company = url.searchParams.get('company') || '';
    const supplier = url.searchParams.get('supplier') || '';
    let rows = await db.q('SELECT * FROM kartas WHERE date >= ? AND date <= ? ORDER BY date, id', [from, to]);
    if (company) rows = rows.filter(r => r.company === company);
    if (supplier) rows = rows.filter(r => r.supplier === supplier);
    const owner = user.role === 'owner';
    const cell = (v, style) => `<Cell${style ? ` ss:StyleID="${style}"` : ''}><Data ss:Type="${typeof v === 'number' ? 'Number' : 'String'}">${esc(v)}</Data></Cell>`;
    const head = ['التاريخ', 'الشركة', 'العميل', 'المورد', 'قائم', 'فارغ', 'صافي', ...(owner ? ['سعر الكيلو', 'خصم', 'الإجمالي'] : []), 'ملاحظات', 'سجلها'];
    const body = rows.map((r, i) => `<Row>${[r.date, r.company, r.client, r.supplier, num(r.gross), num(r.tare), num(r.net), ...(owner ? [num(r.price_per_kg), num(r.discount), num(r.total)] : []), r.notes, r.created_by].map(v => cell(v, i % 2 ? 'alt' : '')).join('')}</Row>`).join('');
    const totW = rows.reduce((s, r) => s + num(r.net), 0);
    const totA = rows.reduce((s, r) => s + num(r.total), 0);
    const summary = `<Row>${cell('إجمالي الصافي (كجم)', 'tot')}${cell(totW, 'tot')}</Row>` + (owner ? `<Row>${cell('إجمالي المبلغ', 'tot')}${cell(totA, 'tot')}</Row>` : '');
    const xml = `<?xml version="1.0" encoding="UTF-8"?><?mso-application progid="Excel.Sheet"?>
<Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet" xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet">
<Styles>
<Style ss:ID="title"><Font ss:Bold="1" ss:Size="14" ss:Color="#FFFFFF"/><Interior ss:Color="#1a7f4b" ss:Pattern="Solid"/><Alignment ss:Horizontal="Center"/></Style>
<Style ss:ID="head"><Font ss:Bold="1" ss:Color="#FFFFFF"/><Interior ss:Color="#2e9e63" ss:Pattern="Solid"/><Borders><Border ss:Position="Bottom" ss:LineStyle="Continuous" ss:Weight="1"/></Borders></Style>
<Style ss:ID="alt"><Interior ss:Color="#eef7f1" ss:Pattern="Solid"/></Style>
<Style ss:ID="tot"><Font ss:Bold="1"/><Interior ss:Color="#d9efe1" ss:Pattern="Solid"/></Style>
</Styles>
<Worksheet ss:Name="الكرتات"><Table>
<Row>${cell('كرتات الميزان من ' + from + ' إلى ' + to, 'title')}</Row>
<Row>${head.map(h => cell(h, 'head')).join('')}</Row>
${body}
</Table></Worksheet>
<Worksheet ss:Name="الملخص"><Table>${summary}</Table></Worksheet>
</Workbook>`;
    res.writeHead(200, { 'Content-Type': 'application/vnd.ms-excel; charset=utf-8', 'Content-Disposition': 'attachment; filename="kartat.xls"' });
    return res.end(xml);
  }

  return send(res, 404, { error: 'مش موجود' });
}

// ---------- UI ----------
const HTML = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');

initDb().then(() => {
  const rateMap = new Map();
  http.createServer(async (req, res) => {
    const ip = req.socket.remoteAddress || '?';
    const win = Math.floor(Date.now() / 60000);
    const key = ip + '|' + win;
    const count = (rateMap.get(key) || 0) + 1;
    rateMap.set(key, count);
    if (rateMap.size > 5000) rateMap.clear();
    if (count > 300) return send(res, 429, { error: 'طلبات كتير، استنى دقيقة' });
    try {
      const url = new URL(req.url, 'http://x');
      if (url.pathname.startsWith('/api/')) return await api(req, res, url);
      return send(res, 200, HTML, 'text/html; charset=utf-8');
    } catch (e) {
      console.error(e.message);
      return send(res, 500, { error: 'حصلت مشكلة، حاول تاني' });
    }
  }).listen(PORT, () => console.log('kartat app on ' + PORT));
}).catch(e => { console.error('db init failed', e.message); process.exit(1); });
