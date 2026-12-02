// لوحة توليد أكواد التفعيل - سيرفر كامل بدون أي مكتبات خارجية
// التشغيل: node server.js   (يحتاج Node.js نسخة 22 أو أحدث)
// أول تشغيل هيطلب منك تعمل كلمة سر خاصة بيك، ومحدش يقدر يدخل اللوحة غيرك.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { createClient } = require('@libsql/client');

const PORT = process.env.PORT || 3000;

// ---------- قاعدة البيانات ----------
const db = createClient({
  url: process.env.TURSO_DATABASE_URL || 'file:' + (process.env.DB_PATH || path.join(__dirname, 'codes.db')),
  authToken: process.env.TURSO_AUTH_TOKEN,
});
const SCHEMA = `
  CREATE TABLE IF NOT EXISTS codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code TEXT UNIQUE NOT NULL,
    student_name TEXT NOT NULL,
    device_id TEXT,
    created_at TEXT NOT NULL,
    activated_at TEXT,
    last_seen_at TEXT
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    created_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );
`;
let ready = null;
function init() {
  if (!ready) ready = db.executeMultiple(SCHEMA);
  return ready;
}
async function dbAll(sql, args) { await init(); return (await db.execute({ sql, args: args || [] })).rows; }
async function dbGet(sql, args) { return (await dbAll(sql, args))[0]; }
async function dbRun(sql, args) { await init(); const r = await db.execute({ sql, args: args || [] }); return { changes: r.rowsAffected }; }

// ---------- كلمة السر (scrypt hash) ----------
function hashPassword(password, salt) {
  salt = salt || crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, hash] = stored.split(':');
  const candidate = crypto.scryptSync(password, salt, 64).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(candidate, 'hex'));
}

async function getAdminHash() {
  const row = (await dbGet("SELECT value FROM settings WHERE key = 'admin_password_hash'", []));
  return row ? row.value : null;
}

// ---------- أدوات مساعدة ----------
function generateCode() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // بدون حروف متشابهة
  const part = () => Array.from({ length: 4 }, () => chars[crypto.randomInt(chars.length)]).join('');
  return `OFA-${part()}-${part()}`;
}

function parseBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (c) => {
      data += c;
      if (data.length > 1e5) reject(new Error('too large'));
    });
    req.on('end', () => {
      try { resolve(data ? JSON.parse(data) : {}); } catch { reject(new Error('invalid json')); }
    });
  });
}

function send(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(body);
}

async function getSession(req) {
  const cookie = req.headers.cookie || '';
  const match = cookie.match(/session=([a-f0-9]+)/);
  if (!match) return null;
  const row = (await dbGet('SELECT token FROM sessions WHERE token = ?', [match[1]]));
  return row ? match[1] : null;
}

async function requireAdmin(req, res) {
  if (!await getSession(req)) {
    send(res, 401, { ok: false, error: 'unauthorized' });
    return false;
  }
  return true;
}

async function loginResponse(res) {
  const token = crypto.randomBytes(24).toString('hex');
  (await dbRun('INSERT INTO sessions (token, created_at) VALUES (?, ?)', [token, now()]));
  res.writeHead(200, {
    'Content-Type': 'application/json; charset=utf-8',
    'Set-Cookie': `session=${token}; HttpOnly; Path=/; Max-Age=604800; SameSite=Strict`,
  });
  res.end(JSON.stringify({ ok: true }));
}

const now = () => new Date().toISOString();

// ---------- السيرفر ----------
async function handler(req, res) {
  const url = new URL(req.url, `http://localhost:${PORT}`);
  const route = `${req.method} ${url.pathname}`;
  const needsSetup = !await getAdminHash();

  try {
    // ===== صفحات الواجهة =====
    // صفحة المنصة (CodeMaster) - متاحة للكل
    if (route === 'GET /' || route === 'GET /platform.html') {
      return serveFile(res, 'platform.html');
    }
    // لوحة الأدمن - محمية بتسجيل الدخول
    if (route === 'GET /admin' || route === 'GET /index.html') {
      if (needsSetup) return redirect(res, '/setup.html');
      if (!await getSession(req)) return redirect(res, '/login.html');
      return serveFile(res, 'index.html');
    }
    if (route === 'GET /login.html') {
      if (needsSetup) return redirect(res, '/setup.html');
      return serveFile(res, 'login.html');
    }
    if (route === 'GET /setup.html') {
      if (!needsSetup) return redirect(res, '/login.html');
      return serveFile(res, 'setup.html');
    }

    // ===== أول تشغيل: إنشاء كلمة السر (بيشتغل مرة واحدة بس) =====
    if (route === 'GET /api/setup-status') {
      return send(res, 200, { needs_setup: needsSetup });
    }
    if (route === 'POST /api/setup') {
      if (!needsSetup) return send(res, 403, { ok: false, error: 'already_configured' });
      const { password } = await parseBody(req);
      if (!password || String(password).length < 6) {
        return send(res, 400, { ok: false, error: 'كلمة السر لازم تكون 6 حروف على الأقل' });
      }
      await dbRun("INSERT INTO settings (key, value) VALUES ('admin_password_hash', ?)", [hashPassword(String(password))]);
      return await loginResponse(res);
    }

    // ===== تسجيل دخول الأدمن =====
    if (route === 'POST /api/login') {
      const stored = await getAdminHash();
      const { password } = await parseBody(req);
      if (stored && password && verifyPassword(String(password), stored)) {
        return await loginResponse(res);
      }
      return send(res, 401, { ok: false, error: 'كلمة السر غير صحيحة' });
    }

    if (route === 'POST /api/logout-admin') {
      const token = await getSession(req);
      if (token) (await dbRun('DELETE FROM sessions WHERE token = ?', [token]));
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Set-Cookie': 'session=; HttpOnly; Path=/; Max-Age=0',
      });
      return res.end(JSON.stringify({ ok: true }));
    }

    // تغيير كلمة السر (لازم تكون مسجل دخول)
    if (route === 'POST /api/change-password') {
      if (!await requireAdmin(req, res)) return;
      const { current_password, new_password } = await parseBody(req);
      const stored = await getAdminHash();
      if (!current_password || !verifyPassword(String(current_password), stored)) {
        return send(res, 401, { ok: false, error: 'كلمة السر الحالية غير صحيحة' });
      }
      if (!new_password || String(new_password).length < 6) {
        return send(res, 400, { ok: false, error: 'كلمة السر الجديدة لازم تكون 6 حروف على الأقل' });
      }
      await dbRun("UPDATE settings SET value = ? WHERE key = 'admin_password_hash'", [hashPassword(String(new_password))]);
      return send(res, 200, { ok: true });
    }

    // ===== إدارة الأكواد (لوحة الأدمن، محمية بتسجيل الدخول) =====
    if (route === 'GET /api/codes') {
      if (!await requireAdmin(req, res)) return;
      const rows = (await dbAll('SELECT * FROM codes ORDER BY id DESC', []));
      return send(res, 200, { ok: true, codes: rows });
    }

    if (route === 'POST /api/codes') {
      if (!await requireAdmin(req, res)) return;
      const { student_name } = await parseBody(req);
      if (!student_name || !student_name.trim()) {
        return send(res, 400, { ok: false, error: 'اسم الطالب مطلوب' });
      }
      let code;
      do { code = generateCode(); } while ((await dbGet('SELECT 1 FROM codes WHERE code = ?', [code])));
      (await dbRun('INSERT INTO codes (code, student_name, created_at) VALUES (?, ?, ?)', [code, student_name.trim(), now()]));
      const row = (await dbGet('SELECT * FROM codes WHERE code = ?', [code]));
      return send(res, 201, { ok: true, code: row });
    }

    const deleteMatch = url.pathname.match(/^\/api\/codes\/(\d+)$/);
    if (deleteMatch && req.method === 'DELETE') {
      if (!await requireAdmin(req, res)) return;
      const info = (await dbRun('DELETE FROM codes WHERE id = ?', [Number(deleteMatch[1])]));
      if (info.changes === 0) return send(res, 404, { ok: false, error: 'الكود غير موجود' });
      return send(res, 200, { ok: true });
    }

    // فك ربط الجهاز من اللوحة (إعادة تعيين)
    const resetMatch = url.pathname.match(/^\/api\/codes\/(\d+)\/reset-device$/);
    if (resetMatch && req.method === 'POST') {
      if (!await requireAdmin(req, res)) return;
      (await dbRun('UPDATE codes SET device_id = NULL, activated_at = NULL WHERE id = ?', [Number(resetMatch[1])]));
      return send(res, 200, { ok: true });
    }

    // ===== API للمنصة (يستدعيه باك إند المنصة) =====

    // تفعيل كود على جهاز: يربط الكود بالجهاز أول مرة، ويرفض أي جهاز آخر
    if (route === 'POST /api/activate') {
      const { code, device_id } = await parseBody(req);
      if (!code || !device_id) return send(res, 400, { ok: false, error: 'code_and_device_required' });
      const row = (await dbGet('SELECT * FROM codes WHERE code = ?', [String(code).trim().toUpperCase()]));
      if (!row) return send(res, 404, { ok: false, error: 'invalid_code' });
      if (row.device_id && row.device_id !== device_id) {
        return send(res, 409, { ok: false, error: 'code_in_use_on_another_device' });
      }
      if (!row.device_id) {
        (await dbRun('UPDATE codes SET device_id = ?, activated_at = ?, last_seen_at = ? WHERE id = ?', [device_id, now(), now(), row.id]));
      } else {
        (await dbRun('UPDATE codes SET last_seen_at = ? WHERE id = ?', [now(), row.id]));
      }
      return send(res, 200, { ok: true, student_name: row.student_name });
    }

    // التحقق من كود + جهاز (تناديه المنصة عند فتح التطبيق/الموقع)
    if (route === 'POST /api/validate') {
      const { code, device_id } = await parseBody(req);
      if (!code || !device_id) return send(res, 400, { ok: false, error: 'code_and_device_required' });
      const row = (await dbGet('SELECT * FROM codes WHERE code = ?', [String(code).trim().toUpperCase()]));
      if (!row || row.device_id !== device_id) return send(res, 403, { ok: false, error: 'not_activated' });
      (await dbRun('UPDATE codes SET last_seen_at = ? WHERE id = ?', [now(), row.id]));
      return send(res, 200, { ok: true, student_name: row.student_name });
    }

    // تسجيل خروج: يفك ربط الجهاز عشان الكود يقدر يشتغل على جهاز تاني
    if (route === 'POST /api/logout') {
      const { code, device_id } = await parseBody(req);
      if (!code || !device_id) return send(res, 400, { ok: false, error: 'code_and_device_required' });
      const row = (await dbGet('SELECT * FROM codes WHERE code = ?', [String(code).trim().toUpperCase()]));
      if (!row || row.device_id !== device_id) return send(res, 403, { ok: false, error: 'not_activated' });
      (await dbRun('UPDATE codes SET device_id = NULL, activated_at = NULL WHERE id = ?', [row.id]));
      return send(res, 200, { ok: true });
    }

    send(res, 404, { ok: false, error: 'not_found' });
  } catch (err) {
    send(res, 500, { ok: false, error: 'server_error' });
  }
}

function redirect(res, location) {
  res.writeHead(302, { Location: location });
  res.end();
}

async function serveFile(res, file) {
  try {
    const content = await fs.promises.readFile(path.join(__dirname, file));
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(content);
  } catch (err) {
    res.writeHead(404);
    res.end('Not found');
  }
}

module.exports = handler;

// تشغيل محلي: node server.js  (على Vercel بيتشغل كـ function)
if (require.main === module) {
  http.createServer(handler).listen(PORT, () => {
    console.log(`اللوحة شغالة على http://localhost:${PORT}`);
  });
}
