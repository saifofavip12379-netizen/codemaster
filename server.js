// لوحة توليد أكواد التفعيل - سيرفر كامل بدون أي مكتبات خارجية
// التشغيل: node server.js   (يحتاج Node.js نسخة 22 أو أحدث)
// أول تشغيل هيطلب منك تعمل كلمة سر خاصة بيك، ومحدش يقدر يدخل اللوحة غيرك.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');

const PORT = process.env.PORT || 3000;

// ---------- قاعدة البيانات ----------
const db = new DatabaseSync(process.env.DB_PATH || path.join(__dirname, 'codes.db'));
db.exec(`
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
`);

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

function getAdminHash() {
  const row = db.prepare("SELECT value FROM settings WHERE key = 'admin_password_hash'").get();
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

function getSession(req) {
  const cookie = req.headers.cookie || '';
  const match = cookie.match(/session=([a-f0-9]+)/);
  if (!match) return null;
  const row = db.prepare('SELECT token FROM sessions WHERE token = ?').get(match[1]);
  return row ? match[1] : null;
}

function requireAdmin(req, res) {
  if (!getSession(req)) {
    send(res, 401, { ok: false, error: 'unauthorized' });
    return false;
  }
  return true;
}

function loginResponse(res) {
  const token = crypto.randomBytes(24).toString('hex');
  db.prepare('INSERT INTO sessions (token, created_at) VALUES (?, ?)').run(token, now());
  res.writeHead(200, {
    'Content-Type': 'application/json; charset=utf-8',
    'Set-Cookie': `session=${token}; HttpOnly; Path=/; Max-Age=604800; SameSite=Strict`,
  });
  res.end(JSON.stringify({ ok: true }));
}

const now = () => new Date().toISOString();

// ---------- السيرفر ----------
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://localhost:${PORT}`);
  const route = `${req.method} ${url.pathname}`;
  const needsSetup = !getAdminHash();

  try {
    // ===== صفحات الواجهة =====
    // صفحة المنصة (CodeMaster) - متاحة للكل
    if (route === 'GET /' || route === 'GET /platform.html') {
      return serveFile(res, 'platform.html');
    }
    // لوحة الأدمن - محمية بتسجيل الدخول
    if (route === 'GET /admin' || route === 'GET /index.html') {
      if (needsSetup) return redirect(res, '/setup.html');
      if (!getSession(req)) return redirect(res, '/login.html');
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
      db.prepare("INSERT INTO settings (key, value) VALUES ('admin_password_hash', ?)")
        .run(hashPassword(String(password)));
      return loginResponse(res);
    }

    // ===== تسجيل دخول الأدمن =====
    if (route === 'POST /api/login') {
      const stored = getAdminHash();
      const { password } = await parseBody(req);
      if (stored && password && verifyPassword(String(password), stored)) {
        return loginResponse(res);
      }
      return send(res, 401, { ok: false, error: 'كلمة السر غير صحيحة' });
    }

    if (route === 'POST /api/logout-admin') {
      const token = getSession(req);
      if (token) db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Set-Cookie': 'session=; HttpOnly; Path=/; Max-Age=0',
      });
      return res.end(JSON.stringify({ ok: true }));
    }

    // تغيير كلمة السر (لازم تكون مسجل دخول)
    if (route === 'POST /api/change-password') {
      if (!requireAdmin(req, res)) return;
      const { current_password, new_password } = await parseBody(req);
      const stored = getAdminHash();
      if (!current_password || !verifyPassword(String(current_password), stored)) {
        return send(res, 401, { ok: false, error: 'كلمة السر الحالية غير صحيحة' });
      }
      if (!new_password || String(new_password).length < 6) {
        return send(res, 400, { ok: false, error: 'كلمة السر الجديدة لازم تكون 6 حروف على الأقل' });
      }
      db.prepare("UPDATE settings SET value = ? WHERE key = 'admin_password_hash'")
        .run(hashPassword(String(new_password)));
      return send(res, 200, { ok: true });
    }

    // ===== إدارة الأكواد (لوحة الأدمن، محمية بتسجيل الدخول) =====
    if (route === 'GET /api/codes') {
      if (!requireAdmin(req, res)) return;
      const rows = db.prepare('SELECT * FROM codes ORDER BY id DESC').all();
      return send(res, 200, { ok: true, codes: rows });
    }

    if (route === 'POST /api/codes') {
      if (!requireAdmin(req, res)) return;
      const { student_name } = await parseBody(req);
      if (!student_name || !student_name.trim()) {
        return send(res, 400, { ok: false, error: 'اسم الطالب مطلوب' });
      }
      let code;
      do { code = generateCode(); } while (db.prepare('SELECT 1 FROM codes WHERE code = ?').get(code));
      db.prepare('INSERT INTO codes (code, student_name, created_at) VALUES (?, ?, ?)')
        .run(code, student_name.trim(), now());
      const row = db.prepare('SELECT * FROM codes WHERE code = ?').get(code);
      return send(res, 201, { ok: true, code: row });
    }

    const deleteMatch = url.pathname.match(/^\/api\/codes\/(\d+)$/);
    if (deleteMatch && req.method === 'DELETE') {
      if (!requireAdmin(req, res)) return;
      const info = db.prepare('DELETE FROM codes WHERE id = ?').run(Number(deleteMatch[1]));
      if (info.changes === 0) return send(res, 404, { ok: false, error: 'الكود غير موجود' });
      return send(res, 200, { ok: true });
    }

    // فك ربط الجهاز من اللوحة (إعادة تعيين)
    const resetMatch = url.pathname.match(/^\/api\/codes\/(\d+)\/reset-device$/);
    if (resetMatch && req.method === 'POST') {
      if (!requireAdmin(req, res)) return;
      db.prepare('UPDATE codes SET device_id = NULL, activated_at = NULL WHERE id = ?')
        .run(Number(resetMatch[1]));
      return send(res, 200, { ok: true });
    }

    // ===== API للمنصة (يستدعيه باك إند المنصة) =====

    // تفعيل كود على جهاز: يربط الكود بالجهاز أول مرة، ويرفض أي جهاز آخر
    if (route === 'POST /api/activate') {
      const { code, device_id } = await parseBody(req);
      if (!code || !device_id) return send(res, 400, { ok: false, error: 'code_and_device_required' });
      const row = db.prepare('SELECT * FROM codes WHERE code = ?').get(String(code).trim().toUpperCase());
      if (!row) return send(res, 404, { ok: false, error: 'invalid_code' });
      if (row.device_id && row.device_id !== device_id) {
        return send(res, 409, { ok: false, error: 'code_in_use_on_another_device' });
      }
      if (!row.device_id) {
        db.prepare('UPDATE codes SET device_id = ?, activated_at = ?, last_seen_at = ? WHERE id = ?')
          .run(device_id, now(), now(), row.id);
      } else {
        db.prepare('UPDATE codes SET last_seen_at = ? WHERE id = ?').run(now(), row.id);
      }
      return send(res, 200, { ok: true, student_name: row.student_name });
    }

    // التحقق من كود + جهاز (تناديه المنصة عند فتح التطبيق/الموقع)
    if (route === 'POST /api/validate') {
      const { code, device_id } = await parseBody(req);
      if (!code || !device_id) return send(res, 400, { ok: false, error: 'code_and_device_required' });
      const row = db.prepare('SELECT * FROM codes WHERE code = ?').get(String(code).trim().toUpperCase());
      if (!row || row.device_id !== device_id) return send(res, 403, { ok: false, error: 'not_activated' });
      db.prepare('UPDATE codes SET last_seen_at = ? WHERE id = ?').run(now(), row.id);
      return send(res, 200, { ok: true, student_name: row.student_name });
    }

    // تسجيل خروج: يفك ربط الجهاز عشان الكود يقدر يشتغل على جهاز تاني
    if (route === 'POST /api/logout') {
      const { code, device_id } = await parseBody(req);
      if (!code || !device_id) return send(res, 400, { ok: false, error: 'code_and_device_required' });
      const row = db.prepare('SELECT * FROM codes WHERE code = ?').get(String(code).trim().toUpperCase());
      if (!row || row.device_id !== device_id) return send(res, 403, { ok: false, error: 'not_activated' });
      db.prepare('UPDATE codes SET device_id = NULL, activated_at = NULL WHERE id = ?').run(row.id);
      return send(res, 200, { ok: true });
    }

    send(res, 404, { ok: false, error: 'not_found' });
  } catch (err) {
    send(res, 500, { ok: false, error: 'server_error' });
  }
});

function redirect(res, location) {
  res.writeHead(302, { Location: location });
  res.end();
}

function serveFile(res, file) {
  const filePath = path.join(__dirname, file);
  fs.readFile(filePath, (err, content) => {
    if (err) {
      res.writeHead(404);
      return res.end('Not found');
    }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(content);
  });
}

server.listen(PORT, () => {
  console.log(`اللوحة شغالة على http://localhost:${PORT}`);
  if (!getAdminHash()) console.log('أول تشغيل: افتح الرابط واعمل كلمة السر بتاعتك.');
});
