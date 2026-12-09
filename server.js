const express = require('express');
const crypto = require('crypto');
const sqlite3 = require('sqlite3').verbose();
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

const SESSION_SECRET =
  process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

if (IS_PROD) {
  app.set('trust proxy', 1);
}

app.use(express.json({ limit: '50kb' }));
app.use(express.urlencoded({ extended: false, limit: '50kb' }));

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'"
  );
  next();
});

const db = new sqlite3.Database(path.join(__dirname, 'school.db'));

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  const [salt, originalHex] = String(storedHash || '').split(':');
  if (!salt || !originalHex) return false;
  const derivedBuf = crypto.scryptSync(password, salt, 64);
  const originalBuf = Buffer.from(originalHex, 'hex');
  if (derivedBuf.length !== originalBuf.length) return false;
  return crypto.timingSafeEqual(derivedBuf, originalBuf);
}

const ADMIN_USERNAME = process.env.ADMIN_USER || 'principal';
const ADMIN_PASSWORD = process.env.ADMIN_PASS || 'ChangeMe!12345';

db.serialize(() => {
  db.run(`
    CREATE TABLE IF NOT EXISTS principals (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS sessions (
      sid TEXT PRIMARY KEY,
      username TEXT NOT NULL,
      expires_at INTEGER NOT NULL
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS teachers (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      subject TEXT NOT NULL,
      schedule_note TEXT DEFAULT ''
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS students (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      grade_class TEXT NOT NULL,
      attendance_status TEXT DEFAULT 'present'
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      action TEXT NOT NULL,
      created_at TEXT NOT NULL
    )
  `);

  db.get('SELECT id FROM principals WHERE username = ?', [ADMIN_USERNAME], (err, row) => {
    if (!err && !row) {
      db.run(
        'INSERT INTO principals (username, password_hash) VALUES (?, ?)',
        [ADMIN_USERNAME, hashPassword(ADMIN_PASSWORD)]
      );
    }
  });
});

setInterval(() => {
  db.run('DELETE FROM sessions WHERE expires_at <= ?', [Date.now()]);
}, 15 * 60 * 1000).unref();

const failedAttempts = new Map();

function signSessionId(sid) {
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(sid).digest('hex');
  return `${sid}.${sig}`;
}

function unsignSessionId(signed) {
  if (!signed || !signed.includes('.')) return null;
  const [sid, sig] = signed.split('.');
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(sid).digest('hex');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  return sid;
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  return header.split(';').reduce((acc, part) => {
    const idx = part.indexOf('=');
    if (idx > -1) {
      acc[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
    }
    return acc;
  }, {});
}

function buildSessionCookie(signedValue, maxAgeSec) {
  const parts = [
    `principal_session=${encodeURIComponent(signedValue)}`,
    'HttpOnly',
    'SameSite=Strict',
    'Path=/',
    `Max-Age=${maxAgeSec}`
  ];
  if (IS_PROD) {
    parts.push('Secure');
  }
  return parts.join('; ');
}

function requirePrincipal(req, res, next) {
  const cookies = parseCookies(req);
  const sid = unsignSessionId(cookies.principal_session);
  if (!sid) {
    return res.status(401).json({ error: 'غير مصرح بالدخول - للمديرة فقط' });
  }

  db.get(
    'SELECT sid, username, expires_at FROM sessions WHERE sid = ?',
    [sid],
    (err, session) => {
      if (err) return res.status(500).json({ error: 'خطأ في التحقق من الجلسة' });
      if (!session) {
        return res.status(401).json({ error: 'الجلسة غير صالحة' });
      }
      if (Date.now() > session.expires_at) {
        db.run('DELETE FROM sessions WHERE sid = ?', [sid]);
        return res.status(401).json({ error: 'انتهت الجلسة، سجلي الدخول مرة أخرى' });
      }
      req.principal = session.username;
      req.sid = sid;
      next();
    }
  );
}

function logAudit(action) {
  db.run('INSERT INTO audit_logs (action, created_at) VALUES (?, ?)', [
    String(action).slice(0, 300),
    new Date().toISOString()
  ]);
}

function checkRateLimit(req, res, next) {
  const ip = req.ip || 'unknown';
  const entry = failedAttempts.get(ip);
  if (entry && entry.lockUntil && Date.now() < entry.lockUntil) {
    return res.status(429).json({ error: 'محاولات كثيرة خاطئة، حاولي بعد دقائق' });
  }
  next();
}

app.post('/api/login', checkRateLimit, (req, res) => {
  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '');
  const ip = req.ip || 'unknown';

  db.get('SELECT * FROM principals WHERE username = ?', [username], (err, user) => {
    if (err) return res.status(500).json({ error: 'خطأ في السيرفر' });
    if (!user || !verifyPassword(password, user.password_hash)) {
      const current = failedAttempts.get(ip) || { count: 0, lockUntil: 0 };
      current.count += 1;
      if (current.count >= 5) {
        current.lockUntil = Date.now() + 5 * 60 * 1000;
        current.count = 0;
      }
      failedAttempts.set(ip, current);
      return res.status(401).json({ error: 'بيانات الدخول غير صحيحة' });
    }

    failedAttempts.delete(ip);
    const sid = crypto.randomBytes(24).toString('hex');
    const maxAgeSec = 7200;
    const expiresAt = Date.now() + maxAgeSec * 1000;

    db.run(
      'INSERT INTO sessions (sid, username, expires_at) VALUES (?, ?, ?)',
      [sid, user.username, expiresAt],
      (sErr) => {
        if (sErr) return res.status(500).json({ error: 'تعذر إنشاء الجلسة' });
        res.setHeader('Set-Cookie', buildSessionCookie(signSessionId(sid), maxAgeSec));
        logAudit(`دخول المديرة (${user.username})`);
        res.json({ ok: true, username: user.username });
      }
    );
  });
});

app.post('/api/logout', requirePrincipal, (req, res) => {
  db.run('DELETE FROM sessions WHERE sid = ?', [req.sid], () => {
    res.setHeader('Set-Cookie', buildSessionCookie('', 0));
    res.json({ ok: true });
  });
});

app.post('/api/teachers', requirePrincipal, (req, res) => {
  const name = String(req.body.name || '').trim().slice(0, 120);
  const subject = String(req.body.subject || '').trim().slice(0, 120);
  const scheduleNote = String(req.body.schedule_note || '').trim().slice(0, 300);
  if (!name || !subject) {
    return res.status(400).json({ error: 'اسم المعلمة والمادة مطلوبان' });
  }
  db.run(
    'INSERT INTO teachers (name, subject, schedule_note) VALUES (?, ?, ?)',
    [name, subject, scheduleNote],
    function (err) {
      if (err) return res.status(500).json({ error: 'تعذر حفظ المعلمة' });
      logAudit(`إضافة معلمة: ${name}`);
      res.status(201).json({ id: this.lastID, name, subject, schedule_note: scheduleNote });
    }
  );
});

app.post('/api/students', requirePrincipal, (req, res) => {
  const name = String(req.body.name || '').trim().slice(0, 120);
  const gradeClass = String(req.body.grade_class || '').trim().slice(0, 80);
  const attendanceStatus = ['present', 'absent', 'late'].includes(req.body.attendance_status)
    ? req.body.attendance_status
    : 'present';

  if (!name || !gradeClass) {
    return res.status(400).json({ error: 'اسم الطالبة والفصل مطلوبان' });
  }
  db.run(
    'INSERT INTO students (name, grade_class, attendance_status) VALUES (?, ?, ?)',
    [name, gradeClass, attendanceStatus],
    function (err) {
      if (err) return res.status(500).json({ error: 'تعذر حفظ الطالبة' });
      logAudit(`إضافة طالبة: ${name}`);
      res.status(201).json({ id: this.lastID, name, grade_class: gradeClass, attendance_status: attendanceStatus });
    }
  );
});

app.get('/api/dashboard', requirePrincipal, (req, res) => {
  db.all('SELECT * FROM teachers ORDER BY id DESC', [], (e1, teachers) => {
    if (e1) return res.status(500).json({ error: 'خطأ في قراءة المعلمات' });
    db.all('SELECT * FROM students ORDER BY id DESC', [], (e2, students) => {
      if (e2) return res.status(500).json({ error: 'خطأ في قراءة الطالبات' });
      db.all('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 30', [], (e3, logs) => {
        if (e3) return res.status(500).json({ error: 'خطأ في قراءة السجل' });
        res.json({ teachers, students, logs });
      });
    });
  });
});

app.get('/', (req, res) => {
  res.type('html').send(`
    <!doctype html>
    <html lang="ar" dir="rtl">
    <head>
      <meta charset="utf-8" />
      <title>نظام إدارة المديرة</title>
      <style>
        body { font-family: sans-serif; max-width: 820px; margin: 30px auto; padding: 0 16px; background: #f7f8fa; }
        .card { background: #fff; padding: 18px; border-radius: 10px; margin-bottom: 16px; box-shadow: 0 2px 8px rgba(0,0,0,.06); }
        input, select, button { padding: 8px 10px; margin: 4px 0; }
        ul { padding-right: 20px; }
        li { margin-bottom: 6px; }
        .hidden { display: none; }
      </style>
    </head>
    <body>
      <h2>دخول المديرة فقط</h2>
      <div id="loginBox" class="card">
        <input id="u" placeholder="اسم المستخدم" value="principal" />
        <input id="p" type="password" placeholder="كلمة المرور" />
        <button id="loginBtn" type="button">دخول</button>
        <p id="msg"></p>
      </div>

      <div id="panel" class="card hidden">
        <button id="logoutBtn" type="button">تسجيل خروج</button>
        <h3>إضافة معلمة</h3>
        <input id="tName" placeholder="اسم المعلمة" />
        <input id="tSub" placeholder="المادة" />
        <input id="tSch" placeholder="ملاحظة جدول/حصص" />
        <button id="addTeacherBtn" type="button">حفظ المعلمة</button>

        <h3>إضافة طالبة</h3>
        <input id="sName" placeholder="اسم الطالبة" />
        <input id="sClass" placeholder="الفصل" />
        <select id="sAtt">
          <option value="present">حاضرة</option>
          <option value="absent">غائبة</option>
          <option value="late">متأخرة</option>
        </select>
        <button id="addStudentBtn" type="button">حفظ الطالبة</button>

        <h3>المعلمات</h3>
        <ul id="teachersList"></ul>

        <h3>الطالبات</h3>
        <ul id="studentsList"></ul>

        <h3>سجل العمليات</h3>
        <ul id="logsList"></ul>
      </div>

      <script>
        const statusMap = { present: 'حاضرة', absent: 'غائبة', late: 'متأخرة' };

        function renderItems(listEl, items, formatter) {
          listEl.replaceChildren();
          if (!items.length) {
            const li = document.createElement('li');
            li.textContent = 'لا توجد بيانات بعد';
            listEl.appendChild(li);
            return;
          }
          for (const item of items) {
            const li = document.createElement('li');
            li.textContent = formatter(item);
            listEl.appendChild(li);
          }
        }

        async function login() {
          const r = await fetch('/api/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: u.value, password: p.value })
          });
          const d = await r.json();
          if (!r.ok) { msg.textContent = d.error || 'تعذر الدخول'; return; }
          msg.textContent = '';
          p.value = '';
          loginBox.classList.add('hidden');
          panel.classList.remove('hidden');
          loadDashboard();
        }

        async function logout() {
          await fetch('/api/logout', { method: 'POST' });
          panel.classList.add('hidden');
          loginBox.classList.remove('hidden');
        }

        async function addTeacher() {
          const r = await fetch('/api/teachers', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name: tName.value, subject: tSub.value, schedule_note: tSch.value })
          });
          if (r.ok) {
            tName.value = '';
            tSub.value = '';
            tSch.value = '';
            loadDashboard();
          }
        }

        async function addStudent() {
          const r = await fetch('/api/students', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name: sName.value, grade_class: sClass.value, attendance_status: sAtt.value })
          });
          if (r.ok) {
            sName.value = '';
            sClass.value = '';
            loadDashboard();
          }
        }

        async function loadDashboard() {
          const r = await fetch('/api/dashboard');
          if (!r.ok) return;
          const d = await r.json();

          renderItems(
            teachersList,
            d.teachers || [],
            (t) => `${t.name} — ${t.subject}${t.schedule_note ? ' (' + t.schedule_note + ')' : ''}`
          );

          renderItems(
            studentsList,
            d.students || [],
            (s) => `${s.name} — ${s.grade_class} — ${statusMap[s.attendance_status] || s.attendance_status}`
          );

          renderItems(
            logsList,
            d.logs || [],
            (l) => `[${l.created_at}] ${l.action}`
          );
        }

        loginBtn.addEventListener('click', login);
        logoutBtn.addEventListener('click', logout);
        addTeacherBtn.addEventListener('click', addTeacher);
        addStudentBtn.addEventListener('click', addStudent);
      </script>
    </body>
    </html>
  `);
});

app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});
