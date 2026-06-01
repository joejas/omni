const path = require('path');
const fs = require('fs');
const express = require('express');
const cors = require('cors');
const multer = require('multer');
const sqlite3 = require('sqlite3').verbose();

const app = express();

// ---- Paths / Setup ----
const DB_PATH = path.join(__dirname, 'construction.db');
const UPLOADS_DIR = path.join(__dirname, 'public', 'uploads');

// ---- Auth ----
// Simple token auth using HMAC + HttpOnly cookie not required; client stores token in localStorage.
// (No new dependencies) 
const SECRET = process.env.OMNI_AUTH_SECRET || 'change-me-now-in-production';
function signToken(payload) {
  const data = JSON.stringify(payload);
  const sig = require('crypto').createHmac('sha256', SECRET).update(data).digest('hex');
  return { token: Buffer.from(data).toString('base64') + '.' + sig };
}
function verifyToken(token) {
  if (!token) return null;
  const [b64, sig] = token.split('.');
  if (!b64 || !sig) return null;
  const data = Buffer.from(b64, 'base64').toString('utf8');
  const expected = require('crypto').createHmac('sha256', SECRET).update(data).digest('hex');
  if (expected !== sig) return null;
  try {
    return JSON.parse(data);
  } catch {
    return null;
  }
}
function authRequired(req, res, next) {
  const token = req.headers['authorization']?.toString().replace(/^Bearer\s+/i, '') || '';
  const payload = verifyToken(token);
  if (!payload) return res.status(401).json({ error: 'Unauthorized' });
  req.auth = payload;
  next();
}

function requireRole(roles) {
  return (req, res, next) => {
    const role = req.auth?.role;
    if (!role || !roles.includes(role)) return res.status(403).json({ error: 'Forbidden' });
    next();
  };
}


fs.mkdirSync(UPLOADS_DIR, { recursive: true });

// ---- Middleware ----
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Serve frontend + uploaded files
app.use(express.static(path.join(__dirname, 'public')));

// ---- SQLite DB ----
const db = new sqlite3.Database(DB_PATH, (err) => {
  if (err) {
    console.error('Failed to connect to SQLite:', err);
  } else {
    console.log('Connected to SQLite:', DB_PATH);
  }
});

function run(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.run(sql, params, function (err) {
      if (err) reject(err);
      else resolve(this);
    });
  });
}

function all(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => {
      if (err) reject(err);
      else resolve(rows);
    });
  });
}

async function initDb() {
  await run(`
    CREATE TABLE IF NOT EXISTS projects (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      location TEXT,
      status TEXT,
      size_sqft INTEGER,
      start_date TEXT,
      end_date TEXT,
      cover_image TEXT
    );
  `);

  await run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      role TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
  `);


  await run(`
    CREATE TABLE IF NOT EXISTS daily_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      project_id INTEGER NOT NULL,
      weather TEXT,
      work_performed TEXT,
      roadblocks TEXT,
      created_at TEXT NOT NULL,
      FOREIGN KEY (project_id) REFERENCES projects(id)
    );
  `);

  await run(`
    CREATE TABLE IF NOT EXISTS documents (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      project_id INTEGER NOT NULL,
      filename TEXT NOT NULL,
      original_name TEXT NOT NULL,
      mime_type TEXT,
      local_path TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY (project_id) REFERENCES projects(id)
    );
  `);

  const rows = await all(`SELECT COUNT(*) as cnt FROM projects`);
  const cnt = rows?.[0]?.cnt ?? 0;

  if (cnt === 0) {
    const seed = [
      {
        name: 'Harborfront Renovation',

        location: 'Bayview District',
        status: 'In Progress',
        size_sqft: 18500,
        start_date: '2026-04-10',
        end_date: '2026-09-30',
        cover_image: '/images/errand (2).jpeg'
      },
      {
        name: 'Cedar Ridge Apartments',
        location: 'Cedar Ridge',
        status: 'Planning',
        size_sqft: 31250,
        start_date: '2026-05-01',
        end_date: '2027-01-15',
        cover_image: '/images/errand (4).jpeg'
      },
      {
        name: 'Downtown Office Fit-Out',
        location: 'Central Business Park',
        status: 'In Progress',
        size_sqft: 9700,
        start_date: '2026-03-15',
        end_date: '2026-08-20',
        cover_image: '/images/errand (5).jpeg'
      }
    ];

    for (const p of seed) {
      await run(
        `INSERT INTO projects (name, location, status, size_sqft, start_date, end_date, cover_image)
         VALUES (?, ?, ?, ?, ?, ?, ?)` ,
        [p.name, p.location, p.status, p.size_sqft, p.start_date, p.end_date, p.cover_image]
      );
    }
    console.log('Seeded 3 mock projects');
  }
  // Seed first admin if needed
  const adminRows = await all(`SELECT COUNT(*) as cnt FROM users WHERE role = 'admin'`);
  const adminCnt = adminRows?.[0]?.cnt ?? 0;
  if (adminCnt === 0) {
    // Default admin: change after first login
    const now = new Date().toISOString();
    const crypto = require('crypto');
    const email = 'facesalone.sl@gmail.com';
    const password = 'Admin123!';

    const password_hash = crypto.createHash('sha256').update(password).digest('hex');
    await run(
      `INSERT INTO users (name, email, role, password_hash, created_at)
       VALUES (?, ?, ?, ?, ?)` ,
      ['First Admin', email, 'admin', password_hash, now]
    );
    console.log('First-run admin created:');
    console.log('  Email: admin@company.com');
    console.log('  Password: Admin123!');
  }
}

initDb().catch((e) => console.error('DB init error:', e));


// ---- Multer Upload Engine ----
const storage = multer.diskStorage({
  destination: function (req, file, cb) {
    cb(null, UPLOADS_DIR);
  },
  filename: function (req, file, cb) {
    const originalExt = path.extname(file.originalname) || '';
    const safeOriginal = path.basename(file.originalname, originalExt).replace(/[^a-z0-9_-]/gi, '_');
    const stamp = Date.now();
    const unique = `${safeOriginal}_${stamp}${originalExt}`;
    cb(null, unique);
  }
});

const upload = multer({ storage });

function requireProjectId(req, res) {
  const project_id = Number(req.body.project_id);
  if (!Number.isInteger(project_id) || project_id <= 0) {
    res.status(400).json({ error: 'project_id is required and must be a positive integer' });
    return null;
  }
  return project_id;
}

// ---- Auth API ----
// Sign up: creates client or staff accounts (admin can be created only once via first-run seed)
app.post('/api/auth/signup', async (req, res) => {
  try {
    const name = (req.body.name ?? '').toString().trim();
    const email = (req.body.email ?? '').toString().trim().toLowerCase();
    const role = (req.body.role ?? '').toString().trim();
    const password = (req.body.password ?? '').toString();

    const allowedRoles = ['staff', 'client'];
    if (!name) return res.status(400).json({ error: 'name is required' });
    if (!email) return res.status(400).json({ error: 'email is required' });
    if (!allowedRoles.includes(role)) return res.status(400).json({ error: 'role must be staff or client' });
    if (password.length < 6) return res.status(400).json({ error: 'password must be at least 6 characters' });

    const crypto = require('crypto');
    const password_hash = crypto.createHash('sha256').update(password).digest('hex');
    const now = new Date().toISOString();

    await run(
      `INSERT INTO users (name, email, role, password_hash, created_at)
       VALUES (?, ?, ?, ?, ?)` ,
      [name, email, role, password_hash, now]
    );

    res.json({ ok: true });
  } catch (e) {
    const msg = (e && e.message) ? e.message : '';
    if (msg.toLowerCase().includes('unique') || msg.toLowerCase().includes('constraint')) {
      return res.status(409).json({ error: 'Email already exists' });
    }
    console.error(e);
    res.status(500).json({ error: 'Failed to sign up' });
  }
});

app.post('/api/auth/signin', async (req, res) => {
  try {
    const email = (req.body.email ?? '').toString().trim().toLowerCase();
    const password = (req.body.password ?? '').toString();
    if (!email || !password) return res.status(400).json({ error: 'email and password are required' });

    const crypto = require('crypto');
    const password_hash = crypto.createHash('sha256').update(password).digest('hex');

    const rows = await all(
      `SELECT id, name, email, role, password_hash FROM users WHERE email = ? LIMIT 1`,
      [email]
    );
    const user = rows?.[0];
    if (!user) return res.status(401).json({ error: 'Invalid credentials' });
    if (user.password_hash !== password_hash) return res.status(401).json({ error: 'Invalid credentials' });

    const tokenPayload = { uid: user.id, email: user.email, role: user.role, name: user.name };
    const { token } = signToken(tokenPayload);

    res.json({ token });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to sign in' });
  }
});

// ---- API Routes ----
app.get('/api/projects', async (req, res) => {

  try {
    const rows = await all(`SELECT * FROM projects ORDER BY id DESC`);
    res.json({ projects: rows });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to fetch projects' });
  }
});

app.post('/api/daily-logs', authRequired, requireRole(['admin','staff']), async (req, res) => {

  try {
    const project_id = Number(req.body.project_id);
    if (!Number.isInteger(project_id) || project_id <= 0) {
      return res.status(400).json({ error: 'project_id is required and must be a positive integer' });
    }

    const weather = (req.body.weather ?? '').toString().trim();
    const work_performed = (req.body.work_performed ?? '').toString().trim();
    const roadblocks = (req.body.roadblocks ?? '').toString().trim();

    const now = new Date().toISOString();
    await run(
      `INSERT INTO daily_logs (project_id, weather, work_performed, roadblocks, created_at)
       VALUES (?, ?, ?, ?, ?)` ,
      [project_id, weather, work_performed, roadblocks, now]
    );

    res.json({ ok: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to save daily log' });
  }
});

app.get('/api/daily-logs/:project_id', authRequired, requireRole(['admin','staff']), async (req, res) => {
  try {
    const project_id = Number(req.params.project_id);
    if (!Number.isInteger(project_id) || project_id <= 0) {
      return res.status(400).json({ error: 'Invalid project_id' });
    }

    const rows = await all(
      `SELECT * FROM daily_logs
       WHERE project_id = ?
       ORDER BY id DESC
       LIMIT 50`,
      [project_id]
    );

    res.json({ project_id, logs: rows });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to fetch daily logs' });
  }
});


app.post('/api/documents', upload.single('file'), async (req, res) => {
  try {
    const project_id = requireProjectId(req, res);
    if (project_id === null) return;

    if (!req.file) {
      return res.status(400).json({ error: 'file is required' });
    }

    const filename = req.file.filename;
    const original_name = req.file.originalname;
    const mime_type = req.file.mimetype || '';
    const local_path = `/public/uploads/${filename}`;

    const now = new Date().toISOString();
    await run(
      `INSERT INTO documents (project_id, filename, original_name, mime_type, local_path, created_at)
       VALUES (?, ?, ?, ?, ?, ?)` ,
      [project_id, filename, original_name, mime_type, local_path, now]
    );

    res.json({ ok: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to upload document' });
  }
});

app.get('/api/documents/:project_id', authRequired, requireRole(['admin','staff']), async (req, res) => {
  try {
    const project_id = Number(req.params.project_id);
    if (!Number.isInteger(project_id) || project_id <= 0) {
      return res.status(400).json({ error: 'Invalid project_id' });
    }

    const rows = await all(
      `SELECT id, project_id, filename, original_name, mime_type, local_path, created_at
       FROM documents
       WHERE project_id = ?
       ORDER BY id DESC
       LIMIT 200`,
      [project_id]
    );

    res.json({ project_id, documents: rows });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to fetch documents' });
  }
});


// ---- Metrics ----
app.get('/api/metrics', authRequired, requireRole(['admin','staff']), async (req, res) => {
  try {
    const totalProjectsRows = await all(`SELECT COUNT(*) as cnt FROM projects`);
    const totalProjects = totalProjectsRows?.[0]?.cnt ?? 0;

    // Roadblocks count = number of daily_logs rows where roadblocks has non-empty value
    const roadblocksRows = await all(`
      SELECT COUNT(*) as cnt
      FROM daily_logs
      WHERE TRIM(COALESCE(roadblocks, '')) != ''
    `);
    const loggedRoadblocks = roadblocksRows?.[0]?.cnt ?? 0;

    const filesRows = await all(`SELECT COUNT(*) as cnt FROM documents`);
    const uploadedFiles = filesRows?.[0]?.cnt ?? 0;

    res.json({
      totalProjects,
      loggedRoadblocks,
      uploadedFiles
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to fetch metrics' });
  }
});

// ---- Health ----
app.get('/api/health', (req, res) => {
  res.json({ ok: true });
});

// ---- Redirects (pretty URLs) ----
// Ensures /home and /services map to the correct public pages.
app.get(['/home'], (req, res) => {
  res.redirect(302, '/public/index.html');
});
app.get(['/services'], (req, res) => {
  res.redirect(302, '/public/service.html');
});

// ---- Start ----
const PORT = 3000;
app.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
});


