require('dotenv').config();
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const nodemailer = require('nodemailer');
const multer = require('multer');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const fs = require('fs');
const path = require('path');
const initSqlJs = require('sql.js');

const app = express();
const PORT = process.env.PORT || 3001;

// =============================================
// CONFIGURAZIONE & COSTANTI
// =============================================
const JWT_SECRET = process.env.JWT_SECRET || 'cambia-questa-chiave-segreta-in-produzione';
const ADMIN_USERNAME = process.env.ADMIN_USERNAME || 'admin';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'CambiaMi123!';
const TRACKING_BASE_URL = process.env.TRACKING_URL || 'https://newsletter.ypamargroup.com';

// Throttling: max 300 email/ora = 1 email ogni 12 secondi
const EMAIL_RATE_LIMIT = parseInt(process.env.EMAIL_RATE_LIMIT) || 300; // per ora
const EMAIL_DELAY_MS = Math.ceil(3600000 / EMAIL_RATE_LIMIT); // ~12000ms per 300/h

// =============================================
// MIDDLEWARE DI SICUREZZA
// =============================================
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'", "'unsafe-eval'", "https://cdnjs.cloudflare.com", "https://unpkg.com"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com", "https://unpkg.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com"],
      imgSrc: ["'self'", "data:", "https:"],
      connectSrc: ["'self'"]
    }
  },
  crossOriginEmbedderPolicy: false
}));

app.use(cors());
app.use(express.json({ limit: '10mb' }));

// Rate limiting globale
const globalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 300,
  message: { error: 'Troppe richieste, riprova tra qualche minuto.' },
  standardHeaders: true,
  legacyHeaders: false
});
app.use('/api', globalLimiter);

// Rate limiting login
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  message: { error: 'Troppi tentativi di login. Riprova tra 15 minuti.' },
  standardHeaders: true,
  legacyHeaders: false
});

// File upload
const upload = multer({ dest: 'uploads/', limits: { fileSize: 5 * 1024 * 1024 } });

// =============================================
// DATABASE
// =============================================
const dbPath = path.join(__dirname, 'newsletter.db');
let db;

async function initDB() {
  const SQL = await initSqlJs();
  if (fs.existsSync(dbPath)) {
    const buffer = fs.readFileSync(dbPath);
    db = new SQL.Database(buffer);
  } else {
    db = new SQL.Database();
  }

  db.run(`CREATE TABLE IF NOT EXISTS subscribers (
    id TEXT PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    name TEXT DEFAULT '',
    status TEXT DEFAULT 'active',
    tags TEXT DEFAULT '[]',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS campaigns (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    subject TEXT NOT NULL,
    html_content TEXT NOT NULL,
    text_content TEXT DEFAULT '',
    status TEXT DEFAULT 'draft',
    scheduled_at DATETIME,
    sent_at DATETIME,
    total_recipients INTEGER DEFAULT 0,
    total_sent INTEGER DEFAULT 0,
    total_opened INTEGER DEFAULT 0,
    total_clicked INTEGER DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS campaign_events (
    id TEXT PRIMARY KEY,
    campaign_id TEXT NOT NULL,
    subscriber_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    metadata TEXT DEFAULT '{}',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS unsubscribes (
    id TEXT PRIMARY KEY,
    subscriber_id TEXT NOT NULL,
    campaign_id TEXT,
    reason TEXT DEFAULT '',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  // =============================================
  // NUOVA TABELLA: CODA DI INVIO (QUEUE)
  // =============================================
  db.run(`CREATE TABLE IF NOT EXISTS email_queue (
    id TEXT PRIMARY KEY,
    campaign_id TEXT NOT NULL,
    subscriber_id TEXT NOT NULL,
    subscriber_email TEXT NOT NULL,
    subscriber_name TEXT DEFAULT '',
    status TEXT DEFAULT 'pending',
    attempts INTEGER DEFAULT 0,
    last_error TEXT DEFAULT '',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    processed_at DATETIME
  )`);

  // Indici
  const indices = [
    'CREATE INDEX IF NOT EXISTS idx_events_campaign ON campaign_events(campaign_id)',
    'CREATE INDEX IF NOT EXISTS idx_events_subscriber ON campaign_events(subscriber_id)',
    'CREATE INDEX IF NOT EXISTS idx_events_type ON campaign_events(event_type)',
    'CREATE INDEX IF NOT EXISTS idx_subscribers_status ON subscribers(status)',
    'CREATE INDEX IF NOT EXISTS idx_campaigns_status ON campaigns(status)',
    'CREATE INDEX IF NOT EXISTS idx_queue_status ON email_queue(status)',
    'CREATE INDEX IF NOT EXISTS idx_queue_campaign ON email_queue(campaign_id)'
  ];
  indices.forEach(sql => { try { db.run(sql); } catch(e) {} });

  saveDB();
  console.log('✅ Database inizializzato');
}

function saveDB() {
  const data = db.export();
  const buffer = Buffer.from(data);
  fs.writeFileSync(dbPath, buffer);
}

function dbAll(sql, params) {
  const stmt = db.prepare(sql);
  if (params.length) stmt.bind(params);
  const results = [];
  while (stmt.step()) results.push(stmt.getAsObject());
  stmt.free();
  return results;
}

function dbGet(sql, params) {
  const results = dbAll(sql, params);
  return results.length > 0 ? results[0] : null;
}

function dbRun(sql, params) {
  db.run(sql, params);
  saveDB();
}

// =============================================
// SMTP
// =============================================
const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST || 'mail.ypamargroup.it',
  port: parseInt(process.env.SMTP_PORT) || 465,
  secure: process.env.SMTP_SECURE !== 'false',
  auth: {
    user: process.env.SMTP_USER || 'marketing@ypamargroup.it',
    pass: process.env.SMTP_PASS || 'Prova123456'
  },
  tls: { rejectUnauthorized: false }
});

const SMTP_FROM = `${process.env.SMTP_FROM_NAME || 'YPAMAR Group'} <${process.env.SMTP_FROM_EMAIL || 'marketing@ypamargroup.it'}>`;

// =============================================
// TRACKING HELPERS
// =============================================
function generateTrackingPixel(campaignId, subscriberId) {
  return `<img src="${TRACKING_BASE_URL}/api/track/open/${campaignId}/${subscriberId}" width="1" height="1" style="display:none" alt="" />`;
}

function wrapLinksWithTracking(html, campaignId, subscriberId) {
  return html.replace(/href="(https?[^"]+)"/g, function(match, url) {
    const trackUrl = `${TRACKING_BASE_URL}/api/track/click/${campaignId}/${subscriberId}?url=${encodeURIComponent(url)}`;
    return `href="${trackUrl}"`;
  });
}

function addUnsubscribeLink(html, campaignId, subscriberId) {
  const unsubUrl = `${TRACKING_BASE_URL}/api/unsubscribe/${campaignId}/${subscriberId}`;
  const unsubBlock = `<div style="text-align:center;padding:20px;margin-top:30px;border-top:1px solid #e0e0e0;font-size:12px;color:#999"><p>Non vuoi più ricevere queste email?</p><a href="${unsubUrl}" style="color:#666;text-decoration:underline">Clicca qui per disiscriverti</a></div>`;
  if (html.includes('</body>')) {
    return html.replace('</body>', unsubBlock + '</body>');
  }
  return html + unsubBlock;
}

// =============================================
// IP GEOLOCATION HELPER (usando ip-api.com free)
// =============================================
async function geolocateIP(ip) {
  // Rimuovi prefisso IPv6-mapped
  let cleanIP = ip.replace('::ffff:', '');
  if (cleanIP === '127.0.0.1' || cleanIP === '::1' || cleanIP === 'localhost') {
    return { country: 'Local', city: 'Localhost', region: '' };
  }
  try {
    const response = await fetch(`http://ip-api.com/json/${cleanIP}?fields=status,country,regionName,city`);
    const data = await response.json();
    if (data.status === 'success') {
      return { country: data.country, city: data.city, region: data.regionName };
    }
  } catch(e) {
    console.error('Geolocation error:', e.message);
  }
  return { country: 'Unknown', city: 'Unknown', region: '' };
}

// =============================================
// AUTENTICAZIONE JWT
// =============================================
function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Token di autenticazione mancante' });
  }
  const token = authHeader.split(' ')[1];
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch(err) {
    return res.status(401).json({ error: 'Token non valido o scaduto' });
  }
}

// Login
app.post('/api/auth/login', loginLimiter, async function(req, res) {
  try {
    const { username, password } = req.body;
    if (!username || !password) {
      return res.status(400).json({ error: 'Username e password sono obbligatori' });
    }
    const usernameMatch = username === ADMIN_USERNAME;
    const passwordMatch = password === ADMIN_PASSWORD;
    if (!usernameMatch || !passwordMatch) {
      await new Promise(resolve => setTimeout(resolve, 500 + Math.random() * 500));
      return res.status(401).json({ error: 'Credenziali non valide' });
    }
    const token = jwt.sign({ username: ADMIN_USERNAME, role: 'admin' }, JWT_SECRET, { expiresIn: '24h' });
    res.json({ token, user: { username: ADMIN_USERNAME, role: 'admin' }, expiresIn: 86400 });
  } catch(err) {
    res.status(500).json({ error: 'Errore durante il login' });
  }
});

app.get('/api/auth/verify', authMiddleware, function(req, res) {
  res.json({ valid: true, user: req.user });
});

// =============================================
// API SUBSCRIBERS (PROTETTE)
// =============================================
app.get('/api/subscribers', authMiddleware, function(req, res) {
  try {
    const page = parseInt(req.query.page) || 1;
    const limit = parseInt(req.query.limit) || 50;
    const search = req.query.search || '';
    const status = req.query.status || '';
    const offset = (page - 1) * limit;
    let where = 'WHERE 1=1';
    const params = [];
    if (search) {
      where += ' AND (email LIKE ? OR name LIKE ?)';
      params.push(`%${search}%`, `%${search}%`);
    }
    if (status) {
      where += ' AND status = ?';
      params.push(status);
    }
    const total = dbGet(`SELECT COUNT(*) as count FROM subscribers ${where}`, params);
    const allParams = [...params, limit, offset];
    const subscribers = dbAll(`SELECT * FROM subscribers ${where} ORDER BY created_at DESC LIMIT ? OFFSET ?`, allParams);
    res.json({ subscribers, total: total.count, page, totalPages: Math.ceil(total.count / limit) });
  } catch(err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/subscribers', authMiddleware, function(req, res) {
  try {
    const { email, name, tags } = req.body;
    if (!email) return res.status(400).json({ error: 'Email obbligatoria' });
    const existing = dbGet('SELECT id FROM subscribers WHERE email = ?', [email.toLowerCase().trim()]);
    if (existing) return res.status(409).json({ error: 'Questa email è già registrata' });
    const id = uuidv4();
    dbRun('INSERT INTO subscribers (id, email, name, tags) VALUES (?, ?, ?, ?)', [id, email.toLowerCase().trim(), name || '', JSON.stringify(tags || [])]);
    const subscriber = dbGet('SELECT * FROM subscribers WHERE id = ?', [id]);
    res.status(201).json(subscriber);
  } catch(err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/subscribers/:id', authMiddleware, function(req, res) {
  try {
    const subscriber = dbGet('SELECT * FROM subscribers WHERE id = ?', [req.params.id]);
    if (!subscriber) return res.status(404).json({ error: 'Iscritto non trovato' });
    const name = req.body.name !== undefined ? req.body.name : subscriber.name;
    const email = req.body.email !== undefined ? req.body.email : subscriber.email;
    const status = req.body.status !== undefined ? req.body.status : subscriber.status;
    const tags = req.body.tags !== undefined ? JSON.stringify(req.body.tags) : subscriber.tags;
    dbRun('UPDATE subscribers SET name = ?, email = ?, status = ?, tags = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', [name, email, status, tags, req.params.id]);
    const updated = dbGet('SELECT * FROM subscribers WHERE id = ?', [req.params.id]);
    res.json(updated);
  } catch(err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/subscribers/:id', authMiddleware, function(req, res) {
  try {
    dbRun('DELETE FROM subscribers WHERE id = ?', [req.params.id]);
    res.json({ success: true });
  } catch(err) {
    res.status(500).json({ error: err.message });
  }
});

// Import CSV
app.post('/api/subscribers/import', authMiddleware, upload.single('file'), function(req, res) {
  try {
    if (!req.file) return res.status(400).json({ error: 'Nessun file caricato' });
    const errors = [];
    let imported = 0;
    let duplicates = 0;
    const fileContent = fs.readFileSync(req.file.path, 'utf-8');
    const lines = fileContent.split(/\r?\n/).filter(l => l.trim());
    const firstLine = lines[0];
    const separator = firstLine.includes(';') ? ';' : ',';
    const headers = firstLine.toLowerCase().split(separator).map(h => h.trim().replace(/"/g, ''));
    const emailIdx = headers.findIndex(h => h.includes('email') || h.includes('mail'));
    const nameIdx = headers.findIndex(h => h.includes('name') || h.includes('nome'));
    if (emailIdx === -1) {
      fs.unlinkSync(req.file.path);
      return res.status(400).json({ error: 'Colonna email non trovata nel CSV.' });
    }
    for (let i = 1; i < lines.length; i++) {
      const cols = lines[i].split(separator).map(c => c.trim().replace(/"/g, ''));
      const email = cols[emailIdx] ? cols[emailIdx].toLowerCase().trim() : '';
      const name = nameIdx >= 0 ? (cols[nameIdx] ? cols[nameIdx].trim() : '') : '';
      if (!email || !email.includes('@')) {
        errors.push(`Riga ${i + 1}: email non valida`);
        continue;
      }
      const existing = dbGet('SELECT id FROM subscribers WHERE email = ?', [email]);
      if (existing) { duplicates++; continue; }
      dbRun('INSERT INTO subscribers (id, email, name, tags) VALUES (?, ?, ?, ?)', [uuidv4(), email, name, '[]']);
      imported++;
    }
    fs.unlinkSync(req.file.path);
    res.json({ imported, duplicates, errors: errors.slice(0, 10), total: lines.length - 1 });
  } catch(err) {
    if (req.file && fs.existsSync(req.file.path)) fs.unlinkSync(req.file.path);
    res.status(500).json({ error: err.message });
  }
});

// Export CSV
app.get('/api/subscribers/export', authMiddleware, function(req, res) {
  try {
    const subscribers = dbAll('SELECT email, name, status, created_at FROM subscribers ORDER BY created_at DESC', []);
    let csvContent = 'email,nome,stato,data_iscrizione\n';
    subscribers.forEach(s => {
      csvContent += `${s.email},${s.name},${s.status},${s.created_at}\n`;
    });
    res.setHeader('Content-Type', 'text/csv');
    res.setHeader('Content-Disposition', 'attachment; filename=iscritti.csv');
    res.send(csvContent);
  } catch(err) {
    res.status(500).json({ error: err.message });
  }
});

// =============================================
// API CAMPAIGNS (PROTETTE)
// =============================================
app.get('/api/campaigns', authMiddleware, function(req, res) {
  try {
    const campaigns = dbAll('SELECT * FROM campaigns ORDER BY created_at DESC', []);
    res.json(campaigns);
  } catch(err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/campaigns/:id', authMiddleware, function(req, res) {
  try {
    const campaign = dbGet('SELECT * FROM campaigns WHERE id = ?', [req.params.id]);
    if (!campaign) return res.status(404).json({ error: 'Campagna non trovata' });

    const opens = dbAll(`
      SELECT ce.*, s.email, s.name FROM campaign_events ce
      JOIN subscribers s ON ce.subscriber_id = s.id
      WHERE ce.campaign_id = ? AND ce.event_type = 'open'
      ORDER BY ce.created_at DESC`, [req.params.id]);

    const clicks = dbAll(`
      SELECT ce.*, s.email, s.name FROM campaign_events ce
      JOIN subscribers s ON ce.subscriber_id = s.id
      WHERE ce.campaign_id = ? AND ce.event_type = 'click'
      ORDER BY ce.created_at DESC`, [req.params.id]);

    const uniqueOpens = dbGet('SELECT COUNT(DISTINCT subscriber_id) as count FROM campaign_events WHERE campaign_id = ? AND event_type = \'open\'', [req.params.id]);
    const uniqueClicks = dbGet('SELECT COUNT(DISTINCT subscriber_id) as count FROM campaign_events WHERE campaign_id = ? AND event_type = \'click\'', [req.params.id]);

    const subscriberOpens = dbAll(`
      SELECT s.email, s.name, COUNT(*) as open_count,
      MIN(ce.created_at) as first_open, MAX(ce.created_at) as last_open
      FROM campaign_events ce JOIN subscribers s ON ce.subscriber_id = s.id
      WHERE ce.campaign_id = ? AND ce.event_type = 'open'
      GROUP BY ce.subscriber_id ORDER BY first_open DESC`, [req.params.id]);

    // NUOVO: Geo data per aperture
    const geoData = dbAll(`
      SELECT ce.metadata FROM campaign_events ce
      WHERE ce.campaign_id = ? AND ce.event_type = 'open' AND ce.metadata LIKE '%"geo"%'
    `, [req.params.id]);

    const geoStats = {};
    geoData.forEach(row => {
      try {
        const meta = JSON.parse(row.metadata);
        if (meta.geo && meta.geo.city && meta.geo.city !== 'Unknown') {
          const key = meta.geo.city;
          geoStats[key] = (geoStats[key] || 0) + 1;
        }
      } catch(e) {}
    });

    // =============================================
    // API TAGS
    // =============================================
    app.get('/api/tags', authMiddleware, function(req, res) {
      try {
        const subs = dbAll('SELECT tags FROM subscribers', []);
        const allTags = new Set();
        subs.forEach(s => {
          try { JSON.parse(s.tags || '[]').forEach(t => allTags.add(t)); } catch(e) {}
        });
        res.json([...allTags].sort());
      } catch(err) { res.status(500).json({ error: err.message }); }
    });

    // NUOVO: Device/Browser stats per aperture
    const deviceData = dbAll(`
      SELECT ce.metadata FROM campaign_events ce
      WHERE ce.campaign_id = ? AND ce.event_type = 'open'
    `, [req.params.id]);

    const deviceStats = { desktop: 0, mobile: 0, tablet: 0, unknown: 0 };
    const browserStats = {};
    deviceData.forEach(row => {
      try {
        const meta = JSON.parse(row.metadata);
        const ua = (meta.userAgent || '').toLowerCase();
        // Detect device
        if (/ipad|tablet/i.test(ua)) deviceStats.tablet++;
        else if (/iphone|android.*mobile|mobile/i.test(ua)) deviceStats.mobile++;
        else if (/windows|macintosh|linux/i.test(ua)) deviceStats.desktop++;
        else deviceStats.unknown++;
        // Detect browser
        let browser = 'Altro';
        if (/edg\//i.test(ua)) browser = 'Edge';
        else if (/chrome/i.test(ua) && !/edg/i.test(ua)) browser = 'Chrome';
        else if (/safari/i.test(ua) && !/chrome/i.test(ua)) browser = 'Safari';
        else if (/firefox/i.test(ua)) browser = 'Firefox';
        else if (/outlook/i.test(ua)) browser = 'Outlook';
        else if (/thunderbird/i.test(ua)) browser = 'Thunderbird';
        browserStats[browser] = (browserStats[browser] || 0) + 1;
      } catch(e) {}
    });

    // NUOVO: Click Heatmap - conta click per URL
    const clickHeatmap = {};
    clicks.forEach(c => {
      try {
        const meta = JSON.parse(c.metadata);
        if (meta.url) {
          const url = meta.url;
          clickHeatmap[url] = (clickHeatmap[url] || 0) + 1;
        }
      } catch(e) {}
    });

    // NUOVO: Stato coda
    const queueStats = dbGet(`
      SELECT
        COUNT(*) as total,
        SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) as pending,
        SUM(CASE WHEN status = 'sent' THEN 1 ELSE 0 END) as sent_count,
        SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) as failed_count,
        SUM(CASE WHEN status = 'processing' THEN 1 ELSE 0 END) as processing
      FROM email_queue WHERE campaign_id = ?
    `, [req.params.id]);

    campaign.opens = opens;
    campaign.clicks = clicks;
    campaign.uniqueOpens = uniqueOpens ? uniqueOpens.count : 0;
    campaign.uniqueClicks = uniqueClicks ? uniqueClicks.count : 0;
    campaign.subscriberOpens = subscriberOpens;
    campaign.geoStats = geoStats;
    campaign.deviceStats = deviceStats;
    campaign.browserStats = browserStats;
    campaign.clickHeatmap = clickHeatmap;
    campaign.queueStats = queueStats || { total: 0, pending: 0, sent_count: 0, failed_count: 0, processing: 0 };

    res.json(campaign);
  } catch(err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/campaigns', authMiddleware, function(req, res) {
  try {
    const { name, subject, htmlcontent, textcontent } = req.body;
    if (!name || !subject || !htmlcontent) return res.status(400).json({ error: 'Nome, oggetto e contenuto HTML sono obbligatori' });
    const id = uuidv4();
    dbRun('INSERT INTO campaigns (id, name, subject, html_content, text_content) VALUES (?, ?, ?, ?, ?)', [id, name, subject, htmlcontent, textcontent || '']);
    const campaign = dbGet('SELECT * FROM campaigns WHERE id = ?', [id]);
    res.status(201).json(campaign);
  } catch(err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/campaigns/:id', authMiddleware, function(req, res) {
  try {
    const campaign = dbGet('SELECT * FROM campaigns WHERE id = ?', [req.params.id]);
    if (!campaign) return res.status(404).json({ error: 'Campagna non trovata' });
    if (campaign.status === 'sent') return res.status(400).json({ error: 'Non puoi modificare una campagna già inviata' });
    const name = req.body.name !== undefined ? req.body.name : campaign.name;
    const subject = req.body.subject !== undefined ? req.body.subject : campaign.subject;
    const htmlcontent = req.body.htmlcontent !== undefined ? req.body.htmlcontent : campaign.html_content;
    const textcontent = req.body.textcontent !== undefined ? req.body.textcontent : campaign.text_content;
    const status = req.body.status !== undefined ? req.body.status : campaign.status;
    dbRun('UPDATE campaigns SET name = ?, subject = ?, html_content = ?, text_content = ?, status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', [name, subject, htmlcontent, textcontent, status, req.params.id]);
    const updated = dbGet('SELECT * FROM campaigns WHERE id = ?', [req.params.id]);
    res.json(updated);
  } catch(err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/campaigns/:id', authMiddleware, function(req, res) {
  try {
    dbRun('DELETE FROM email_queue WHERE campaign_id = ?', [req.params.id]);
    dbRun('DELETE FROM campaign_events WHERE campaign_id = ?', [req.params.id]);
    dbRun('DELETE FROM campaigns WHERE campaign_id = ?', [req.params.id]);
    res.json({ success: true });
  } catch(err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/campaigns/:id/duplicate', authMiddleware, function(req, res) {
  try {
    const original = dbGet('SELECT * FROM campaigns WHERE id = ?', [req.params.id]);
    if (!original) return res.status(404).json({ error: 'Campagna non trovata' });
    const id = uuidv4();
    dbRun('INSERT INTO campaigns (id, name, subject, html_content, text_content) VALUES (?, ?, ?, ?, ?)', [id, original.name + ' (copia)', original.subject, original.html_content, original.text_content]);
    const campaign = dbGet('SELECT * FROM campaigns WHERE id = ?', [id]);
    res.status(201).json(campaign);
  } catch(err) {
    res.status(500).json({ error: err.message });
  }
});

// =============================================
// SISTEMA DI CODA EMAIL (QUEUE SYSTEM)
// =============================================

// L'invio ora inserisce nella coda invece di inviare direttamente
app.post('/api/campaigns/:id/send', authMiddleware, async function(req, res) {
  try {
    const campaign = dbGet('SELECT * FROM campaigns WHERE id = ?', [req.params.id]);
    if (!campaign) return res.status(404).json({ error: 'Campagna non trovata' });
    if (campaign.status === 'sent' || campaign.status === 'sending') {
      return res.status(400).json({ error: 'Campagna già inviata o in fase di invio' });
    }

    const { targetTags } = req.body || {};
    let subscribers;
    if (targetTags && Array.isArray(targetTags) && targetTags.length > 0) {
      const allActive = dbAll('SELECT * FROM subscribers WHERE status = \'active\'', []);
      subscribers = allActive.filter(s => {
        try {
          const tags = JSON.parse(s.tags || '[]');
          return targetTags.some(t => tags.includes(t));
        } catch(e) { return false; }
      });
    } else {
      subscribers = dbAll('SELECT * FROM subscribers WHERE status = \'active\'', []);
    }
    if (subscribers.length === 0) {
      return res.status(400).json({ error: 'Nessun iscritto attivo' });
    }

    // Aggiorna stato campagna
    dbRun('UPDATE campaigns SET status = \'sending\', total_recipients = ? WHERE id = ?', [subscribers.length, campaign.id]);

    // Inserisci tutti i destinatari nella coda
    for (let i = 0; i < subscribers.length; i++) {
      const sub = subscribers[i];
      dbRun(
        'INSERT INTO email_queue (id, campaign_id, subscriber_id, subscriber_email, subscriber_name, status) VALUES (?, ?, ?, ?, ?, ?)',
        [uuidv4(), campaign.id, sub.id, sub.email, sub.name, 'pending']
      );
    }

    console.log(`📧 Campagna "${campaign.name}": ${subscribers.length} email aggiunte alla coda`);

    // Risposta immediata - non blocca l'interfaccia
    res.json({
      message: `Invio in coda: ${subscribers.length} email programmate (${EMAIL_RATE_LIMIT}/ora)`,
      totalRecipients: subscribers.length,
      estimatedMinutes: Math.ceil(subscribers.length / (EMAIL_RATE_LIMIT / 60))
    });

  } catch(err) {
    console.error('Send campaign error:', err);
    res.status(500).json({ error: err.message });
  }
});

// API per controllare lo stato della coda di una campagna
app.get('/api/campaigns/:id/queue-status', authMiddleware, function(req, res) {
  try {
    const stats = dbGet(`
      SELECT
        COUNT(*) as total,
        SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) as pending,
        SUM(CASE WHEN status = 'sent' THEN 1 ELSE 0 END) as sent_count,
        SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) as failed_count,
        SUM(CASE WHEN status = 'processing' THEN 1 ELSE 0 END) as processing
      FROM email_queue WHERE campaign_id = ?
    `, [req.params.id]);
    res.json(stats || { total: 0, pending: 0, sent_count: 0, failed_count: 0, processing: 0 });
  } catch(err) {
    res.status(500).json({ error: err.message });
  }
});

// WORKER: Processa la coda email
// Questo timer viene eseguito ogni EMAIL_DELAY_MS (12 secondi per 300/ora)
let queueProcessing = false;

async function processEmailQueue() {
  if (queueProcessing) return; // Evita sovrapposizioni
  queueProcessing = true;

  try {
    // Prendi il prossimo email in coda (1 alla volta per rispettare il rate limit)
    const item = dbGet(
      'SELECT eq.*, c.name as campaign_name, c.subject, c.html_content, c.text_content FROM email_queue eq JOIN campaigns c ON eq.campaign_id = c.id WHERE eq.status = \'pending\' ORDER BY eq.created_at ASC LIMIT 1',
      []
    );

    if (!item) {
      queueProcessing = false;
      return;
    }

    // Segna come "processing"
    dbRun('UPDATE email_queue SET status = \'processing\' WHERE id = ?', [item.id]);

    try {
      // Prepara l'HTML
      let html = item.html_content;
      html = html.replace(/\{\{nome\}\}/gi, item.subscriber_name || 'Gentile utente');
      html = html.replace(/\{\{email\}\}/gi, item.subscriber_email);
      html = wrapLinksWithTracking(html, item.campaign_id, item.subscriber_id);
      html = addUnsubscribeLink(html, item.campaign_id, item.subscriber_id);
      html += generateTrackingPixel(item.campaign_id, item.subscriber_id);

      // Registra evento "sent"
      dbRun('INSERT INTO campaign_events (id, campaign_id, subscriber_id, event_type) VALUES (?, ?, ?, ?)',
        [uuidv4(), item.campaign_id, item.subscriber_id, 'sent']);

      // Invia email
      await transporter.sendMail({
        from: SMTP_FROM,
        to: item.subscriber_email,
        subject: item.subject.replace(/\{\{nome\}\}/gi, item.subscriber_name || ''),
        html: html,
        text: item.text_content || '',
        headers: {
          'List-Unsubscribe': `<${TRACKING_BASE_URL}/api/unsubscribe/${item.campaign_id}/${item.subscriber_id}>`,
          'List-Unsubscribe-Post': 'List-Unsubscribe=One-Click'
        }
      });

      // Successo
      dbRun('UPDATE email_queue SET status = \'sent\', processed_at = CURRENT_TIMESTAMP WHERE id = ?', [item.id]);

      // Aggiorna contatore campagna
      const sentCount = dbGet('SELECT COUNT(*) as count FROM email_queue WHERE campaign_id = ? AND status = \'sent\'', [item.campaign_id]);
      dbRun('UPDATE campaigns SET total_sent = ? WHERE id = ?', [sentCount.count, item.campaign_id]);

      console.log(`✉️  Inviata a ${item.subscriber_email} (campagna: ${item.campaign_name})`);

    } catch(emailErr) {
      // Errore invio
      const attempts = item.attempts + 1;
      if (attempts >= 3) {
        // Max 3 tentativi, segna come fallito
        dbRun('UPDATE email_queue SET status = \'failed\', attempts = ?, last_error = ?, processed_at = CURRENT_TIMESTAMP WHERE id = ?',
          [attempts, emailErr.message, item.id]);
        dbRun('INSERT INTO campaign_events (id, campaign_id, subscriber_id, event_type, metadata) VALUES (?, ?, ?, ?, ?)',
          [uuidv4(), item.campaign_id, item.subscriber_id, 'failed', JSON.stringify({ error: emailErr.message })]);
        console.error(`❌ Fallito definitivamente: ${item.subscriber_email} - ${emailErr.message}`);
      } else {
        // Rimetti in coda per riprovare
        dbRun('UPDATE email_queue SET status = \'pending\', attempts = ?, last_error = ? WHERE id = ?',
          [attempts, emailErr.message, item.id]);
        console.warn(`⚠️  Tentativo ${attempts}/3 fallito per ${item.subscriber_email}: ${emailErr.message}`);
      }
    }

    // Controlla se la campagna è completata
    const remaining = dbGet('SELECT COUNT(*) as count FROM email_queue WHERE campaign_id = ? AND status IN (\'pending\', \'processing\')', [item.campaign_id]);
    if (remaining.count === 0) {
      const sentTotal = dbGet('SELECT COUNT(*) as count FROM email_queue WHERE campaign_id = ? AND status = \'sent\'', [item.campaign_id]);
      dbRun('UPDATE campaigns SET status = \'sent\', sent_at = CURRENT_TIMESTAMP, total_sent = ? WHERE id = ?',
        [sentTotal.count, item.campaign_id]);
      console.log(`🎉 Campagna "${item.campaign_name}" completata! ${sentTotal.count} email inviate.`);
    }

  } catch(err) {
    console.error('Queue processing error:', err);
  }

  queueProcessing = false;
}

// Avvia il timer della coda
setInterval(processEmailQueue, EMAIL_DELAY_MS);
console.log(`⏱️  Queue worker attivo: 1 email ogni ${EMAIL_DELAY_MS / 1000}s (${EMAIL_RATE_LIMIT}/ora)`);

// =============================================
// TEST EMAIL
// =============================================
app.post('/api/campaigns/:id/test', authMiddleware, async function(req, res) {
  try {
    const { email } = req.body;
    if (!email) return res.status(400).json({ error: 'Email di test obbligatoria' });
    const campaign = dbGet('SELECT * FROM campaigns WHERE id = ?', [req.params.id]);
    if (!campaign) return res.status(404).json({ error: 'Campagna non trovata' });
    let html = campaign.html_content;
    html = html.replace(/\{\{nome\}\}/gi, 'Test User');
    html = html.replace(/\{\{email\}\}/gi, email);
    await transporter.sendMail({
      from: SMTP_FROM,
      to: email,
      subject: `[TEST] ${campaign.subject}`,
      html: html,
      text: campaign.text_content || ''
    });
    res.json({ message: `Email di test inviata a ${email}` });
  } catch(err) {
    res.status(500).json({ error: 'Errore invio: ' + err.message });
  }
});

// =============================================
// TRACKING (PUBBLICO - no auth)
// =============================================
app.get('/api/track/open/:campaignId/:subscriberId', async function(req, res) {
  try {
    const { campaignId, subscriberId } = req.params;
    const userAgent = req.headers['user-agent'] || '';

    // Estrai IP reale (supporta proxy/load balancer)
    const ip = req.headers['x-forwarded-for']?.split(',')[0]?.trim() || req.ip || '';

    // Geolocalizzazione asincrona
    const geo = await geolocateIP(ip);

    dbRun('INSERT INTO campaign_events (id, campaign_id, subscriber_id, event_type, metadata) VALUES (?, ?, ?, ?, ?)',
      [uuidv4(), campaignId, subscriberId, 'open', JSON.stringify({ userAgent, ip, geo })]);

    const uniqueOpens = dbGet('SELECT COUNT(DISTINCT subscriber_id) as count FROM campaign_events WHERE campaign_id = ? AND event_type = \'open\'', [campaignId]);
    dbRun('UPDATE campaigns SET total_opened = ? WHERE id = ?', [uniqueOpens ? uniqueOpens.count : 0, campaignId]);

  } catch(err) {
    console.error('Track open error:', err);
  }
  // Restituisci sempre il pixel trasparente 1x1
  const pixel = Buffer.from('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7', 'base64');
  res.writeHead(200, {
    'Content-Type': 'image/gif',
    'Content-Length': pixel.length,
    'Cache-Control': 'no-store, no-cache, must-revalidate, proxy-revalidate',
    'Pragma': 'no-cache',
    'Expires': '0'
  });
  res.end(pixel);
});

app.get('/api/track/click/:campaignId/:subscriberId', function(req, res) {
  try {
    const { campaignId, subscriberId } = req.params;
    const url = req.query.url;
    const userAgent = req.headers['user-agent'] || '';
    const ip = req.headers['x-forwarded-for']?.split(',')[0]?.trim() || req.ip || '';

    dbRun('INSERT INTO campaign_events (id, campaign_id, subscriber_id, event_type, metadata) VALUES (?, ?, ?, ?, ?)',
      [uuidv4(), campaignId, subscriberId, 'click', JSON.stringify({ url, userAgent, ip })]);

    const uniqueClicks = dbGet('SELECT COUNT(DISTINCT subscriber_id) as count FROM campaign_events WHERE campaign_id = ? AND event_type = \'click\'', [campaignId]);
    dbRun('UPDATE campaigns SET total_clicked = ? WHERE id = ?', [uniqueClicks ? uniqueClicks.count : 0, campaignId]);

    if (url) return res.redirect(decodeURIComponent(url));
  } catch(err) {
    console.error('Track click error:', err);
  }
  res.redirect('/');
});

// =============================================
// UNSUBSCRIBE (PUBBLICO)
// =============================================
app.get('/api/unsubscribe/:campaignId/:subscriberId', function(req, res) {
  try {
    const { campaignId, subscriberId } = req.params;
    dbRun('UPDATE subscribers SET status = \'unsubscribed\', updated_at = CURRENT_TIMESTAMP WHERE id = ?', [subscriberId]);
    dbRun('INSERT INTO unsubscribes (id, subscriber_id, campaign_id) VALUES (?, ?, ?)', [uuidv4(), subscriberId, campaignId]);
    dbRun('INSERT INTO campaign_events (id, campaign_id, subscriber_id, event_type) VALUES (?, ?, ?, ?)', [uuidv4(), campaignId, subscriberId, 'unsubscribe']);
    const subscriber = dbGet('SELECT email FROM subscribers WHERE id = ?', [subscriberId]);
    res.send(`<!DOCTYPE html><html lang="it"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Disiscrizione</title><style>body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;background:#f8f9fa}.card{background:#fff;padding:48px;border-radius:16px;box-shadow:0 4px 24px rgba(0,0,0,.08);text-align:center;max-width:480px}h1{color:#1a1a2e;font-size:24px;margin-bottom:16px}p{color:#666;line-height:1.6}.check{font-size:48px;margin-bottom:16px}</style></head><body><div class="card"><div class="check">✅</div><h1>Disiscrizione completata</h1><p>${subscriber ? subscriber.email + '<br>' : ''} Il tuo indirizzo è stato rimosso dalla nostra mailing list.</p><p>Non riceverai più le nostre newsletter.</p></div></body></html>`);
  } catch(err) {
    res.status(500).send('Errore durante la disiscrizione. Riprova più tardi.');
  }
});

// =============================================
// DASHBOARD STATS (PROTETTO)
// =============================================
app.get('/api/stats', authMiddleware, function(req, res) {
  try {
    const totalSubscribers = dbGet('SELECT COUNT(*) as count FROM subscribers WHERE status = \'active\'', []);
    const totalUnsubscribed = dbGet('SELECT COUNT(*) as count FROM subscribers WHERE status = \'unsubscribed\'', []);
    const totalCampaigns = dbGet('SELECT COUNT(*) as count FROM campaigns', []);
    const sentCampaigns = dbGet('SELECT COUNT(*) as count FROM campaigns WHERE status = \'sent\'', []);
    const totalOpens = dbGet('SELECT COUNT(*) as count FROM campaign_events WHERE event_type = \'open\'', []);
    const totalClicks = dbGet('SELECT COUNT(*) as count FROM campaign_events WHERE event_type = \'click\'', []);
    const totalSent = dbGet('SELECT COALESCE(SUM(total_sent), 0) as total FROM campaigns WHERE status = \'sent\'', []);
    const subscriberGrowth = dbAll(`SELECT DATE(created_at) as date, COUNT(*) as count FROM subscribers WHERE created_at >= datetime('now', '-30 days') GROUP BY DATE(created_at) ORDER BY date`, []);
    const recentCampaigns = dbAll(`SELECT id, name, subject, sent_at, total_recipients, total_sent, total_opened, total_clicked FROM campaigns WHERE status = 'sent' ORDER BY sent_at DESC LIMIT 10`, []);

    // NUOVO: Campagne in corso di invio (coda)
    const sendingCampaigns = dbAll(`
      SELECT c.id, c.name, c.total_recipients,
        (SELECT COUNT(*) FROM email_queue eq WHERE eq.campaign_id = c.id AND eq.status = 'sent') as queue_sent,
        (SELECT COUNT(*) FROM email_queue eq WHERE eq.campaign_id = c.id AND eq.status = 'pending') as queue_pending,
        (SELECT COUNT(*) FROM email_queue eq WHERE eq.campaign_id = c.id AND eq.status = 'failed') as queue_failed
      FROM campaigns c WHERE c.status = 'sending'
    `, []);

    const totalSentVal = totalSent ? totalSent.total : 0;
    const avgOpenRate = totalSentVal > 0 ? ((totalOpens.count / totalSentVal) * 100).toFixed(1) : 0;
    const avgClickRate = totalSentVal > 0 ? ((totalClicks.count / totalSentVal) * 100).toFixed(1) : 0;

    
    const totalBounced = dbGet("SELECT COUNT(*) as count FROM subscribers WHERE status = 'bounced'", []);
    const totalFailed = dbGet("SELECT COUNT(*) as count FROM email_queue WHERE status = 'failed'", []);
    res.json({
      totalSubscribers: totalSubscribers.count,
      totalUnsubscribed: totalUnsubscribed.count,
      totalCampaigns: totalCampaigns.count,
      sentCampaigns: sentCampaigns.count,
      totalOpens: totalOpens.count,
      totalClicks: totalClicks.count,
      totalSent: totalSentVal,
      avgOpenRate: parseFloat(avgOpenRate),
      avgClickRate: parseFloat(avgClickRate),
      subscriberGrowth,
      recentCampaigns,
      sendingCampaigns,
      emailRateLimit: EMAIL_RATE_LIMIT,
      emailDelayMs: EMAIL_DELAY_MS,
      totalBounced: (totalBounced ? totalBounced.count : 0) + (totalFailed ? totalFailed.count : 0)
    });
  } catch(err) {
    res.status(500).json({ error: err.message });
  }
});

// =============================================
// SMTP TEST
// =============================================
app.post('/api/test-smtp', authMiddleware, async function(req, res) {
  try {
    await transporter.verify();
    res.json({ success: true, message: 'Connessione SMTP riuscita!' });
  } catch(err) {
    res.status(500).json({ success: false, error: 'Errore SMTP: ' + err.message });
  }
});

// =============================================
// STATIC FILES & FALLBACK
// =============================================
const FRONTEND_PATH = path.join(__dirname, '..', 'frontend', 'build');
app.use(express.static(FRONTEND_PATH, { maxAge: '1d', etag: true }));
app.get('*', function(req, res) {
  if (!req.path.startsWith('/api')) {
    res.sendFile(path.join(FRONTEND_PATH, 'index.html'));
  }
});

// Error handler globale
app.use(function(err, req, res, next) {
  console.error('Unhandled error:', err);
  res.status(500).json({ error: 'Errore interno del server' });
});

// =============================================
// AVVIO
// =============================================
initDB().then(function() {

// =============================================
// SCHEDULER: Campagne programmate
// =============================================
setInterval(function() {
  try {
    const now = new Date().toISOString();
    const scheduled = dbAll("SELECT * FROM campaigns WHERE status = 'scheduled' AND scheduled_at <= ?", [now]);
    scheduled.forEach(campaign => {
      console.log('\u{1F4C5} Avvio campagna programmata:', campaign.name);
      const subs = dbAll("SELECT * FROM subscribers WHERE status = 'active'", []);
      if (subs.length === 0) return;
      dbRun("UPDATE campaigns SET status = 'sending', total_recipients = ? WHERE id = ?", [subs.length, campaign.id]);
      subs.forEach(sub => {
        dbRun('INSERT INTO email_queue (id, campaign_id, subscriber_id, subscriber_email, subscriber_name, status) VALUES (?, ?, ?, ?, ?, ?)',
          [uuidv4(), campaign.id, sub.id, sub.email, sub.name, 'pending']);
      });
      console.log('Campagna "' + campaign.name + '": ' + subs.length + ' email in coda');
    });
  } catch(err) { console.error('Scheduler error:', err); }
}, 60000);
console.log('Scheduler campagne programmate attivo (check ogni 60s)');

// =============================================
// BOUNCE DETECTION: Auto-mark dopo 3+ fallimenti
// =============================================
setInterval(function() {
  try {
    const bounced = dbAll("SELECT subscriber_email, subscriber_id, COUNT(*) as fc FROM email_queue WHERE status = 'failed' GROUP BY subscriber_email HAVING fc >= 3", []);
    bounced.forEach(b => {
      const sub = dbGet("SELECT status FROM subscribers WHERE id = ?", [b.subscriber_id]);
      if (sub && sub.status !== 'bounced') {
        dbRun("UPDATE subscribers SET status = 'bounced', updated_at = CURRENT_TIMESTAMP WHERE id = ?", [b.subscriber_id]);
        console.log('Subscriber bounced:', b.subscriber_email);
      }
    });
  } catch(err) { console.error('Bounce detection error:', err); }
}, 300000);
console.log('Bounce detection attivo (check ogni 5min)');

  app.listen(PORT, function() {
    console.log(`🚀 Newsletter server running on port ${PORT}`);
    console.log(`📧 Rate limit: ${EMAIL_RATE_LIMIT} email/ora (1 ogni ${EMAIL_DELAY_MS/1000}s)`);
    console.log('🔐 Login required - credentials from .env');
  });
}).catch(function(err) {
  console.error('Failed to initialize database:', err);
  process.exit(1);
});
