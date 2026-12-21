import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';
import express, { NextFunction, Request, Response } from 'express';
import session from 'express-session';
import multer from 'multer';

import { explainVirusInfo } from './src/aiExplainer.js';
import { syncLatestAdvisories } from './src/advisoryService.js';
import { sendAlert, type VirusEngineResult } from './src/alertSystem.js';
import { ATTACKS, ATTACKS_BY_SLUG } from './src/attackData.js';
import {
  calculateSha256,
  deleteFile,
  isAllowedFile,
  MAX_FILE_SIZE_BYTES,
  sanitizeFilename,
} from './src/fileHandler.js';
import { startAdvisoryScheduler } from './src/scheduler.js';
import { paginate, store } from './src/store.js';
import { syncThreatIntelligence } from './src/threatIntelService.js';
import type { FlashMessage, ScanMeta } from './src/types.js';
import {
  checkHashReport,
  getScanResults,
  getVtApiKey,
  scanFile,
  VtApiError,
  type VtStats,
} from './src/virusScanner.js';

import { verifyFirebaseIdToken } from './src/firebaseTokenVerifier.js';

dotenv.config();

declare module 'express-session' {
  interface SessionData {
    name?: string;
    email?: string;
    admin?: boolean;
    firebaseUid?: string;
    _csrf_token?: string;
    flashes?: FlashMessage[];
  }
}

const app = express();
const PORT = Number.parseInt(process.env.PORT || '3000', 10) || 3000;
const HOST = '0.0.0.0';
const UPLOAD_FOLDER = path.join(process.cwd(), 'uploads');
fs.mkdirSync(UPLOAD_FOLDER, { recursive: true });

// Seed initial admin user & baseline 12 threat vectors
store.seedInitialData();

app.set('trust proxy', 1);
app.set('view engine', 'ejs');
app.set('views', path.join(process.cwd(), 'views'));

// Static assets
app.use('/static', express.static(path.join(process.cwd(), 'static')));
app.get('/favicon.ico', (_req: Request, res: Response) => {
  res.type('image/svg+xml').sendFile(path.join(process.cwd(), 'static', 'favicon.svg'));
});

// Parsers
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

// Sessions
app.use(
  session({
    secret: process.env.SECRET_KEY || crypto.randomBytes(32).toString('hex'),
    resave: false,
    saveUninitialized: true,
    cookie: {
      httpOnly: true,
      sameSite: 'lax',
    },
  })
);

app.use((req: Request, _res: Response, next: NextFunction) => {
  if (req.secure) {
    req.session.cookie.sameSite = 'none';
    req.session.cookie.secure = true;
  }
  next();
});

// Security Headers
app.use((_req: Request, res: Response, next: NextFunction) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

// Helper functions
function flash(req: Request, message: string, category = 'info'): void {
  if (!req.session.flashes) {
    req.session.flashes = [];
  }
  req.session.flashes.push([category, message]);
}

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function nl2br(str: unknown): string {
  if (!str) return '';
  return escapeHtml(String(str)).replace(/\r?\n/g, '<br>');
}

function formatDate(d: Date | string | null | undefined, fallback = 'Recent'): string {
  if (!d) return fallback;
  const dateObj = d instanceof Date ? d : new Date(d);
  if (Number.isNaN(dateObj.getTime())) return fallback;
  return dateObj.toLocaleDateString('en-US', {
    month: 'short',
    day: '2-digit',
    year: 'numeric',
  });
}

function formatDateTime(d: Date | string | null | undefined, fallback = 'Recent'): string {
  if (!d) return fallback;
  const dateObj = d instanceof Date ? d : new Date(d);
  if (Number.isNaN(dateObj.getTime())) return fallback;
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${dateObj.getFullYear()}-${pad(dateObj.getMonth() + 1)}-${pad(dateObj.getDate())} ${pad(dateObj.getHours())}:${pad(dateObj.getMinutes())}`;
}

function urlFor(endpoint: string, params: Record<string, unknown> = {}): string {
  if (endpoint === 'static') {
    const filename = String(params.filename || '').replace(/^\/+/, '');
    return `/static/${filename}`;
  }

  const routeMap: Record<string, string> = {
    home: '/',
    about: '/about',
    Missions: '/Missions',
    Help: '/Help',
    Post: '/Post',
    ContactUs: '/ContactUs',
    attacks: '/Attacks',
    Register: '/Register',
    Login: '/login',
    logout: '/logout',
    scan: '/scan',
    upload_file: '/upload',
    admin: '/admin',
    admin_sync_threat_intel: '/admin/sync_threat_intel',
    admin_sync_advisories: '/admin/sync_advisories',
  };

  let basePath = routeMap[endpoint] || '/';
  const queryParams = new URLSearchParams();

  if (endpoint === 'delete_user' && params.user_id !== undefined) {
    basePath = `/delete_user/${params.user_id}`;
  } else if (endpoint === 'delete_message' && params.message_id !== undefined) {
    basePath = `/delete_message/${params.message_id}`;
  } else if (endpoint === 'attack_detail' && params.slug !== undefined) {
    basePath = `/attacks/${params.slug}`;
  } else {
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== null && v !== '') {
        queryParams.set(k, String(v));
      }
    }
  }

  const qs = queryParams.toString();
  return qs ? `${basePath}?${qs}` : basePath;
}

function verifyCsrfToken(req: Request): boolean {
  const submitted =
    (req.body?.csrf_token as string | undefined) || req.get('X-CSRFToken') || '';
  const sessionToken = req.session._csrf_token || '';
  if (!submitted || !sessionToken) return false;
  const a = Buffer.from(submitted);
  const b = Buffer.from(sessionToken);
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

// Template locals & render-time flash draining
app.use((req: Request, res: Response, next: NextFunction) => {
  if (!req.session._csrf_token) {
    req.session._csrf_token = crypto.randomBytes(32).toString('hex');
  }

  const csrfTokenValue = req.session._csrf_token;
  res.locals.csrf_token = () => csrfTokenValue;
  res.locals.session = {
    name: req.session.name,
    email: req.session.email,
    admin: req.session.admin,
    get: (key: 'name' | 'email' | 'admin') => req.session[key],
  };
  res.locals.request = { path: req.path };
  res.locals.url_for = urlFor;
  res.locals.nl2br = nl2br;
  res.locals.formatDate = formatDate;
  res.locals.formatDateTime = formatDateTime;

  const originalRender = res.render.bind(res);
  res.render = ((view: string, options?: object, callback?: (err: Error, html: string) => void) => {
    const flashes = req.session.flashes ? [...req.session.flashes] : [];
    req.session.flashes = [];
    res.locals.all_flashes = flashes;
    return originalRender(view, options as never, callback as never);
  }) as typeof res.render;

  next();
});

// CSRF Middleware for non-multipart POST routes
app.use((req: Request, res: Response, next: NextFunction) => {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  if (req.path === '/health' || req.path === '/healthz' || req.path.startsWith('/api/')) {
    return next();
  }
  // /upload uses multipart/form-data and validates CSRF after multer parses fields
  if (req.path === '/upload') return next();

  if (!verifyCsrfToken(req)) {
    if (
      req.path === '/auth/session' ||
      req.path === '/auth/admin-login' ||
      req.is('application/json')
    ) {
      return res.status(403).json({
        ok: false,
        error: 'Session security token expired. Please refresh and try again.',
      });
    }
    flash(req, 'Session security token expired or invalid. Please try again.', 'error');
    return res.redirect(req.get('Referer') || '/');
  }
  next();
});

// Auth guards
function loginRequired(req: Request, res: Response, next: NextFunction): void {
  if (!req.session.email && !req.session.name) {
    flash(req, 'Please sign in to access this page.', 'warning');
    res.redirect('/login');
    return;
  }
  next();
}

function adminRequired(req: Request, res: Response, next: NextFunction): void {
  if (!req.session.admin) {
    if (req.session.email || req.session.name) {
      flash(
        req,
        'Administrator privileges required. Sign out and sign in with an administrator account to access the Admin Panel.',
        'error'
      );
      res.redirect('/scan');
      return;
    }
    flash(req, 'Administrator privileges required.', 'error');
    res.redirect('/login');
    return;
  }
  next();
}

// Multer configuration for quarantine uploads
const storage = multer.diskStorage({
  destination: (_req, _file, cb) => {
    fs.mkdirSync(UPLOAD_FOLDER, { recursive: true });
    cb(null, UPLOAD_FOLDER);
  },
  filename: (_req, file, cb) => {
    const safeOriginal = sanitizeFilename(file.originalname);
    const ext = path.extname(safeOriginal).toLowerCase() || '.bin';
    cb(null, `${crypto.randomUUID().replace(/-/g, '')}${ext}`);
  },
});

const upload = multer({
  storage,
  limits: { fileSize: MAX_FILE_SIZE_BYTES },
});

// -----------------------------------------------------------------------------
// System & Monitoring Routes
// -----------------------------------------------------------------------------
app.get(['/health', '/healthz'], (_req: Request, res: Response) => {
  res.status(200).json({
    status: 'healthy',
    service: 'VirusGuard',
    timestamp: new Date().toISOString(),
    database: 'connected',
  });
});

// -----------------------------------------------------------------------------
// Public Content Routes
// -----------------------------------------------------------------------------
app.get('/', (_req: Request, res: Response) => {
  res.render('landing', { pageTitle: 'VirusGuard — Enterprise AI Threat Intelligence & Malware Detection' });
});

app.get('/Home', (_req: Request, res: Response) => {
  res.redirect('/');
});

app.get('/about', (_req: Request, res: Response) => {
  res.render('about', { pageTitle: 'About Us · VirusGuard' });
});

app.get('/Missions', (_req: Request, res: Response) => {
  res.render('Missions', { pageTitle: 'Mission & Core Values · VirusGuard' });
});

app.get('/Help', (_req: Request, res: Response) => {
  res.render('Help', { pageTitle: 'Help Center & Guidance · VirusGuard' });
});

app.get('/Post', async (req: Request, res: Response) => {
  if (store.securityAdvisories.length === 0) {
    try {
      await syncLatestAdvisories();
    } catch (err) {
      console.error('[app] Initial advisory sync failed:', err);
    }
  }

  const severityFilter = String(req.query.severity || '').trim().toUpperCase();
  const search = String(req.query.q || '').trim();
  const page = Number.parseInt(String(req.query.page || '1'), 10) || 1;

  let items = [...store.securityAdvisories].sort((a, b) => b.id - a.id);

  if (severityFilter && ['CRITICAL', 'HIGH', 'MEDIUM', 'INFO'].includes(severityFilter)) {
    items = items.filter((a) => a.severity === severityFilter);
  }

  if (search) {
    const q = search.toLowerCase();
    items = items.filter(
      (a) =>
        a.title.toLowerCase().includes(q) ||
        (a.cve_id && a.cve_id.toLowerCase().includes(q)) ||
        a.summary.toLowerCase().includes(q) ||
        a.source.toLowerCase().includes(q)
    );
  }

  const pagination = paginate(items, page, 9);

  res.render('Post', {
    pageTitle: 'Vulnerability Advisories & Threat Alerts · VirusGuard',
    advisories: pagination.items,
    pagination,
    severity_filter: severityFilter,
    search,
    total_count: store.securityAdvisories.length,
  });
});

app.get('/ContactUs', (_req: Request, res: Response) => {
  res.render('ContactUs', { pageTitle: 'Contact Security Operations · VirusGuard' });
});

app.post('/ContactUs', (req: Request, res: Response) => {
  const name = String(req.body.name || '').trim();
  const email = String(req.body.email || '').trim();
  const subject = String(req.body.subject || '').trim();
  const message = String(req.body.message || '').trim();

  if (!name || !email || !subject || !message) {
    flash(req, 'Please fill in every required field.', 'error');
    return res.redirect('/ContactUs');
  }

  if (name.length > 100 || email.length > 120 || subject.length > 200) {
    flash(req, 'Input exceeds allowed field length.', 'error');
    return res.redirect('/ContactUs');
  }

  store.createContactMessage({ name, email, subject, message });
  flash(req, 'Thank you — your inquiry has been received by our security team.', 'success');
  return res.redirect('/ContactUs');
});

app.get('/Attacks', (req: Request, res: Response) => {
  store.seedBaselineVectors();

  const categoryFilter = String(req.query.category || '').trim();
  const search = String(req.query.q || '').trim();

  let vectors = [...store.threatVectors].sort((a, b) => a.id - b.id);

  if (categoryFilter) {
    vectors = vectors.filter((v) => v.category === categoryFilter);
  }

  if (search) {
    const q = search.toLowerCase();
    vectors = vectors.filter(
      (v) =>
        v.title.toLowerCase().includes(q) ||
        v.desc.toLowerCase().includes(q) ||
        v.category.toLowerCase().includes(q)
    );
  }

  const categories = Array.from(
    new Set(store.threatVectors.map((v) => v.category).filter(Boolean))
  );

  res.render('attacks', {
    pageTitle: 'Threat Intelligence Knowledge Base · VirusGuard',
    attacks: vectors,
    categories,
    category_filter: categoryFilter,
    search,
    total_updates: store.threatIntelUpdates.length,
  });
});

app.get('/attacks/:slug', (req: Request, res: Response) => {
  const slug = String(req.params.slug);
  const vector = store.findVectorBySlug(slug);

  if (!vector) {
    const fallback = ATTACKS_BY_SLUG[slug];
    if (!fallback) {
      return res.redirect('/Attacks');
    }
    const related = ATTACKS.filter((a) => a.slug !== slug).slice(0, 3);
    return res.render('attack_detail', {
      pageTitle: `${fallback.title} · Threat Dossier · VirusGuard`,
      attack: { ...fallback, category: 'THREAT VECTOR', is_emerging: false, last_updated: null },
      related,
      intel_updates: [],
    });
  }

  const intelUpdates = store.threatIntelUpdates
    .filter((u) => u.vector_slug === vector.slug)
    .sort((a, b) => b.id - a.id)
    .slice(0, 10);

  const related = store.threatVectors.filter((v) => v.slug !== vector.slug).slice(0, 3);

  return res.render('attack_detail', {
    pageTitle: `${vector.title} · Threat Dossier · VirusGuard`,
    attack: vector,
    related,
    intel_updates: intelUpdates,
  });
});

// Legacy redirects
for (const slug of Object.keys(ATTACKS_BY_SLUG)) {
  app.get(`/${slug}`, (_req: Request, res: Response) => {
    res.redirect(`/attacks/${slug}`);
  });
}

// -----------------------------------------------------------------------------
// Authentication Routes (Firebase Authentication Only)
// -----------------------------------------------------------------------------
app.get('/Register', (req: Request, res: Response) => {
  if (req.session.email || req.session.name) return res.redirect('/scan');
  res.render('Register', { pageTitle: 'Create Security Account · VirusGuard' });
});

app.post('/Register', (req: Request, res: Response) => {
  if (req.session.email || req.session.name) return res.redirect('/scan');
  flash(req, 'Please enable JavaScript to sign up with Firebase Authentication.', 'error');
  return res.redirect('/Register');
});

app.get('/login', (req: Request, res: Response) => {
  if (req.session.email || req.session.name) return res.redirect('/scan');
  res.render('Login', { pageTitle: 'Sign In · VirusGuard Security Console' });
});

function getConfiguredAdminEmails(): string[] {
  return (process.env.ADMIN_EMAIL || 'Admin@gmail.com')
    .split(',')
    .map((e) => e.trim().toLowerCase())
    .filter(Boolean);
}

app.post('/login', (req: Request, res: Response) => {
  if (req.session.email || req.session.name) {
    return res.redirect(req.session.admin ? '/admin' : '/scan');
  }

  const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';

  const adminUser = email ? store.findUserByEmail(email) : undefined;
  if (adminUser && adminUser.is_admin && store.checkUserPassword(adminUser, password)) {
    req.session.email = adminUser.email;
    req.session.name = adminUser.name;
    req.session.admin = true;
    req.session.firebaseUid = undefined;
    return req.session.save(() => res.redirect('/admin'));
  }

  flash(req, 'Email or password is incorrect', 'error');
  return res.redirect('/login');
});

app.post('/auth/admin-login', (req: Request, res: Response) => {
  const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';

  if (!email || !password) {
    return res.status(401).json({ ok: false, error: 'Email or password is incorrect' });
  }

  const adminUser = store.findUserByEmail(email);
  if (!adminUser || !adminUser.is_admin || !store.checkUserPassword(adminUser, password)) {
    return res.status(401).json({ ok: false, error: 'Email or password is incorrect' });
  }

  req.session.email = adminUser.email;
  req.session.name = adminUser.name;
  req.session.admin = true;
  req.session.firebaseUid = undefined;

  return req.session.save((err) => {
    if (err) {
      return res.status(500).json({ ok: false, error: 'Unable to persist session.' });
    }
    return res.status(200).json({ ok: true, redirect: '/admin' });
  });
});

function formatDisplayNameFromEmail(email: string): string {
  const localPart = (email.split('@')[0] || '').trim();
  const cleaned = localPart.replace(/[._-]+/g, ' ').replace(/\d+$/g, '').trim();
  const base = cleaned.length >= 2 ? cleaned : localPart;
  if (!base) return 'User';
  return base
    .split(/\s+/)
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
    .join(' ');
}

app.post('/auth/session', async (req: Request, res: Response) => {
  const idToken = typeof req.body?.idToken === 'string' ? req.body.idToken.trim() : '';
  const rawDisplayName =
    typeof req.body?.displayName === 'string' ? req.body.displayName.trim().slice(0, 60) : '';
  if (!idToken || idToken.length > 10000) {
    return res.status(400).json({ ok: false, error: 'Invalid authentication token.' });
  }

  try {
    const verified = await verifyFirebaseIdToken(idToken);
    if (!verified.email) {
      return res.status(401).json({ ok: false, error: 'Email or password is incorrect' });
    }

    if (!verified.emailVerified) {
      return res.status(403).json({
        ok: false,
        code: 'EMAIL_NOT_VERIFIED',
        email: verified.email,
        error: `We have sent you a verification email to ${verified.email}. Please verify it and log in.`,
      });
    }

    const adminEmails = getConfiguredAdminEmails();
    const isAdmin = adminEmails.includes(verified.email.toLowerCase());
    const displayName = rawDisplayName || formatDisplayNameFromEmail(verified.email);

    store.upsertFirebaseUser({
      name: displayName,
      email: verified.email,
      is_admin: isAdmin,
    });

    req.session.email = verified.email;
    req.session.name = displayName;
    req.session.firebaseUid = verified.uid;
    req.session.admin = isAdmin;

    req.session.save((err) => {
      if (err) {
        return res.status(500).json({ ok: false, error: 'Unable to persist session.' });
      }
      return res.status(200).json({ ok: true, redirect: isAdmin ? '/admin' : '/scan' });
    });
  } catch (err) {
    console.error('[auth] Firebase ID token verification failed:', err);
    return res.status(401).json({ ok: false, error: 'Email or password is incorrect' });
  }
});

app.get('/logout', (req: Request, res: Response) => {
  req.session.name = undefined;
  req.session.email = undefined;
  req.session.admin = undefined;
  req.session.firebaseUid = undefined;
  flash(req, 'You have been logged out securely.', 'success');
  res.redirect('/login');
});

// -----------------------------------------------------------------------------
// File Scanning & Analysis Routes
// -----------------------------------------------------------------------------
app.get('/scan', loginRequired, (_req: Request, res: Response) => {
  res.render('scan', {
    pageTitle: 'Malware Scan Console · VirusGuard',
    scan_result: null,
    filename: null,
    scan_meta: null,
    scan_record: null,
  });
});

app.get('/index', (_req: Request, res: Response) => {
  res.redirect('/scan');
});

app.get('/upload', (_req: Request, res: Response) => {
  res.redirect('/scan');
});

app.post(
  '/upload',
  loginRequired,
  (req: Request, res: Response, next: NextFunction) => {
    upload.single('file')(req, res, (err) => {
      if (err) {
        flash(req, 'File upload failed or exceeded the 32MB size limit.', 'danger');
        return res.redirect('/scan');
      }
      next();
    });
  },
  async (req: Request, res: Response) => {
    const file = req.file;

    if (!verifyCsrfToken(req)) {
      if (file?.path) deleteFile(file.path);
      flash(req, 'Session security token expired or invalid. Please try again.', 'error');
      return res.redirect('/scan');
    }

    if (!file || !file.originalname) {
      if (file?.path) deleteFile(file.path);
      flash(req, 'No file selected. Please select a valid file to analyze.', 'danger');
      return res.redirect('/scan');
    }

    const originalFilename = sanitizeFilename(file.originalname);

    if (!isAllowedFile(originalFilename)) {
      deleteFile(file.path);
      flash(
        req,
        'File type not supported. Please upload a binary, document, archive, or script.',
        'warning'
      );
      return res.redirect('/scan');
    }

    if (!getVtApiKey()) {
      deleteFile(file.path);
      flash(
        req,
        'VirusTotal API key is not configured. Add a valid VIRUSTOTAL_API_KEY in Settings → Secrets to enable multi-engine scanning.',
        'warning'
      );
      return res.redirect('/scan');
    }

    try {
      const fileSha256 = await calculateSha256(file.path);

      let vtStats: VtStats | null = null;
      let virusInfo: Record<string, VirusEngineResult> | null = null;

      // 1. Fast-Path: Check existing hash analysis on VirusTotal first
      const hashReport = await checkHashReport(fileSha256);
      if (hashReport) {
        vtStats = hashReport.stats || {};
        virusInfo = hashReport.results || {};
      } else {
        // 2. Live Scan: Upload file and poll VirusTotal
        const scanId = await scanFile(file.path);
        if (scanId) {
          const liveResult = await getScanResults(scanId);
          if (liveResult) {
            vtStats = liveResult.data.attributes.stats || {};
            virusInfo = liveResult.data.attributes.results || {};
          }
        }

        // 3. Post-upload fallback
        if (vtStats === null) {
          const retryHash = await checkHashReport(fileSha256);
          if (retryHash) {
            vtStats = retryHash.stats || {};
            virusInfo = retryHash.results || {};
          }
        }
      }

      if (vtStats === null) {
        flash(
          req,
          `Scanning timed out or could not be completed by VirusTotal for ${originalFilename}.`,
          'danger'
        );
        return res.redirect('/scan');
      }

      const maliciousCount = vtStats.malicious || 0;
      const suspiciousCount = vtStats.suspicious || 0;
      const harmlessCount = vtStats.harmless || 0;
      const undetectedCount = vtStats.undetected || 0;
      const totalEngines =
        maliciousCount + suspiciousCount + harmlessCount + undetectedCount;

      const scanMeta: ScanMeta = {
        malicious: maliciousCount,
        suspicious: suspiciousCount,
        harmless: harmlessCount,
        undetected: undetectedCount,
        total_engines: totalEngines,
        sha256: fileSha256,
      };

      const selectedFolderId =
        typeof req.body?.folder_id === 'string' && req.body.folder_id.trim()
          ? req.body.folder_id.trim().slice(0, 128)
          : null;

      const detectedThreatsSet = new Set<string>();
      if (virusInfo && typeof virusInfo === 'object') {
        for (const engineRes of Object.values(virusInfo)) {
          if (
            engineRes &&
            (engineRes.category === 'malicious' || engineRes.category === 'suspicious') &&
            engineRes.result
          ) {
            detectedThreatsSet.add(engineRes.result);
          }
        }
      }
      const detectedThreats = Array.from(detectedThreatsSet).slice(0, 8);

      if (maliciousCount > 0 || suspiciousCount > 0) {
        const explanations = await explainVirusInfo(virusInfo || {}, originalFilename);
        await sendAlert(file.path, virusInfo || {}, originalFilename);

        for (const [category, explanation] of explanations) {
          flash(req, explanation, category);
        }

        const overviewEntry = explanations.find(([cat]) => cat === 'Explain Virus');
        const vulnerabilitySummary =
          (overviewEntry && overviewEntry[1]) ||
          (detectedThreats.length > 0
            ? `Detected signatures: ${detectedThreats.join(', ')}`
            : `${maliciousCount + suspiciousCount} security engines flagged this file.`);

        return res.render('scan', {
          pageTitle: 'Malware Scan Console · VirusGuard',
          scan_result: 'virus',
          filename: originalFilename,
          scan_meta: scanMeta,
          scan_record: {
            scanToken: crypto.randomUUID(),
            name: originalFilename,
            folderId: selectedFolderId,
            sizeBytes: file.size,
            sha256: fileSha256,
            status: 'vulnerable',
            malicious: maliciousCount,
            suspicious: suspiciousCount,
            harmless: harmlessCount,
            undetected: undetectedCount,
            totalEngines,
            detectedThreats,
            summary: vulnerabilitySummary,
          },
        });
      } else {
        flash(req, `No security threats detected in ${originalFilename}.`, 'success');
        return res.render('scan', {
          pageTitle: 'Malware Scan Console · VirusGuard',
          scan_result: 'clean',
          filename: originalFilename,
          scan_meta: scanMeta,
          scan_record: {
            scanToken: crypto.randomUUID(),
            name: originalFilename,
            folderId: selectedFolderId,
            sizeBytes: file.size,
            sha256: fileSha256,
            status: 'safe',
            malicious: maliciousCount,
            suspicious: suspiciousCount,
            harmless: harmlessCount,
            undetected: undetectedCount,
            totalEngines,
            detectedThreats: [],
            summary: `Safe — No malware or vulnerability signatures detected across ${totalEngines} engines.`,
          },
        });
      }
    } catch (err) {
      if (err instanceof VtApiError) {
        const category = err.code === 'UPLOAD_FAILED' ? 'danger' : 'warning';
        flash(req, err.message, category);
      } else {
        console.warn('[upload] Unexpected scan failure:', err);
        flash(req, `Unable to complete analysis for ${originalFilename}. Please try again.`, 'danger');
      }
      return res.redirect('/scan');
    } finally {
      deleteFile(file.path);
    }
  }
);

// -----------------------------------------------------------------------------
// Administrative Control Panel
// -----------------------------------------------------------------------------
app.get('/admin', adminRequired, (req: Request, res: Response) => {
  const search = String(req.query.q || '').trim();
  const page = Number.parseInt(String(req.query.page || '1'), 10) || 1;

  let users = [...store.users].sort((a, b) => b.id - a.id);
  if (search) {
    const q = search.toLowerCase();
    users = users.filter(
      (u) => u.name.toLowerCase().includes(q) || u.email.toLowerCase().includes(q)
    );
  }

  const pagination = paginate(users, page, 10);
  const messages = [...store.contactMessages].sort((a, b) => b.id - a.id).slice(0, 20);

  res.render('admin', {
    pageTitle: 'Administrative Governance · VirusGuard',
    users: pagination.items,
    pagination,
    search,
    messages,
    total_messages: store.contactMessages.length,
    total_advisories: store.securityAdvisories.length,
    total_intel_updates: store.threatIntelUpdates.length,
  });
});

app.post('/admin/sync_threat_intel', adminRequired, async (req: Request, res: Response) => {
  try {
    const [newCnt, total] = await syncThreatIntelligence();
    flash(
      req,
      `Threat Intelligence Ingestion Complete: ${newCnt} updates added. Total catalog: ${total}.`,
      'success'
    );
  } catch (err) {
    flash(req, `Threat intelligence sync error: ${err}`, 'error');
  }
  res.redirect('/admin');
});

app.post('/api/sync-threat-intel', async (req: Request, res: Response) => {
  const cronSecret = (process.env.CRON_SECRET || '').trim();
  if (cronSecret) {
    const authHeader = req.get('X-Cron-Secret') || String(req.query.secret || '');
    if (authHeader !== cronSecret) {
      return res.status(401).json({ status: 'error', message: 'Unauthorized' });
    }
  }

  try {
    const [newCnt, total] = await syncThreatIntelligence();
    return res.status(200).json({
      status: 'success',
      new_updates_added: newCnt,
      total_updates: total,
      timestamp: new Date().toISOString(),
    });
  } catch (err) {
    return res.status(500).json({ status: 'error', message: String(err) });
  }
});

app.post('/admin/sync_advisories', adminRequired, async (req: Request, res: Response) => {
  try {
    const [newCnt, total] = await syncLatestAdvisories();
    flash(
      req,
      `Live Ingestion Complete: ${newCnt} new advisories fetched. Total catalog: ${total}.`,
      'success'
    );
  } catch (err) {
    flash(req, `Synchronization error: ${err}`, 'error');
  }
  res.redirect('/admin');
});

app.post('/api/sync-advisories', async (req: Request, res: Response) => {
  const cronSecret = (process.env.CRON_SECRET || '').trim();
  if (cronSecret) {
    const authHeader = req.get('X-Cron-Secret') || String(req.query.secret || '');
    if (authHeader !== cronSecret) {
      return res.status(401).json({ status: 'error', message: 'Unauthorized' });
    }
  }

  try {
    const [newCnt, total] = await syncLatestAdvisories();
    return res.status(200).json({
      status: 'success',
      new_advisories_added: newCnt,
      total_advisories: total,
      timestamp: new Date().toISOString(),
    });
  } catch (err) {
    return res.status(500).json({ status: 'error', message: String(err) });
  }
});

app.post('/delete_user/:userId', adminRequired, (req: Request, res: Response) => {
  const userId = Number.parseInt(String(req.params.userId), 10);
  const user = store.findUserById(userId);
  if (user) {
    if (user.email === req.session.email) {
      flash(req, 'You cannot delete your own active administrator account.', 'error');
      return res.redirect('/admin');
    }
    store.deleteUserById(userId);
    flash(req, `User ${user.name} was successfully removed.`, 'success');
  } else {
    flash(req, 'User not found.', 'error');
  }
  return res.redirect('/admin');
});

app.post('/delete_message/:messageId', adminRequired, (req: Request, res: Response) => {
  const messageId = Number.parseInt(String(req.params.messageId), 10);
  const removed = store.deleteContactMessageById(messageId);
  if (removed) {
    flash(req, 'Contact inquiry deleted.', 'success');
  }
  res.redirect('/admin');
});

// Start Automated Background Scheduler
startAdvisoryScheduler();

app.listen(PORT, HOST, () => {
  console.log(`[VirusGuard] Express server listening on http://${HOST}:${PORT}`);
});
