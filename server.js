const express = require('express');
const session = require('express-session');
const pgSession = require('connect-pg-simple')(session);
const { Pool } = require('pg');
const cors = require('cors');
const helmet = require('helmet');
const compression = require('compression');
const rateLimit = require('express-rate-limit');
const path = require('path');
const fs = require('fs');
const QRCode = require('qrcode');
const multer = require('multer');
const crypto = require('crypto');
const dns = require('dns').promises;
const net = require('net');

require('dotenv').config();

const app = express();
app.locals.googleSiteVerification = String(process.env.GOOGLE_SITE_VERIFICATION || '').trim();
const PORT = process.env.PORT || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET || 'change-this-session-secret';
const ADMIN_EMAIL = String(process.env.ADMIN_EMAIL || '').trim().toLowerCase();
const ADMIN_PASSWORD = String(process.env.ADMIN_PASSWORD || '');
const FREE_LINK_LIMIT = 3;
const PLAN_1_PRICE = Math.max(1, Number(process.env.PLAN_1_PRICE || 100));
const PLAN_3_PRICE = Math.max(1, Number(process.env.PLAN_3_PRICE || 250));
const PLAN_1_USD = Number(process.env.PLAN_1_USD || 0.81);
const PLAN_3_USD = Number(process.env.PLAN_3_USD || 2.02);
const PLAN_12_PRICE = Math.max(1, Number(process.env.PLAN_12_PRICE || 550));
const PLAN_12_USD = Number(process.env.PLAN_12_USD || 4.45);
const BKASH_NUMBER = String(process.env.BKASH_NUMBER || '').trim();
const NAGAD_NUMBER = String(process.env.NAGAD_NUMBER || '').trim();
const BINANCE_ID = String(process.env.BINANCE_ID || '').trim();
const API_RATE_LIMIT = Math.max(10, Number(process.env.API_RATE_LIMIT || 120));
const API_USER_DAILY_LIMIT = Math.max(100, Number(process.env.API_USER_DAILY_LIMIT || 10000));
const AUTO_BACKUP_HOURS = Math.max(1, Number(process.env.AUTO_BACKUP_HOURS || 24));
const BLOCKED_DOMAINS = String(process.env.BLOCKED_DOMAINS || '')
  .split(',').map(v => v.trim().toLowerCase()).filter(Boolean);

const IPINFO_TOKEN = String(process.env.IPINFO_TOKEN || '').trim();
const GEO_LOOKUP_TIMEOUT_MS = Math.max(300, Number(process.env.GEO_LOOKUP_TIMEOUT_MS || 1200));
const GEO_CACHE_TTL_MS = Math.max(60000, Number(process.env.GEO_CACHE_TTL_MS || 21600000)); // 6 hours
const geoCache = new Map();


const avatarUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 1 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    if (String(file.mimetype || '').toLowerCase() !== 'image/png') return cb(new Error('Profile photo must be a PNG file'));
    cb(null, true);
  }
});

const paymentUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 2 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    if (!/^image\/(png|jpe?g|webp)$/i.test(file.mimetype || '')) {
      return cb(new Error('Payment screenshot must be PNG, JPG or WEBP'));
    }
    cb(null, true);
  }
});

app.set('trust proxy', 1);

// ===== DOMAIN CONFIG =====
const BASE_URL = (process.env.BASE_URL || 'https://thispersonisbrandshortner.fun').replace(/\/$/, '');
const BASE_HOST = new URL(BASE_URL).hostname.toLowerCase();
const X_CLIENT_ID=String(process.env.X_CLIENT_ID||'').trim();
const X_CLIENT_SECRET=String(process.env.X_CLIENT_SECRET||'').trim();
const X_REDIRECT_URI=String(process.env.X_REDIRECT_URI||`${BASE_URL}/x/oauth/callback`).trim();
const X_AUTHORIZE_URL='https://x.com/i/oauth2/authorize';
const X_TOKEN_URL='https://api.x.com/2/oauth2/token';
const X_API_BASE='https://api.x.com/2';
const X_SCOPES='tweet.read tweet.write users.read offline.access';
const CUSTOM_DOMAINS = [
  process.env.DOMAIN_1, process.env.DOMAIN_2, process.env.DOMAIN_3,
  process.env.DOMAIN_4, process.env.DOMAIN_5, process.env.DOMAIN_6,
  process.env.DOMAIN_7, process.env.DOMAIN_8, process.env.DOMAIN_9, process.env.DOMAIN_10
].filter(Boolean)
  .map(d => String(d).trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '').toLowerCase())
  .filter((d, i, arr) => d && d !== BASE_HOST && arr.indexOf(d) === i);
const AVAILABLE_DOMAINS = [BASE_HOST, ...CUSTOM_DOMAINS];

// Free plan is intentionally locked to one domain only.
// Premium users can use every enabled domain.
const FREE_PLAN_DOMAINS = new Set([
  'thispersonisbrandshortner.world'
]);

const PREVIEW_DESCRIPTION = process.env.PREVIEW_DESCRIPTION || 'Fast, clean and secure short links powered by THIS PERSON IS BRAND.';

// ===== VIEW ENGINE / STATIC =====
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.static(path.join(__dirname, 'public')));
app.use(async (req,res,next)=>{
  res.locals.announcement=await getActiveAnnouncement();
  next();
});

// ===== MIDDLEWARE =====
app.use(helmet({ contentSecurityPolicy: false, crossOriginEmbedderPolicy: false }));
app.use(compression());
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 150,
  standardHeaders: true,
  legacyHeaders: false,
  // Small, read-only polling endpoints are independently protected by session
  // binding/admin authentication and must not exhaust a normal user's API quota.
  skip: req => ['/api/device/pending-status','/api/live-stats','/api/admin/live-stats','/api/admin/device-requests'].includes(String(req.originalUrl||'').split('?')[0])
});
app.use('/api/', limiter);
const apiV1Limiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: API_RATE_LIMIT,
  standardHeaders: true,
  legacyHeaders: false
});
app.use('/api/v1/', apiV1Limiter);

// ===== POSTGRESQL: APP DATA + SESSIONS =====
const dbUrl = (process.env.DATABASE_URL || '').trim();
if (!dbUrl) {
  console.error('❌ DATABASE_URL is required for V6 Full PostgreSQL.');
  console.error('Set DATABASE_URL in the Railway website service, then redeploy.');
  process.exit(1);
}
const isRailwayInternal = /\.railway\.internal(?::\d+)?\//i.test(dbUrl);
const pool = new Pool({
  connectionString: dbUrl,
  ssl: isRailwayInternal ? false : { rejectUnauthorized: false },
  max: 12,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

pool.on('error', err => console.error('PostgreSQL pool error:', err.message));

// ===== V7.47 REDIRECT RELIABILITY / CACHE =====
const REDIRECT_CACHE_TTL_MS = Math.max(3000, Number(process.env.REDIRECT_CACHE_TTL_MS || 15000));
const REDIRECT_CACHE_MAX = Math.max(100, Number(process.env.REDIRECT_CACHE_MAX || 5000));
const redirectCache = new Map();
const recentRealClickSignatures = new Map();
const redirectPerf = {
  startedAt: Date.now(),
  requests: 0,
  cacheHits: 0,
  cacheMisses: 0,
  dbRetries: 0,
  dbFailures: 0,
  lookupTotalMs: 0,
  lookupSamples: 0,
  duplicateFiltered: 0
};

function redirectCacheKey(domain, code){
  return `${normalizeHost(domain)}::${String(code||'')}`;
}
function getCachedRedirect(domain,code){
  const key=redirectCacheKey(domain,code);
  const item=redirectCache.get(key);
  if(!item) return null;
  if(item.expiresAt<=Date.now()){
    redirectCache.delete(key);
    return null;
  }
  // Simple LRU touch.
  redirectCache.delete(key);
  redirectCache.set(key,item);
  return item.row;
}
function setCachedRedirect(domain,code,row){
  const key=redirectCacheKey(domain,code);
  redirectCache.delete(key);
  redirectCache.set(key,{row,expiresAt:Date.now()+REDIRECT_CACHE_TTL_MS});
  while(redirectCache.size>REDIRECT_CACHE_MAX){
    const first=redirectCache.keys().next().value;
    if(first===undefined) break;
    redirectCache.delete(first);
  }
}
function invalidateRedirectCache(domain,code){
  redirectCache.delete(redirectCacheKey(domain,code));
}
function isTransientDbError(err){
  const message=String(err?.message||err||'').toLowerCase();
  const code=String(err?.code||'').toUpperCase();
  return ['ECONNRESET','ECONNREFUSED','ETIMEDOUT','57P01','57P02','57P03','08000','08003','08006'].includes(code) ||
    /connection terminated|connection reset|socket hang up|server closed the connection|terminating connection|timeout/.test(message);
}
async function redirectQueryWithRetry(text,params,retries=2){
  let lastErr;
  for(let attempt=0;attempt<=retries;attempt++){
    try{
      return await pool.query(text,params);
    }catch(err){
      lastErr=err;
      if(!isTransientDbError(err) || attempt>=retries){
        redirectPerf.dbFailures++;
        throw err;
      }
      redirectPerf.dbRetries++;
      await new Promise(r=>setTimeout(r,80*(attempt+1)));
    }
  }
  throw lastErr;
}
async function findRedirectRow(domain,code){
  redirectPerf.requests++;
  const t0=Date.now();
  const cached=getCachedRedirect(domain,code);
  if(cached){
    redirectPerf.cacheHits++;
    redirectPerf.lookupTotalMs += (Date.now()-t0);
    redirectPerf.lookupSamples++;
    return cached;
  }
  redirectPerf.cacheMisses++;
  const q=await redirectQueryWithRetry(
    'SELECT * FROM links WHERE selected_domain=$1 AND short_code=$2 AND is_active=TRUE LIMIT 1',
    [normalizeHost(domain),String(code||'')]
  );
  redirectPerf.lookupTotalMs += (Date.now()-t0);
  redirectPerf.lookupSamples++;
  if(!q.rowCount) return null;
  setCachedRedirect(domain,code,q.rows[0]);
  return q.rows[0];
}
function isDuplicateRealClick(linkId,ip,ua){
  const now=Date.now();
  const signature=`${linkId}|${String(ip||'')}|${String(ua||'').slice(0,220)}`;
  const previous=recentRealClickSignatures.get(signature)||0;
  recentRealClickSignatures.set(signature,now);
  // Keep map bounded and prune old entries opportunistically.
  if(recentRealClickSignatures.size>15000){
    const cutoff=now-60000;
    for(const [k,v] of recentRealClickSignatures){
      if(v<cutoff) recentRealClickSignatures.delete(k);
      if(recentRealClickSignatures.size<=10000) break;
    }
  }
  const duplicate=previous && (now-previous)<8000;
  if(duplicate) redirectPerf.duplicateFiltered++;
  return !!duplicate;
}
function getRedirectPerfStats(){
  const total=redirectPerf.cacheHits+redirectPerf.cacheMisses;
  return {
    cacheSize:redirectCache.size,
    cacheHitRate:total?Math.round((redirectPerf.cacheHits/total)*1000)/10:0,
    cacheHits:redirectPerf.cacheHits,
    cacheMisses:redirectPerf.cacheMisses,
    dbRetries:redirectPerf.dbRetries,
    dbFailures:redirectPerf.dbFailures,
    duplicateFiltered:redirectPerf.duplicateFiltered,
    avgLookupMs:redirectPerf.lookupSamples?Math.round((redirectPerf.lookupTotalMs/redirectPerf.lookupSamples)*10)/10:0,
    uptimeMinutes:Math.floor((Date.now()-redirectPerf.startedAt)/60000)
  };
}


const sessionStore = new pgSession({
  pool,
  tableName: 'user_sessions',
  createTableIfMissing: true,
  pruneSessionInterval: 60 * 15,
  errorLog: err => console.error('PostgreSQL session store error:', err)
});

app.use(session({
  store: sessionStore,
  proxy: true,
  name: 'tpib.sid',
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: {
    maxAge: 1000 * 60 * 60 * 24 * 30,
    secure: process.env.NODE_ENV === 'production',
    httpOnly: true,
    sameSite: 'lax'
  }
}));

// Stable browser-installation token. Cookie is preferred; the signed PostgreSQL
// session is a fallback if a browser extension/privacy setting strips this cookie.
// This is a browser ID, not a hardware serial number.
app.use((req,res,next)=>{
  try {
    const cookieHeader=String(req.headers.cookie||'');
    const match=cookieHeader.match(/(?:^|;\s*)tpib\.device=([^;]+)/);
    let token='',cookieTokenValid=false;
    if(match){
      try { token=decodeURIComponent(match[1]).trim(); } catch(_) { token=''; }
      cookieTokenValid=/^[A-Za-z0-9_-]{40,60}$/.test(token);
      if(!cookieTokenValid) token='';
    }
    if(!token && /^[A-Za-z0-9_-]{40,60}$/.test(String(req.session?.deviceToken||''))) {
      token=String(req.session.deviceToken);
    }
    if(!token) token=crypto.randomBytes(32).toString('base64url');

    // Replace malformed/expired cookie values even when a session fallback exists.
    const shouldSetCookie=!cookieTokenValid || !match;
    if(shouldSetCookie){
      res.cookie('tpib.device',token,{
        maxAge:1000*60*60*24*365, httpOnly:true, sameSite:'lax',
        secure:!!(req.secure || String(req.get('x-forwarded-proto')||'').split(',')[0].trim()==='https'),
        path:'/'
      });
    }
    if(req.session) req.session.deviceToken=token;
    req.deviceToken=token;
    req.deviceTokenHash=sha256(token);
    next();
  } catch(err) {
    console.error('Device token middleware error:',err.message);
    next(err);
  }
});

app.use(async(req,res,next)=>{
  try{
    const p=String(req.path||'/');
    if(p==='/health' || p==='/favicon.ico' || p.startsWith('/admin')) return next();
    // V7.41: the admin website account (ADMIN_EMAIL / is_admin) can use the full site during maintenance.
    // This lets the admin verify updates before reopening the website for everyone else.
    if(await getAdminState(req)) return next();
    if(!(await isSiteMaintenanceOn())) return next();
    res.set('Cache-Control','no-store, no-cache, must-revalidate');
    if(p.startsWith('/api/')) return res.status(503).json({error:'Website under maintenance',maintenance:true});
    const maintenanceDetails=await getMaintenancePublicDetails();
    return res.status(503).send(maintenanceHtml(maintenanceDetails));
  }catch(e){
    console.error('Maintenance middleware error:',e.message);
    next();
  }
});


async function initDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      telegram_id TEXT UNIQUE NOT NULL,
      username TEXT NOT NULL DEFAULT '',
      first_name TEXT NOT NULL DEFAULT '',
      last_name TEXT NOT NULL DEFAULT '',
      display_name TEXT NOT NULL DEFAULT '',
      email TEXT NOT NULL DEFAULT '',
      profile_photo TEXT NOT NULL DEFAULT '',
      timezone TEXT NOT NULL DEFAULT 'Asia/Dhaka',
      account_status TEXT NOT NULL DEFAULT 'active',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      last_login TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      total_links INTEGER NOT NULL DEFAULT 0,
      total_clicks BIGINT NOT NULL DEFAULT 0,
      is_admin BOOLEAN NOT NULL DEFAULT FALSE
    );

    CREATE TABLE IF NOT EXISTS links (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      selected_domain TEXT NOT NULL,
      original_url TEXT NOT NULL,
      short_code TEXT NOT NULL,
      custom_slug TEXT,
      title TEXT NOT NULL DEFAULT '',
      clicks BIGINT NOT NULL DEFAULT 0,
      is_active BOOLEAN NOT NULL DEFAULT TRUE,
      is_expired BOOLEAN NOT NULL DEFAULT FALSE,
      expires_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(selected_domain, short_code)
    );

    CREATE TABLE IF NOT EXISTS clicks (
      id BIGSERIAL PRIMARY KEY,
      link_id BIGINT NOT NULL REFERENCES links(id) ON DELETE CASCADE,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      ip_address TEXT NOT NULL DEFAULT '',
      user_agent TEXT NOT NULL DEFAULT '',
      device TEXT NOT NULL DEFAULT 'Unknown',
      browser TEXT NOT NULL DEFAULT 'Unknown',
      os TEXT NOT NULL DEFAULT 'Unknown',
      country TEXT NOT NULL DEFAULT 'Unknown',
      country_code TEXT NOT NULL DEFAULT 'XX',
      city TEXT NOT NULL DEFAULT '',
      region TEXT NOT NULL DEFAULT '',
      referrer TEXT NOT NULL DEFAULT '',
      is_bot BOOLEAN NOT NULL DEFAULT FALSE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS online_users (
      user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      username TEXT NOT NULL DEFAULT '',
      display_name TEXT NOT NULL DEFAULT '',
      last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS site_visitors (
      visitor_id TEXT PRIMARY KEY,
      user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
      ip_address TEXT NOT NULL DEFAULT '',
      user_agent TEXT NOT NULL DEFAULT '',
      first_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      page_views BIGINT NOT NULL DEFAULT 1,
      last_path TEXT NOT NULL DEFAULT '/',
      country TEXT NOT NULL DEFAULT 'Unknown',
      country_code TEXT NOT NULL DEFAULT 'XX'
    );
    CREATE INDEX IF NOT EXISTS idx_site_visitors_last_seen ON site_visitors(last_seen);


    ALTER TABLE users ADD COLUMN IF NOT EXISTS plan_type TEXT NOT NULL DEFAULT 'free';
    ALTER TABLE users ADD COLUMN IF NOT EXISTS premium_until TIMESTAMPTZ;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS blocked_reason TEXT NOT NULL DEFAULT '';

    ALTER TABLE users ADD COLUMN IF NOT EXISTS lifetime_links_created INTEGER NOT NULL DEFAULT 0;
    UPDATE users
    SET lifetime_links_created = GREATEST(lifetime_links_created, total_links);


    CREATE TABLE IF NOT EXISTS payments (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      plan_months INTEGER NOT NULL CHECK (plan_months IN (1,3)),
      amount INTEGER NOT NULL,
      method TEXT NOT NULL,
      transaction_id TEXT NOT NULL UNIQUE,
      screenshot BYTEA,
      screenshot_mime TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'pending',
      admin_note TEXT NOT NULL DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      reviewed_at TIMESTAMPTZ
    );

    CREATE INDEX IF NOT EXISTS idx_payments_user_id ON payments(user_id);
    CREATE INDEX IF NOT EXISTS idx_payments_status ON payments(status);

    ALTER TABLE users ADD COLUMN IF NOT EXISTS api_key_hash TEXT;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS api_key_prefix TEXT NOT NULL DEFAULT '';
    ALTER TABLE users ADD COLUMN IF NOT EXISTS api_key_created_at TIMESTAMPTZ;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS api_enabled BOOLEAN NOT NULL DEFAULT FALSE;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS api_admin_enabled BOOLEAN NOT NULL DEFAULT TRUE;

    ALTER TABLE links ADD COLUMN IF NOT EXISTS password_hash TEXT;
    ALTER TABLE links ADD COLUMN IF NOT EXISTS password_enabled BOOLEAN NOT NULL DEFAULT FALSE;
    ALTER TABLE links ADD COLUMN IF NOT EXISTS link_type TEXT NOT NULL DEFAULT 'standard';
    ALTER TABLE links ADD COLUMN IF NOT EXISTS google_output_type TEXT NOT NULL DEFAULT 'google_share';
    ALTER TABLE links ADD COLUMN IF NOT EXISTS auto_update_url TEXT;
    ALTER TABLE links ADD COLUMN IF NOT EXISTS auto_update_threshold INTEGER;
    ALTER TABLE links ADD COLUMN IF NOT EXISTS auto_update_enabled BOOLEAN NOT NULL DEFAULT FALSE;
    ALTER TABLE links ADD COLUMN IF NOT EXISTS auto_update_start_clicks BIGINT NOT NULL DEFAULT 0;
    ALTER TABLE links ADD COLUMN IF NOT EXISTS auto_update_switched_at TIMESTAMPTZ;

    CREATE TABLE IF NOT EXISTS redeem_codes (
      id BIGSERIAL PRIMARY KEY,
      code TEXT UNIQUE NOT NULL,
      premium_days INTEGER NOT NULL CHECK (premium_days > 0),
      max_uses INTEGER NOT NULL CHECK (max_uses > 0),
      is_active BOOLEAN NOT NULL DEFAULT TRUE,
      created_by TEXT NOT NULL DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS redeem_code_uses (
      id BIGSERIAL PRIMARY KEY,
      redeem_code_id BIGINT NOT NULL REFERENCES redeem_codes(id) ON DELETE CASCADE,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      redeemed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(redeem_code_id,user_id)
    );
    CREATE INDEX IF NOT EXISTS idx_redeem_code_uses_code ON redeem_code_uses(redeem_code_id);
    CREATE INDEX IF NOT EXISTS idx_redeem_code_uses_user ON redeem_code_uses(user_id);

    CREATE TABLE IF NOT EXISTS site_settings (
      setting_key TEXT PRIMARY KEY,
      setting_value TEXT NOT NULL DEFAULT '',
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_by TEXT NOT NULL DEFAULT ''
    );
    INSERT INTO site_settings(setting_key,setting_value)
    VALUES('maintenance_mode','off')
    ON CONFLICT(setting_key) DO NOTHING;
    INSERT INTO site_settings(setting_key,setting_value) VALUES('maintenance_message','') ON CONFLICT(setting_key) DO NOTHING;
    INSERT INTO site_settings(setting_key,setting_value) VALUES('maintenance_eta','') ON CONFLICT(setting_key) DO NOTHING;
    INSERT INTO site_settings(setting_key,setting_value) VALUES('maintenance_until','') ON CONFLICT(setting_key) DO NOTHING;
    INSERT INTO site_settings(setting_key,setting_value) VALUES('x_access_token','') ON CONFLICT(setting_key) DO NOTHING;
    INSERT INTO site_settings(setting_key,setting_value) VALUES('x_refresh_token','') ON CONFLICT(setting_key) DO NOTHING;
    INSERT INTO site_settings(setting_key,setting_value) VALUES('x_token_expires_at','') ON CONFLICT(setting_key) DO NOTHING;
    INSERT INTO site_settings(setting_key,setting_value) VALUES('x_username','') ON CONFLICT(setting_key) DO NOTHING;
    INSERT INTO site_settings(setting_key,setting_value) VALUES('x_user_id','') ON CONFLICT(setting_key) DO NOTHING;
    INSERT INTO site_settings(setting_key,setting_value) VALUES('x_tool_maintenance','off') ON CONFLICT(setting_key) DO NOTHING;
    INSERT INTO site_settings(setting_key,setting_value) VALUES('canva_tool_maintenance','off') ON CONFLICT(setting_key) DO NOTHING;

    CREATE TABLE IF NOT EXISTS notifications (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      title TEXT NOT NULL,
      message TEXT NOT NULL,
      type TEXT NOT NULL DEFAULT 'info',
      is_read BOOLEAN NOT NULL DEFAULT FALSE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS admin_audit_logs (
      id BIGSERIAL PRIMARY KEY,
      admin_email TEXT NOT NULL DEFAULT '',
      action TEXT NOT NULL,
      target_type TEXT NOT NULL DEFAULT '',
      target_id TEXT NOT NULL DEFAULT '',
      details TEXT NOT NULL DEFAULT '',
      ip_address TEXT NOT NULL DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS domain_settings (
      domain TEXT PRIMARY KEY,
      enabled BOOLEAN NOT NULL DEFAULT TRUE,
      maintenance BOOLEAN NOT NULL DEFAULT FALSE,
      last_health TEXT NOT NULL DEFAULT 'unknown',
      last_checked_at TIMESTAMPTZ
    );

    CREATE TABLE IF NOT EXISTS app_backups (
      id BIGSERIAL PRIMARY KEY,
      backup_data JSONB NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      created_by TEXT NOT NULL DEFAULT 'automatic'
    );

    CREATE TABLE IF NOT EXISTS announcements (
      id BIGSERIAL PRIMARY KEY,
      message TEXT NOT NULL,
      is_active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS idx_notifications_user_created ON notifications(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_notifications_user_unread ON notifications(user_id, is_read);
    CREATE INDEX IF NOT EXISTS idx_audit_created ON admin_audit_logs(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_backups_created ON app_backups(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_announcements_active ON announcements(is_active, updated_at DESC);

    CREATE INDEX IF NOT EXISTS idx_links_user_id ON links(user_id);
    CREATE INDEX IF NOT EXISTS idx_links_domain_code ON links(selected_domain, short_code);
    CREATE INDEX IF NOT EXISTS idx_clicks_user_id ON clicks(user_id);
    CREATE INDEX IF NOT EXISTS idx_clicks_link_id ON clicks(link_id);
    CREATE INDEX IF NOT EXISTS idx_clicks_created_at ON clicks(created_at);
    CREATE INDEX IF NOT EXISTS idx_online_last_seen ON online_users(last_seen);

    CREATE TABLE IF NOT EXISTS user_devices (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      device_code TEXT NOT NULL UNIQUE,
      token_hash TEXT NOT NULL,
      device_label TEXT NOT NULL DEFAULT 'Unknown browser',
      user_agent TEXT NOT NULL DEFAULT '',
      ip_address TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','revoked')),
      first_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      approved_at TIMESTAMPTZ,
      approved_by TEXT NOT NULL DEFAULT '',
      UNIQUE(user_id,token_hash)
    );
    CREATE INDEX IF NOT EXISTS idx_user_devices_user_status ON user_devices(user_id,status,last_seen DESC);
    CREATE UNIQUE INDEX IF NOT EXISTS idx_one_approved_device_per_user ON user_devices(user_id) WHERE status='approved';

    CREATE TABLE IF NOT EXISTS profile_avatars (
      user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      image_png BYTEA NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    ALTER TABLE payments ADD COLUMN IF NOT EXISTS device_code TEXT NOT NULL DEFAULT '';

    ALTER TABLE links ADD COLUMN IF NOT EXISTS folder_id BIGINT;
    ALTER TABLE links ADD COLUMN IF NOT EXISTS tags TEXT[] NOT NULL DEFAULT '{}';
    ALTER TABLE links ADD COLUMN IF NOT EXISTS security_status TEXT NOT NULL DEFAULT 'unchecked';
    ALTER TABLE links ADD COLUMN IF NOT EXISTS security_threats TEXT[] NOT NULL DEFAULT '{}';
    ALTER TABLE links ADD COLUMN IF NOT EXISTS security_checked_at TIMESTAMPTZ;

    CREATE TABLE IF NOT EXISTS link_folders (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      color TEXT NOT NULL DEFAULT '#7868ff',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(user_id,name)
    );
    ALTER TABLE links DROP CONSTRAINT IF EXISTS links_folder_id_fkey;
    ALTER TABLE links ADD CONSTRAINT links_folder_id_fkey FOREIGN KEY(folder_id) REFERENCES link_folders(id) ON DELETE SET NULL;
    CREATE INDEX IF NOT EXISTS idx_link_folders_user ON link_folders(user_id,created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_links_folder ON links(folder_id);

    CREATE TABLE IF NOT EXISTS abuse_reports (
      id BIGSERIAL PRIMARY KEY,
      reporter_user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
      link_id BIGINT REFERENCES links(id) ON DELETE SET NULL,
      reported_url TEXT NOT NULL DEFAULT '',
      reason TEXT NOT NULL,
      details TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','reviewed','blocked','dismissed')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      reviewed_at TIMESTAMPTZ,
      reviewed_by TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS idx_abuse_reports_status ON abuse_reports(status,created_at DESC);

    CREATE TABLE IF NOT EXISTS link_click_milestones (
      link_id BIGINT NOT NULL REFERENCES links(id) ON DELETE CASCADE,
      milestone BIGINT NOT NULL,
      notified_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY(link_id,milestone)
    );

    CREATE TABLE IF NOT EXISTS api_usage_daily (
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      usage_date DATE NOT NULL DEFAULT CURRENT_DATE,
      request_count INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY(user_id,usage_date)
    );

    CREATE TABLE IF NOT EXISTS link_health_checks (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      checked_url TEXT NOT NULL,
      dns_status TEXT NOT NULL DEFAULT 'unknown',
      security_status TEXT NOT NULL DEFAULT 'not_configured',
      checked_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_link_health_user ON link_health_checks(user_id,checked_at DESC);
  `);
  for (const domain of AVAILABLE_DOMAINS) {
    await pool.query(`INSERT INTO domain_settings(domain,enabled,maintenance)
      VALUES($1,TRUE,FALSE) ON CONFLICT(domain) DO NOTHING`, [normalizeHost(domain)]);
  }
  console.log('✅ Full app database tables ready: users, links, clicks, online_users, user_devices, profile_avatars, payments, api, notifications, audit, domains, backups, redeem, settings');
  console.log(`🌍 Geo detection: Cloudflare headers + real forwarded IP + geoip-lite${IPINFO_TOKEN ? ' + IPinfo' : ''}`);
}


let maintenanceCache={value:false,at:0};
async function isSiteMaintenanceOn(force=false){
  const now=Date.now();
  if(!force && now-maintenanceCache.at<1500) return maintenanceCache.value;

  try{
    const q=await pool.query(
      "SELECT setting_key,setting_value FROM site_settings WHERE setting_key IN ('maintenance_mode','maintenance_until')"
    );

    const state={maintenance_mode:'off',maintenance_until:''};
    q.rows.forEach(r=>{ state[r.setting_key]=String(r.setting_value||''); });

    let enabled=String(state.maintenance_mode||'').toLowerCase()==='on';
    const untilRaw=String(state.maintenance_until||'').trim();

    if(enabled && untilRaw){
      const untilMs=Date.parse(untilRaw);
      if(Number.isFinite(untilMs) && untilMs<=now){
        await pool.query(`
          INSERT INTO site_settings(setting_key,setting_value,updated_at,updated_by)
          VALUES('maintenance_mode','off',NOW(),'auto-resume')
          ON CONFLICT(setting_key) DO UPDATE SET
            setting_value='off',updated_at=NOW(),updated_by='auto-resume'
        `);
        await pool.query(`
          INSERT INTO site_settings(setting_key,setting_value,updated_at,updated_by)
          VALUES('maintenance_until','',NOW(),'auto-resume')
          ON CONFLICT(setting_key) DO UPDATE SET
            setting_value='',updated_at=NOW(),updated_by='auto-resume'
        `);
        enabled=false;
      }
    }

    maintenanceCache={value:enabled,at:now};
    return enabled;
  }catch(e){
    console.error('Maintenance state read error:',e.message);
    return false;
  }
}
async function getMaintenancePublicDetails(){
  try{
    const q=await pool.query("SELECT setting_key,setting_value FROM site_settings WHERE setting_key IN ('maintenance_message','maintenance_eta','maintenance_until')");
    const data={message:'',eta:'',until:''};
    q.rows.forEach(r=>{
      if(r.setting_key==='maintenance_message') data.message=String(r.setting_value||'').trim();
      if(r.setting_key==='maintenance_eta') data.eta=String(r.setting_value||'').trim();
      if(r.setting_key==='maintenance_until') data.until=String(r.setting_value||'').trim();
    });
    return data;
  }catch(e){
    console.error('Maintenance details read error:',e.message);
    return {message:'',eta:'',until:''};
  }
}
function maintenanceHtml(meta={}){
  const esc=(s)=>String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#039;');
  const message=esc(meta.message||'');
  const eta=esc(meta.eta||'');
  const untilRaw=String(meta.until||'').trim();
  const untilSafe=esc(untilRaw);

  const optionalMessage=message?`<div class="note"><strong>Update</strong><span>${message}</span></div>`:'';
  const optionalEta=eta?`<div class="eta"><span>⏱ Expected restore</span><strong>${eta}</strong></div>`:'';
  const countdownBox=untilRaw?`
    <div class="countdown-wrap">
      <span class="countdown-label">AUTO RESUME IN</span>
      <div id="maintenanceCountdown" class="countdown" data-until="${untilSafe}">Calculating...</div>
      <small id="maintenanceResumeAt"></small>
    </div>`:'';

  return `<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="15">
<title>Website Under Maintenance</title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:22px;font-family:Inter,Arial,sans-serif;color:#eef4ff;background:radial-gradient(circle at 20% 20%,rgba(108,99,255,.22),transparent 32%),radial-gradient(circle at 80% 80%,rgba(39,215,255,.12),transparent 34%),#070d1f}
.card{width:min(680px,100%);padding:34px 26px;border-radius:26px;text-align:center;background:rgba(18,28,58,.92);border:1px solid rgba(140,160,255,.22);box-shadow:0 30px 90px rgba(0,0,0,.48)}
.icon{font-size:52px}
.brand{margin:12px 0 4px;font-weight:900;letter-spacing:.02em;color:#9fe9ff}
.card h1{font-size:clamp(28px,6vw,46px);margin:10px 0}
.card p{color:#aebbd5;line-height:1.7;margin:10px auto;max-width:540px}
.pill{display:inline-flex;gap:8px;align-items:center;margin-top:16px;padding:9px 14px;border-radius:999px;color:#ffe59a;background:rgba(255,205,80,.08);border:1px solid rgba(255,205,80,.18);font-weight:800;font-size:13px}
.dot{width:8px;height:8px;border-radius:50%;background:#ffd45c;box-shadow:0 0 14px #ffd45c;animation:p 1.3s infinite}
@keyframes p{50%{opacity:.35}}
.eta,.note{margin:16px auto 0;max-width:520px;padding:13px 15px;border-radius:14px;background:rgba(255,255,255,.045);border:1px solid rgba(255,255,255,.09);display:flex;align-items:center;justify-content:center;gap:10px;flex-wrap:wrap}
.eta span,.note strong{color:#9fe9ff}.eta strong{color:#fff}.note span{color:#d8e2f7}
.countdown-wrap{margin:18px auto 0;max-width:520px;padding:17px;border-radius:18px;background:linear-gradient(135deg,rgba(108,99,255,.13),rgba(39,215,255,.07));border:1px solid rgba(120,150,255,.18)}
.countdown-label{display:block;font-size:11px;font-weight:900;letter-spacing:.18em;color:#9fe9ff}
.countdown{margin:7px 0 4px;font-size:clamp(28px,8vw,48px);font-weight:950;letter-spacing:.02em;color:#fff;font-variant-numeric:tabular-nums;text-shadow:0 0 24px rgba(87,204,255,.2)}
.countdown-wrap small{margin:0;color:#8ea0c2}
.contact{margin-top:18px;padding-top:16px;border-top:1px solid rgba(255,255,255,.08);color:#93a3c2}
.contact a{display:inline-flex;align-items:center;gap:7px;margin-top:8px;padding:9px 14px;border-radius:999px;text-decoration:none;color:#fff;background:#168bd2;font-weight:800}
small{display:block;margin-top:18px;color:#7181a3}
</style>
</head>
<body>
<main class="card">
<div class="icon">🛠️</div>
<div class="brand">THIS PERSON IS BRAND SHORTLINK</div>
<h1>Website Under Maintenance</h1>
<p>We are currently performing maintenance and improvements. The website, API and all short links are temporarily paused. Nothing has been deleted.</p>
${optionalMessage}
${optionalEta}
${countdownBox}
<div class="pill"><span class="dot"></span> Maintenance in progress</div>
<div class="contact">Need an update?<br><a href="https://t.me/thispersonisbrand537" target="_blank" rel="noopener noreferrer">✈ Message Admin @thispersonisbrand537</a></div>
<small>This page checks again automatically every 15 seconds.</small>
</main>
<script>
(function(){
  var el=document.getElementById('maintenanceCountdown');
  if(!el)return;

  var raw=el.getAttribute('data-until')||'';
  var target=Date.parse(raw);
  var resumeAt=document.getElementById('maintenanceResumeAt');

  function pad(n){return String(n).padStart(2,'0');}
  function tick(){
    if(!Number.isFinite(target)){
      el.textContent='Scheduled';
      return;
    }

    if(resumeAt){
      try{resumeAt.textContent='Scheduled: '+new Date(target).toLocaleString();}catch(_){}
    }

    var left=target-Date.now();
    if(left<=0){
      el.textContent='00:00:00';
      setTimeout(function(){window.location.reload();},700);
      return;
    }

    var total=Math.floor(left/1000);
    var days=Math.floor(total/86400);
    var hours=Math.floor((total%86400)/3600);
    var mins=Math.floor((total%3600)/60);
    var secs=total%60;

    el.textContent=(days>0?days+'d ':'')+pad(hours)+':'+pad(mins)+':'+pad(secs);
  }

  tick();
  setInterval(tick,1000);
})();
</script>
</body>
</html>`;
}

function toIso(v) { return v ? new Date(v).toISOString() : null; }
function mapUser(r) {
  if (!r) return null;
  return {
    id: Number(r.id), telegramId: r.telegram_id, username: r.username,
    firstName: r.first_name, lastName: r.last_name, displayName: r.display_name,
    email: r.email, profilePhoto: r.profile_photo, timezone: r.timezone,
    accountStatus: r.account_status, createdAt: toIso(r.created_at), lastLogin: toIso(r.last_login),
    totalLinks: Number(r.total_links || 0), lifetimeLinksCreated: Number(r.lifetime_links_created || 0), totalClicks: Number(r.total_clicks || 0), isAdmin: !!r.is_admin,
    planType: r.plan_type || 'free', premiumUntil: toIso(r.premium_until), blockedReason: r.blocked_reason || '',
    isPremium: (r.plan_type === 'premium' && r.premium_until && new Date(r.premium_until) > new Date()),
    apiEnabled: !!r.api_enabled, apiAdminEnabled: r.api_admin_enabled !== false, apiKeyPrefix: r.api_key_prefix || '', apiKeyCreatedAt: toIso(r.api_key_created_at)
  };
}
function mapLink(r) {
  if (!r) return null;
  return {
    id: Number(r.id), userId: Number(r.user_id), selectedDomain: r.selected_domain,
    originalUrl: r.original_url, shortCode: r.short_code, customSlug: r.custom_slug,
    title: r.title || '', clicks: Number(r.clicks || 0), isActive: !!r.is_active,
    isExpired: !!r.is_expired, expiresAt: toIso(r.expires_at), createdAt: toIso(r.created_at), updatedAt: toIso(r.updated_at),
    passwordEnabled: !!r.password_enabled, linkType: r.link_type || 'standard',
    googleOutputType: normalizeGoogleOutputType(r.google_output_type || 'google_share'),
    autoUpdateUrl: r.auto_update_url || '', autoUpdateThreshold: Number(r.auto_update_threshold || 0),
    autoUpdateEnabled: !!r.auto_update_enabled, autoUpdateStartClicks: Number(r.auto_update_start_clicks || 0),
    autoUpdateSwitchedAt: toIso(r.auto_update_switched_at),
    folderId: r.folder_id == null ? null : Number(r.folder_id), tags: Array.isArray(r.tags) ? r.tags : [],
    securityStatus: r.security_status || 'unchecked', securityThreats: Array.isArray(r.security_threats) ? r.security_threats : [],
    securityCheckedAt: toIso(r.security_checked_at)
  };
}
function mapClick(r) {
  return {
    id: Number(r.id), linkId: Number(r.link_id), userId: Number(r.user_id), ipAddress: r.ip_address,
    userAgent: r.user_agent, device: r.device, browser: r.browser, os: r.os,
    country: r.country, countryCode: r.country_code, city: r.city, region: r.region,
    referrer: r.referrer, isBot: !!r.is_bot, createdAt: toIso(r.created_at)
  };
}
function mapOnline(r) {
  return { id: Number(r.user_id), username: r.username, displayName: r.display_name, lastSeen: new Date(r.last_seen).getTime() };
}

async function migrateLegacyJsonIfPossible() {
  const legacyPath = path.join(__dirname, 'data.json');
  if (!fs.existsSync(legacyPath)) return;
  try {
    const count = await pool.query('SELECT COUNT(*)::int AS count FROM users');
    if (Number(count.rows[0].count) > 0) return;
    const legacy = JSON.parse(fs.readFileSync(legacyPath, 'utf8'));
    if (!legacy || !Array.isArray(legacy.users) || legacy.users.length === 0) return;

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      for (const u of legacy.users) {
        await client.query(`INSERT INTO users
          (id, telegram_id, username, first_name, last_name, display_name, email, profile_photo, timezone, account_status, created_at, last_login, total_links, total_clicks, is_admin)
          VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) ON CONFLICT (telegram_id) DO NOTHING`,
          [u.id, String(u.telegramId || u.id), u.username||'', u.firstName||'', u.lastName||'', u.displayName||'', u.email||'', u.profilePhoto||'', u.timezone||'Asia/Dhaka', u.accountStatus||'active', u.createdAt||new Date(), u.lastLogin||new Date(), u.totalLinks||0, u.totalClicks||0, !!u.isAdmin]);
      }
      for (const l of (legacy.links || [])) {
        await client.query(`INSERT INTO links
          (id,user_id,selected_domain,original_url,short_code,custom_slug,title,clicks,is_active,is_expired,expires_at,created_at,updated_at)
          VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) ON CONFLICT DO NOTHING`,
          [l.id,l.userId,normalizeHost(l.selectedDomain||BASE_HOST),l.originalUrl,l.shortCode,l.customSlug||null,l.title||'',l.clicks||0,l.isActive!==false,!!l.isExpired,l.expiresAt||null,l.createdAt||new Date(),l.updatedAt||new Date()]);
      }
      for (const c of (legacy.clicks || [])) {
        await client.query(`INSERT INTO clicks
          (id,link_id,user_id,ip_address,user_agent,device,browser,os,country,country_code,city,region,referrer,is_bot,created_at)
          VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) ON CONFLICT DO NOTHING`,
          [c.id,c.linkId,c.userId,c.ipAddress||'',c.userAgent||'',c.device||'Unknown',c.browser||'Unknown',c.os||'Unknown',c.country||'Unknown',c.countryCode||'XX',c.city||'',c.region||'',c.referrer||'',!!c.isBot,c.createdAt||new Date()]);
      }
      await client.query("SELECT setval(pg_get_serial_sequence('users','id'), COALESCE((SELECT MAX(id) FROM users),1), true)");
      await client.query("SELECT setval(pg_get_serial_sequence('links','id'), COALESCE((SELECT MAX(id) FROM links),1), true)");
      await client.query("SELECT setval(pg_get_serial_sequence('clicks','id'), COALESCE((SELECT MAX(id) FROM clicks),1), true)");
      await client.query('COMMIT');
      console.log(`✅ Legacy data.json migrated to PostgreSQL (${legacy.users.length} users)`);
    } catch (e) {
      await client.query('ROLLBACK');
      console.error('Legacy migration skipped/failed:', e.message);
    } finally { client.release(); }
  } catch (e) { console.error('Legacy migration check failed:', e.message); }
}

// ===== COUNTRY DATA =====
// Keep the familiar country names/flags from the previous version, but also
// support any ISO-3166 alpha-2 code returned by geoip-lite.
const knownCountries = {
  BD:{name:'Bangladesh',flag:'🇧🇩'},IN:{name:'India',flag:'🇮🇳'},US:{name:'United States',flag:'🇺🇸'},GB:{name:'United Kingdom',flag:'🇬🇧'},DE:{name:'Germany',flag:'🇩🇪'},FR:{name:'France',flag:'🇫🇷'},JP:{name:'Japan',flag:'🇯🇵'},CN:{name:'China',flag:'🇨🇳'},AU:{name:'Australia',flag:'🇦🇺'},CA:{name:'Canada',flag:'🇨🇦'},BR:{name:'Brazil',flag:'🇧🇷'},NG:{name:'Nigeria',flag:'🇳🇬'},PK:{name:'Pakistan',flag:'🇵🇰'},SA:{name:'Saudi Arabia',flag:'🇸🇦'},AE:{name:'UAE',flag:'🇦🇪'},SG:{name:'Singapore',flag:'🇸🇬'},RU:{name:'Russia',flag:'🇷🇺'},TR:{name:'Turkey',flag:'🇹🇷'},MX:{name:'Mexico',flag:'🇲🇽'},AR:{name:'Argentina',flag:'🇦🇷'},EG:{name:'Egypt',flag:'🇪🇬'},ID:{name:'Indonesia',flag:'🇮🇩'},KR:{name:'South Korea',flag:'🇰🇷'},IT:{name:'Italy',flag:'🇮🇹'},ES:{name:'Spain',flag:'🇪🇸'},ZA:{name:'South Africa',flag:'🇿🇦'},MY:{name:'Malaysia',flag:'🇲🇾'},PH:{name:'Philippines',flag:'🇵🇭'},VN:{name:'Vietnam',flag:'🇻🇳'},TH:{name:'Thailand',flag:'🇹🇭'},NL:{name:'Netherlands',flag:'🇳🇱'},SE:{name:'Sweden',flag:'🇸🇪'},NO:{name:'Norway',flag:'🇳🇴'},DK:{name:'Denmark',flag:'🇩🇰'},FI:{name:'Finland',flag:'🇫🇮'},PL:{name:'Poland',flag:'🇵🇱'},UA:{name:'Ukraine',flag:'🇺🇦'},RO:{name:'Romania',flag:'🇷🇴'},GR:{name:'Greece',flag:'🇬🇷'},PT:{name:'Portugal',flag:'🇵🇹'},BE:{name:'Belgium',flag:'🇧🇪'},CH:{name:'Switzerland',flag:'🇨🇭'},AT:{name:'Austria',flag:'🇦🇹'},HU:{name:'Hungary',flag:'🇭🇺'},CZ:{name:'Czech Republic',flag:'🇨🇿'},IE:{name:'Ireland',flag:'🇮🇪'},NZ:{name:'New Zealand',flag:'🇳🇿'},CL:{name:'Chile',flag:'🇨🇱'},CO:{name:'Colombia',flag:'🇨🇴'},PE:{name:'Peru',flag:'🇵🇪'},VE:{name:'Venezuela',flag:'🇻🇪'}
};

function countryFlag(code) {
  const c = String(code || '').toUpperCase();
  if (!/^[A-Z]{2}$/.test(c)) return '🌐';
  return String.fromCodePoint(...[...c].map(ch => 127397 + ch.charCodeAt(0)));
}

let regionNames = null;
try { regionNames = new Intl.DisplayNames(['en'], { type: 'region' }); } catch (_) {}

function countryInfo(code) {
  const c = String(code || 'XX').toUpperCase();
  if (knownCountries[c]) return knownCountries[c];
  let name = c === 'XX' ? 'Unknown' : c;
  try { if (regionNames && c !== 'XX') name = regionNames.of(c) || c; } catch (_) {}
  return { name, flag: c === 'XX' ? '🌐' : countryFlag(c) };
}

const countries = new Proxy(knownCountries, {
  get(target, prop) {
    if (typeof prop !== 'string') return target[prop];
    return target[prop] || countryInfo(prop);
  }
});

function generateShortCode() {
  const chars='abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  let code=''; for(let i=0;i<6;i++) code += chars.charAt(Math.floor(Math.random()*chars.length));
  return code;
}
function isBot(ua){
  return /bot|crawler|spider|scraper|facebookexternalhit|facebot|twitterbot|linkedinbot|pinterest|slackbot|discordbot|whatsapp|telegrambot|instagram|headlesschrome|phantomjs|selenium|playwright|puppeteer|curl\/|wget\/|python-requests|python\/|aiohttp|httpclient|okhttp|go-http-client|java\//i.test(ua||'');
}
function isSocialPreviewBot(ua){ return /facebookexternalhit|facebot|twitterbot|linkedinbot|whatsapp|telegrambot|discordbot|slackbot|pinterest|skypeuripreview/i.test(ua||''); }
function getDeviceInfo(ua='') {
  let device='Desktop',browser='Unknown',os='Unknown';
  if (/Tablet|iPad/i.test(ua)) device='Tablet'; else if (/Mobile|Android|iPhone/i.test(ua)) device='Mobile';
  if (ua.includes('Chrome')&&!ua.includes('Edg')) browser='Chrome'; else if(ua.includes('Firefox')) browser='Firefox'; else if(ua.includes('Safari')&&!ua.includes('Chrome')) browser='Safari'; else if(ua.includes('Edg')) browser='Edge'; else if(ua.includes('Opera')) browser='Opera';
  if(ua.includes('Windows')) os='Windows'; else if(ua.includes('Mac OS')) os='macOS'; else if(ua.includes('Android')) os='Android'; else if(/iPhone|iPad/.test(ua)) os='iOS'; else if(ua.includes('Linux')) os='Linux';
  return {device,browser,os};
}
function getDeviceLabel(ua=''){ const d=getDeviceInfo(ua); return `${d.device} · ${d.browser} · ${d.os}`; }
function normalizeClientIp(ip) {
  let value = String(ip || '').trim();
  if (!value) return '';
  if (value.startsWith('::ffff:')) value = value.slice(7);
  if (value.startsWith('[')) {
    const end = value.indexOf(']');
    if (end > 0) value = value.slice(1, end);
  }
  // Strip :port only for normal IPv4:port values.
  if (/^\d{1,3}(?:\.\d{1,3}){3}:\d+$/.test(value)) value = value.replace(/:\d+$/, '');
  return value.trim();
}

function isPrivateOrReservedIp(ip) {
  let v = normalizeClientIp(ip).toLowerCase();
  if (!v) return true;
  if (v.startsWith('::ffff:')) {
    const mapped = v.slice(7);
    if (net.isIP(mapped) === 4) return isPrivateOrReservedIp(mapped);
    const hex = mapped.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
    if (hex) {
      const a = parseInt(hex[1], 16), b = parseInt(hex[2], 16);
      return isPrivateOrReservedIp(`${a >> 8}.${a & 255}.${b >> 8}.${b & 255}`);
    }
    return true;
  }
  const family = net.isIP(v);
  if (family === 4) {
    const p = v.split('.').map(Number);
    if (p.some(n => n < 0 || n > 255 || Number.isNaN(n))) return true;
    if (p[0] === 0 || p[0] === 10 || p[0] === 127) return true;
    if (p[0] === 169 && p[1] === 254) return true;
    if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return true;
    if (p[0] === 192 && (p[1] === 168 || (p[1] === 0 && p[2] === 0) || (p[1] === 0 && p[2] === 2))) return true;
    if (p[0] === 100 && p[1] >= 64 && p[1] <= 127) return true;
    if (p[0] === 198 && (p[1] === 18 || p[1] === 19 || p[1] === 51 && p[2] === 100)) return true;
    if (p[0] === 203 && p[1] === 0 && p[2] === 113) return true;
    if (p[0] >= 224) return true;
    return false;
  }
  if (family === 6) {
    return v === '::' || v === '::1' || v.startsWith('fc') || v.startsWith('fd') ||
      v.startsWith('fe8') || v.startsWith('fe9') || v.startsWith('fea') || v.startsWith('feb') ||
      v.startsWith('ff') || v.startsWith('2001:db8:');
  }
  return true;
}

function forwardedIpCandidates(req) {
  const values = [];
  const push = raw => {
    String(raw || '').split(',').forEach(part => {
      const ip = normalizeClientIp(part);
      if (ip && !values.includes(ip)) values.push(ip);
    });
  };

  // Cloudflare gives the original visitor IP here when orange-cloud proxying is enabled.
  push(req.get('cf-connecting-ip'));
  push(req.get('true-client-ip'));
  // Railway / reverse proxy forwarding chain.
  push(req.get('x-forwarded-for'));
  push(req.get('x-real-ip'));
  push(req.ip);
  push(req.socket?.remoteAddress);
  push(req.connection?.remoteAddress);

  return values;
}

function getRealClientIp(req) {
  const candidates = forwardedIpCandidates(req);
  return candidates.find(ip => !isPrivateOrReservedIp(ip)) || candidates[0] || '';
}

function validCountryCode(code) {
  const c = String(code || '').trim().toUpperCase();
  // Cloudflare can send XX (unknown) or T1 (Tor); don't treat those as a real country.
  return /^[A-Z]{2}$/.test(c) && c !== 'XX';
}

function getCloudflareCountry(req) {
  const code = String(req.get('cf-ipcountry') || '').trim().toUpperCase();
  return validCountryCode(code) ? code : '';
}

function localGeoLookup(ip) {
  try {
    if (!ip || isPrivateOrReservedIp(ip)) return null;
    const geo = require('geoip-lite').lookup(ip);
    if (!geo) return null;
    const code = validCountryCode(geo.country) ? String(geo.country).toUpperCase() : 'XX';
    return {
      countryCode: code,
      country: countryInfo(code).name,
      city: String(geo.city || ''),
      region: String(geo.region || ''),
      source: 'geoip-lite'
    };
  } catch (_) {
    return null;
  }
}

async function ipinfoLookup(ip) {
  if (!IPINFO_TOKEN || !ip || isPrivateOrReservedIp(ip)) return null;

  const cached = geoCache.get(ip);
  if (cached && cached.expiresAt > Date.now()) return cached.value;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), GEO_LOOKUP_TIMEOUT_MS);

  try {
    const r = await fetch(`https://ipinfo.io/${encodeURIComponent(ip)}/json?token=${encodeURIComponent(IPINFO_TOKEN)}`, {
      signal: controller.signal,
      headers: { 'Accept': 'application/json', 'User-Agent': 'THIS-PERSON-IS-BRAND-Shortener/7.20' }
    });
    if (!r.ok) return null;
    const data = await r.json();
    const code = validCountryCode(data.country) ? String(data.country).toUpperCase() : 'XX';
    if (code === 'XX') return null;

    const value = {
      countryCode: code,
      country: countryInfo(code).name,
      city: String(data.city || ''),
      region: String(data.region || ''),
      source: 'ipinfo'
    };
    geoCache.set(ip, { value, expiresAt: Date.now() + GEO_CACHE_TTL_MS });
    if (geoCache.size > 10000) {
      const first = geoCache.keys().next().value;
      if (first) geoCache.delete(first);
    }
    return value;
  } catch (_) {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function resolveVisitorGeo(req, ip) {
  // Highest-priority country signal when traffic really passes through Cloudflare.
  const cfCountry = getCloudflareCountry(req);

  // Optional premium/current external lookup when token is configured.
  const remote = await ipinfoLookup(ip);
  const local = localGeoLookup(ip);

  if (cfCountry) {
    return {
      countryCode: cfCountry,
      country: countryInfo(cfCountry).name,
      city: remote?.city || local?.city || '',
      region: remote?.region || local?.region || '',
      source: 'cloudflare'
    };
  }

  if (remote) return remote;
  if (local && local.countryCode !== 'XX') return local;

  return { countryCode:'XX', country:'Unknown', city:'', region:'', source:'unknown' };
}
function normalizeHost(host){ return String(host||'').split(':')[0].toLowerCase().replace(/^www\./,''); }
function domainOrigin(domain){ const clean=normalizeHost(domain); return clean===normalizeHost(BASE_HOST)?BASE_URL:`https://${clean}`; }
function getBaseUrl(req){ const host=normalizeHost(req.get('host')); return AVAILABLE_DOMAINS.map(normalizeHost).includes(host)?domainOrigin(host):BASE_URL; }
function buildShortUrl(link){ return `${domainOrigin(normalizeHost(link.selectedDomain||BASE_HOST))}/${link.shortCode}`; }

function buildGoogleStyleShortUrl(link){
  return `${domainOrigin(normalizeHost(link.selectedDomain||BASE_HOST))}/share.google?q=${encodeURIComponent(link.shortCode)}`;
}

// Build optional Google Share and Search.app wrappers around this site's real redirect bridge.
// The owned-domain bridge is the canonical short link and remains the reliable redirect endpoint.
function buildGoogleWrapperLinks(bridgeUrl, shortCode){
  const bridge=String(bridgeUrl||'');
  const code=encodeURIComponent(String(shortCode||''));
  return {
    googleShareUrl:`https://www.google.com/share.google?q=${code}&link=${encodeURIComponent(bridge)}`,
    searchAppUrl:`https://search.app/?link=${encodeURIComponent(bridge)}`
  };
}

// The user chooses which wrapper URL to receive. Both formats resolve through
// the same short link stored in PostgreSQL and the existing /share.google bridge.
function normalizeGoogleOutputType(value){
  const type=String(value||'google_share').trim().toLowerCase();
  return ['search_app','searchapp','search.app'].includes(type) ? 'search_app' : 'google_share';
}
function getGoogleWrapperOutput(wrapperLinks, outputType){
  if(!wrapperLinks) return '';
  return normalizeGoogleOutputType(outputType)==='search_app'
    ? wrapperLinks.searchAppUrl
    : wrapperLinks.googleShareUrl;
}

// Attach every share format to saved Google-style links. The bridge remains the
// canonical redirect target; the selected wrapper is what users see first.
function attachLinkUrls(link){
  if(link.linkType!=='google_style'){
    const shortUrl=buildShortUrl(link);
    return {...link,shortUrl,displayUrl:shortUrl};
  }
  const directBridgeUrl=buildGoogleStyleShortUrl(link);
  const selectedOutput=getGoogleWrapperOutput(buildGoogleWrapperLinks(directBridgeUrl,link.shortCode),link.googleOutputType);
  // Attach only the selected wrapper; never expose the alternate format or bridge on UI models.
  return {...link,shortUrl:selectedOutput,displayUrl:selectedOutput};
}

function escapeHtml(v){ return String(v||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#039;'); }

function sha256(v){ return crypto.createHash('sha256').update(String(v)).digest('hex'); }
function makeApiKey(){ return 'tpib_live_' + crypto.randomBytes(24).toString('hex'); }
function hashLinkPassword(password){
  const salt=crypto.randomBytes(16).toString('hex');
  const hash=crypto.scryptSync(String(password),salt,64).toString('hex');
  return `${salt}:${hash}`;
}
function verifyLinkPassword(password,stored){
  try{
    const [salt,expected]=String(stored||'').split(':');
    if(!salt||!expected)return false;
    const actual=crypto.scryptSync(String(password),salt,64);
    const exp=Buffer.from(expected,'hex');
    return exp.length===actual.length && crypto.timingSafeEqual(exp,actual);
  }catch(e){ return false; }
}
function isPrivateHostname(host){
  const h=String(host||'').toLowerCase();
  return h==='localhost'||h.endsWith('.localhost')||h==='127.0.0.1'||h==='0.0.0.0'||h==='::1'||
    /^10\./.test(h)||/^192\.168\./.test(h)||/^172\.(1[6-9]|2\d|3[0-1])\./.test(h)||
    h.endsWith('.local')||h.endsWith('.internal')||h.endsWith('.home.arpa')||h.endsWith('.test');
}
function validateDestinationUrl(raw){
  try{
    const u=new URL(String(raw||''));
    if(!['http:','https:'].includes(u.protocol)) return 'Only http:// or https:// links are allowed.';
    if(u.username || u.password) return 'URLs containing embedded usernames/passwords are not allowed.';
    const rawHost=String(u.hostname||'').replace(/^\[|\]$/g,'').toLowerCase();
    const ipFamily=net.isIP(rawHost);
    const host=ipFamily ? rawHost : normalizeHost(rawHost);
    if(!host) return 'Invalid destination host.';
    if(isPrivateHostname(rawHost) || isPrivateHostname(host) || (ipFamily && isPrivateOrReservedIp(rawHost))) return 'Private/local or reserved network URLs are not allowed.';
    if(AVAILABLE_DOMAINS.map(normalizeHost).includes(host)) return 'Shortener domains cannot be used as destination URLs.';
    if(BLOCKED_DOMAINS.includes(host) || BLOCKED_DOMAINS.some(d=>host.endsWith('.'+d))) return 'This destination domain is blocked by the administrator.';
    if(String(raw).length>4096) return 'Destination URL is too long.';
    return null;
  }catch(e){ return 'Invalid URL format.'; }
}
async function mapWithConcurrency(items,limit,worker){
  const list=Array.from(items||[]),out=new Array(list.length);let next=0;
  const count=Math.min(list.length,Math.max(1,Number(limit)||1));
  await Promise.all(Array.from({length:count},async()=>{while(true){const index=next++;if(index>=list.length)return;out[index]=await worker(list[index],index);}}));
  return out;
}
async function assessDestination(raw){
  // Local-only safety validation. No destination URL is sent to a third-party reputation service.
  const basicError=validateDestinationUrl(raw);
  if(basicError) return {ok:false,status:'blocked_basic',threats:[],message:basicError};
  return {ok:true,status:'basic_validated',threats:[],message:'URL passed built-in format and destination safety checks.'};
}
async function checkDestinationHealth(raw){
  let value=String(raw||'').trim();
  if(value&&!/^https?:\/\//i.test(value)) value='https://'+value;
  const assessed=await assessDestination(value);
  if(!assessed.ok) return {ok:false,url:value,dnsStatus:'not_checked',security:assessed};
  const parsed=new URL(value);
  let addresses=[];
  try{
    const lookup=await new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>reject(new Error('DNS lookup timed out')),3500);
      dns.lookup(String(parsed.hostname||'').replace(/^\[|\]$/g,''),{all:true,verbatim:true}).then(resolve,reject).finally(()=>clearTimeout(timer));
    });
    addresses=lookup.map(x=>x.address);
    if(!addresses.length) throw new Error('No public DNS address returned');
    if(addresses.some(isPrivateOrReservedIp)) return {ok:false,url:value,dnsStatus:'blocked_private_address',addresses:[],security:assessed,message:'The hostname resolves to a private or reserved IP address.'};
  }catch(error){return {ok:false,url:value,dnsStatus:'unresolved',addresses:[],security:assessed,message:error.message||'DNS lookup failed'};}
  return {ok:true,url:value,dnsStatus:'resolved',addresses:addresses.slice(0,4),https:parsed.protocol==='https:',
    recommendation:parsed.protocol==='https:'?'DNS resolves to public IP addresses; HTTPS is enabled.':'DNS resolves to public IP addresses; use HTTPS for better transport security.',security:assessed,
    note:'This check validates URL format, destination safety rules, DNS, and HTTPS. It does not fetch the destination page or guarantee that every path returns HTTP 200.'};
}

async function notifyUser(userId,title,message,type='info'){
  await pool.query('INSERT INTO notifications(user_id,title,message,type) VALUES($1,$2,$3,$4)',
    [userId,String(title).slice(0,160),String(message).slice(0,2000),String(type).slice(0,30)]);
}
async function notifyAdmins(title,message,type='warning'){
  try{
    const admins=await pool.query('SELECT id FROM users WHERE is_admin=TRUE');
    await Promise.all(admins.rows.map(a=>notifyUser(a.id,title,message,type).catch(err=>console.error('Admin notification error:',err.message))));
  }catch(e){console.error('Admin notification lookup error:',e.message);}
}
async function maybeNotifyPlanExpiry(user){
  try{
    if(!user||!user.id||user.isAdmin||String(user.planType||'').toLowerCase()!=='premium'||!user.premiumUntil)return;
    const expiry=new Date(user.premiumUntil);if(!Number.isFinite(expiry.getTime()))return;
    const now=Date.now(),days=Math.ceil((expiry.getTime()-now)/86400000);
    let title='',message='',kind='warning';
    if(days<0){title='Premium plan expired';message='Your Premium plan has expired. Renew to continue using Premium tools and API access.';}
    else if(days<=7){title='Premium expiry reminder';message=`Your Premium plan expires in ${days} day(s). Renew before ${expiry.toLocaleDateString()} to avoid interruption.`;}
    else return;
    const duplicate=await pool.query("SELECT 1 FROM notifications WHERE user_id=$1 AND title=$2 AND created_at>NOW()-INTERVAL '24 hours' LIMIT 1",[user.id,title]);
    if(!duplicate.rowCount)await notifyUser(user.id,title,message,kind);
  }catch(e){console.error('Plan expiry reminder error:',e.message);}
}
async function auditAdmin(req,action,targetType='',targetId='',details=''){
  try{
    await pool.query(`INSERT INTO admin_audit_logs(admin_email,action,target_type,target_id,details,ip_address)
      VALUES($1,$2,$3,$4,$5,$6)`,
      [ADMIN_EMAIL,String(action),String(targetType),String(targetId),String(details).slice(0,4000),getRealClientIp(req)]);
  }catch(e){ console.error('Audit log error:',e.message); }
}
async function getEnabledDomains(){
  const q=await pool.query('SELECT domain FROM domain_settings WHERE enabled=TRUE AND maintenance=FALSE ORDER BY domain=$1 DESC, domain ASC',[normalizeHost(BASE_HOST)]);
  const list=q.rows.map(r=>normalizeHost(r.domain)).filter(d=>AVAILABLE_DOMAINS.map(normalizeHost).includes(d));
  return list.length ? list : [normalizeHost(BASE_HOST)];
}
async function getDomainChoices(){
  const xyzDomain='thispersonisbrandshortner.xyz';
  const q=await pool.query(
    'SELECT domain,enabled,maintenance,last_health FROM domain_settings ORDER BY CASE WHEN LOWER(domain)=LOWER($1) THEN 0 ELSE 1 END, domain ASC',
    [xyzDomain]
  );
  const configured=new Set(AVAILABLE_DOMAINS.map(normalizeHost));
  return q.rows.filter(r=>configured.has(normalizeHost(r.domain))).map(r=>({
    domain:normalizeHost(r.domain),enabled:!!r.enabled,maintenance:!!r.maintenance,lastHealth:r.last_health||'unknown',
    selectable:!!r.enabled && !r.maintenance
  }));
}

function getDomainChoicesForUser(user, choices){
  const all = Array.isArray(choices) ? choices : [];
  if(user && user.isPremium) return all.map(d=>({...d,planRestricted:false}));
  return all.map(d=>{
    const allowed = FREE_PLAN_DOMAINS.has(normalizeHost(d.domain));
    return {
      ...d,
      selectable: !!d.selectable && allowed,
      planRestricted: !allowed
    };
  });
}

async function isDomainEnabled(domain){
  const d=normalizeHost(domain);
  const q=await pool.query('SELECT enabled,maintenance FROM domain_settings WHERE domain=$1',[d]);
  return q.rowCount ? (!!q.rows[0].enabled && !q.rows[0].maintenance) : d===normalizeHost(BASE_HOST);
}
async function authenticateApiKey(req,res,next){
  try{
    const raw=String(req.get('x-api-key')||req.get('authorization')||'').replace(/^Bearer\s+/i,'').trim();
    if(!raw) return res.status(401).json({error:'API key required'});
    const hash=sha256(raw);
    const q=await pool.query('SELECT * FROM users WHERE api_key_hash=$1 LIMIT 1',[hash]);
    if(!q.rowCount) return res.status(401).json({error:'Invalid or revoked API key'});
    const user=mapUser(q.rows[0]);
    if(user.accountStatus==='blocked') return res.status(403).json({error:'Account blocked'});
    if(!user.isPremium) return res.status(403).json({error:'Premium plan required for API access'});
    if(!user.apiAdminEnabled) return res.status(403).json({error:'API access has been disabled by administrator'});
    if(!user.apiEnabled) return res.status(403).json({error:'API access is turned off. Enable it from API Access settings.'});
    const usageDate=new Date().toISOString().slice(0,10);
    const usage=await pool.query(`INSERT INTO api_usage_daily(user_id,usage_date,request_count)
      VALUES($1,$2,1)
      ON CONFLICT(user_id,usage_date) DO UPDATE SET request_count=api_usage_daily.request_count+1
      RETURNING request_count`,[user.id,usageDate]);
    const used=Number(usage.rows[0]?.request_count||0);
    if(used>API_USER_DAILY_LIMIT) return res.status(429).json({error:'Daily API request limit reached',limit:API_USER_DAILY_LIMIT,used,reset:'00:00 UTC'});
    req.apiUser=user; req.apiUsageToday=used;
    next();
  }catch(e){ console.error('API auth error:',e); res.status(500).json({error:'API authentication error'}); }
}
async function createBackupSnapshot(createdBy='automatic'){
  const [users,links,clicks,payments,domains,notifications,folders,reports,devices,avatars,milestones,apiUsage,healthChecks,redeemCodes,redeemUses,announcements,settings,audit]=await Promise.all([
    pool.query('SELECT * FROM users ORDER BY id'),
    pool.query('SELECT * FROM links ORDER BY id'),
    pool.query('SELECT * FROM clicks ORDER BY id DESC LIMIT 100000'),
    pool.query('SELECT * FROM payments ORDER BY id'),
    pool.query('SELECT * FROM domain_settings ORDER BY domain'),
    pool.query('SELECT * FROM notifications ORDER BY id DESC LIMIT 10000'),
    pool.query('SELECT * FROM link_folders ORDER BY id'),
    pool.query('SELECT * FROM abuse_reports ORDER BY id'),
    pool.query('SELECT id,user_id,device_code,token_hash,device_label,user_agent,ip_address,status,first_seen,last_seen,approved_at,approved_by FROM user_devices ORDER BY id'),
    pool.query('SELECT user_id,encode(image_png,\'base64\') AS image_base64,updated_at FROM profile_avatars'),
    pool.query('SELECT * FROM link_click_milestones ORDER BY link_id,milestone'),
    pool.query('SELECT * FROM api_usage_daily ORDER BY usage_date DESC,user_id'),
    pool.query('SELECT * FROM link_health_checks ORDER BY id DESC LIMIT 10000'),
    pool.query('SELECT * FROM redeem_codes ORDER BY id'),
    pool.query('SELECT * FROM redeem_code_uses ORDER BY id'),
    pool.query('SELECT * FROM announcements ORDER BY id'),
    pool.query("SELECT * FROM site_settings WHERE LOWER(setting_key) NOT LIKE '%token%' AND LOWER(setting_key) NOT LIKE '%secret%' AND LOWER(setting_key) NOT LIKE '%password%' ORDER BY setting_key"),
    pool.query('SELECT * FROM admin_audit_logs ORDER BY id DESC LIMIT 5000')
  ]);
  const paymentRows=payments.rows.map(r=>({...r,screenshot_base64:r.screenshot?Buffer.from(r.screenshot).toString('base64'):null,screenshot:undefined}));
  const payload={version:'7.57',createdAt:new Date().toISOString(),createdBy,
    users:users.rows,links:links.rows,clicks:clicks.rows,payments:paymentRows,domains:domains.rows,
    notifications:notifications.rows,folders:folders.rows,abuseReports:reports.rows,devices:devices.rows,
    avatars:avatars.rows,milestones:milestones.rows,apiUsage:apiUsage.rows,healthChecks:healthChecks.rows,
    redeemCodes:redeemCodes.rows,redeemUses:redeemUses.rows,announcements:announcements.rows,
    safeSettings:settings.rows,adminAudit:audit.rows};
  await pool.query('INSERT INTO app_backups(backup_data,created_by) VALUES($1::jsonb,$2)',[JSON.stringify(payload),createdBy]);
  await pool.query(`DELETE FROM app_backups WHERE id NOT IN (SELECT id FROM app_backups ORDER BY created_at DESC LIMIT 7)`);
  return payload;
}

async function getActiveAnnouncement(){
  try{
    const q=await pool.query("SELECT id,message,updated_at FROM announcements WHERE is_active=TRUE ORDER BY updated_at DESC,id DESC LIMIT 1");
    return q.rowCount?q.rows[0]:null;
  }catch(e){ console.error('Announcement load error:',e.message); return null; }
}
async function maybeCreateAutomaticBackup(){
  try{
    const q=await pool.query("SELECT created_at FROM app_backups WHERE created_by='automatic' ORDER BY created_at DESC LIMIT 1");
    const last=q.rowCount?new Date(q.rows[0].created_at).getTime():0;
    if(!last || Date.now()-last >= AUTO_BACKUP_HOURS*3600000) {
      await createBackupSnapshot('automatic');
      console.log('✅ Automatic app snapshot created');
    }
  }catch(e){ console.error('Automatic backup error:',e.message); }
}
function renderSocialPreview(req,res,link){
  const host=normalizeHost(link.selectedDomain||req.get('host')||BASE_HOST);
  const shortUrl=link.linkType==='google_style'?buildGoogleStyleShortUrl(link):buildShortUrl(link);
  const brandName='THIS PERSON IS BRAND Shortner';
  let destinationHost='';
  try{destinationHost=new URL(link.originalUrl).hostname.replace(/^www\./i,'');}catch(_){}
  const customTitle=String(link.title||'').trim();
  const title=customTitle ? `${customTitle} | ${brandName}` : (destinationHost ? `${destinationHost} | ${brandName}` : `${brandName} | Smart Link Sharing`);
  const description=customTitle
    ? `Open this short link to view ${customTitle}. Shared with ${brandName}.`
    : (destinationHost
      ? `Open this link to visit ${destinationHost}. Shared with ${brandName}.`
      : (PREVIEW_DESCRIPTION || 'Fast, clean and trackable short links powered by THIS PERSON IS BRAND.'));
  const imageUrl=`${domainOrigin(host)}/og-brand-card.png`;
  res.set('Cache-Control','public, max-age=300');
  res.set('X-Robots-Tag','index, follow, max-image-preview:large');
  return res.status(200).type('html').send(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="index,follow,max-image-preview:large"><title>${escapeHtml(title)}</title><meta name="description" content="${escapeHtml(description)}"><link rel="canonical" href="${escapeHtml(shortUrl)}"><meta name="theme-color" content="#101a38"><meta property="og:type" content="website"><meta property="og:site_name" content="THIS PERSON IS BRAND Shortner"><meta property="og:title" content="${escapeHtml(title)}"><meta property="og:description" content="${escapeHtml(description)}"><meta property="og:url" content="${escapeHtml(shortUrl)}"><meta property="og:image" content="${escapeHtml(imageUrl)}"><meta property="og:image:secure_url" content="${escapeHtml(imageUrl)}"><meta property="og:image:type" content="image/png"><meta property="og:image:width" content="1200"><meta property="og:image:height" content="630"><meta property="og:image:alt" content="THIS PERSON IS BRAND Shortner — fast, secure smart links"><meta name="twitter:card" content="summary_large_image"><meta name="twitter:title" content="${escapeHtml(title)}"><meta name="twitter:description" content="${escapeHtml(description)}"><meta name="twitter:image" content="${escapeHtml(imageUrl)}"></head><body><main><h1>${escapeHtml(title)}</h1><p>${escapeHtml(description)}</p></main></body></html>`);
}

async function getUserById(id){ const r=await pool.query('SELECT * FROM users WHERE id=$1',[id]); return mapUser(r.rows[0]); }
async function getAdminState(req) {
  if (req.session?.admin === true) return true;
  if (req.session?.user?.id) {
    const u = await getUserById(req.session.user.id);
    return !!u?.isAdmin;
  }
  return false;
}
async function adminMiddleware(req,res,next){
  try {
    if (await getAdminState(req)) return next();
    return res.redirect('/admin/login');
  } catch(e) {
    console.error('Admin auth error:', e);
    return res.redirect('/admin/login?error=' + encodeURIComponent('Admin authentication failed'));
  }
}
function expectedPlanAmount(months){
  const m=Number(months);
  if(m===12) return PLAN_12_PRICE;
  if(m===3) return PLAN_3_PRICE;
  return PLAN_1_PRICE;
}
function paymentConfig(){ return {
  bkashNumber:BKASH_NUMBER, nagadNumber:NAGAD_NUMBER, binanceId:BINANCE_ID,
  bkashConfigured:!!BKASH_NUMBER, nagadConfigured:!!NAGAD_NUMBER, binanceConfigured:!!BINANCE_ID
}; }

async function getActiveOnlineUsers(){
  await pool.query("DELETE FROM online_users WHERE last_seen < NOW() - INTERVAL '5 minutes'");
  const r=await pool.query('SELECT * FROM online_users ORDER BY last_seen DESC'); return r.rows.map(mapOnline);
}
async function markOnline(user){
  if(!user) return;
  await pool.query(`INSERT INTO online_users(user_id,username,display_name,last_seen) VALUES($1,$2,$3,NOW())
    ON CONFLICT(user_id) DO UPDATE SET username=EXCLUDED.username, display_name=EXCLUDED.display_name, last_seen=NOW()`,[user.id,user.username||'',user.displayName||'']);
}

async function authMiddleware(req,res,next){
  try {
    if(req.session?.user?.id){
      const user=await getUserById(req.session.user.id);
      if(user){
        if (user.accountStatus === 'blocked') {
          delete req.session.user;
          return req.session.save(() => res.redirect('/login?error=' + encodeURIComponent('Your account is blocked. Contact admin.')));
        }
        if(!user.isAdmin){
          let device=await pool.query("SELECT id,user_id,device_code,status,device_label,ip_address,last_seen FROM user_devices WHERE user_id=$1 AND token_hash=$2 LIMIT 1",[user.id,req.deviceTokenHash||'']);
          if(!device.rowCount || device.rows[0].status!=='approved'){
            // Critical migration path: an existing logged-in account from before TBS
            // device enforcement has no device row yet. Register it here before
            // redirecting, otherwise Admin sees no request and Pending shows no ID.
            if(!device.rowCount || device.rows[0].status==='revoked'){
              const isNewDeviceRequest=!device.rowCount || device.rows[0].status==='revoked';
              const ua=String(req.headers['user-agent']||'').slice(0,1000);
              const code='TBS-'+crypto.randomBytes(8).toString('hex').toUpperCase();
              device=await pool.query(`INSERT INTO user_devices(user_id,device_code,token_hash,device_label,user_agent,ip_address,status)
                VALUES($1,$2,$3,$4,$5,$6,'pending')
                ON CONFLICT(user_id,token_hash) DO UPDATE SET
                  last_seen=NOW(),device_label=EXCLUDED.device_label,user_agent=EXCLUDED.user_agent,
                  ip_address=EXCLUDED.ip_address,
                  status=CASE WHEN user_devices.status='revoked' THEN 'pending' ELSE user_devices.status END
                RETURNING id,user_id,device_code,status,device_label,ip_address,last_seen`,
                [user.id,code,req.deviceTokenHash,getDeviceLabel(ua),ua,getRealClientIp(req)]);
              if(isNewDeviceRequest) await notifyAdmins('New TBS device approval request',`${user.displayName||user.username||'A user'} requested access from ${getDeviceLabel(ua)} · IP ${getRealClientIp(req)} · Device ${device.rows[0].device_code}`,'warning');
            }
            const pendingRow=device.rows[0];
            req.session.pendingDevice={id:Number(pendingRow.id),userId:Number(user.id),deviceCode:pendingRow.device_code,status:pendingRow.status};
            delete req.session.user;
            return req.session.save(err=>{
              if(err) console.error('Device migration session save error:',err);
              return res.redirect('/device-pending');
            });
          }
          delete req.session.pendingDevice;
          req.deviceCode=device.rows[0].device_code;
          await pool.query('UPDATE user_devices SET last_seen=NOW() WHERE user_id=$1 AND token_hash=$2',[user.id,req.deviceTokenHash]);
        }
        req.user=user;
        return next();
      }

      // Session may survive a deploy even when the old user row no longer exists.
      // Clear that stale user session before redirecting to login.
      delete req.session.user;
      if(req.originalUrl!=='/login') req.session.returnTo=req.originalUrl;
      return req.session.save((err)=>{
        if(err) console.error('Stale session save error:',err);
        res.redirect('/login');
      });
    }

    if(req.originalUrl!=='/login') req.session.returnTo=req.originalUrl;
    return res.redirect('/login');
  } catch(e){
    console.error('Auth error:',e);
    return res.redirect('/login?error='+encodeURIComponent('Database connection error'));
  }
}

// ===== ONLINE HEARTBEAT =====
// Never write to online_users until the referenced user is confirmed to exist.
// This prevents foreign-key errors from stale PostgreSQL sessions after migration/redeploy.
app.use(async (req,res,next)=>{
  if(!req.session?.user?.id) return next();

  try {
    const user=await getUserById(req.session.user.id);

    if(!user){
      console.warn(`⚠️ Stale session cleared for missing user id ${req.session.user.id}`);
      delete req.session.user;
      return req.session.save((err)=>{
        if(err) console.error('Stale session cleanup error:',err);
        next();
      });
    }

    await markOnline(user);
  } catch(e){
    console.error('Online heartbeat error:',e.message);
  }

  next();
});


async function getPublicLiveStats(){
  const q=await pool.query(`SELECT
    (SELECT COUNT(*) FROM users)::bigint AS users,
    (SELECT COUNT(*) FROM links)::bigint AS links,
    (SELECT COALESCE(SUM(clicks),0) FROM links)::bigint AS real_clicks,
    (SELECT COUNT(*) FROM clicks)::bigint AS all_requests,
    (SELECT COUNT(*) FROM site_visitors)::bigint AS website_visitors,
    (SELECT COALESCE(SUM(page_views),0) FROM site_visitors)::bigint AS page_views,
    (SELECT COUNT(*) FROM site_visitors WHERE last_seen > NOW()-INTERVAL '2 minutes')::bigint AS live_visitors`);
  const r=q.rows[0]||{};
  return {
    users:Number(r.users||0),
    links:Number(r.links||0),
    realClicks:Number(r.real_clicks||0),
    allRequests:Number(r.all_requests||0),
    websiteVisitors:Number(r.website_visitors||0),
    pageViews:Number(r.page_views||0),
    liveVisitors:Number(r.live_visitors||0)
  };
}

function isLikelyAutomatedRequest(req,ua){
  const agent=String(ua||'');
  const purpose=String(req.get('purpose')||req.get('sec-purpose')||req.get('x-purpose')||'').toLowerCase();
  const secFetchMode=String(req.get('sec-fetch-mode')||'').toLowerCase();
  const secFetchDest=String(req.get('sec-fetch-dest')||'').toLowerCase();
  const secFetchSite=String(req.get('sec-fetch-site')||'').toLowerCase();
  if(req.method==='HEAD') return true;
  if(!agent.trim()) return true;
  if(isBot(agent)||isSocialPreviewBot(agent)) return true;
  if(/prefetch|preview|prerender/.test(purpose)) return true;
  if(secFetchDest==='empty' && /prefetch|prerender/.test(purpose)) return true;
  // Do not classify normal browser navigations as bots just because they have no referrer.
  return false;
}

function parseGoogleShareInput(raw){
  try{
    const u=new URL(String(raw||'').trim());
    const host=normalizeHost(u.hostname);

    if(host==='share.google'||host==='search.app'){
      const token=u.pathname.split('/').filter(Boolean)[0]||'';
      if(!/^[A-Za-z0-9_-]{4,200}$/.test(token)) return {error:'Invalid Google share token'};
      return {
        token,
        shortGoogleUrl:`https://${host}/${token}`,
        convertedUrl:`https://www.google.com/share.google?q=${encodeURIComponent(token)}`
      };
    }

    if(host==='google.com'){
      const q=u.searchParams.get('q')||'';
      if(u.pathname==='/share.google' && /^[A-Za-z0-9_-]{4,200}$/.test(q)){
        return {
          token:q,
          shortGoogleUrl:`https://share.google/${q}`,
          convertedUrl:`https://www.google.com/share.google?q=${encodeURIComponent(q)}`
        };
      }
    }

    return {error:'Paste a share.google or search.app short link generated by the Google app.'};
  }catch(_){
    return {error:'Enter a valid URL.'};
  }
}


app.use(async(req,res,next)=>{
  if(req.path.startsWith('/health')||req.path.startsWith('/api/')||req.path.startsWith('/favicon')) return next();
  try{
    let visitorId=req.session.visitorId;
    if(!visitorId){
      visitorId=crypto.randomBytes(16).toString('hex');
      req.session.visitorId=visitorId;
    }
    const ip=getRealClientIp(req);
    const ua=String(req.headers['user-agent']||'').slice(0,1000);
    const uid=req.session?.user?.id||null;
    const cfCode=getCloudflareCountry(req);
    const info=cfCode?countryInfo(cfCode):{name:'Unknown'};
    await pool.query(`INSERT INTO site_visitors(visitor_id,user_id,ip_address,user_agent,last_path,country,country_code)
      VALUES($1,$2,$3,$4,$5,$6,$7)
      ON CONFLICT(visitor_id) DO UPDATE SET
        user_id=COALESCE(EXCLUDED.user_id,site_visitors.user_id),
        ip_address=EXCLUDED.ip_address,
        user_agent=EXCLUDED.user_agent,
        last_seen=NOW(),
        page_views=site_visitors.page_views+1,
        last_path=EXCLUDED.last_path,
        country=CASE WHEN EXCLUDED.country_code<>'XX' THEN EXCLUDED.country ELSE site_visitors.country END,
        country_code=CASE WHEN EXCLUDED.country_code<>'XX' THEN EXCLUDED.country_code ELSE site_visitors.country_code END`,
      [visitorId,uid,ip,ua,String(req.path||'/').slice(0,500),cfCode?info.name:'Unknown',cfCode||'XX']);
  }catch(err){console.error('Website visitor tracking error:',err.message);}
  next();
});

app.get('/api/live-stats',async(req,res)=>{
  try{res.set('Cache-Control','no-store');res.json(await getPublicLiveStats());}
  catch(err){res.status(500).json({error:'Live stats unavailable'});}
});

// Admin device approval queue refreshes without requiring a full Admin Panel reload.
app.get('/api/admin/device-requests',adminMiddleware,async(req,res)=>{
  try{
    const q=await pool.query(`SELECT d.id,d.user_id,d.device_code,d.device_label,d.ip_address,d.last_seen,d.status,
      u.display_name,u.username,u.email,u.telegram_id
      FROM user_devices d JOIN users u ON u.id=d.user_id
      ORDER BY CASE d.status WHEN 'pending' THEN 0 WHEN 'approved' THEN 1 ELSE 2 END,d.last_seen DESC LIMIT 500`);
    res.set('Cache-Control','no-store').json({devices:q.rows,pending:q.rows.filter(d=>d.status==='pending').length,updatedAt:new Date().toISOString()});
  }catch(e){res.status(500).json({error:'Could not load device approval requests'});}
});

// Admin dashboard metrics refresh independently of a full page reload.
app.get('/api/admin/live-stats',adminMiddleware,async(req,res)=>{
  try{
    const [usersR,linksR,realR,botR,paymentsR,pendingDevicesR,active,publicStats]=await Promise.all([
      pool.query('SELECT COUNT(*)::bigint AS count FROM users'),
      pool.query('SELECT COUNT(*)::bigint AS count FROM links'),
      pool.query('SELECT COUNT(*)::bigint AS count FROM clicks WHERE is_bot=FALSE'),
      pool.query('SELECT COUNT(*)::bigint AS count FROM clicks WHERE is_bot=TRUE'),
      pool.query("SELECT COUNT(*)::bigint AS count FROM payments WHERE status='pending'"),
      pool.query("SELECT COUNT(*)::bigint AS count FROM user_devices WHERE status='pending'"),
      getActiveOnlineUsers(),
      getPublicLiveStats()
    ]);
    res.set('Cache-Control','no-store, no-cache, must-revalidate');
    res.json({
      users:Number(usersR.rows[0].count||0), online:active.length,
      links:Number(linksR.rows[0].count||0), realClicks:Number(realR.rows[0].count||0),
      botClicks:Number(botR.rows[0].count||0), pendingPayments:Number(paymentsR.rows[0].count||0),
      pendingDevices:Number(pendingDevicesR.rows[0].count||0),
      websiteVisitors:publicStats.websiteVisitors, liveVisitors:publicStats.liveVisitors,
      pageViews:publicStats.pageViews, cacheHitRate:getRedirectPerfStats().cacheHitRate,
      avgLookupMs:getRedirectPerfStats().avgLookupMs, dbRetries:getRedirectPerfStats().dbRetries,
      duplicateFiltered:getRedirectPerfStats().duplicateFiltered,
      updatedAt:new Date().toISOString()
    });
  }catch(err){
    console.error('Admin live analytics error:',err.message||err);
    res.status(500).json({error:'Admin live analytics unavailable'});
  }
});

// ===== HOME =====
app.get('/', async (req,res)=>{
  try {
    const [activeUsers,totalR,recentR,liveStats] = await Promise.all([
      getActiveOnlineUsers(), pool.query('SELECT COUNT(*)::int AS count FROM users'),
      pool.query('SELECT * FROM users ORDER BY created_at DESC LIMIT 30'), getPublicLiveStats()
    ]);
    const loggedUser=req.session?.user?.id?await getUserById(req.session.user.id):null;
    res.render('index',{page:'home',user:loggedUser,onlineUsers:activeUsers.length,onlineUserList:activeUsers.map(u=>({name:u.displayName||u.username||'User'})),totalUsers:Number(totalR.rows[0].count),liveStats,registeredUserList:recentR.rows.map(mapUser).map(u=>({name:u.displayName||[u.firstName,u.lastName].filter(Boolean).join(' ')||u.username||'User',username:u.username||''})),countries,error:req.query.error||null,success:req.query.success||null,info:null,shortUrl:null,customDomains:CUSTOM_DOMAINS,availableDomains:AVAILABLE_DOMAINS,baseDomain:BASE_HOST,baseUrl:BASE_URL});
  }catch(e){ console.error('Home error:',e); res.status(500).send('Database error: '+e.message); }
});

// ===== DEVICE APPROVAL =====
app.get('/device-pending',async(req,res)=>{
  try{
    let d=null;
    const pending=req.session?.pendingDevice;
    // Session ID is preferred. The HttpOnly browser token is a fallback for
    // sessions that were rotated or re-created during deployment.
    if(pending?.id && pending?.userId){
      const bySession=await pool.query(`SELECT id,user_id,device_code,status,device_label,ip_address,last_seen
        FROM user_devices WHERE id=$1 AND user_id=$2 AND token_hash=$3 LIMIT 1`,
        [Number(pending.id),Number(pending.userId),req.deviceTokenHash||'']);
      if(bySession.rowCount) d=bySession.rows[0];
    }
    if(!d && req.deviceTokenHash){
      const byCookie=await pool.query(`SELECT id,user_id,device_code,status,device_label,ip_address,last_seen
        FROM user_devices WHERE token_hash=$1 ORDER BY last_seen DESC LIMIT 1`,[req.deviceTokenHash]);
      if(byCookie.rowCount) d=byCookie.rows[0];
    }
    if(d){
      req.session.pendingDevice={id:Number(d.id),userId:Number(d.user_id),deviceCode:d.device_code,status:d.status};
    }
    const deviceCode=d?.device_code || pending?.deviceCode || 'Request is being registered…';
    const status=d?.status || pending?.status || 'pending';
    const detail=d ? `${d.device_label||'Browser'} · IP ${d.ip_address||'Unavailable'}` : 'Connecting this browser to its approval request…';
    // Prepare a Telegram draft for the exact pending account/device. Telegram
    // opens the admin chat with this text filled in; the user still presses Send.
    const pendingUserId=Number(d?.user_id || pending?.userId || 0);
    const pendingUser=pendingUserId ? await getUserById(pendingUserId) : null;
    const contactName=String(pendingUser?.displayName || pendingUser?.username || 'New user').slice(0,120);
    const contactEmail=String(pendingUser?.email || 'Not provided').slice(0,180);
    const contactPlan=pendingUser?.isPremium ? 'Premium' : 'Free';
    const telegramDraft=[
      'Hello Admin! 👋',
      '',
      'I am a user of THIS PERSON IS BRAND SHORTNER and my device is waiting for approval.',
      '',
      `👤 Name: ${contactName}`,
      `📧 Email: ${contactEmail}`,
      `🆔 TBS Device ID: ${deviceCode}`,
      `📦 Plan: ${contactPlan}`,
      '',
      'Please review and approve this device so I can access my account.',
      '',
      `🌐 Website: ${BASE_URL}`,
      'Thank you! ❤️'
    ].join('\n');
    const contactAdminUrl=`https://t.me/thispersonisbrand537?text=${encodeURIComponent(telegramDraft)}`;
    res.set('Cache-Control','no-store, no-cache, must-revalidate');
    res.status(200).type('html').send(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Cache-Control" content="no-store"><title>Device approval pending</title><style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:radial-gradient(circle at 15% 10%,#253a70 0,transparent 35%),#0c1430;color:#eef4ff;font:16px system-ui;padding:24px}.card{width:min(100%,580px);border:1px solid #34446c;background:linear-gradient(145deg,#1b2a4c,#121d38);border-radius:22px;padding:clamp(22px,4vw,34px);box-shadow:0 24px 70px #0008}.pill{display:inline-flex;color:#ffd36e;background:#57451d;padding:7px 12px;border-radius:30px;font-size:13px}.device{font-size:clamp(18px,3vw,25px);font-weight:850;letter-spacing:1px;color:#b9d0ff;background:#0c1732;border:1px solid #30466f;padding:16px;border-radius:12px;margin:16px 0;overflow-wrap:anywhere}.meta{color:#9fb2d5;font-size:13px}.status{display:flex;align-items:center;gap:10px;color:#bcd2f5;background:#122344;border:1px solid #314a78;padding:13px 15px;border-radius:12px;margin-top:20px}.spinner{width:17px;height:17px;border:2px solid #7285b6;border-top-color:#55dcff;border-radius:50%;animation:spin .8s linear infinite;flex:none}@keyframes spin{to{transform:rotate(360deg)}}.actions{display:flex;gap:10px;flex-wrap:wrap;margin-top:20px}a,.copy{color:#fff;text-decoration:none;background:linear-gradient(120deg,#7259ed,#4385ff);padding:10px 15px;border-radius:10px;font-weight:750;border:0;cursor:pointer}.telegram{background:linear-gradient(120deg,#168bd2,#229ed9);box-shadow:0 8px 22px #168bd944}.telegram:hover{filter:brightness(1.08);transform:translateY(-1px)}.secondary{background:#263858;border:1px solid #42577e}.hint{color:#94a9cd;font-size:13px;line-height:1.6;margin-top:14px}@media(prefers-reduced-motion:reduce){.spinner{animation:none}}</style></head><body><main class="card"><span class="pill" id="deviceStatusPill">TBS DEVICE · ${escapeHtml(String(status).toUpperCase())}</span><h1>Device approval required</h1><p>Your browser installation ID:</p><div class="device" id="deviceCode">${escapeHtml(deviceCode)}</div><div class="meta" id="deviceDetail">${escapeHtml(detail)}</div><div class="status" role="status" aria-live="polite"><span class="spinner" id="approvalSpinner"></span><strong id="approvalStatus">Waiting for administrator approval…</strong></div><p class="hint">This page checks your approval automatically. Once the administrator approves this device, you will be taken directly into your account. You do not need to log in again.</p><div class="actions"><button class="copy" type="button" onclick="navigator.clipboard&&navigator.clipboard.writeText(document.getElementById('deviceCode').textContent)">Copy Device ID</button><a href="${escapeHtml(contactAdminUrl)}" class="telegram" target="_blank" rel="noopener noreferrer">✈ Contact Admin on Telegram</a><a href="/" class="secondary">Home</a></div><p class="hint">Telegram will open a pre-filled approval request to @thispersonisbrand537. Review it and tap Send; the message is not sent automatically.</p></main><script>
(function(){
  var statusEl=document.getElementById('approvalStatus');
  var pill=document.getElementById('deviceStatusPill');
  var spinner=document.getElementById('approvalSpinner');
  var tries=0,stopped=false;
  async function checkApproval(){
    if(stopped)return;
    tries++;
    try{
      var r=await fetch('/api/device/pending-status',{method:'GET',cache:'no-store',credentials:'same-origin',headers:{'Accept':'application/json'}});
      var d=await r.json().catch(function(){return {};});
      if(d.deviceCode){var code=document.getElementById('deviceCode');if(code)code.textContent=d.deviceCode;}
      if(d.status==='approved' && d.authenticated){
        stopped=true;
        if(statusEl)statusEl.textContent='Approved! Opening your account…';
        if(pill)pill.textContent='TBS DEVICE · APPROVED';
        if(spinner)spinner.style.display='none';
        window.location.replace(d.redirect||'/dashboard');
        return;
      }
      if(d.status==='revoked'){
        stopped=true;
        if(statusEl)statusEl.textContent='This device was revoked. Please contact the administrator.';
        if(pill)pill.textContent='TBS DEVICE · REVOKED';
        if(spinner)spinner.style.display='none';
        return;
      }
      if(d.status==='blocked'){
        stopped=true;
        if(statusEl)statusEl.textContent='This account is blocked. Please contact the administrator.';
        if(spinner)spinner.style.display='none';
        return;
      }
      if(statusEl)statusEl.textContent='Waiting for administrator approval… · Auto-checking';
    }catch(e){
      if(statusEl)statusEl.textContent='Connection interrupted. Reconnecting automatically…';
    }
    if(!stopped)setTimeout(checkApproval,tries<10?1600:2600);
  }
  checkApproval();
})();
</script></body></html>`);
  }catch(e){console.error('Device pending page error:',e);res.status(500).send('Could not load device approval details.');}
});

app.get('/api/device/pending-status',async(req,res)=>{
  try{
    let pending=req.session?.pendingDevice||null;
    let device=null;
    if(pending?.id && pending?.userId){
      const q=await pool.query(`SELECT id,user_id,device_code,status,token_hash FROM user_devices
        WHERE id=$1 AND user_id=$2 AND token_hash=$3 LIMIT 1`,
        [Number(pending.id),Number(pending.userId),req.deviceTokenHash||'']);
      if(q.rowCount)device=q.rows[0];
    }
    if(!device && req.deviceTokenHash){
      const q=await pool.query(`SELECT id,user_id,device_code,status,token_hash FROM user_devices
        WHERE token_hash=$1 ORDER BY last_seen DESC LIMIT 1`,[req.deviceTokenHash]);
      if(q.rowCount)device=q.rows[0];
    }
    if(!device){
      res.set('Cache-Control','no-store');
      return res.status(404).json({status:'not-found',error:'No device request is associated with this browser'});
    }
    // Rebuild pending session state if a deploy/session rotation removed only
    // the lightweight pointer. The secure HttpOnly device token still binds it.
    if(!pending || Number(pending.id)!==Number(device.id)){
      req.session.pendingDevice={id:Number(device.id),userId:Number(device.user_id),deviceCode:device.device_code,status:device.status};
    }
    res.set('Cache-Control','no-store, no-cache, must-revalidate');
    if(device.status==='approved'){
      const user=await getUserById(device.user_id);
      if(!user || user.accountStatus==='blocked'){
        delete req.session.pendingDevice;
        return req.session.save(err=>{
          if(err)return res.status(500).json({status:'error',error:'Could not update session'});
          res.json({status:'blocked',authenticated:false});
        });
      }
      // Grant the same browser session immediately after admin approval.
      req.session.user={id:user.id,telegramId:user.telegramId,username:user.username,displayName:user.displayName,firstName:user.firstName,email:user.email,profilePhoto:user.profilePhoto,timezone:user.timezone,isAdmin:user.isAdmin};
      delete req.session.pendingDevice;
      const requested=req.session.returnTo;
      const redirectTo=(requested && typeof requested==='string' && requested.startsWith('/') && !requested.startsWith('/admin') && !requested.startsWith('/login') && !requested.startsWith('/device-pending'))?requested:'/dashboard';
      delete req.session.returnTo;
      await markOnline(user);
      return req.session.save(err=>{
        if(err){console.error('Device approval session activation error:',err);return res.status(500).json({status:'error',error:'Approval succeeded but session could not be activated. Refresh once.'});}
        res.json({status:'approved',authenticated:true,redirect:redirectTo,deviceCode:device.device_code});
      });
    }
    res.json({status:device.status,authenticated:false,deviceCode:device.device_code});
  }catch(e){console.error('Device pending status error:',e);res.status(500).json({status:'error',error:'Could not check device status'});}
});

// ===== LOGIN =====
app.get('/login',async(req,res)=>{
  try {
    if(req.session?.user?.id){ const u=await getUserById(req.session.user.id); if(u) return res.redirect('/dashboard'); }
    const [activeUsers,totalR]=await Promise.all([getActiveOnlineUsers(),pool.query('SELECT COUNT(*)::int AS count FROM users')]);
    res.render('index',{page:'login',user:null,onlineUsers:activeUsers.length,onlineUserList:activeUsers.map(u=>({name:u.displayName||u.username||'User'})),countries,error:req.query.error||null,success:req.query.success||null,info:null,shortUrl:req.query.shortUrl||null,totalUsers:Number(totalR.rows[0].count),customDomains:CUSTOM_DOMAINS,availableDomains:AVAILABLE_DOMAINS,baseDomain:BASE_HOST,baseUrl:getBaseUrl(req)});
  }catch(e){ console.error('Login page error:',e); res.status(500).send('Login page error: '+e.message); }
});

app.post('/login',async(req,res)=>{
  try {
    const {telegramId,username,firstName,lastName,email,timezone}=req.body;
    if(!telegramId||!username||!firstName||!email) return res.redirect('/login?error='+encodeURIComponent('Telegram ID, username, first name and email are required'));
    const normalizedEmail=String(email).trim().toLowerCase();
    if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizedEmail)) return res.redirect('/login?error='+encodeURIComponent('Enter a valid email address'));
    const emailOwner=await pool.query("SELECT id FROM users WHERE lower(trim(email))=lower($1) AND trim(email)<>'' AND telegram_id<>$2 LIMIT 1",[normalizedEmail,String(telegramId)]);
    if(emailOwner.rowCount) return res.redirect('/login?error='+encodeURIComponent('This email is already linked to another account. Use the original account or contact admin.'));
    const displayName=firstName+(lastName?' '+lastName:'');
    const q=await pool.query(`INSERT INTO users(telegram_id,username,first_name,last_name,display_name,email,timezone,last_login)
      VALUES($1,$2,$3,$4,$5,$6,$7,NOW())
      ON CONFLICT(telegram_id) DO UPDATE SET username=EXCLUDED.username,first_name=EXCLUDED.first_name,last_name=EXCLUDED.last_name,display_name=EXCLUDED.display_name,email=CASE WHEN EXCLUDED.email<>'' THEN EXCLUDED.email ELSE users.email END,timezone=EXCLUDED.timezone,last_login=NOW()
      RETURNING *`,[String(telegramId),String(username),String(firstName),String(lastName||''),displayName,String(email||''),String(timezone||'Asia/Dhaka')]);
    const user=mapUser(q.rows[0]);
    // Never grant administrator privileges from a self-entered email field.
    // Admin access is handled only by the separate ADMIN_EMAIL + ADMIN_PASSWORD login
    // or an administrator account already marked is_admin in the database.
    if (user.accountStatus === 'blocked') return res.redirect('/login?error=' + encodeURIComponent('Your account is blocked. Contact admin.'));
    if(!user.isAdmin){
      const existingDevice=await pool.query('SELECT id,status FROM user_devices WHERE user_id=$1 AND token_hash=$2 LIMIT 1',[user.id,req.deviceTokenHash||'']);
      const isNewDeviceRequest=!existingDevice.rowCount || existingDevice.rows[0].status==='revoked';
      const ua=String(req.headers['user-agent']||'').slice(0,1000);
      const deviceCode='TBS-'+crypto.randomBytes(8).toString('hex').toUpperCase();
      const d=await pool.query(`INSERT INTO user_devices(user_id,device_code,token_hash,device_label,user_agent,ip_address,status)
        VALUES($1,$2,$3,$4,$5,$6,'pending')
        ON CONFLICT(user_id,token_hash) DO UPDATE SET
          last_seen=NOW(),device_label=EXCLUDED.device_label,user_agent=EXCLUDED.user_agent,
          ip_address=EXCLUDED.ip_address,
          status=CASE WHEN user_devices.status='revoked' THEN 'pending' ELSE user_devices.status END
        RETURNING id,user_id,device_code,status`,[user.id,deviceCode,req.deviceTokenHash,getDeviceLabel(ua),ua,getRealClientIp(req)]);
      if(d.rows[0].status!=='approved'){
        if(isNewDeviceRequest && d.rows[0].status==='pending') await notifyAdmins('New TBS device approval request',`${user.displayName||user.username||'A user'} requested access from ${getDeviceLabel(ua)} · IP ${getRealClientIp(req)} · Device ${d.rows[0].device_code}`,'warning');
        req.session.pendingDevice={id:Number(d.rows[0].id),userId:Number(user.id),deviceCode:d.rows[0].device_code,status:d.rows[0].status};
        return req.session.save(err=>{
          if(err){console.error('Pending device session save error:',err);return res.redirect('/login?error='+encodeURIComponent('Could not save device approval request. Please retry.'));}
          return res.redirect('/device-pending');
        });
      }
      delete req.session.pendingDevice;
      req.deviceCode=d.rows[0].device_code;
      await pool.query('UPDATE user_devices SET last_seen=NOW() WHERE user_id=$1 AND token_hash=$2',[user.id,req.deviceTokenHash]);
    }
    await markOnline(user);
    req.session.user={id:user.id,telegramId:user.telegramId,username:user.username,displayName:user.displayName,firstName:user.firstName,email:user.email,profilePhoto:user.profilePhoto,timezone:user.timezone,isAdmin:user.isAdmin};
    delete req.session.pendingDevice;
    const requested=req.session.returnTo; const returnTo=requested&&requested!=='/login'&&requested.startsWith('/')?requested:'/dashboard'; delete req.session.returnTo;
    return req.session.save(err=>{ if(err){console.error('Session save error:',err);return res.redirect('/login?error='+encodeURIComponent('Could not save login session'));} res.redirect(returnTo); });
  }catch(e){ console.error('Login error:',e); res.redirect('/login?error='+encodeURIComponent('Login failed: '+e.message)); }
});

app.post('/logout',async(req,res)=>{
  try { if(req.session?.user?.id) await pool.query('DELETE FROM online_users WHERE user_id=$1',[req.session.user.id]); } catch(e){}
  req.session.destroy(()=>res.redirect('/'));
});

// ===== DASHBOARD =====
app.get('/dashboard',authMiddleware,async(req,res)=>{
  try {
    const freshUser=await getUserById(req.user.id);
    await maybeNotifyPlanExpiry(freshUser);
    const linkR=await pool.query('SELECT * FROM links WHERE user_id=$1 ORDER BY created_at DESC',[req.user.id]);
    const links=linkR.rows.map(mapLink).map(attachLinkUrls);
    const linkUsage=freshUser.isPremium ? links.length : Number(freshUser.lifetimeLinksCreated || 0);
    const linksRemaining=freshUser.isPremium?null:Math.max(0,FREE_LINK_LIMIT-linkUsage);
    const clickR=await pool.query('SELECT * FROM clicks WHERE user_id=$1 ORDER BY created_at DESC',[req.user.id]);
    const clicks=clickR.rows.map(mapClick);
    let totalClicks=0,todayClicks=0,yesterdayClicks=0,weekClicks=0,monthClicks=0,yearClicks=0,botClicks=0;
    const now=new Date(),today=new Date(now);today.setHours(0,0,0,0);
    const yesterday=new Date(today);yesterday.setDate(yesterday.getDate()-1);
    const weekAgo=new Date(today);weekAgo.setDate(weekAgo.getDate()-7);
    const monthAgo=new Date(today);monthAgo.setDate(monthAgo.getDate()-30);
    const yearStart=new Date(today.getFullYear(),0,1);
    const countryMap={},deviceMap={},referrerMap={},browserMap={},uniqueIps=new Set(),weekData=[0,0,0,0,0,0,0];

    // V7.6 graph series: exact last 7 calendar days. Existing weekData remains unchanged.
    const chartDays=[];
    for(let i=6;i>=0;i--){
      const cd=new Date(today);
      cd.setDate(cd.getDate()-i);
      const key=`${cd.getFullYear()}-${String(cd.getMonth()+1).padStart(2,'0')}-${String(cd.getDate()).padStart(2,'0')}`;
      chartDays.push({
        key,
        date: cd.toLocaleDateString('en-GB',{day:'2-digit',month:'short',year:'numeric'}),
        day: cd.toLocaleDateString('en-US',{weekday:'long'}),
        clicks:0
      });
    }
    const chartDayMap=new Map(chartDays.map((d,i)=>[d.key,i]));

    for(const click of clicks){
      if(click.isBot){botClicks++;continue;} totalClicks++; const d=new Date(click.createdAt);
      if(click.ipAddress) uniqueIps.add(click.ipAddress);
      const clickKey=`${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}-${String(d.getDate()).padStart(2,'0')}`;
      if(chartDayMap.has(clickKey)) chartDays[chartDayMap.get(clickKey)].clicks++;
      if(d>=today)todayClicks++; else if(d>=yesterday && d<today)yesterdayClicks++;
      if(d>=weekAgo){weekClicks++;const di=d.getDay(),ai=di===0?6:di-1;weekData[ai]++;}
      if(d>=monthAgo)monthClicks++; if(d>=yearStart)yearClicks++;
      const rf=click.referrer||'Direct'; referrerMap[rf]=(referrerMap[rf]||0)+1;
      const br=click.browser||'Unknown'; browserMap[br]=(browserMap[br]||0)+1;
      const cc=click.countryCode||'XX';countryMap[cc]=(countryMap[cc]||0)+1; const dk=(click.device||'Unknown')+'|'+(click.browser||'Unknown')+'|'+(click.os||'Unknown'); if(!deviceMap[dk])deviceMap[dk]={device:click.device,browser:click.browser,os:click.os,count:0};deviceMap[dk].count++;
    }
    const realClicks=totalClicks,clickRate=(totalClicks+botClicks)>0?Math.round(totalClicks/(totalClicks+botClicks)*100):0;
    const countryStats=Object.entries(countryMap).map(([countryCode,count])=>({countryCode,count})).sort((a,b)=>b.count-a.count).slice(0,15);
    const deviceStats=Object.values(deviceMap).sort((a,b)=>b.count-a.count).slice(0,20);
    const topReferrers=Object.entries(referrerMap).map(([name,count])=>({name,count})).sort((a,b)=>b.count-a.count).slice(0,8);
    const browserStats=Object.entries(browserMap).map(([name,count])=>({name,count})).sort((a,b)=>b.count-a.count).slice(0,8);
    const uniqueClicks=uniqueIps.size;
    const activeUsers=await getActiveOnlineUsers();
    const allDomainChoices=await getDomainChoices();
    const domainChoices=getDomainChoicesForUser(freshUser,allDomainChoices);
    const dashboardDomains=domainChoices.filter(d=>d.selectable).map(d=>d.domain);
    res.render('index',{page:'dashboard',user:freshUser,links,totalClicks,todayClicks,yesterdayClicks,weekClicks,monthClicks,yearClicks,uniqueClicks,topReferrers,browserStats,botClicks,realClicks,clickRate,onlineUsers:activeUsers.length,countryStats,deviceStats,weekData,chartDays,countries,onlineUserList:activeUsers.map(u=>({name:u.displayName||u.username||'User'})),freeLinkLimit:FREE_LINK_LIMIT,linkUsage,linksRemaining,error:req.query.error||null,success:req.query.success||null,info:null,shortUrl:null,customDomains:dashboardDomains.filter(d=>d!==normalizeHost(BASE_HOST)),availableDomains:dashboardDomains,domainChoices,baseDomain:BASE_HOST,baseUrl:getBaseUrl(req)});
  }catch(e){ console.error('Dashboard error:',e); res.redirect('/?error='+encodeURIComponent('Dashboard database error')); }
});

// ===== MY LINKS PAGE =====
app.get('/my-links',authMiddleware,async(req,res)=>{
  try{
    const freshUser=await getUserById(req.user.id);
    const foldersR=await pool.query('SELECT * FROM link_folders WHERE user_id=$1 ORDER BY name',[req.user.id]);
    const folderFilter=String(req.query.folder||'').trim();
    const searchQuery=String(req.query.q||'').trim().slice(0,120);
    const requestedSort=String(req.query.sort||'newest');
    const sortMap={newest:'created_at DESC, id DESC',oldest:'created_at ASC, id ASC',clicks_desc:'clicks DESC, created_at DESC',clicks_asc:'clicks ASC, created_at DESC'};
    const sortSql=sortMap[requestedSort]||sortMap.newest;
    const where=['user_id=$1'];
    const params=[req.user.id];
    if(folderFilter==='unfiled') where.push('folder_id IS NULL');
    else if(/^\d+$/.test(folderFilter)){params.push(Number(folderFilter));where.push(`folder_id=$${params.length}`);}
    if(searchQuery){params.push(`%${searchQuery.replace(/[\\%_]/g,'\\$&')}%`);const qParam=`$${params.length}`;where.push(`(original_url ILIKE ${qParam} ESCAPE '\\' OR COALESCE(title,'') ILIKE ${qParam} ESCAPE '\\' OR short_code ILIKE ${qParam} ESCAPE '\\' OR EXISTS (SELECT 1 FROM unnest(COALESCE(tags,ARRAY[]::text[])) AS link_tag WHERE link_tag ILIKE ${qParam} ESCAPE '\\'))`);}
    const r=await pool.query(`SELECT * FROM links WHERE ${where.join(' AND ')} ORDER BY ${sortSql}`,params);
    const links=r.rows.map(mapLink).map(attachLinkUrls);
    const active=await getActiveOnlineUsers();
    const domainChoices=getDomainChoicesForUser(freshUser,await getDomainChoices());
    const enabledDomains=domainChoices.filter(d=>d.selectable).map(d=>d.domain);
    res.render('index',{page:'my-links',user:freshUser,links,folders:foldersR.rows,selectedFolder:folderFilter,searchQuery,linkSort:sortMap[requestedSort]?requestedSort:'newest',onlineUsers:active.length,onlineUserList:active.map(u=>({name:u.displayName||u.username||'User'})),countries,error:req.query.error||null,success:req.query.success||null,info:null,shortUrl:null,customDomains:enabledDomains.filter(d=>d!==normalizeHost(BASE_HOST)),availableDomains:enabledDomains,domainChoices,baseDomain:BASE_HOST,baseUrl:BASE_URL});
  }catch(e){console.error('My links page error:',e);res.redirect('/dashboard?error='+encodeURIComponent('Could not load your short links.'));}
});


// ===== PER-LINK ANALYTICS =====
app.get('/links/:id/stats',authMiddleware,async(req,res)=>{
  try{
    const freshUser=await getUserById(req.user.id);
    const linkR=await pool.query('SELECT * FROM links WHERE id=$1 AND user_id=$2 LIMIT 1',[req.params.id,req.user.id]);
    if(!linkR.rowCount) return res.redirect('/my-links?error='+encodeURIComponent('Link not found.'));
    const link=mapLink(linkR.rows[0]);
    Object.assign(link,attachLinkUrls(link));
    const clickR=await pool.query('SELECT * FROM clicks WHERE link_id=$1 ORDER BY created_at DESC',[link.id]);
    const clicks=clickR.rows.map(mapClick);
    const realClicks=clicks.filter(c=>!c.isBot);
    const perLinkBotClicks=clicks.filter(c=>c.isBot).length;
    const uniqueVisitors=new Set(realClicks.map(c=>c.ipAddress).filter(Boolean)).size;
    const countryMap={};
    for(const c of realClicks){
      const cc=String(c.countryCode||'XX').toUpperCase();
      if(!countryMap[cc]) countryMap[cc]={countryCode:cc,country:c.country||countryInfo(cc).name,count:0};
      countryMap[cc].count++;
    }
    const countryStats=Object.values(countryMap).sort((a,b)=>b.count-a.count);
    const today=new Date();today.setHours(0,0,0,0);
    const chartDays=[];
    for(let i=13;i>=0;i--){const d=new Date(today);d.setDate(d.getDate()-i);const key=`${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}-${String(d.getDate()).padStart(2,'0')}`;chartDays.push({key,label:d.toLocaleDateString('en-GB',{day:'2-digit',month:'short'}),clicks:0});}
    const dayMap=new Map(chartDays.map((d,i)=>[d.key,i]));
    for(const c of realClicks){const d=new Date(c.createdAt);const key=`${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}-${String(d.getDate()).padStart(2,'0')}`;if(dayMap.has(key))chartDays[dayMap.get(key)].clicks++;}
    const active=await getActiveOnlineUsers();
    res.render('index',{page:'link-stats',user:freshUser,link,linkClicks:realClicks,totalLinkClicks:realClicks.length,perLinkBotClicks,uniqueVisitors,countryStats,chartDays,countries,
      onlineUsers:active.length,onlineUserList:active.map(u=>({name:u.displayName||u.username||'User'})),error:null,success:null,info:null,shortUrl:null,
      customDomains:[],availableDomains:[],domainChoices:[],baseDomain:BASE_HOST,baseUrl:getBaseUrl(req)});
  }catch(e){console.error('Per-link stats error:',e);res.redirect('/my-links?error='+encodeURIComponent('Could not load link statistics.'));}
});


async function getGoogleStyleAnalytics(userId){
  const [linksR,clicksR]=await Promise.all([
    pool.query("SELECT * FROM links WHERE user_id=$1 AND link_type='google_style' ORDER BY created_at DESC LIMIT 100",[userId]),
    pool.query(`SELECT c.* FROM clicks c
                JOIN links l ON l.id=c.link_id
                WHERE l.user_id=$1 AND l.link_type='google_style'
                ORDER BY c.created_at DESC LIMIT 5000`,[userId])
  ]);

  const googleStyleLinks=linksR.rows.map(mapLink).map(attachLinkUrls);
  const clicks=clicksR.rows.map(mapClick);
  const realClicks=clicks.filter(c=>!c.isBot);
  const botClicks=clicks.filter(c=>c.isBot);
  const uniqueVisitors=new Set(realClicks.map(c=>c.ipAddress).filter(Boolean)).size;

  const countryMap={};
  for(const c of realClicks){
    const cc=String(c.countryCode||'XX').toUpperCase();
    if(!countryMap[cc]) countryMap[cc]={countryCode:cc,country:c.country||countryInfo(cc).name,count:0};
    countryMap[cc].count++;
  }
  const countryStats=Object.values(countryMap).sort((a,b)=>b.count-a.count).slice(0,10);

  const today=new Date();today.setHours(0,0,0,0);
  const chartDays=[];
  for(let i=13;i>=0;i--){
    const d=new Date(today);d.setDate(d.getDate()-i);
    const key=`${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}-${String(d.getDate()).padStart(2,'0')}`;
    chartDays.push({key,label:d.toLocaleDateString('en-GB',{day:'2-digit',month:'short'}),clicks:0});
  }
  const dayMap=new Map(chartDays.map((d,i)=>[d.key,i]));
  for(const c of realClicks){
    const d=new Date(c.createdAt);
    const key=`${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}-${String(d.getDate()).padStart(2,'0')}`;
    if(dayMap.has(key)) chartDays[dayMap.get(key)].clicks++;
  }

  return {
    googleStyleLinks,
    googleAnalytics:{
      totalLinks:googleStyleLinks.length,
      realClicks:realClicks.length,
      uniqueVisitors,
      countries:countryStats.length,
      botClicks:botClicks.length,
      countryStats,
      chartDays,
      recentClicks:realClicks.slice(0,20)
    }
  };
}



async function isToolMaintenanceOn(tool){
  const key=tool==='x'?'x_tool_maintenance':'canva_tool_maintenance';
  try{
    const q=await pool.query('SELECT setting_value FROM site_settings WHERE setting_key=$1 LIMIT 1',[key]);
    return !!q.rowCount && String(q.rows[0].setting_value||'').toLowerCase()==='on';
  }catch(e){console.error('Tool maintenance read error:',tool,e.message);return false;}
}
function toolMaintenanceHtml(tool){
  const isX=tool==='x',title=isX?'X Shortlink':'Canva Shortlink',icon=isX?'𝕏':'🎨';
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="refresh" content="20"><title>${title} Maintenance</title><style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:22px;font-family:Inter,Arial,sans-serif;color:#eef4ff;background:radial-gradient(circle at 18% 20%,rgba(108,99,255,.22),transparent 32%),radial-gradient(circle at 82% 80%,rgba(39,215,255,.12),transparent 34%),#070d1f}.card{width:min(620px,100%);padding:34px 26px;border-radius:26px;text-align:center;background:rgba(18,28,58,.93);border:1px solid rgba(140,160,255,.22);box-shadow:0 30px 90px rgba(0,0,0,.48)}.icon{width:72px;height:72px;margin:0 auto 14px;border-radius:22px;display:grid;place-items:center;font-size:38px;font-weight:900;background:linear-gradient(135deg,rgba(124,92,255,.28),rgba(39,215,255,.14));border:1px solid rgba(124,92,255,.25)}.brand{font-weight:900;color:#9fe9ff}.card h1{font-size:clamp(28px,6vw,44px);margin:12px 0 8px}.card p{color:#aebbd5;line-height:1.7}.pill{display:inline-flex;gap:8px;align-items:center;margin-top:18px;padding:9px 14px;border-radius:999px;color:#ffe59a;background:rgba(255,205,80,.08);border:1px solid rgba(255,205,80,.18);font-weight:800}.contact{margin-top:18px;padding-top:16px;border-top:1px solid rgba(255,255,255,.08);color:#93a3c2}.contact a{display:inline-flex;margin-top:8px;padding:9px 14px;border-radius:999px;text-decoration:none;color:#fff;background:#168bd2;font-weight:800}small{display:block;margin-top:16px;color:#7181a3}</style></head><body><main class="card"><div class="icon">${icon}</div><div class="brand">THIS PERSON IS BRAND SHORTLINK</div><h1>${title} Under Maintenance</h1><p>Admin is currently maintaining this tool. The rest of the website remains available.</p><div class="pill">🛠 Tool maintenance in progress</div><div class="contact">Need an update?<br><a href="https://t.me/thispersonisbrand537" target="_blank">Message Admin @thispersonisbrand537</a></div><small>This page checks again every 20 seconds.</small></main></body></html>`;
}

function xConfigured(){return !!(X_CLIENT_ID&&X_CLIENT_SECRET&&X_REDIRECT_URI);}
async function getXSettings(){const q=await pool.query("SELECT setting_key,setting_value FROM site_settings WHERE setting_key IN ('x_access_token','x_refresh_token','x_token_expires_at','x_username','x_user_id')");const o={x_access_token:'',x_refresh_token:'',x_token_expires_at:'',x_username:'',x_user_id:''};q.rows.forEach(r=>o[r.setting_key]=String(r.setting_value||''));return o;}
async function setX(k,v,by='system'){await pool.query(`INSERT INTO site_settings(setting_key,setting_value,updated_at,updated_by) VALUES($1,$2,NOW(),$3) ON CONFLICT(setting_key) DO UPDATE SET setting_value=EXCLUDED.setting_value,updated_at=NOW(),updated_by=EXCLUDED.updated_by`,[k,String(v||''),by]);}
async function saveXToken(j,by){if(j.access_token)await setX('x_access_token',j.access_token,by);if(j.refresh_token)await setX('x_refresh_token',j.refresh_token,by);if(j.expires_in)await setX('x_token_expires_at',new Date(Date.now()+Number(j.expires_in)*1000).toISOString(),by);}
async function getValidXToken(){if(!xConfigured())throw new Error('X API is not configured.');let x=await getXSettings();const ex=Date.parse(x.x_token_expires_at||'');if(x.x_access_token&&Number.isFinite(ex)&&ex>Date.now()+60000)return x.x_access_token;if(!x.x_refresh_token)throw new Error('No X account connected.');const basic=Buffer.from(`${X_CLIENT_ID}:${X_CLIENT_SECRET}`).toString('base64');const body=new URLSearchParams({grant_type:'refresh_token',refresh_token:x.x_refresh_token,client_id:X_CLIENT_ID});const r=await fetch(X_TOKEN_URL,{method:'POST',headers:{Authorization:`Basic ${basic}`,'Content-Type':'application/x-www-form-urlencoded'},body});const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.error_description||j.detail||j.title||'X token refresh failed');await saveXToken(j,'auto-refresh');x=await getXSettings();return x.x_access_token;}
function isCanvaUrl(v){try{const u=new URL(v);const host=u.hostname.toLowerCase();return host==='canva.com'||host==='www.canva.com'||host==='canva.site'||host==='www.canva.site'||host.endsWith('.canva.site')}catch(_){return false}}
async function createToolLink(userId,originalUrl,domain,customSlug,type){let c;try{const d=normalizeHost(domain||BASE_HOST);if(!(await getEnabledDomains()).map(normalizeHost).includes(d))throw new Error('Selected domain is unavailable.');const assessment=await assessDestination(originalUrl);if(!assessment.ok)throw new Error(assessment.message);c=await pool.connect();await c.query('BEGIN');const ur=await c.query('SELECT * FROM users WHERE id=$1 FOR UPDATE',[userId]);if(!ur.rowCount)throw new Error('User not found');const u=mapUser(ur.rows[0]);if(!u.isPremium)throw new Error('Premium feature only.');let code=String(customSlug||'').trim();if(code){if(!/^[A-Za-z0-9_-]{2,80}$/.test(code))throw new Error('Invalid custom code');const ex=await c.query('SELECT 1 FROM links WHERE selected_domain=$1 AND short_code=$2',[d,code]);if(ex.rowCount)throw new Error('Code already exists');}else{for(let i=0;i<20;i++){const g=generateShortCode();const ex=await c.query('SELECT 1 FROM links WHERE selected_domain=$1 AND short_code=$2',[d,g]);if(!ex.rowCount){code=g;break}}if(!code)throw new Error('Could not generate code');}const q=await c.query(`INSERT INTO links(user_id,selected_domain,original_url,short_code,custom_slug,link_type,security_status,security_threats,security_checked_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,NOW()) RETURNING *`,[userId,d,originalUrl,code,customSlug||null,type,assessment.status,assessment.threats||[]]);await c.query('UPDATE users SET total_links=total_links+1,lifetime_links_created=lifetime_links_created+1 WHERE id=$1',[userId]);await c.query('COMMIT');setCachedRedirect(d,code,q.rows[0]);return mapLink(q.rows[0]);}catch(e){if(c)try{await c.query('ROLLBACK')}catch(_){};throw e}finally{if(c)c.release();}}


app.get('/x-shortlink',authMiddleware,async(req,res)=>{try{if((await isToolMaintenanceOn('x')) && !(await getAdminState(req)))return res.status(503).send(toolMaintenanceHtml('x'));const u=await getUserById(req.user.id);if(!u.isPremium)return res.redirect('/plans?error='+encodeURIComponent('X Shortlink is available to Premium users only.'));const active=await getActiveOnlineUsers(),choices=getDomainChoicesForUser(u,await getDomainChoices()),x=await getXSettings();res.render('index',{page:'x-shortlink',user:u,onlineUsers:active.length,onlineUserList:active.map(v=>({name:v.displayName||v.username||'User'})),countries,error:req.query.error||null,success:req.query.success||null,info:null,shortUrl:null,customDomains:choices.filter(v=>v.selectable).map(v=>v.domain).filter(v=>v!==normalizeHost(BASE_HOST)),availableDomains:choices.filter(v=>v.selectable).map(v=>v.domain),domainChoices:choices,baseDomain:BASE_HOST,baseUrl:BASE_URL,xConfigured:xConfigured(),xConnected:!!x.x_access_token,xUsername:x.x_username,xOutput:req.query.xOutput||'',xOriginal:req.query.xOriginal||''});}catch(e){res.redirect('/dashboard?error='+encodeURIComponent('Could not open X tool'));}});
app.post('/x-shortlink/post',authMiddleware,async(req,res)=>{try{if((await isToolMaintenanceOn('x')) && !(await getAdminState(req)))return res.status(503).send(toolMaintenanceHtml('x'));const u=await getUserById(req.user.id);if(!u.isPremium)return res.redirect('/plans?error='+encodeURIComponent('Premium feature only.'));const url=String(req.body.originalUrl||'').trim(),caption=String(req.body.postText||'').trim();const bad=validateDestinationUrl(url);if(bad)return res.redirect('/x-shortlink?error='+encodeURIComponent(bad));const token=await getValidXToken();const text=(caption?caption+'\n':'')+url;if(text.length>280)return res.redirect('/x-shortlink?error='+encodeURIComponent('Post text exceeds 280 characters.'));const r=await fetch(`${X_API_BASE}/tweets`,{method:'POST',headers:{Authorization:`Bearer ${token}`,'Content-Type':'application/json'},body:JSON.stringify({text})});const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.detail||j.title||'X post failed');const x=await getXSettings();const id=j?.data?.id;if(!id)throw new Error('X did not return post ID');const out=`https://x.com/${x.x_username||'i'}/status/${id}`;await notifyUser(u.id,'X Post created',out,'success');res.redirect('/x-shortlink?success='+encodeURIComponent('X post created.')+'&xOutput='+encodeURIComponent(out)+'&xOriginal='+encodeURIComponent(url));}catch(e){res.redirect('/x-shortlink?error='+encodeURIComponent(e.message||'X failed'));}});
app.get('/admin/x-connect',adminMiddleware,async(req,res)=>{try{if(!xConfigured())return res.redirect('/admin?error='+encodeURIComponent('Set X_CLIENT_ID, X_CLIENT_SECRET, X_REDIRECT_URI.'));const state=crypto.randomBytes(32).toString('base64url');req.session.xOAuthState=state;const u=new URL(X_AUTHORIZE_URL);u.searchParams.set('response_type','code');u.searchParams.set('client_id',X_CLIENT_ID);u.searchParams.set('redirect_uri',X_REDIRECT_URI);u.searchParams.set('scope',X_SCOPES);u.searchParams.set('state',state);u.searchParams.set('code_challenge',state);u.searchParams.set('code_challenge_method','plain');res.redirect(u.toString());}catch(e){res.redirect('/admin?error='+encodeURIComponent(e.message));}});
app.get('/x/oauth/callback',adminMiddleware,async(req,res)=>{try{const code=String(req.query.code||''),state=String(req.query.state||'');if(!code||state!==String(req.session.xOAuthState||''))throw new Error('Invalid OAuth state');const basic=Buffer.from(`${X_CLIENT_ID}:${X_CLIENT_SECRET}`).toString('base64');const body=new URLSearchParams({grant_type:'authorization_code',code,redirect_uri:X_REDIRECT_URI,code_verifier:state,client_id:X_CLIENT_ID});const r=await fetch(X_TOKEN_URL,{method:'POST',headers:{Authorization:`Basic ${basic}`,'Content-Type':'application/x-www-form-urlencoded'},body});const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.error_description||j.detail||'Token exchange failed');await saveXToken(j,'admin-oauth');const me=await fetch(`${X_API_BASE}/users/me`,{headers:{Authorization:`Bearer ${j.access_token}`}});const mj=await me.json().catch(()=>({}));if(!me.ok||!mj.data)throw new Error('Could not read X account');await setX('x_username',mj.data.username||'','admin-oauth');await setX('x_user_id',mj.data.id||'','admin-oauth');delete req.session.xOAuthState;res.redirect('/admin?success='+encodeURIComponent(`Connected @${mj.data.username}`));}catch(e){res.redirect('/admin?error='+encodeURIComponent(e.message));}});
app.post('/admin/x-disconnect',adminMiddleware,async(req,res)=>{try{for(const k of ['x_access_token','x_refresh_token','x_token_expires_at','x_username','x_user_id'])await setX(k,'',ADMIN_EMAIL||'admin');res.redirect('/admin?success='+encodeURIComponent('X disconnected'));}catch(e){res.redirect('/admin?error='+encodeURIComponent(e.message));}});
app.get('/canva-shortlink',authMiddleware,async(req,res)=>{try{if((await isToolMaintenanceOn('canva')) && !(await getAdminState(req)))return res.status(503).send(toolMaintenanceHtml('canva'));const u=await getUserById(req.user.id);if(!u.isPremium)return res.redirect('/plans?error='+encodeURIComponent('Canva Shortlink is available to Premium users only.'));const active=await getActiveOnlineUsers(),choices=getDomainChoicesForUser(u,await getDomainChoices());res.render('index',{page:'canva-shortlink',user:u,onlineUsers:active.length,onlineUserList:active.map(v=>({name:v.displayName||v.username||'User'})),countries,error:req.query.error||null,success:req.query.success||null,info:null,shortUrl:req.query.shortUrl||null,customDomains:choices.filter(v=>v.selectable).map(v=>v.domain).filter(v=>v!==normalizeHost(BASE_HOST)),availableDomains:choices.filter(v=>v.selectable).map(v=>v.domain),domainChoices:choices,baseDomain:BASE_HOST,baseUrl:BASE_URL,canvaOriginal:req.query.canvaOriginal||'',createdLinkId:req.query.createdLinkId||null});}catch(e){res.redirect('/dashboard?error='+encodeURIComponent('Could not open Canva tool'));}});
app.post('/canva-shortlink/create',authMiddleware,async(req,res)=>{try{if((await isToolMaintenanceOn('canva')) && !(await getAdminState(req)))return res.status(503).send(toolMaintenanceHtml('canva'));const url=String(req.body.originalUrl||'').trim();if(!isCanvaUrl(url))return res.redirect('/canva-shortlink?error='+encodeURIComponent('Enter a valid Canva share/design URL.'));const link=await createToolLink(req.user.id,url,String(req.body.domain||BASE_HOST),String(req.body.customSlug||''),'canva');const out=buildShortUrl(link);res.redirect('/canva-shortlink?success='+encodeURIComponent('Canva link shortened.')+'&shortUrl='+encodeURIComponent(out)+'&canvaOriginal='+encodeURIComponent(url)+'&createdLinkId='+encodeURIComponent(link.id));}catch(e){res.redirect('/canva-shortlink?error='+encodeURIComponent(e.message));}});

// ===== GOOGLE SHORTLINK TOOL =====
// Google-style short links in this tool are wrappers around this app's saved redirect bridge.
// Google-owned share.google/search.app tokens are generated by Google inside its own apps;
// this server does not claim to mint those tokens through an undocumented API.
// Both create forms save a PostgreSQL redirect record and offer Google Share or Search.app wrappers.
app.get('/google-shortlink',authMiddleware,async(req,res)=>{
  try{
    const freshUser=await getUserById(req.user.id),active=await getActiveOnlineUsers();
    if(!freshUser.isPremium) return res.redirect('/plans?error='+encodeURIComponent('Google Shortlink is available to Premium users only.'));
    const allChoices=await getDomainChoices();
    const domainChoices=getDomainChoicesForUser(freshUser,allChoices);
    const availableDomains=domainChoices.filter(d=>d.selectable).map(d=>d.domain);
    const {googleStyleLinks,googleAnalytics}=await getGoogleStyleAnalytics(req.user.id);
    const requestedLinkId=Number(req.query.createdLinkId||0);
    const resultLink=(requestedLinkId>0?googleStyleLinks.find(l=>l.id===requestedLinkId):null)||googleStyleLinks[0]||null;
    const googleStyleUrl=String(req.query.googleStyleUrl||'') || (resultLink?buildGoogleStyleShortUrl(resultLink):'');
    const googleOutputType=normalizeGoogleOutputType(req.query.googleOutputType || (resultLink&&resultLink.googleOutputType));
    const googleWrapperLinks=googleStyleUrl?buildGoogleWrapperLinks(googleStyleUrl,req.query.googleStyleCode||(resultLink&&resultLink.shortCode)):null;
    const googleOutputUrl=getGoogleWrapperOutput(googleWrapperLinks,googleOutputType);
    res.render('index',{page:'google-shortlink',user:freshUser,onlineUsers:active.length,onlineUserList:active.map(u=>({name:u.displayName||u.username||'User'})),
      countries,error:req.query.error||null,success:req.query.success||null,info:null,shortUrl:null,customDomains:availableDomains.filter(d=>d!==normalizeHost(BASE_HOST)),
      availableDomains,domainChoices,baseDomain:BASE_HOST,baseUrl:BASE_URL,googleInput:'',googleConvertedUrl:'',googleShortUrl:'',googleStyleUrl,googleOutputUrl,
      googleStyleOriginal:req.query.googleStyleOriginal||(resultLink&&resultLink.originalUrl)||'',googleStyleDomain:req.query.googleStyleDomain||(resultLink&&resultLink.selectedDomain)||'',
      googleStyleCode:req.query.googleStyleCode||(resultLink&&resultLink.shortCode)||'',createdLinkId:req.query.createdLinkId||(resultLink&&resultLink.id)||null,
      googleOutputType,googleStyleLinks,googleAnalytics});
  }catch(err){console.error('Google shortlink page error:',err);res.redirect('/dashboard?error='+encodeURIComponent('Could not open Google Shortlink tool'));}
});

app.post('/google-shortlink/convert',authMiddleware,async(req,res)=>{
  try{
    const freshUser=await getUserById(req.user.id),active=await getActiveOnlineUsers();
    if(!freshUser.isPremium) return res.redirect('/plans?error='+encodeURIComponent('Google Shortlink is available to Premium users only.'));
    const allChoices=await getDomainChoices();
    const domainChoices=getDomainChoicesForUser(freshUser,allChoices);
    const availableDomains=domainChoices.filter(d=>d.selectable).map(d=>d.domain);
    const raw=String(req.body.googleUrl||'').trim();
    const parsed=parseGoogleShareInput(raw);
    const {googleStyleLinks,googleAnalytics}=await getGoogleStyleAnalytics(req.user.id);
    res.render('index',{page:'google-shortlink',user:freshUser,onlineUsers:active.length,onlineUserList:active.map(u=>({name:u.displayName||u.username||'User'})),
      countries,error:parsed.error||null,success:parsed.error?null:'Google short link converted successfully.',info:null,shortUrl:null,
      customDomains:availableDomains.filter(d=>d!==normalizeHost(BASE_HOST)),availableDomains,domainChoices,baseDomain:BASE_HOST,baseUrl:BASE_URL,
      googleInput:raw,googleConvertedUrl:parsed.convertedUrl||'',googleShortUrl:parsed.shortGoogleUrl||'',googleStyleUrl:'',googleStyleOriginal:'',googleStyleDomain:'',googleStyleCode:'',googleStyleLinks,googleAnalytics});
  }catch(err){console.error('Google shortlink convert error:',err);res.redirect('/google-shortlink?error='+encodeURIComponent('Conversion failed'));}
});


app.post('/google-shortlink/create-style',authMiddleware,async(req,res)=>{
  let client;
  try{
    let originalUrl=String(req.body.originalUrl||'').trim();
    if(originalUrl && !/^https?:\/\//i.test(originalUrl)) originalUrl='https://'+originalUrl;
    const requestedDomain=normalizeHost(req.body.domain||BASE_HOST);
    const customSlug=String(req.body.customSlug||'').trim();
    const googleOutputType=normalizeGoogleOutputType(req.body.outputType);

    if(!originalUrl){
      return res.redirect('/google-shortlink?error='+encodeURIComponent('Please enter a destination URL.'));
    }
    const assessment=await assessDestination(originalUrl);
    if(!assessment.ok){
      return res.redirect('/google-shortlink?error='+encodeURIComponent(assessment.message));
    }

    const enabledDomains=(await getEnabledDomains()).map(normalizeHost);
    if(!enabledDomains.includes(requestedDomain)){
      return res.redirect('/google-shortlink?error='+encodeURIComponent('Selected domain is disabled or under maintenance.'));
    }

    client=await pool.connect();
    await client.query('BEGIN');

    const userR=await client.query('SELECT * FROM users WHERE id=$1 FOR UPDATE',[req.user.id]);
    if(!userR.rowCount){
      await client.query('ROLLBACK');
      return res.redirect('/login?error='+encodeURIComponent('User account not found'));
    }
    const freshUser=mapUser(userR.rows[0]);

    if(!freshUser.isPremium){
      await client.query('ROLLBACK');
      return res.redirect('/plans?error='+encodeURIComponent('Google Shortlink is available to Premium users only.'));
    }

    let shortCode=customSlug;
    if(shortCode){
      if(!/^[A-Za-z0-9_-]{2,80}$/.test(shortCode)){
        await client.query('ROLLBACK');
        return res.redirect('/google-shortlink?error='+encodeURIComponent('Custom code may use letters, numbers, - and _ only.'));
      }
      const ex=await client.query(
        'SELECT 1 FROM links WHERE selected_domain=$1 AND short_code=$2',
        [requestedDomain,shortCode]
      );
      if(ex.rowCount){
        await client.query('ROLLBACK');
        return res.redirect('/google-shortlink?error='+encodeURIComponent('That code is already taken on this domain.'));
      }
    }else{
      const tokenAlphabet='abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';
      for(let i=0;i<20;i++){
        const candidate=Array.from({length:17},()=>tokenAlphabet[crypto.randomInt(tokenAlphabet.length)]).join('');
        const ex=await client.query(
          'SELECT 1 FROM links WHERE selected_domain=$1 AND short_code=$2',
          [requestedDomain,candidate]
        );
        if(!ex.rowCount){shortCode=candidate;break;}
      }
      if(!shortCode) throw new Error('Could not generate unique short code');
    }

    const q=await client.query(
      `INSERT INTO links(user_id,selected_domain,original_url,short_code,custom_slug,link_type,google_output_type,security_status,security_threats,security_checked_at)
       VALUES($1,$2,$3,$4,$5,'google_style',$6,$7,$8,NOW()) RETURNING *`,
      [freshUser.id,requestedDomain,originalUrl,shortCode,customSlug||null,googleOutputType,assessment.status,assessment.threats||[]]
    );

    await client.query(
      'UPDATE users SET total_links=total_links+1,lifetime_links_created=lifetime_links_created+1 WHERE id=$1',
      [freshUser.id]
    );

    await client.query('COMMIT');

    setCachedRedirect(requestedDomain,shortCode,q.rows[0]);
    const link=mapLink(q.rows[0]);
    const googleStyleUrl=buildGoogleStyleShortUrl(link);
    const googleWrapperLinks=buildGoogleWrapperLinks(googleStyleUrl,shortCode);
    const selectedOutputUrl=getGoogleWrapperOutput(googleWrapperLinks,googleOutputType);

    await notifyUser(
      freshUser.id,
      'Google / Search.app Shortlink created',
      `${selectedOutputUrl} was created successfully.`,
      'success'
    );

    return res.redirect(
      '/google-shortlink?success='+encodeURIComponent('Short link created successfully!')+
      '&createdLinkId='+encodeURIComponent(link.id)
    );
  }catch(err){
    if(client){try{await client.query('ROLLBACK');}catch(_){}}
    console.error('Google style shortlink error:',err);
    return res.redirect('/google-shortlink?error='+encodeURIComponent('Could not create Google Style Shortlink: '+err.message));
  }finally{
    if(client) client.release();
  }
});

// ===== SHORT LINK PAGE =====
app.get('/shorten-page',authMiddleware,async(req,res)=>{
  try {
    const freshUser=await getUserById(req.user.id);
    const r=await pool.query('SELECT * FROM links WHERE user_id=$1 ORDER BY created_at DESC LIMIT 12',[req.user.id]);
    const links=r.rows.map(mapLink).map(attachLinkUrls); const active=await getActiveOnlineUsers();
    const allDomainChoices=await getDomainChoices();
    const domainChoices=getDomainChoicesForUser(freshUser,allDomainChoices);
    const enabledDomains=domainChoices.filter(d=>d.selectable).map(d=>d.domain), enabledCustom=enabledDomains.filter(d=>d!==normalizeHost(BASE_HOST));
    const linkUsage=freshUser.isPremium ? links.length : Number(freshUser.lifetimeLinksCreated || 0);
    const linksRemaining=freshUser.isPremium ? null : Math.max(0,FREE_LINK_LIMIT-linkUsage);
    res.render('index',{page:'shorten',user:freshUser,links,onlineUsers:active.length,onlineUserList:active.map(u=>({name:u.displayName||u.username||'User'})),countries,error:req.query.error||null,success:req.query.success||null,info:null,shortUrl:req.query.shortUrl||null,createdLinkId:req.query.createdLinkId||null,customDomains:enabledCustom,availableDomains:enabledDomains,domainChoices,baseDomain:BASE_HOST,baseUrl:BASE_URL,freeLinkLimit:FREE_LINK_LIMIT,linkUsage,linksRemaining});
  }catch(e){console.error('Shorten page error:',e);res.redirect('/dashboard?error='+encodeURIComponent('Could not open short link page'));}
});

app.post('/shorten',authMiddleware,async(req,res)=>{
  let client;
  try {
    const {originalUrl,customSlug,expiresIn,domain,linkPassword}=req.body;
    const requestedDomain=normalizeHost(domain||BASE_HOST);
    const enabledDomains=(await getEnabledDomains()).map(normalizeHost);
    if(!enabledDomains.includes(requestedDomain)){
      return res.redirect('/shorten-page?error='+encodeURIComponent('Selected domain is currently disabled or under maintenance.'));
    }

    if(!originalUrl)return res.redirect('/shorten-page?error='+encodeURIComponent('Please enter a URL'));
    const assessment=await assessDestination(originalUrl);
    if(!assessment.ok)return res.redirect('/shorten-page?error='+encodeURIComponent(assessment.message));

    client=await pool.connect();
    await client.query('BEGIN');

    const userR=await client.query('SELECT * FROM users WHERE id=$1 FOR UPDATE',[req.user.id]);
    if(!userR.rowCount){
      await client.query('ROLLBACK');
      return res.redirect('/login?error='+encodeURIComponent('User account not found'));
    }
    const freshUser=mapUser(userR.rows[0]);

    if(!freshUser.isPremium){
      if(!FREE_PLAN_DOMAINS.has(requestedDomain)){
        await client.query('ROLLBACK');
        return res.redirect('/plans?error='+encodeURIComponent('This domain is Premium-only. Free users can use only the .world domain.'));
      }
      if(Number(freshUser.lifetimeLinksCreated||0) >= FREE_LINK_LIMIT){
        await client.query('ROLLBACK');
        return res.redirect('/plans?error='+encodeURIComponent(`Free lifetime limit reached (${FREE_LINK_LIMIT}/${FREE_LINK_LIMIT}). Deleting links does not restore quota. Upgrade to Premium for unlimited links.`));
      }
    }

    let shortCode=String(customSlug||'').trim();
    if(shortCode){
      if(!/^[A-Za-z0-9_-]{2,80}$/.test(shortCode)){
        await client.query('ROLLBACK');
        return res.redirect('/shorten-page?error='+encodeURIComponent('Custom slug may use letters, numbers, - and _ only'));
      }
      const ex=await client.query('SELECT 1 FROM links WHERE selected_domain=$1 AND short_code=$2',[requestedDomain,shortCode]);
      if(ex.rowCount){
        await client.query('ROLLBACK');
        return res.redirect('/shorten-page?error='+encodeURIComponent('Custom slug already taken on this domain'));
      }
    } else {
      for(let i=0;i<12;i++){
        const c=generateShortCode();
        const ex=await client.query('SELECT 1 FROM links WHERE selected_domain=$1 AND short_code=$2',[requestedDomain,c]);
        if(!ex.rowCount){shortCode=c;break;}
      }
      if(!shortCode)throw new Error('Could not generate unique short code');
    }

    let expiresAt=null;
    if(expiresIn){
      const days=parseInt(expiresIn);
      if(!isNaN(days))expiresAt=new Date(Date.now()+days*86400000);
    }

    const passwordEnabled=!!String(linkPassword||'').trim();
    if(passwordEnabled && !freshUser.isPremium){
      await client.query('ROLLBACK');
      return res.redirect('/plans?error='+encodeURIComponent('Password-protected links are a Premium feature.'));
    }
    const passwordHash=passwordEnabled?hashLinkPassword(linkPassword):null;

    const q=await client.query(`INSERT INTO links(user_id,selected_domain,original_url,short_code,custom_slug,expires_at,password_hash,password_enabled,security_status,security_threats,security_checked_at)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,NOW()) RETURNING *`,
      [req.user.id,requestedDomain,originalUrl,shortCode,customSlug||null,expiresAt,passwordHash,passwordEnabled,assessment.status,assessment.threats||[]]);

    await client.query(
      'UPDATE users SET total_links=total_links+1,lifetime_links_created=lifetime_links_created+1 WHERE id=$1',
      [req.user.id]
    );

    await client.query('COMMIT');

    setCachedRedirect(requestedDomain,shortCode,q.rows[0]);
    const link=mapLink(q.rows[0]);
    const shortUrl=buildShortUrl(link);
    await notifyUser(req.user.id,'Short link created',`${shortUrl} was created successfully.`,'success');
    res.redirect('/shorten-page?success='+encodeURIComponent('Link created successfully!')+'&shortUrl='+encodeURIComponent(shortUrl)+'&createdLinkId='+encodeURIComponent(link.id));
  }catch(e){
    if(client){try{await client.query('ROLLBACK');}catch(_){}}
    console.error('Shorten error:',e);
    res.redirect('/shorten-page?error='+encodeURIComponent('Failed to create short link: '+e.message));
  }finally{
    if(client)client.release();
  }
});

// ===== QR =====
app.get('/qr/:code',async(req,res)=>{
  try {
    const code=String(req.params.code||'').trim();
    const requestedDomain=req.query.domain ? normalizeHost(req.query.domain) : '';

    let q;
    if(requestedDomain){
      q=await pool.query(
        'SELECT * FROM links WHERE LOWER(selected_domain)=LOWER($1) AND short_code=$2 ORDER BY id DESC LIMIT 1',
        [requestedDomain,code]
      );
    }else{
      // Backward compatibility: only use a code-only result when it resolves to one link.
      q=await pool.query(
        'SELECT * FROM links WHERE short_code=$1 ORDER BY id DESC LIMIT 2',
        [code]
      );
      if(q.rowCount>1){
        return res.status(400).json({error:'Domain is required for this QR code'});
      }
    }

    if(!q.rowCount)return res.status(404).json({error:'Short link not found for the selected domain'});

    const link=attachLinkUrls(mapLink(q.rows[0]));
    const exactDomain=normalizeHost(link.selectedDomain||link.selected_domain||requestedDomain||BASE_HOST);
    // QR must encode the same selected format shown in Dashboard / My Short Links.
    const url=link.displayUrl||link.shortUrl||`https://${exactDomain}/${encodeURIComponent(link.shortCode||code)}`;

    const qr=await QRCode.toDataURL(url,{
      errorCorrectionLevel:'H',
      margin:3,
      scale:10,
      width:420,
      color:{dark:'#000000',light:'#FFFFFF'}
    });

    res.set('Cache-Control','no-store');
    res.json({qr,url,domain:exactDomain,shortCode:link.shortCode||code});
  }catch(e){
    console.error('QR error:',e);
    res.status(500).json({error:'Failed to generate QR code'});
  }
});

// ===== LINK MANAGEMENT =====

// ===== V7.11 CANONICAL USER LINK ACTIONS =====
// These routes match the My Links forms exactly.
// Free/Premium plan does NOT affect editing an already-created link.
app.post('/links/:id/update',authMiddleware,async(req,res)=>{
  try{
    const id=Number(req.params.id);
    let newUrl=String(req.body.originalUrl||req.body.newUrl||'').trim();
    if(newUrl && !/^https?:\/\//i.test(newUrl)) newUrl='https://'+newUrl;
    if(!Number.isFinite(id)||id<=0)return res.redirect('/my-links?error='+encodeURIComponent('Invalid link ID'));
    if(!newUrl)return res.redirect('/my-links?error='+encodeURIComponent('Please enter a destination URL'));
    const assessment=await assessDestination(newUrl);
    if(!assessment.ok)return res.redirect('/my-links?error='+encodeURIComponent(assessment.message||'Destination was blocked by security checks.'));

    const owner=await getUserById(req.user.id);
    const current=await pool.query('SELECT id,selected_domain,short_code FROM links WHERE id=$1 AND user_id=$2 LIMIT 1',[id,req.user.id]);
    if(!current.rowCount)return res.redirect('/my-links?error='+encodeURIComponent('Link not found or you do not own this link'));
    const oldDomain=normalizeHost(current.rows[0].selected_domain||BASE_HOST);
    const askedDomain=String(req.body.domain||oldDomain).trim();
    const newDomain=normalizeHost(askedDomain);
    const choices=getDomainChoicesForUser(owner,await getDomainChoices());
    const allowedDomains=choices.filter(d=>d.selectable).map(d=>normalizeHost(d.domain));
    if(!allowedDomains.includes(newDomain))return res.redirect('/my-links?error='+encodeURIComponent('This domain is unavailable for your current plan.'));
    if(!(await isDomainEnabled(newDomain)))return res.redirect('/my-links?error='+encodeURIComponent('Selected domain is disabled or under maintenance.'));
    if(newDomain!==oldDomain){
      const duplicate=await pool.query('SELECT 1 FROM links WHERE LOWER(selected_domain)=LOWER($1) AND short_code=$2 AND id<>$3 LIMIT 1',[newDomain,current.rows[0].short_code,id]);
      if(duplicate.rowCount)return res.redirect('/my-links?error='+encodeURIComponent('This short code is already used on the selected domain.'));
    }
    const outputType=normalizeGoogleOutputType(req.body.outputType);
    const previewTitle=String(req.body.title||'').trim().slice(0,180);
    const q=await pool.query(
      `UPDATE links SET original_url=$1,selected_domain=$2,title=$3,
       google_output_type=CASE WHEN link_type='google_style' THEN $4 ELSE google_output_type END,
       security_status=$5,security_threats=$6,security_checked_at=NOW(),updated_at=NOW()
       WHERE id=$7 AND user_id=$8 RETURNING id,selected_domain,short_code`,
      [newUrl,newDomain,previewTitle,outputType,assessment.status,assessment.threats||[],id,req.user.id]
    );
    if(!q.rowCount)return res.redirect('/my-links?error='+encodeURIComponent('Link not found or you do not own this link'));
    invalidateRedirectCache(oldDomain,q.rows[0].short_code);
    invalidateRedirectCache(q.rows[0].selected_domain,q.rows[0].short_code);
    await notifyUser(req.user.id,'Short link updated','Destination, redirect domain and wrapper preference were updated successfully.','success');
    res.redirect('/my-links?success='+encodeURIComponent('Link updated successfully!')+'#link-'+id);
  }catch(e){
    console.error('User link update error:',e);
    res.redirect('/my-links?error='+encodeURIComponent('Failed to update link'));
  }
});

app.post('/links/:id/auto-update',authMiddleware,async(req,res)=>{
  try{
    const id=Number(req.params.id);
    const nextUrl=String(req.body.autoUpdateUrl||'').trim();
    const threshold=Number.parseInt(req.body.autoUpdateThreshold,10);
    const returnTo=String(req.body.returnTo||'/my-links');
    const safeReturn=['/my-links','/dashboard'].includes(returnTo)?returnTo:(`/links/${id}/stats`);
    if(!Number.isFinite(id)||id<=0)return res.redirect(safeReturn+'?error='+encodeURIComponent('Invalid link ID'));
    if(!nextUrl)return res.redirect(safeReturn+'?error='+encodeURIComponent('Please enter the automatic update URL'));
    const assessment=await assessDestination(nextUrl);
    if(!assessment.ok)return res.redirect(safeReturn+'?error='+encodeURIComponent(assessment.message||'Next destination was blocked by security checks.'));
    if(!Number.isInteger(threshold)||threshold<1||threshold>1000000)return res.redirect(safeReturn+'?error='+encodeURIComponent('Switch-after clicks must be between 1 and 1,000,000'));
    const q=await pool.query(`UPDATE links SET auto_update_url=$1,auto_update_threshold=$2,auto_update_enabled=TRUE,
      auto_update_start_clicks=clicks,auto_update_switched_at=NULL,security_status=$3,security_threats=$4,security_checked_at=NOW(),updated_at=NOW()
      WHERE id=$5 AND user_id=$6 RETURNING id`,[nextUrl,threshold,assessment.status,assessment.threats||[],id,req.user.id]);
    if(!q.rowCount)return res.redirect(safeReturn+'?error='+encodeURIComponent('Link not found or you do not own this link'));
    await notifyUser(req.user.id,'Automatic link update enabled',`Destination will switch automatically after ${threshold} new real clicks.`,'success');
    res.redirect(safeReturn+'?success='+encodeURIComponent(`Automatic update enabled: switch after ${threshold} new real clicks.`));
  }catch(e){console.error('Auto update setup error:',e);res.redirect('/my-links?error='+encodeURIComponent('Failed to configure automatic update'));}
});
app.post('/links/:id/auto-update/disable',authMiddleware,async(req,res)=>{
  try{
    const id=Number(req.params.id),returnTo=String(req.body.returnTo||'/my-links');
    const safeReturn=['/my-links','/dashboard'].includes(returnTo)?returnTo:(`/links/${id}/stats`);
    const q=await pool.query(`UPDATE links SET auto_update_enabled=FALSE,updated_at=NOW() WHERE id=$1 AND user_id=$2 RETURNING id`,[id,req.user.id]);
    if(!q.rowCount)return res.redirect(safeReturn+'?error='+encodeURIComponent('Link not found'));
    res.redirect(safeReturn+'?success='+encodeURIComponent('Automatic link update disabled.'));
  }catch(e){res.redirect('/my-links?error='+encodeURIComponent('Failed to disable automatic update'));}
});

app.post('/links/:id/toggle',authMiddleware,async(req,res)=>{
  try{
    const id=Number(req.params.id);
    const q=await pool.query(
      'UPDATE links SET is_active=NOT is_active,updated_at=NOW() WHERE id=$1 AND user_id=$2 RETURNING id,is_active,selected_domain,short_code',
      [id,req.user.id]
    );
    if(!q.rowCount)return res.redirect('/my-links?error='+encodeURIComponent('Link not found or you do not own this link'));
    invalidateRedirectCache(q.rows[0].selected_domain,q.rows[0].short_code);
    res.redirect('/my-links?success='+encodeURIComponent(q.rows[0].is_active?'Link enabled successfully!':'Link disabled successfully!'));
  }catch(e){
    console.error('User link toggle error:',e);
    res.redirect('/my-links?error='+encodeURIComponent('Failed to change link status'));
  }
});

app.post('/links/:id/delete',authMiddleware,async(req,res)=>{
  try{
    const id=Number(req.params.id);
    const q=await pool.query(
      'DELETE FROM links WHERE id=$1 AND user_id=$2 RETURNING id,selected_domain,short_code',
      [id,req.user.id]
    );
    if(!q.rowCount)return res.redirect('/my-links?error='+encodeURIComponent('Link not found or you do not own this link'));
    invalidateRedirectCache(q.rows[0].selected_domain,q.rows[0].short_code);
    await pool.query('UPDATE users SET total_links=GREATEST(total_links-1,0) WHERE id=$1',[req.user.id]);
    res.redirect('/my-links?success='+encodeURIComponent('Link deleted successfully!'));
  }catch(e){
    console.error('User link delete error:',e);
    res.redirect('/my-links?error='+encodeURIComponent('Failed to delete link'));
  }
});

app.post('/update-link/:id',authMiddleware,async(req,res)=>{
  try{
    const newUrl=String(req.body.newUrl||req.body.originalUrl||'').trim();
    if(!newUrl)return res.redirect('/dashboard?error='+encodeURIComponent('Please enter a URL'));
    const unsafe=validateDestinationUrl(newUrl);
    if(unsafe)return res.redirect('/dashboard?error='+encodeURIComponent(unsafe));
    const q=await pool.query('UPDATE links SET original_url=$1,updated_at=NOW() WHERE id=$2 AND user_id=$3 RETURNING id,selected_domain,short_code',[newUrl,Number(req.params.id),req.user.id]);
    if(!q.rowCount)return res.redirect('/dashboard?error='+encodeURIComponent('Link not found'));
    invalidateRedirectCache(q.rows[0].selected_domain,q.rows[0].short_code);
    res.redirect('/dashboard?success='+encodeURIComponent('Link updated successfully!'));
  }catch(e){res.redirect('/dashboard?error='+encodeURIComponent('Failed to update link'));}
});
app.post('/toggle-link/:id',authMiddleware,async(req,res)=>{
  try{const q=await pool.query('UPDATE links SET is_active=NOT is_active,updated_at=NOW() WHERE id=$1 AND user_id=$2 RETURNING id,selected_domain,short_code',[Number(req.params.id),req.user.id]);if(!q.rowCount)return res.redirect('/dashboard?error='+encodeURIComponent('Link not found'));invalidateRedirectCache(q.rows[0].selected_domain,q.rows[0].short_code);res.redirect('/dashboard?success='+encodeURIComponent('Link toggled successfully!'));}catch(e){res.redirect('/dashboard?error='+encodeURIComponent('Failed to toggle link'));}
});
app.post('/delete-link/:id',authMiddleware,async(req,res)=>{
  try{const q=await pool.query('DELETE FROM links WHERE id=$1 AND user_id=$2 RETURNING id,selected_domain,short_code',[Number(req.params.id),req.user.id]);if(!q.rowCount)return res.redirect('/dashboard?error='+encodeURIComponent('Link not found'));invalidateRedirectCache(q.rows[0].selected_domain,q.rows[0].short_code);await pool.query('UPDATE users SET total_links=GREATEST(total_links-1,0) WHERE id=$1',[req.user.id]);res.redirect('/dashboard?success='+encodeURIComponent('Link deleted successfully!'));}catch(e){res.redirect('/dashboard?error='+encodeURIComponent('Failed to delete link'));}
});

// ===== USER APIs =====
app.get('/api/user-data',authMiddleware,async(req,res)=>{
  try{
    const user=await getUserById(req.user.id);
    const [lr,cr,dr]=await Promise.all([
      pool.query('SELECT COUNT(*)::int AS count FROM links WHERE user_id=$1',[user.id]),
      pool.query('SELECT COUNT(*)::int AS count FROM clicks WHERE user_id=$1 AND is_bot=FALSE',[user.id]),
      pool.query('SELECT device_code,status,device_label,last_seen FROM user_devices WHERE user_id=$1 AND token_hash=$2 LIMIT 1',[user.id,req.deviceTokenHash||''])
    ]);
    const fields=['displayName','email','username','firstName','lastName'];
    const filled=fields.filter(f=>user[f]).length;
    const device=dr.rows[0]||{};
    res.json({...user,totalLinks:Number(lr.rows[0].count),totalClicks:Number(cr.rows[0].count),completion:Math.round(filled/fields.length*100),deviceId:device.device_code||'Admin device',deviceStatus:device.status||'admin-bypass',deviceLabel:device.device_label||'Administrator account',deviceLastSeen:toIso(device.last_seen)});
  }catch(e){res.status(500).json({error:'Failed to load user data'});}
});

function isValidSquarePng(buffer){
  if(!Buffer.isBuffer(buffer)||buffer.length<24) return false;
  const signature=Buffer.from([137,80,78,71,13,10,26,10]);
  return buffer.subarray(0,8).equals(signature)&&buffer.toString('ascii',12,16)==='IHDR'&&buffer.readUInt32BE(16)===512&&buffer.readUInt32BE(20)===512;
}
app.get('/profile/avatar/:id',async(req,res)=>{
  try{
    const ownerId=Number(req.params.id);
    let permitted=!!req.session?.admin;
    if(req.session?.user?.id){const viewer=await getUserById(req.session.user.id);permitted=permitted||!!viewer?.isAdmin||Number(req.session.user.id)===ownerId;}
    if(!Number.isSafeInteger(ownerId)||!permitted) return res.sendStatus(403);
    const q=await pool.query('SELECT image_png,updated_at FROM profile_avatars WHERE user_id=$1',[ownerId]);
    if(!q.rowCount) return res.sendStatus(404);
    res.set('Content-Type','image/png');
    res.set('Cache-Control','private, max-age=300');
    res.set('ETag','"avatar-'+ownerId+'-'+new Date(q.rows[0].updated_at).getTime()+'"');
    res.send(q.rows[0].image_png);
  }catch(e){res.sendStatus(500);}
});
app.post('/api/profile/avatar',authMiddleware,(req,res)=>{
  avatarUpload.single('avatar')(req,res,async(err)=>{
    if(err) return res.status(400).json({error:err.code==='LIMIT_FILE_SIZE'?'PNG must be 1 MB or smaller':err.message||'Invalid PNG upload'});
    try{
      if(!req.file) return res.status(400).json({error:'Choose a PNG image'});
      if(!isValidSquarePng(req.file.buffer)) return res.status(400).json({error:'Image must be PNG, exactly 512 × 512 pixels'});
      await pool.query(`INSERT INTO profile_avatars(user_id,image_png,updated_at) VALUES($1,$2,NOW())
        ON CONFLICT(user_id) DO UPDATE SET image_png=EXCLUDED.image_png,updated_at=NOW()`,[req.user.id,req.file.buffer]);
      const photo=`/profile/avatar/${req.user.id}?v=${Date.now()}`;
      await pool.query('UPDATE users SET profile_photo=$1 WHERE id=$2',[photo,req.user.id]);
      req.session.user.profilePhoto=photo;
      res.json({success:true,profilePhoto:photo});
    }catch(e){console.error('Avatar upload error:',e);res.status(500).json({error:'Could not save profile photo'});}
  });
});
app.post('/api/profile/avatar/remove',authMiddleware,async(req,res)=>{
  try{
    await pool.query('DELETE FROM profile_avatars WHERE user_id=$1',[req.user.id]);
    await pool.query("UPDATE users SET profile_photo='' WHERE id=$1",[req.user.id]);
    req.session.user.profilePhoto='';
    res.json({success:true,profilePhoto:''});
  }catch(e){res.status(500).json({error:'Could not remove profile photo'});}
});
app.post('/api/update-profile',authMiddleware,async(req,res)=>{
  try{
    const current=await getUserById(req.user.id);
    const first=req.body.firstName!==undefined?String(req.body.firstName):current.firstName;
    const last=req.body.lastName!==undefined?String(req.body.lastName):current.lastName;
    const display=req.body.displayName!==undefined?String(req.body.displayName):(first+(last?' '+last:''));
    const email=req.body.email!==undefined?String(req.body.email).trim().toLowerCase():current.email;
    if(email&&!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({error:'Enter a valid email address'});
    const owner=email?await pool.query("SELECT id FROM users WHERE lower(trim(email))=lower($1) AND trim(email)<>'' AND id<>$2 LIMIT 1",[email,current.id]):{rowCount:0};
    if(owner.rowCount) return res.status(409).json({error:'This email is already linked to another account'});
    const photo=current.profilePhoto;
    const tz=req.body.timezone!==undefined?String(req.body.timezone):current.timezone;
    const q=await pool.query('UPDATE users SET first_name=$1,last_name=$2,display_name=$3,email=$4,profile_photo=$5,timezone=$6 WHERE id=$7 RETURNING *',[first,last,display,email,photo,tz,current.id]);
    const user=mapUser(q.rows[0]);await markOnline(user);
    Object.assign(req.session.user,{displayName:user.displayName,firstName:user.firstName,email:user.email,profilePhoto:user.profilePhoto,timezone:user.timezone});
    res.json({success:true,user});
  }catch(e){res.status(500).json({error:'Failed to update profile'});}
});
app.post('/api/update-timezone',authMiddleware,async(req,res)=>{
  try{if(!req.body.timezone)return res.status(400).json({error:'Timezone is required'});await pool.query('UPDATE users SET timezone=$1 WHERE id=$2',[String(req.body.timezone),req.user.id]);req.session.user.timezone=String(req.body.timezone);res.json({success:true,timezone:req.body.timezone});}catch(e){res.status(500).json({error:'Failed to update timezone'});}
});
app.get('/api/online-users',async(req,res)=>{try{const a=await getActiveOnlineUsers();res.json({count:a.length,users:a.map(u=>({name:u.displayName||u.username||'User'}))});}catch(e){res.json({count:0,users:[]});}});


// ===== PREMIUM API KEY =====
app.get('/api-access', authMiddleware, async(req,res)=>{
  try{
    const user=await getUserById(req.user.id), active=await getActiveOnlineUsers();
    res.render('index',{page:'api-access',user,onlineUsers:active.length,onlineUserList:active.map(u=>({name:u.displayName||u.username||'User'})),countries,
      error:req.query.error||null,success:req.query.success||null,info:null,shortUrl:null,
      customDomains:(await getEnabledDomains()).filter(d=>d!==normalizeHost(BASE_HOST)),availableDomains:await getEnabledDomains(),baseDomain:BASE_HOST,baseUrl:BASE_URL,
      generatedApiKey:req.session.generatedApiKey||null,dailyApiLimit:API_USER_DAILY_LIMIT});
    delete req.session.generatedApiKey;
  }catch(e){res.redirect('/dashboard?error='+encodeURIComponent('Could not open API access page'));}
});
app.post('/api-access/generate', authMiddleware, async(req,res)=>{
  try{
    const user=await getUserById(req.user.id);
    if(!user.isPremium)return res.redirect('/plans?error='+encodeURIComponent('API access is available to Premium users only.'));
    if(!user.apiAdminEnabled)return res.redirect('/api-access?error='+encodeURIComponent('API access is disabled by administrator. Contact admin to enable it.'));
    const key=makeApiKey(),hash=sha256(key),prefix=key.slice(0,18);
    await pool.query('UPDATE users SET api_key_hash=$1,api_key_prefix=$2,api_key_created_at=NOW(),api_enabled=TRUE WHERE id=$3',[hash,prefix,user.id]);
    req.session.generatedApiKey=key;
    await notifyUser(user.id,'API key generated','A new Premium API key was generated. Store it safely; it is shown only once.','success');
    req.session.save(()=>res.redirect('/api-access?success='+encodeURIComponent('New API key generated. Copy it now — it will not be shown again.')));
  }catch(e){res.redirect('/api-access?error='+encodeURIComponent('Could not generate API key'));}
});
app.post('/api-access/revoke', authMiddleware, async(req,res)=>{
  try{
    await pool.query("UPDATE users SET api_key_hash=NULL,api_key_prefix='',api_key_created_at=NULL,api_enabled=FALSE WHERE id=$1",[req.user.id]);
    await notifyUser(req.user.id,'API key revoked','Your API key has been revoked.','info');
    res.redirect('/api-access?success='+encodeURIComponent('API key revoked'));
  }catch(e){res.redirect('/api-access?error='+encodeURIComponent('Could not revoke API key'));}
});

app.post('/api-access/toggle', authMiddleware, async(req,res)=>{
  try{
    const user=await getUserById(req.user.id);
    if(!user.isPremium)return res.redirect('/plans?error='+encodeURIComponent('API access is available to Premium users only.'));

    const next=String(req.body.enabled||'').toLowerCase()==='true';

    if(next){
      if(!user.apiAdminEnabled){
        return res.redirect('/api-access?error='+encodeURIComponent('API access is disabled by administrator. Contact admin to enable it.'));
      }
      if(!user.apiKeyPrefix){
        return res.redirect('/api-access?error='+encodeURIComponent('Generate an API key first, then turn API access ON.'));
      }
    }

    await pool.query('UPDATE users SET api_enabled=$1 WHERE id=$2',[next,user.id]);
    await notifyUser(
      user.id,
      'API access updated',
      next ? 'Your API access is now ON.' : 'Your API access is now OFF. Existing API key requests will be rejected until you turn it back on.',
      next ? 'success' : 'info'
    );
    res.redirect('/api-access?success='+encodeURIComponent(next?'API access turned ON':'API access turned OFF'));
  }catch(e){
    console.error('API user toggle error:',e);
    res.redirect('/api-access?error='+encodeURIComponent('Could not update API access'));
  }
});


// Premium REST API — account-scoped only. Admin endpoints are intentionally not exposed.
function apiLinkResult(row){
  const link=attachLinkUrls(mapLink(row));
  const selectedUrl=link.displayUrl||link.shortUrl;
  const selectedFormat=link.linkType==='google_style'
    ? (link.googleOutputType==='search_app'?'searchApp':'googleShare')
    : (link.linkType==='canva'?'canva':'direct');
  const primaryFormat=link.linkType==='google_style'?link.googleOutputType:'direct';
  // Return only the format chosen when this link was created (or last edited).
  // Do not expose alternate wrapper/direct URLs in the user-facing API payload.
  const selectedLinks={ [selectedFormat]: selectedUrl };
  return {
    id:link.id,linkType:link.linkType,shortCode:link.shortCode,domain:link.selectedDomain,
    title:link.title||'',destination:link.originalUrl,shortUrl:selectedUrl,
    primaryFormat,links:selectedLinks,
    isActive:link.isActive,isExpired:link.isExpired,clicks:link.clicks,
    passwordProtected:link.passwordEnabled,expiresAt:link.expiresAt,createdAt:link.createdAt,updatedAt:link.updatedAt,
    folderId:link.folderId,tags:link.tags,securityStatus:link.securityStatus,securityThreats:link.securityThreats
  };
}

app.post('/api/v1/shorten', authenticateApiKey, async(req,res)=>{
  try{
    const user=req.apiUser;
    const originalUrl=String(req.body.url||req.body.originalUrl||'').trim();
    const customSlug=String(req.body.customSlug||'').trim();
    const previewTitle=String(req.body.title||'').trim().slice(0,180);
    const requestedDomain=normalizeHost(req.body.domain||BASE_HOST);
    const linkType=String(req.body.linkType||req.body.type||'standard').trim().toLowerCase();
    const allowedTypes=['standard','google_style','canva'];
    if(!allowedTypes.includes(linkType))return res.status(400).json({error:'Unsupported linkType. Use standard, google_style or canva.'});
    if(linkType==='canva'&&!isCanvaUrl(originalUrl))return res.status(400).json({error:'For linkType=canva, enter a valid Canva URL.'});
    const enabled=(await getEnabledDomains()).map(normalizeHost);
    if(!enabled.includes(requestedDomain))return res.status(400).json({error:'Domain is unavailable or disabled'});
    const assessment=await assessDestination(originalUrl); if(!assessment.ok)return res.status(400).json({error:assessment.message,security:assessment});
    let shortCode=customSlug;
    if(shortCode){
      if(!/^[A-Za-z0-9_-]{2,80}$/.test(shortCode))return res.status(400).json({error:'Invalid customSlug'});
      const ex=await pool.query('SELECT 1 FROM links WHERE selected_domain=$1 AND short_code=$2',[requestedDomain,shortCode]);
      if(ex.rowCount)return res.status(409).json({error:'customSlug already exists on this domain'});
    } else {
      for(let i=0;i<12;i++){const c=generateShortCode();const ex=await pool.query('SELECT 1 FROM links WHERE selected_domain=$1 AND short_code=$2',[requestedDomain,c]);if(!ex.rowCount){shortCode=c;break;}}
      if(!shortCode)return res.status(503).json({error:'Could not generate a unique short code. Try again.'});
    }
    let expiresAt=null; const days=Number(req.body.expiresIn||0); if(days>0){if(days>3650)return res.status(400).json({error:'expiresIn cannot exceed 3650 days'});expiresAt=new Date(Date.now()+days*86400000);}
    const password=String(req.body.password||'').trim();
    const outputType=normalizeGoogleOutputType(req.body.outputType||req.body.primaryFormat);
    const q=await pool.query(`INSERT INTO links(user_id,selected_domain,original_url,short_code,custom_slug,expires_at,password_hash,password_enabled,link_type,google_output_type,title,security_status,security_threats,security_checked_at)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,NOW()) RETURNING *`,
      [user.id,requestedDomain,originalUrl,shortCode,customSlug||null,expiresAt,password?hashLinkPassword(password):null,!!password,linkType,outputType,previewTitle,assessment.status,assessment.threats||[]]);
    await pool.query('UPDATE users SET total_links=total_links+1,lifetime_links_created=lifetime_links_created+1 WHERE id=$1',[user.id]);
    setCachedRedirect(requestedDomain,shortCode,q.rows[0]);
    res.status(201).json({success:true,link:apiLinkResult(q.rows[0])});
  }catch(e){console.error('API shorten error:',e);res.status(500).json({error:'Could not create short link'});}
});


app.get('/api/v1/usage',authenticateApiKey,async(req,res)=>{
  try{
    const usageDate=new Date().toISOString().slice(0,10);
    const q=await pool.query('SELECT request_count FROM api_usage_daily WHERE user_id=$1 AND usage_date=$2',[req.apiUser.id,usageDate]);
    res.json({date:usageDate,requestsToday:Number(q.rows[0]?.request_count||0),dailyLimit:API_USER_DAILY_LIMIT,remaining:Math.max(0,API_USER_DAILY_LIMIT-Number(q.rows[0]?.request_count||0))});
  }catch(e){res.status(500).json({error:'Could not load API usage'});}
});
app.post('/api/v1/security/check',authenticateApiKey,async(req,res)=>{
  try{
    let url=String(req.body.url||'').trim();
    if(url&&!/^https?:\/\//i.test(url))url='https://'+url;
    const assessment=await assessDestination(url);
    res.json({url,basicValid:assessment.ok,basicError:assessment.ok?null:assessment.message,security:assessment,externalReputationScan:false});
  }catch(e){res.status(400).json({error:e.message||'Security check failed'});}
});
app.post('/api/v1/health/check',authenticateApiKey,async(req,res)=>{
  try{const result=await checkDestinationHealth(String(req.body.url||''));if(result.url){await pool.query('INSERT INTO link_health_checks(user_id,checked_url,dns_status,security_status) VALUES($1,$2,$3,$4)',[req.apiUser.id,result.url.slice(0,4096),result.dnsStatus||'not_checked',result.security?.status||'unknown']);if(!result.ok)await notifyUser(req.apiUser.id,'Link health check needs attention',`${result.url} could not be validated. ${result.message||result.security?.message||'Please review the destination.'}`,'warning').catch(()=>{});}res.json(result);}
  catch(e){res.status(400).json({error:e.message||'Health check failed'});}
});
app.post('/api/v1/bulk-shorten',authenticateApiKey,async(req,res)=>{
  let client;
  try{
    const urls=Array.from(new Set((Array.isArray(req.body.urls)?req.body.urls:String(req.body.urls||'').split(/[\r\n]+/)).map(x=>String(x||'').trim()).filter(Boolean)));
    if(!urls.length||urls.length>100)return res.status(400).json({error:'Provide 1–100 unique URLs.'});
    const domain=normalizeHost(req.body.domain||BASE_HOST);if(!(await getEnabledDomains()).map(normalizeHost).includes(domain))return res.status(400).json({error:'Domain unavailable'});
    const assessed=await mapWithConcurrency(urls,5,async raw=>{let u=raw;if(!/^https?:\/\//i.test(u))u='https://'+u;const a=await assessDestination(u);return {url:u,assessment:a};});
    const valid=assessed.filter(x=>x.assessment.ok);if(!valid.length)return res.status(400).json({error:'No valid/safe URL in batch',rejected:assessed.filter(x=>!x.assessment.ok).map(x=>({url:x.url,reason:x.assessment.message}))});
    client=await pool.connect();await client.query('BEGIN');const ur=await client.query('SELECT * FROM users WHERE id=$1 FOR UPDATE',[req.apiUser.id]);const user=mapUser(ur.rows[0]);
    if(!user.isPremium)throw new Error('Premium required');
    const created=[];
    for(const item of valid){let code='';for(let i=0;i<20;i++){const c=generateShortCode();const ex=await client.query('SELECT 1 FROM links WHERE selected_domain=$1 AND short_code=$2',[domain,c]);if(!ex.rowCount){code=c;break;}}if(!code)throw new Error('Could not generate unique code');const ins=await client.query('INSERT INTO links(user_id,selected_domain,original_url,short_code,security_status,security_threats,security_checked_at) VALUES($1,$2,$3,$4,$5,$6,NOW()) RETURNING *',[user.id,domain,item.url,code,item.assessment.status,item.assessment.threats||[]]);created.push(ins.rows[0]);}
    await client.query('UPDATE users SET total_links=total_links+$1,lifetime_links_created=lifetime_links_created+$1 WHERE id=$2',[created.length,user.id]);await client.query('COMMIT');for(const r of created)setCachedRedirect(r.selected_domain,r.short_code,r);
    res.status(201).json({success:true,created:created.length,rejected:assessed.filter(x=>!x.assessment.ok).map(x=>({url:x.url,reason:x.assessment.message})),links:created.map(apiLinkResult)});
  }catch(e){if(client)try{await client.query('ROLLBACK')}catch(_){};res.status(400).json({error:e.message||'Bulk creation failed'});}
  finally{if(client)client.release();}
});
app.get('/api/v1/folders',authenticateApiKey,async(req,res)=>{
  try{const q=await pool.query('SELECT f.id,f.name,f.color,f.created_at,COUNT(l.id)::int AS link_count FROM link_folders f LEFT JOIN links l ON l.folder_id=f.id AND l.user_id=f.user_id WHERE f.user_id=$1 GROUP BY f.id ORDER BY f.created_at DESC',[req.apiUser.id]);res.json({folders:q.rows});}
  catch(e){res.status(500).json({error:'Could not load folders'});}
});
app.post('/api/v1/folders',authenticateApiKey,async(req,res)=>{
  try{const name=String(req.body.name||'').trim().slice(0,48);const color=/^#[0-9a-f]{6}$/i.test(String(req.body.color||''))?String(req.body.color):'#7868ff';if(name.length<2)return res.status(400).json({error:'Folder name must be at least 2 characters'});const q=await pool.query('INSERT INTO link_folders(user_id,name,color) VALUES($1,$2,$3) ON CONFLICT(user_id,name) DO UPDATE SET color=EXCLUDED.color RETURNING *',[req.apiUser.id,name,color]);res.status(201).json({folder:q.rows[0]});}
  catch(e){res.status(500).json({error:'Could not create folder'});}
});
app.patch('/api/v1/links/:id/organize',authenticateApiKey,async(req,res)=>{
  try{const id=Number(req.params.id);let folderId=null;if(req.body.folderId){const f=await pool.query('SELECT id FROM link_folders WHERE id=$1 AND user_id=$2',[Number(req.body.folderId),req.apiUser.id]);if(!f.rowCount)return res.status(404).json({error:'Folder not found'});folderId=Number(f.rows[0].id);}const tags=Array.isArray(req.body.tags)?req.body.tags.map(x=>String(x).toLowerCase().replace(/[^a-z0-9_-]/g,'')).filter(Boolean).slice(0,10):[];const q=await pool.query('UPDATE links SET folder_id=$1,tags=$2,updated_at=NOW() WHERE id=$3 AND user_id=$4 RETURNING *',[folderId,tags,id,req.apiUser.id]);if(!q.rowCount)return res.status(404).json({error:'Link not found'});res.json({success:true,link:apiLinkResult(q.rows[0])});}
  catch(e){res.status(500).json({error:'Could not organize link'});}
});

app.get('/api/v1/domains', authenticateApiKey, async(req,res)=>{
  try{
    const domains=await getDomainChoices();
    res.json({baseDomain:normalizeHost(BASE_HOST),domains:domains.map(d=>({domain:d.domain,enabled:!!d.enabled,maintenance:!!d.maintenance,selectable:!!d.selectable,health:d.lastHealth||'unknown'}))});
  }catch(e){console.error('API domains error:',e);res.status(500).json({error:'Could not load domains'});}
});

app.get('/api/v1/links', authenticateApiKey, async(req,res)=>{
  try{
    const limit=Math.min(500,Math.max(1,Number.parseInt(req.query.limit||'100',10)||100));
    const q=await pool.query('SELECT * FROM links WHERE user_id=$1 ORDER BY created_at DESC LIMIT $2',[req.apiUser.id,limit]);
    res.json({links:q.rows.map(apiLinkResult)});
  }catch(e){res.status(500).json({error:'Could not load links'});}
});

app.get('/api/v1/links/:id', authenticateApiKey, async(req,res)=>{
  try{
    const id=Number(req.params.id); if(!Number.isInteger(id)||id<=0)return res.status(400).json({error:'Invalid link ID'});
    const q=await pool.query('SELECT * FROM links WHERE id=$1 AND user_id=$2 LIMIT 1',[id,req.apiUser.id]);
    if(!q.rowCount)return res.status(404).json({error:'Link not found'});
    res.json({link:apiLinkResult(q.rows[0])});
  }catch(e){res.status(500).json({error:'Could not load link'});}
});

app.patch('/api/v1/links/:id', authenticateApiKey, async(req,res)=>{
  try{
    const id=Number(req.params.id);
    if(!Number.isInteger(id)||id<=0)return res.status(400).json({error:'Invalid link ID'});
    const current=await pool.query('SELECT * FROM links WHERE id=$1 AND user_id=$2 LIMIT 1',[id,req.apiUser.id]);
    if(!current.rowCount)return res.status(404).json({error:'Link not found or not owned by this API account'});
    const row=current.rows[0];
    const originalUrl=String(req.body.url||req.body.originalUrl||row.original_url||'').trim();
    const assessment=await assessDestination(originalUrl);if(!assessment.ok)return res.status(400).json({error:assessment.message,security:assessment});
    const nextDomain=normalizeHost(req.body.domain||row.selected_domain||BASE_HOST);
    const enabled=(await getEnabledDomains()).map(normalizeHost);
    if(!enabled.includes(nextDomain))return res.status(400).json({error:'Domain is unavailable or disabled'});
    if(nextDomain!==normalizeHost(row.selected_domain)){
      const duplicate=await pool.query('SELECT 1 FROM links WHERE LOWER(selected_domain)=LOWER($1) AND short_code=$2 AND id<>$3 LIMIT 1',[nextDomain,row.short_code,id]);
      if(duplicate.rowCount)return res.status(409).json({error:'Short code already exists on the selected domain'});
    }
    let isActive=row.is_active;
    if(typeof req.body.isActive==='boolean')isActive=req.body.isActive;
    let expiresAt=row.expires_at;
    if(Object.prototype.hasOwnProperty.call(req.body,'expiresIn')){
      const days=Number(req.body.expiresIn);
      if(!Number.isFinite(days)||days<0||days>3650)return res.status(400).json({error:'expiresIn must be between 0 and 3650 days'});
      expiresAt=days===0?null:new Date(Date.now()+days*86400000);
    }
    const outputType=normalizeGoogleOutputType(req.body.outputType||req.body.primaryFormat||row.google_output_type);
    const previewTitle=Object.prototype.hasOwnProperty.call(req.body,'title')?String(req.body.title||'').trim().slice(0,180):String(row.title||'');
    const changesPassword=Object.prototype.hasOwnProperty.call(req.body,'password');
    const newPassword=changesPassword?String(req.body.password||'').trim():'';
    const q=await pool.query(`UPDATE links SET original_url=$1,selected_domain=$2,is_active=$3,expires_at=$4,title=$5,
      google_output_type=CASE WHEN link_type='google_style' THEN $6 ELSE google_output_type END,
      password_hash=CASE WHEN $7 THEN $8 ELSE password_hash END,
      password_enabled=CASE WHEN $7 THEN $9 ELSE password_enabled END,
      security_status=$10,security_threats=$11,security_checked_at=NOW(),updated_at=NOW()
      WHERE id=$12 AND user_id=$13 RETURNING *`,
      [originalUrl,nextDomain,isActive,expiresAt,previewTitle,outputType,changesPassword,newPassword?hashLinkPassword(newPassword):null,!!newPassword,assessment.status,assessment.threats||[],id,req.apiUser.id]);
    invalidateRedirectCache(row.selected_domain,row.short_code);
    invalidateRedirectCache(nextDomain,row.short_code);
    if(isActive)setCachedRedirect(nextDomain,row.short_code,q.rows[0]);
    res.json({success:true,link:apiLinkResult(q.rows[0])});
  }catch(e){console.error('API link edit error:',e);res.status(500).json({error:'Could not update short link'});}
});

app.post('/api/v1/links/:id/toggle', authenticateApiKey, async(req,res)=>{
  try{
    const id=Number(req.params.id);if(!Number.isInteger(id)||id<=0)return res.status(400).json({error:'Invalid link ID'});
    const current=await pool.query('SELECT id,is_active,selected_domain,short_code FROM links WHERE id=$1 AND user_id=$2',[id,req.apiUser.id]);
    if(!current.rowCount)return res.status(404).json({error:'Link not found'});
    const next=typeof req.body.isActive==='boolean'?req.body.isActive:!current.rows[0].is_active;
    const q=await pool.query('UPDATE links SET is_active=$1,updated_at=NOW() WHERE id=$2 AND user_id=$3 RETURNING *',[next,id,req.apiUser.id]);
    invalidateRedirectCache(current.rows[0].selected_domain,current.rows[0].short_code);
    if(next)setCachedRedirect(q.rows[0].selected_domain,q.rows[0].short_code,q.rows[0]);
    res.json({success:true,isActive:next,link:apiLinkResult(q.rows[0])});
  }catch(e){res.status(500).json({error:'Could not change link status'});}
});

app.delete('/api/v1/links/:id', authenticateApiKey, async(req,res)=>{
  try{
    const id=Number(req.params.id);if(!Number.isInteger(id)||id<=0)return res.status(400).json({error:'Invalid link ID'});
    const q=await pool.query('DELETE FROM links WHERE id=$1 AND user_id=$2 RETURNING id,selected_domain,short_code',[id,req.apiUser.id]);
    if(!q.rowCount)return res.status(404).json({error:'Link not found'});
    invalidateRedirectCache(q.rows[0].selected_domain,q.rows[0].short_code);
    await pool.query('UPDATE users SET total_links=GREATEST(total_links-1,0) WHERE id=$1',[req.apiUser.id]);
    res.json({success:true,deletedId:id});
  }catch(e){res.status(500).json({error:'Could not delete link'});}
});

app.get('/api/v1/links/:id/qr', authenticateApiKey, async(req,res)=>{
  try{
    const id=Number(req.params.id);if(!Number.isInteger(id)||id<=0)return res.status(400).json({error:'Invalid link ID'});
    const q=await pool.query('SELECT * FROM links WHERE id=$1 AND user_id=$2 LIMIT 1',[id,req.apiUser.id]);
    if(!q.rowCount)return res.status(404).json({error:'Link not found'});
    const link=mapLink(q.rows[0]);
    const url=link.linkType==='google_style'?buildGoogleStyleShortUrl(link):buildShortUrl(link);
    const qr=await QRCode.toDataURL(url,{errorCorrectionLevel:'H',margin:2,scale:8,width:420});
    res.json({url,qr});
  }catch(e){res.status(500).json({error:'Could not generate QR code'});}
});

app.get('/api/v1/links/:id/stats', authenticateApiKey, async(req,res)=>{
  try{
    const id=Number(req.params.id);if(!Number.isInteger(id)||id<=0)return res.status(400).json({error:'Invalid link ID'});
    const own=await pool.query('SELECT id FROM links WHERE id=$1 AND user_id=$2',[id,req.apiUser.id]);
    if(!own.rowCount)return res.status(404).json({error:'Link not found'});
    const q=await pool.query(`SELECT COUNT(*) FILTER (WHERE is_bot=FALSE)::bigint AS real_clicks,
      COUNT(*) FILTER (WHERE is_bot=TRUE)::bigint AS bot_clicks,
      COUNT(DISTINCT NULLIF(ip_address,'')) FILTER (WHERE is_bot=FALSE)::bigint AS unique_visitors
      FROM clicks WHERE link_id=$1 AND user_id=$2`,[id,req.apiUser.id]);
    res.json({linkId:id,realClicks:Number(q.rows[0].real_clicks),botClicks:Number(q.rows[0].bot_clicks),uniqueVisitors:Number(q.rows[0].unique_visitors)});
  }catch(e){res.status(500).json({error:'Could not load link statistics'});}
});

app.post('/api/v1/links/:id/auto-update', authenticateApiKey, async(req,res)=>{
  try{
    const id=Number(req.params.id),nextUrl=String(req.body.url||req.body.autoUpdateUrl||'').trim();
    const threshold=Number.parseInt(req.body.threshold||req.body.autoUpdateThreshold,10);
    if(!Number.isInteger(id)||id<=0)return res.status(400).json({error:'Invalid link ID'});
    const unsafe=validateDestinationUrl(nextUrl);if(unsafe)return res.status(400).json({error:unsafe});
    if(!Number.isInteger(threshold)||threshold<1||threshold>1000000)return res.status(400).json({error:'threshold must be between 1 and 1000000'});
    const q=await pool.query(`UPDATE links SET auto_update_url=$1,auto_update_threshold=$2,auto_update_enabled=TRUE,
      auto_update_start_clicks=(SELECT COUNT(*) FROM clicks WHERE link_id=$3 AND is_bot=FALSE),auto_update_switched_at=NOW(),updated_at=NOW()
      WHERE id=$3 AND user_id=$4 RETURNING id,auto_update_url,auto_update_threshold,auto_update_enabled`,[nextUrl,threshold,id,req.apiUser.id]);
    if(!q.rowCount)return res.status(404).json({error:'Link not found'});
    res.json({success:true,autoUpdate:{enabled:true,url:q.rows[0].auto_update_url,threshold:q.rows[0].auto_update_threshold}});
  }catch(e){res.status(500).json({error:'Could not configure automatic link update'});}
});

app.delete('/api/v1/links/:id/auto-update', authenticateApiKey, async(req,res)=>{
  try{
    const id=Number(req.params.id);if(!Number.isInteger(id)||id<=0)return res.status(400).json({error:'Invalid link ID'});
    const q=await pool.query('UPDATE links SET auto_update_enabled=FALSE,updated_at=NOW() WHERE id=$1 AND user_id=$2 RETURNING id',[id,req.apiUser.id]);
    if(!q.rowCount)return res.status(404).json({error:'Link not found'});
    res.json({success:true,autoUpdateEnabled:false});
  }catch(e){res.status(500).json({error:'Could not disable automatic link update'});}
});

app.post('/api/v1/x/post', authenticateApiKey, async(req,res)=>{
  try{
    if(await isToolMaintenanceOn('x'))return res.status(503).json({error:'X Shortlink is under maintenance'});
    const url=String(req.body.url||req.body.originalUrl||'').trim();
    const caption=String(req.body.text||req.body.postText||'').trim();
    const bad=validateDestinationUrl(url);if(bad)return res.status(400).json({error:bad});
    const token=await getValidXToken();
    const text=(caption?caption+'\n':'')+url;
    if(text.length>280)return res.status(400).json({error:'Post text exceeds 280 characters'});
    const r=await fetch(`${X_API_BASE}/tweets`,{method:'POST',headers:{Authorization:`Bearer ${token}`,'Content-Type':'application/json'},body:JSON.stringify({text})});
    const j=await r.json().catch(()=>({}));
    if(!r.ok)throw new Error(j.detail||j.title||'X post failed');
    const x=await getXSettings(),postId=j?.data?.id;
    if(!postId)throw new Error('X did not return post ID');
    const postUrl=`https://x.com/${x.x_username||'i'}/status/${postId}`;
    res.status(201).json({success:true,postUrl,postId,text});
  }catch(e){console.error('API X post error:',e);res.status(502).json({error:e.message||'Could not create X post'});}
});

app.get('/api/v1/stats', authenticateApiKey, async(req,res)=>{
  try{
    const q=await pool.query(`SELECT COUNT(*) FILTER (WHERE is_bot=FALSE)::bigint AS real_clicks,
      COUNT(*) FILTER (WHERE is_bot=TRUE)::bigint AS bot_clicks,
      COUNT(DISTINCT NULLIF(ip_address,'')) FILTER (WHERE is_bot=FALSE)::bigint AS unique_visitors
      FROM clicks WHERE user_id=$1`,[req.apiUser.id]);
    const l=await pool.query('SELECT COUNT(*)::bigint AS links FROM links WHERE user_id=$1',[req.apiUser.id]);
    res.json({links:Number(l.rows[0].links),realClicks:Number(q.rows[0].real_clicks),botClicks:Number(q.rows[0].bot_clicks),uniqueVisitors:Number(q.rows[0].unique_visitors)});
  }catch(e){res.status(500).json({error:'Could not load stats'});}
});

// ===== NOTIFICATIONS =====
app.get('/notifications', authMiddleware, async(req,res)=>{
  try{
    const active=await getActiveOnlineUsers();
    const q=await pool.query('SELECT * FROM notifications WHERE user_id=$1 ORDER BY created_at DESC LIMIT 100',[req.user.id]);
    res.render('index',{page:'notifications',user:await getUserById(req.user.id),notifications:q.rows,onlineUsers:active.length,onlineUserList:active.map(u=>({name:u.displayName||u.username||'User'})),countries,
      error:req.query.error||null,success:req.query.success||null,info:null,shortUrl:null,
      customDomains:CUSTOM_DOMAINS,availableDomains:AVAILABLE_DOMAINS,baseDomain:BASE_HOST,baseUrl:BASE_URL});
  }catch(e){res.redirect('/dashboard?error='+encodeURIComponent('Could not load notifications'));}
});
app.post('/notifications/read-all', authMiddleware, async(req,res)=>{
  await pool.query('UPDATE notifications SET is_read=TRUE WHERE user_id=$1',[req.user.id]);
  res.redirect('/notifications?success='+encodeURIComponent('Notifications marked as read'));
});


// ===== V7.57 LINK TOOLS: SECURITY, HEALTH, BULK, FOLDERS =====
app.get('/link-tools',authMiddleware,async(req,res)=>{
  try{
    const fresh=await getUserById(req.user.id),active=await getActiveOnlineUsers();
    const choices=getDomainChoicesForUser(fresh,await getDomainChoices());
    const recentHealthR=await pool.query('SELECT checked_url,dns_status,security_status,checked_at FROM link_health_checks WHERE user_id=$1 ORDER BY checked_at DESC LIMIT 10',[req.user.id]);
    res.render('index',{page:'link-tools',user:fresh,recentHealthChecks:recentHealthR.rows,onlineUsers:active.length,onlineUserList:active.map(u=>({name:u.displayName||u.username||'User'})),countries,
      error:req.query.error||null,success:req.query.success||null,info:null,shortUrl:null,customDomains:choices.filter(d=>d.selectable).map(d=>d.domain).filter(d=>d!==normalizeHost(BASE_HOST)),availableDomains:choices.filter(d=>d.selectable).map(d=>d.domain),domainChoices:choices,baseDomain:BASE_HOST,baseUrl:BASE_URL,
      dailyApiLimit:API_USER_DAILY_LIMIT});
  }catch(e){res.redirect('/dashboard?error='+encodeURIComponent('Could not open Link Tools'));}
});
app.post('/api/link-tools/check-url',authMiddleware,async(req,res)=>{
  try{
    let url=String(req.body.url||'').trim();
    if(url&&!/^https?:\/\//i.test(url))url='https://'+url;
    const result=await checkDestinationHealth(url);
    if(url){
      await pool.query(`INSERT INTO link_health_checks(user_id,checked_url,dns_status,security_status) VALUES($1,$2,$3,$4)`,
        [req.user.id,url.slice(0,4096),result.dnsStatus||'not_checked',result.security?.status||'unknown']);
      if(!result.ok)await notifyUser(req.user.id,'Link health check needs attention',`${url} could not be validated. ${result.message||result.security?.message||'Please review the destination.'}`,'warning').catch(()=>{});
    }
    res.set('Cache-Control','no-store').json(result);
  }catch(e){res.status(400).json({ok:false,error:e.message||'Could not check this URL'});}
});
app.post('/link-tools/report',authMiddleware,async(req,res)=>{
  try{
    const url=String(req.body.url||'').trim().slice(0,4096);
    const reason=String(req.body.reason||'').trim();
    const details=String(req.body.details||'').trim().slice(0,2000);
    const allowed=['phishing','malware','spam','impersonation','other'];
    let parsedReportUrl=null;try{parsedReportUrl=new URL(url);}catch(_){}
    if(!url||url.length>4096||!parsedReportUrl||!['http:','https:'].includes(parsedReportUrl.protocol)||!allowed.includes(reason))return res.redirect('/link-tools?error='+encodeURIComponent('Enter a valid HTTP/HTTPS URL and choose a valid report reason.'));
    let linkId=null;
    try{const u=new URL(url);const host=normalizeHost(u.hostname);const pathCode=u.pathname.split('/').filter(Boolean)[0];
      if(pathCode){const q=await pool.query('SELECT id FROM links WHERE selected_domain=$1 AND short_code=$2 LIMIT 1',[host,pathCode]);if(q.rowCount)linkId=q.rows[0].id;}
    }catch(_){}
    await pool.query('INSERT INTO abuse_reports(reporter_user_id,link_id,reported_url,reason,details) VALUES($1,$2,$3,$4,$5)',[req.user.id,linkId,url,reason,details]);
    const admins=await pool.query('SELECT id FROM users WHERE is_admin=TRUE');
    for(const a of admins.rows) await notifyUser(a.id,'New link abuse report',`${reason.toUpperCase()} report received for ${url}`,'warning').catch(()=>{});
    res.redirect('/link-tools?success='+encodeURIComponent('Report submitted. Admin will review it.'));
  }catch(e){console.error('Abuse report submit error:',e.message);res.redirect('/link-tools?error='+encodeURIComponent('Could not submit report.'));}
});
app.post('/bulk-shortener',authMiddleware,async(req,res)=>{
  let client;
  try{
    const urls=Array.from(new Set(String(req.body.urls||'').split(/[\r\n]+/).map(x=>x.trim()).filter(Boolean)));
    if(!urls.length)return res.redirect('/link-tools?error='+encodeURIComponent('Paste at least one URL, one per line.'));
    if(urls.length>100)return res.redirect('/link-tools?error='+encodeURIComponent('Bulk limit is 100 unique URLs per batch.'));
    let domain=normalizeHost(req.body.domain||BASE_HOST);
    const enabled=(await getEnabledDomains()).map(normalizeHost);
    if(!enabled.includes(domain))return res.redirect('/link-tools?error='+encodeURIComponent('Selected domain is unavailable.'));
    const assessments=await mapWithConcurrency(urls,5,async raw=>{
      let u=raw;if(u&&!/^https?:\/\//i.test(u))u='https://'+u;
      const a=await assessDestination(u);return {url:u,assessment:a};
    });
    const rejected=assessments.filter(x=>!x.assessment.ok);
    const valid=assessments.filter(x=>x.assessment.ok);
    if(!valid.length)return res.redirect('/link-tools?error='+encodeURIComponent('No safe valid URLs were found. '+rejected.length+' rejected.'));
    client=await pool.connect();await client.query('BEGIN');
    const ur=await client.query('SELECT * FROM users WHERE id=$1 FOR UPDATE',[req.user.id]);
    if(!ur.rowCount)throw new Error('User account not found');
    const user=mapUser(ur.rows[0]);
    let allowed=valid.length;
    if(!user.isPremium){
      if(!FREE_PLAN_DOMAINS.has(domain))throw new Error('Free accounts can use only the free domain.');
      const remaining=Math.max(0,FREE_LINK_LIMIT-Number(user.lifetimeLinksCreated||0));
      allowed=Math.min(allowed,remaining);
      if(!allowed)throw new Error('Free link limit reached. Upgrade to Premium for bulk creation.');
    }
    const created=[];
    for(const item of valid.slice(0,allowed)){
      let code='';
      for(let tries=0;tries<20;tries++){const candidate=generateShortCode();const exists=await client.query('SELECT 1 FROM links WHERE selected_domain=$1 AND short_code=$2',[domain,candidate]);if(!exists.rowCount){code=candidate;break;}}
      if(!code)throw new Error('Could not allocate a unique code for this batch.');
      const ins=await client.query(`INSERT INTO links(user_id,selected_domain,original_url,short_code,security_status,security_threats,security_checked_at)
        VALUES($1,$2,$3,$4,$5,$6,NOW()) RETURNING *`,[user.id,domain,item.url,code,item.assessment.status,item.assessment.threats||[]]);
      created.push(ins.rows[0]);
    }
    await client.query('UPDATE users SET total_links=total_links+$1,lifetime_links_created=lifetime_links_created+$1 WHERE id=$2',[created.length,user.id]);
    await client.query('COMMIT');
    for(const row of created)setCachedRedirect(row.selected_domain,row.short_code,row);
    await notifyUser(user.id,'Bulk links created',`${created.length} short link(s) were created. ${rejected.length+(valid.length-created.length)} item(s) were skipped.`, 'success');
    const skipped=rejected.length+(valid.length-created.length);
    res.redirect('/link-tools?success='+encodeURIComponent(`${created.length} links created. ${skipped} skipped.`));
  }catch(e){if(client)try{await client.query('ROLLBACK')}catch(_){};res.redirect('/link-tools?error='+encodeURIComponent(e.message||'Bulk creation failed.'));}
  finally{if(client)client.release();}
});
app.post('/folders/create',authMiddleware,async(req,res)=>{
  try{
    const name=String(req.body.name||'').trim().slice(0,48);
    const color=/^#[0-9a-f]{6}$/i.test(String(req.body.color||''))?String(req.body.color):'#7868ff';
    if(name.length<2)return res.redirect('/my-links?error='+encodeURIComponent('Folder name must be at least 2 characters.'));
    const count=await pool.query('SELECT COUNT(*)::int AS n FROM link_folders WHERE user_id=$1',[req.user.id]);
    if(Number(count.rows[0].n)>=30)return res.redirect('/my-links?error='+encodeURIComponent('Maximum 30 folders per account.'));
    await pool.query('INSERT INTO link_folders(user_id,name,color) VALUES($1,$2,$3) ON CONFLICT(user_id,name) DO NOTHING',[req.user.id,name,color]);
    res.redirect('/my-links?success='+encodeURIComponent('Folder created.'));
  }catch(e){res.redirect('/my-links?error='+encodeURIComponent('Could not create folder.'));}
});
app.post('/folders/:id/delete',authMiddleware,async(req,res)=>{
  try{const id=Number(req.params.id);const q=await pool.query('DELETE FROM link_folders WHERE id=$1 AND user_id=$2 RETURNING id',[id,req.user.id]);if(!q.rowCount)return res.redirect('/my-links?error='+encodeURIComponent('Folder not found.'));res.redirect('/my-links?success='+encodeURIComponent('Folder deleted. Links moved to Unfiled.'));}
  catch(e){res.redirect('/my-links?error='+encodeURIComponent('Could not delete folder.'));}
});
app.post('/links/:id/organize',authMiddleware,async(req,res)=>{
  try{
    const id=Number(req.params.id),folderId=String(req.body.folderId||'').trim();
    const tags=String(req.body.tags||'').split(',').map(x=>x.trim().toLowerCase().replace(/[^a-z0-9_-]/g,'')).filter(Boolean).slice(0,10);
    let folder=null;
    if(folderId){const f=await pool.query('SELECT id FROM link_folders WHERE id=$1 AND user_id=$2',[Number(folderId),req.user.id]);if(!f.rowCount)return res.redirect('/my-links?error='+encodeURIComponent('Folder not found.'));folder=Number(f.rows[0].id);}
    const q=await pool.query('UPDATE links SET folder_id=$1,tags=$2,updated_at=NOW() WHERE id=$3 AND user_id=$4 RETURNING id',[folder,tags,id,req.user.id]);
    if(!q.rowCount)return res.redirect('/my-links?error='+encodeURIComponent('Link not found.'));
    res.redirect('/my-links?success='+encodeURIComponent('Folder and tags updated.'));
  }catch(e){res.redirect('/my-links?error='+encodeURIComponent('Could not organize link.'));}
});
app.post('/my-links/bulk-action',authMiddleware,async(req,res)=>{
  try{
    const raw=Array.isArray(req.body.ids)?req.body.ids:[req.body.ids];
    const ids=[...new Set(raw.map(x=>Number(x)).filter(x=>Number.isSafeInteger(x)&&x>0))].slice(0,100);
    if(!ids.length)return res.redirect('/my-links?error='+encodeURIComponent('Select at least one link.'));
    const action=String(req.body.action||'');
    const owned=await pool.query('SELECT id,selected_domain,short_code,original_url,link_type,google_output_type FROM links WHERE user_id=$1 AND id=ANY($2::bigint[])',[req.user.id,ids]);
    if(!owned.rowCount)return res.redirect('/my-links?error='+encodeURIComponent('No selected links belong to this account.'));
    if(action==='delete'){
      const deleted=await pool.query('DELETE FROM links WHERE user_id=$1 AND id=ANY($2::bigint[]) RETURNING id,selected_domain,short_code',[req.user.id,owned.rows.map(r=>r.id)]);
      for(const row of deleted.rows)invalidateRedirectCache(row.selected_domain,row.short_code);
      await pool.query('UPDATE users SET total_links=GREATEST(0,total_links-$1) WHERE id=$2',[deleted.rowCount,req.user.id]);
      await notifyUser(req.user.id,'Bulk links deleted',`${deleted.rowCount} selected short link(s) were deleted.`,'warning');
      return res.redirect('/my-links?success='+encodeURIComponent(`${deleted.rowCount} links deleted.`));
    }
    if(action==='organize'){
      let folderId=null;
      if(String(req.body.folderId||'')){const f=await pool.query('SELECT id FROM link_folders WHERE id=$1 AND user_id=$2',[Number(req.body.folderId),req.user.id]);if(!f.rowCount)return res.redirect('/my-links?error='+encodeURIComponent('Selected folder not found.'));folderId=Number(f.rows[0].id);}
      const tags=String(req.body.tags||'').split(',').map(x=>x.trim().toLowerCase().replace(/[^a-z0-9_-]/g,'')).filter(Boolean).slice(0,10);
      await pool.query('UPDATE links SET folder_id=$1,tags=$2,updated_at=NOW() WHERE user_id=$3 AND id=ANY($4::bigint[])',[folderId,tags,req.user.id,owned.rows.map(r=>r.id)]);
      return res.redirect('/my-links?success='+encodeURIComponent(`${owned.rowCount} links organized.`));
    }
    if(action==='qr'){
      if(owned.rowCount>50)return res.redirect('/my-links?error='+encodeURIComponent('Bulk QR is limited to 50 links per batch.'));
      const cards=await Promise.all(owned.rows.map(async row=>{
        const link=attachLinkUrls(mapLink(row));const url=link.displayUrl||link.shortUrl;
        const qr=await QRCode.toDataURL(url,{errorCorrectionLevel:'H',margin:2,width:260});
        return {url,qr};
      }));
      const esc=x=>String(x||'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
      const html=`<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Bulk QR Codes</title><style>body{margin:0;padding:28px;background:#0d1530;color:#edf2ff;font:15px system-ui,sans-serif}.top{display:flex;justify-content:space-between;gap:1rem;align-items:center;flex-wrap:wrap;margin-bottom:20px}.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:16px}.card{background:#192747;border:1px solid #3c4e75;border-radius:16px;padding:16px;text-align:center;break-inside:avoid}.card img{width:220px;max-width:100%;background:white;padding:8px;border-radius:10px}.url{overflow-wrap:anywhere;font-size:12px;color:#b9cbf5;margin-top:10px}.btn{border:0;border-radius:10px;background:linear-gradient(90deg,#7258ed,#4487ef);color:white;padding:11px 16px;font-weight:700;cursor:pointer}@media print{body{background:white;color:#111;padding:8mm}.card{background:white;color:#111;border-color:#bbb}.url{color:#111}.btn{display:none}}</style></head><body><div class="top"><div><h1>Bulk QR Codes</h1><div>${cards.length} selected link(s)</div></div><button class="btn" onclick="window.print()">Print / Save as PDF</button></div><div class="grid">${cards.map(c=>`<div class="card"><img src="${c.qr}" alt="QR Code"><div class="url">${esc(c.url)}</div></div>`).join('')}</div></body></html>`;
      return res.set('Cache-Control','no-store').type('html').send(html);
    }
    return res.redirect('/my-links?error='+encodeURIComponent('Choose a bulk action.'));
  }catch(e){console.error('Bulk action error:',e);res.redirect('/my-links?error='+encodeURIComponent('Bulk action failed.'));}
});

app.get('/my-links/export.csv',authMiddleware,async(req,res)=>{
  try{
    const q=await pool.query('SELECT * FROM links WHERE user_id=$1 ORDER BY created_at DESC',[req.user.id]);
    const quote=v=>'"'+String(v??'').replace(/"/g,'""')+'"';
    const rows=[['id','short_url','destination','domain','short_code','type','clicks','active','created_at'],...q.rows.map(r=>{const l=attachLinkUrls(mapLink(r));return [l.id,l.displayUrl||l.shortUrl,l.originalUrl,l.selectedDomain,l.shortCode,l.linkType,l.clicks,l.isActive,l.createdAt];})];
    res.set('Content-Type','text/csv; charset=utf-8').set('Content-Disposition','attachment; filename="my-short-links.csv"').send('\uFEFF'+rows.map(row=>row.map(quote).join(',')).join('\r\n'));
  }catch(e){res.status(500).send('CSV export failed.');}
});

// ===== LEGAL / FAQ =====
app.get('/faq', async(req,res)=>renderStaticPage(req,res,'faq'));
app.get('/privacy', async(req,res)=>renderStaticPage(req,res,'privacy'));
app.get('/terms', async(req,res)=>renderStaticPage(req,res,'terms'));
async function renderStaticPage(req,res,page){
  try{
    const active=await getActiveOnlineUsers();
    const user=req.session?.user?.id?await getUserById(req.session.user.id):null;
    res.render('index',{page,user,onlineUsers:active.length,onlineUserList:active.map(u=>({name:u.displayName||u.username||'User'})),countries,error:null,success:null,info:null,shortUrl:null,customDomains:CUSTOM_DOMAINS,availableDomains:AVAILABLE_DOMAINS,baseDomain:BASE_HOST,baseUrl:BASE_URL});
  }catch(e){res.status(500).send('Page error');}
}



// ===== REDEEM CODE =====
app.get('/redeem',authMiddleware,async(req,res)=>{
  try{
    const freshUser=await getUserById(req.user.id);
    const active=await getActiveOnlineUsers();
    const history=await pool.query(`SELECT r.code,r.premium_days,u.redeemed_at FROM redeem_code_uses u JOIN redeem_codes r ON r.id=u.redeem_code_id WHERE u.user_id=$1 ORDER BY u.redeemed_at DESC LIMIT 20`,[req.user.id]);
    res.render('index',{page:'redeem',user:freshUser,redeemHistory:history.rows,onlineUsers:active.length,onlineUserList:active.map(u=>({name:u.displayName||u.username||'User'})),countries,error:req.query.error||null,success:req.query.success||null,info:null,shortUrl:null,customDomains:CUSTOM_DOMAINS,availableDomains:AVAILABLE_DOMAINS,baseDomain:BASE_HOST,baseUrl:BASE_URL});
  }catch(e){console.error('Redeem page error:',e);res.redirect('/dashboard?error='+encodeURIComponent('Could not load redeem page'));}
});

app.post('/redeem',authMiddleware,async(req,res)=>{
  const code=String(req.body.code||'').trim().toUpperCase().replace(/\s+/g,'');
  if(!code) return res.redirect('/redeem?error='+encodeURIComponent('Enter a redeem code'));
  const client=await pool.connect();
  try{
    await client.query('BEGIN');
    const codeR=await client.query('SELECT * FROM redeem_codes WHERE UPPER(code)=UPPER($1) FOR UPDATE',[code]);
    if(!codeR.rowCount) throw new Error('INVALID_CODE');
    const redeem=codeR.rows[0];
    if(!redeem.is_active) throw new Error('CODE_DISABLED');
    const used=await client.query('SELECT 1 FROM redeem_code_uses WHERE redeem_code_id=$1 AND user_id=$2 LIMIT 1',[redeem.id,req.user.id]);
    if(used.rowCount) throw new Error('ALREADY_USED');
    const countR=await client.query('SELECT COUNT(*)::int AS count FROM redeem_code_uses WHERE redeem_code_id=$1',[redeem.id]);
    if(Number(countR.rows[0].count)>=Number(redeem.max_uses)) throw new Error('CODE_FULL');
    await client.query(`UPDATE users SET plan_type='premium',premium_until=GREATEST(COALESCE(premium_until,NOW()),NOW()) + ($1 || ' days')::interval WHERE id=$2`,[Number(redeem.premium_days),req.user.id]);
    await client.query('INSERT INTO redeem_code_uses(redeem_code_id,user_id) VALUES($1,$2)',[redeem.id,req.user.id]);
    await client.query('COMMIT');
    await notifyUser(req.user.id,'Redeem successful',`Your Premium plan was extended by ${Number(redeem.premium_days)} day(s).`,'success');
    res.redirect('/redeem?success='+encodeURIComponent(`Redeemed successfully! Premium added for ${Number(redeem.premium_days)} day(s).`));
  }catch(e){
    try{await client.query('ROLLBACK');}catch(_){}
    const msg={INVALID_CODE:'Invalid redeem code.',CODE_DISABLED:'This redeem code is disabled.',ALREADY_USED:'You already used this redeem code.',CODE_FULL:'This redeem code has reached its maximum user limit.'}[e.message]||'Redeem failed. Please try again.';
    res.redirect('/redeem?error='+encodeURIComponent(msg));
  }finally{client.release();}
});

// ===== PLANS / MANUAL PAYMENT =====
app.get('/plans', authMiddleware, async (req,res)=>{
  try {
    const active = await getActiveOnlineUsers();
    const payments = await pool.query('SELECT id,plan_months,amount,method,transaction_id,status,admin_note,created_at,reviewed_at FROM payments WHERE user_id=$1 ORDER BY created_at DESC LIMIT 20',[req.user.id]);
    const user = await getUserById(req.user.id);
    await maybeNotifyPlanExpiry(user);
    const pay = paymentConfig();
    res.render('index',{
      page:'plans',user,onlineUsers:active.length,onlineUserList:active.map(u=>({name:u.displayName||u.username||'User'})),
      countries,error:req.query.error||null,success:req.query.success||null,info:null,shortUrl:null,
      customDomains:CUSTOM_DOMAINS,availableDomains:AVAILABLE_DOMAINS,baseDomain:BASE_HOST,baseUrl:BASE_URL,
      freeLinkLimit:FREE_LINK_LIMIT,plan1Price:PLAN_1_PRICE,plan3Price:PLAN_3_PRICE,plan12Price:PLAN_12_PRICE,plan1Usd:PLAN_1_USD,plan3Usd:PLAN_3_USD,plan12Usd:PLAN_12_USD,
      bkashNumber:pay.bkashNumber,nagadNumber:pay.nagadNumber,binanceId:pay.binanceId,
      bkashConfigured:pay.bkashConfigured,nagadConfigured:pay.nagadConfigured,binanceConfigured:pay.binanceConfigured,
      paymentHistory:payments.rows
    });
  } catch(e){ console.error('Plans page error:',e); res.redirect('/dashboard?error='+encodeURIComponent('Could not load plans')); }
});

app.get('/api/payment-config-status', authMiddleware, async(req,res)=>{
  try{
    const p=paymentConfig();
    res.json({bkash:p.bkashConfigured?'SET':'MISSING',nagad:p.nagadConfigured?'SET':'MISSING',binance:p.binanceConfigured?'SET':'MISSING'});
  }catch(e){res.status(500).json({error:'Could not read payment configuration'});}
});

app.post('/payments', authMiddleware, paymentUpload.single('screenshot'), async (req,res)=>{
  try {
    const months = Number(req.body.planMonths);
    if (![1,3,12].includes(months)) return res.redirect('/plans?error='+encodeURIComponent('Invalid plan'));
    const method = String(req.body.method||'').toLowerCase();
    if (!['bkash','nagad','binance'].includes(method)) return res.redirect('/plans?error='+encodeURIComponent('Choose bKash, Nagad or Binance'));

    // bKash/Nagad use Transaction ID. Binance uses Order ID in the same secure reference field.
    const txn = String(req.body.transactionId||req.body.orderId||'').trim();
    const refName = method === 'binance' ? 'Binance Order ID' : 'transaction ID';
    if (txn.length < 4) return res.redirect('/plans?error='+encodeURIComponent('Enter a valid '+refName));
    if (!req.file) return res.redirect('/plans?error='+encodeURIComponent('Upload payment screenshot'));

    const amount = expectedPlanAmount(months);
    const currentDevice=await pool.query("SELECT device_code FROM user_devices WHERE user_id=$1 AND token_hash=$2 AND status='approved' LIMIT 1",[req.user.id,req.deviceTokenHash||'']);
    const paymentDeviceCode=currentDevice.rows[0]?.device_code||'';
    await pool.query(`INSERT INTO payments(user_id,plan_months,amount,method,transaction_id,screenshot,screenshot_mime,device_code)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,[req.user.id,months,amount,method,txn,req.file.buffer,req.file.mimetype,paymentDeviceCode]);

    await notifyUser(req.user.id,'Payment submitted',
      method==='binance' ? 'Your Binance payment proof and Order ID are pending admin review.' : 'Your Send Money payment is pending admin review.',
      'info');

    res.redirect('/plans?success='+encodeURIComponent('Payment submitted. Admin will review it.'));
  } catch(e){
    const msg = e.code === '23505' ? 'This transaction/order ID was already submitted.' : ('Payment submission failed: '+e.message);
    res.redirect('/plans?error='+encodeURIComponent(msg));
  }
});

// ===== ADMIN =====
app.get('/admin/login', async (req,res)=>{
  if (await getAdminState(req)) return res.redirect('/admin');
  let active=[]; try{active=await getActiveOnlineUsers();}catch(e){}
  res.render('index',{page:'admin-login',user:null,onlineUsers:active.length,onlineUserList:active.map(u=>({name:u.displayName||u.username||'User'})),countries,
    error:req.query.error||null,success:null,info:null,shortUrl:null,customDomains:CUSTOM_DOMAINS,availableDomains:AVAILABLE_DOMAINS,baseDomain:BASE_HOST,baseUrl:BASE_URL});
});
app.post('/admin/login', async (req,res)=>{
  const email=String(req.body.email||'').trim().toLowerCase(), password=String(req.body.password||'');
  if (!ADMIN_EMAIL || !ADMIN_PASSWORD) return res.redirect('/admin/login?error='+encodeURIComponent('ADMIN_EMAIL / ADMIN_PASSWORD are not configured in Railway Variables.'));
  if (email !== ADMIN_EMAIL || password !== ADMIN_PASSWORD) return res.redirect('/admin/login?error='+encodeURIComponent('Invalid admin credentials'));
  req.session.admin=true;
  return req.session.save(()=>res.redirect('/admin'));
});
app.post('/admin/logout', (req,res)=>{ delete req.session.admin; req.session.save(()=>res.redirect('/admin/login')); });


app.post('/admin/redeem-codes/create',adminMiddleware,async(req,res)=>{
  try{
    let code=String(req.body.code||'').trim().toUpperCase().replace(/[^A-Z0-9_-]/g,'');
    const premiumDays=Math.max(1,Math.min(3650,Number(req.body.premiumDays||30)));
    const maxUses=Math.max(1,Math.min(100000,Number(req.body.maxUses||1)));
    if(!code) code='TPIB-'+crypto.randomBytes(5).toString('hex').toUpperCase();
    if(code.length<4 || code.length>64) return res.redirect('/admin?error='+encodeURIComponent('Redeem code must be 4-64 characters.'));
    await pool.query('INSERT INTO redeem_codes(code,premium_days,max_uses,created_by) VALUES($1,$2,$3,$4)',[code,premiumDays,maxUses,ADMIN_EMAIL||'admin']);
    await auditAdmin(req,'redeem_code_create','redeem_code',code,`premium_days=${premiumDays};max_uses=${maxUses}`);
    res.redirect('/admin?success='+encodeURIComponent(`Redeem code created: ${code}`));
  }catch(e){res.redirect('/admin?error='+encodeURIComponent(e.code==='23505'?'That redeem code already exists.':'Could not create redeem code.'));}
});
app.post('/admin/redeem-codes/:id/toggle',adminMiddleware,async(req,res)=>{
  try{const id=Number(req.params.id);const q=await pool.query('UPDATE redeem_codes SET is_active=NOT is_active WHERE id=$1 RETURNING code,is_active',[id]);if(!q.rowCount)return res.redirect('/admin?error='+encodeURIComponent('Redeem code not found'));await auditAdmin(req,'redeem_code_toggle','redeem_code',id,`active=${q.rows[0].is_active}`);res.redirect('/admin?success='+encodeURIComponent(q.rows[0].is_active?'Redeem code enabled':'Redeem code disabled'));}catch(e){res.redirect('/admin?error='+encodeURIComponent('Could not update redeem code'));}
});
app.post('/admin/redeem-codes/:id/delete',adminMiddleware,async(req,res)=>{
  try{const id=Number(req.params.id);const q=await pool.query('DELETE FROM redeem_codes WHERE id=$1 RETURNING code',[id]);if(!q.rowCount)return res.redirect('/admin?error='+encodeURIComponent('Redeem code not found'));await auditAdmin(req,'redeem_code_delete','redeem_code',id,`code=${q.rows[0].code}`);res.redirect('/admin?success='+encodeURIComponent('Redeem code deleted'));}catch(e){res.redirect('/admin?error='+encodeURIComponent('Could not delete redeem code'));}
});

app.post('/admin/site-maintenance/settings',adminMiddleware,async(req,res)=>{
  try{
    const message=String(req.body.maintenanceMessage||'').trim().slice(0,500);
    const eta=String(req.body.maintenanceEta||'').trim().slice(0,160);

    const resumeMode=String(req.body.resumeMode||'manual').trim();
    const resumePreset=String(req.body.resumePreset||'').trim();
    const customMinutes=Math.max(0,Number(req.body.customMinutes||0));
    const exactLocal=String(req.body.maintenanceUntil||'').trim();
    const offsetMinutes=Number(req.body.timezoneOffset||0);

    let untilIso='';

    // Preferred timezone-safe mode: NOW + duration.
    if(resumeMode==='duration'){
      let minutes=0;

      const presetMap={
        '30m':30,
        '1h':60,
        '2h':120,
        '6h':360,
        '12h':720,
        '24h':1440
      };

      if(resumePreset==='custom'){
        minutes=Math.floor(customMinutes);
      }else{
        minutes=presetMap[resumePreset]||0;
      }

      if(minutes<1 || minutes>10080){
        return res.redirect('/admin?error='+encodeURIComponent('Choose a valid auto-resume duration between 1 minute and 7 days.'));
      }

      untilIso=new Date(Date.now() + minutes*60000).toISOString();
    }

    // Optional exact local date/time mode.
    if(resumeMode==='exact'){
      if(!exactLocal){
        return res.redirect('/admin?error='+encodeURIComponent('Choose an exact auto-resume date/time.'));
      }

      const m=exactLocal.match(/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/);
      if(!m){
        return res.redirect('/admin?error='+encodeURIComponent('Invalid exact auto-resume date/time.'));
      }

      const localAsUtc=Date.UTC(
        Number(m[1]),Number(m[2])-1,Number(m[3]),
        Number(m[4]),Number(m[5]),Number(m[6]||0)
      );

      const utcMs=localAsUtc + (Number.isFinite(offsetMinutes)?offsetMinutes:0)*60000;

      if(utcMs<=Date.now()+5000){
        return res.redirect('/admin?error='+encodeURIComponent('Auto-resume time must be in the future.'));
      }

      untilIso=new Date(utcMs).toISOString();
    }

    // Manual mode deliberately stores a blank timer.
    if(resumeMode==='manual'){
      untilIso='';
    }

    const rows=[
      ['maintenance_message',message],
      ['maintenance_eta',eta],
      ['maintenance_until',untilIso]
    ];

    for(const [key,value] of rows){
      await pool.query(`INSERT INTO site_settings(setting_key,setting_value,updated_at,updated_by)
        VALUES($1,$2,NOW(),$3)
        ON CONFLICT(setting_key) DO UPDATE SET
          setting_value=EXCLUDED.setting_value,updated_at=NOW(),updated_by=EXCLUDED.updated_by`,
        [key,value,ADMIN_EMAIL||'admin']);
    }

    maintenanceCache.at=0;

    await auditAdmin(
      req,'maintenance_details','site','global',
      `message=${message?'set':'blank'};eta=${eta?'set':'blank'};resume_mode=${resumeMode};auto_resume=${untilIso||'manual'}`
    );

    let ok='Maintenance settings saved.';
    if(resumeMode==='duration') ok+=' Auto resume will use the selected time-left duration.';
    else if(resumeMode==='exact') ok+=' Auto resume will use the exact selected date/time.';
    else ok+=' Maintenance will require manual OFF.';

    res.redirect('/admin?success='+encodeURIComponent(ok));
  }catch(e){
    console.error('Maintenance details save error:',e);
    res.redirect('/admin?error='+encodeURIComponent('Could not save maintenance details'));
  }
});

app.post('/admin/site-maintenance/toggle',adminMiddleware,async(req,res)=>{
  try{
    const current=await isSiteMaintenanceOn(true),next=!current;
    await pool.query(`INSERT INTO site_settings(setting_key,setting_value,updated_at,updated_by) VALUES('maintenance_mode',$1,NOW(),$2) ON CONFLICT(setting_key) DO UPDATE SET setting_value=EXCLUDED.setting_value,updated_at=NOW(),updated_by=EXCLUDED.updated_by`,[next?'on':'off',ADMIN_EMAIL||'admin']);

    if(!next){
      await pool.query(`INSERT INTO site_settings(setting_key,setting_value,updated_at,updated_by)
        VALUES('maintenance_until','',NOW(),$1)
        ON CONFLICT(setting_key) DO UPDATE SET
          setting_value='',updated_at=NOW(),updated_by=EXCLUDED.updated_by`,
        [ADMIN_EMAIL||'admin']);
    }

    maintenanceCache={value:next,at:Date.now()};
    await auditAdmin(req,'site_maintenance','site','global',`maintenance=${next?'on':'off'}`);
    res.redirect('/admin?success='+encodeURIComponent(next?'Website maintenance mode is ON. All public services and short links are paused.':'Website maintenance mode is OFF. Website and short links are live again.'));
  }catch(e){console.error('Maintenance toggle error:',e);res.redirect('/admin?error='+encodeURIComponent('Could not change maintenance mode'));}
});


app.post('/admin/tool-maintenance/:tool/toggle',adminMiddleware,async(req,res)=>{
  try{
    const tool=String(req.params.tool||'').toLowerCase();
    if(!['x','canva'].includes(tool)) return res.redirect('/admin?error='+encodeURIComponent('Invalid tool'));
    const key=tool==='x'?'x_tool_maintenance':'canva_tool_maintenance';
    const current=await isToolMaintenanceOn(tool),next=!current;
    await setX(key,next?'on':'off',ADMIN_EMAIL||'admin');
    await auditAdmin(req,'tool_maintenance',tool,'global',`maintenance=${next?'on':'off'}`);
    res.redirect('/admin?success='+encodeURIComponent(`${tool==='x'?'X Shortlink':'Canva Shortlink'} maintenance ${next?'ON':'OFF'}.`));
  }catch(e){console.error('Tool maintenance toggle error:',e);res.redirect('/admin?error='+encodeURIComponent('Could not update tool maintenance'));}
});

app.get('/admin', adminMiddleware, async (req,res)=>{
  try {
    const [usersR,linksR,payR,active,totalClicksR,botClicksR,auditR,domainsR,backupsR,announcementsR,topCountriesR,topUserCountriesR,userRealStatsR,redeemCodesR,maintenanceR,redeemUsersR,maintenanceDetailsR,toolMaintenanceR,reportsR] = await Promise.all([
      pool.query('SELECT * FROM users ORDER BY created_at DESC LIMIT 500'),
      pool.query(`SELECT l.*,u.display_name,u.username FROM links l JOIN users u ON u.id=l.user_id ORDER BY l.created_at DESC LIMIT 500`),
      pool.query(`SELECT p.*,u.display_name,u.username,u.email FROM payments p JOIN users u ON u.id=p.user_id ORDER BY p.created_at DESC LIMIT 300`),
      getActiveOnlineUsers(),
      pool.query('SELECT COUNT(*)::bigint AS count FROM clicks WHERE is_bot=FALSE'),
      pool.query('SELECT COUNT(*)::bigint AS count FROM clicks WHERE is_bot=TRUE'),
      pool.query('SELECT * FROM admin_audit_logs ORDER BY created_at DESC LIMIT 100'),
      pool.query('SELECT * FROM domain_settings ORDER BY domain=$1 DESC,domain ASC',[normalizeHost(BASE_HOST)]),
      pool.query('SELECT id,created_at,created_by FROM app_backups ORDER BY created_at DESC LIMIT 20'),
      pool.query('SELECT * FROM announcements ORDER BY updated_at DESC,id DESC LIMIT 20'),
      pool.query(`SELECT country_code,MAX(country) AS country,COUNT(*)::bigint AS count
                  FROM clicks WHERE is_bot=FALSE
                  GROUP BY country_code ORDER BY count DESC LIMIT 10`),
      pool.query(`SELECT c.user_id,u.display_name,u.username,c.country_code,MAX(c.country) AS country,COUNT(*)::bigint AS count
                  FROM clicks c JOIN users u ON u.id=c.user_id
                  WHERE c.is_bot=FALSE
                  GROUP BY c.user_id,u.display_name,u.username,c.country_code
                  ORDER BY count DESC LIMIT 10`),
      pool.query(`SELECT u.id,
                    COUNT(c.id) FILTER (WHERE c.is_bot=FALSE)::bigint AS real_clicks,
                    COUNT(c.id) FILTER (WHERE c.is_bot=TRUE)::bigint AS bot_clicks,
                    COUNT(DISTINCT c.ip_address) FILTER (WHERE c.is_bot=FALSE AND c.ip_address<>'')::bigint AS unique_visitors
                  FROM users u LEFT JOIN clicks c ON c.user_id=u.id
                  GROUP BY u.id`),
      pool.query(`SELECT r.*,COUNT(u.id)::int AS used_count FROM redeem_codes r LEFT JOIN redeem_code_uses u ON u.redeem_code_id=r.id GROUP BY r.id ORDER BY r.created_at DESC LIMIT 200`),
      pool.query("SELECT setting_value,updated_at,updated_by FROM site_settings WHERE setting_key='maintenance_mode' LIMIT 1"),
      pool.query(`SELECT ru.redeemed_at,rc.code,rc.premium_days,
                         u.id AS user_id,u.telegram_id,u.username,u.first_name,u.last_name,u.display_name,u.email,u.timezone,
                         u.account_status,u.created_at AS user_created_at,u.last_login,u.total_links,u.total_clicks,
                         u.lifetime_links_created,u.plan_type,u.premium_until
                  FROM redeem_code_uses ru
                  JOIN redeem_codes rc ON rc.id=ru.redeem_code_id
                  JOIN users u ON u.id=ru.user_id
                  ORDER BY ru.redeemed_at DESC LIMIT 500`),
      pool.query("SELECT setting_key,setting_value FROM site_settings WHERE setting_key IN ('maintenance_message','maintenance_eta','maintenance_until')"),
      pool.query("SELECT setting_key,setting_value FROM site_settings WHERE setting_key IN ('x_tool_maintenance','canva_tool_maintenance')"),
      pool.query(`SELECT ar.*,u.display_name,u.username FROM abuse_reports ar LEFT JOIN users u ON u.id=ar.reporter_user_id ORDER BY CASE ar.status WHEN 'pending' THEN 0 ELSE 1 END,ar.created_at DESC LIMIT 500`)
    ]);
    const adminDevicesR=await pool.query(`SELECT d.*,u.display_name,u.username,u.email,u.telegram_id
      FROM user_devices d JOIN users u ON u.id=d.user_id
      ORDER BY CASE d.status WHEN 'pending' THEN 0 WHEN 'approved' THEN 1 ELSE 2 END,d.last_seen DESC LIMIT 1000`);
    const userRealMap=new Map(userRealStatsR.rows.map(r=>[Number(r.id),{
      realClicks:Number(r.real_clicks||0),botClicks:Number(r.bot_clicks||0),uniqueVisitors:Number(r.unique_visitors||0)
    }]));
    const users=usersR.rows.map(mapUser).map(u=>({...u,...(userRealMap.get(u.id)||{realClicks:0,botClicks:0,uniqueVisitors:0})}));
    res.render('index',{page:'admin',user:req.session?.user?.id?await getUserById(req.session.user.id):null,onlineUsers:active.length,onlineUserList:active.map(u=>({name:u.displayName||u.username||'User'})),countries,
      error:req.query.error||null,success:req.query.success||null,info:null,shortUrl:null,customDomains:CUSTOM_DOMAINS,availableDomains:AVAILABLE_DOMAINS,baseDomain:BASE_HOST,baseUrl:BASE_URL,
      adminUsers:users,adminDevices:adminDevicesR.rows,adminLinks:linksR.rows,adminPayments:payR.rows,adminAudit:auditR.rows,adminDomains:domainsR.rows,adminBackups:backupsR.rows,adminAnnouncements:announcementsR.rows,adminTopCountries:topCountriesR.rows,adminTopUserCountries:topUserCountriesR.rows,
      adminRedeemCodes:redeemCodesR.rows,adminRedeemUsers:redeemUsersR.rows,adminAbuseReports:reportsR.rows,
      siteMaintenanceOn:!!maintenanceR.rowCount && String(maintenanceR.rows[0].setting_value||'').toLowerCase()==='on',
      siteMaintenanceUpdated:maintenanceR.rowCount?maintenanceR.rows[0]:null,
      maintenanceMessage:(maintenanceDetailsR.rows.find(r=>r.setting_key==='maintenance_message')||{}).setting_value||'',
      maintenanceEta:(maintenanceDetailsR.rows.find(r=>r.setting_key==='maintenance_eta')||{}).setting_value||'',
      maintenanceUntil:(maintenanceDetailsR.rows.find(r=>r.setting_key==='maintenance_until')||{}).setting_value||'',
      xToolMaintenance:String((toolMaintenanceR.rows.find(r=>r.setting_key==='x_tool_maintenance')||{}).setting_value||'off').toLowerCase()==='on',
      canvaToolMaintenance:String((toolMaintenanceR.rows.find(r=>r.setting_key==='canva_tool_maintenance')||{}).setting_value||'off').toLowerCase()==='on',

      adminStats:{totalUsers:users.length,online:active.length,totalLinks:linksR.rows.length,totalClicks:Number(totalClicksR.rows[0].count),botClicks:Number(botClicksR.rows[0].count),pendingPayments:payR.rows.filter(p=>p.status==='pending').length},
      redirectPerf:getRedirectPerfStats(),
      freeLinkLimit:FREE_LINK_LIMIT,plan1Price:PLAN_1_PRICE,plan3Price:PLAN_3_PRICE,plan12Price:PLAN_12_PRICE,plan1Usd:PLAN_1_USD,plan3Usd:PLAN_3_USD,plan12Usd:PLAN_12_USD,bkashNumber:BKASH_NUMBER,nagadNumber:NAGAD_NUMBER,binanceId:BINANCE_ID
    });
  }catch(e){console.error('Admin page error:',e);res.redirect('/admin/login?error='+encodeURIComponent('Admin page database error'));}
});


app.post('/admin/devices/:id/approve',adminMiddleware,async(req,res)=>{
  const client=await pool.connect();
  try{
    await client.query('BEGIN');
    const q=await client.query('SELECT * FROM user_devices WHERE id=$1 FOR UPDATE',[Number(req.params.id)]);
    if(!q.rowCount) throw new Error('Device request not found');
    const d=q.rows[0];
    await client.query("UPDATE user_devices SET status='revoked' WHERE user_id=$1 AND status='approved'",[d.user_id]);
    await client.query("UPDATE user_devices SET status='approved',approved_at=NOW(),approved_by=$1,last_seen=NOW() WHERE id=$2",[ADMIN_EMAIL||'admin',d.id]);
    await client.query('COMMIT');
    await auditAdmin(req,'device_approve','device',d.id,`user=${d.user_id}; device=${d.device_code}; previous approved device revoked`);
    await notifyUser(d.user_id,'Device approved',`Your device ${d.device_code} is approved. This browser will open your account automatically.`, 'success');
    res.redirect('/admin?success='+encodeURIComponent('Device approved. The user will enter automatically in the same browser. Any previous approved device was revoked.'));
  }catch(e){await client.query('ROLLBACK');res.redirect('/admin?error='+encodeURIComponent(e.message||'Could not approve device'));}finally{client.release();}
});
app.post('/admin/devices/:id/revoke',adminMiddleware,async(req,res)=>{
  try{
    const q=await pool.query("UPDATE user_devices SET status='revoked' WHERE id=$1 RETURNING user_id,device_code",[Number(req.params.id)]);
    if(!q.rowCount)return res.redirect('/admin?error='+encodeURIComponent('Device not found'));
    await auditAdmin(req,'device_revoke','device',req.params.id,`user=${q.rows[0].user_id}; device=${q.rows[0].device_code}`);
    await notifyUser(q.rows[0].user_id,'Device access revoked',`Device ${q.rows[0].device_code} no longer has access.`, 'warning');
    res.redirect('/admin?success='+encodeURIComponent('Device access revoked'));
  }catch(e){res.redirect('/admin?error='+encodeURIComponent('Could not revoke device'));}
});

app.get('/admin/users/:id/stats', adminMiddleware, async(req,res)=>{
  try{
    const targetId=Number(req.params.id);
    const targetUser=await getUserById(targetId);
    if(!targetUser) return res.redirect('/admin?error='+encodeURIComponent('User not found'));

    const [linksR,clicksR,topCountriesR,topLinksR]=await Promise.all([
      pool.query('SELECT * FROM links WHERE user_id=$1 ORDER BY created_at DESC',[targetId]),
      pool.query('SELECT * FROM clicks WHERE user_id=$1 ORDER BY created_at DESC LIMIT 1000',[targetId]),
      pool.query(`SELECT country_code,MAX(country) AS country,COUNT(*)::bigint AS count
                  FROM clicks WHERE user_id=$1 AND is_bot=FALSE
                  GROUP BY country_code ORDER BY count DESC LIMIT 10`,[targetId]),
      pool.query(`SELECT l.id,l.short_code,l.selected_domain,l.original_url,l.link_type,
                    COUNT(c.id) FILTER (WHERE c.is_bot=FALSE)::bigint AS real_clicks,
                    COUNT(c.id) FILTER (WHERE c.is_bot=TRUE)::bigint AS bot_clicks
                  FROM links l LEFT JOIN clicks c ON c.link_id=l.id
                  WHERE l.user_id=$1
                  GROUP BY l.id ORDER BY real_clicks DESC LIMIT 10`,[targetId])
    ]);

    const allClicks=clicksR.rows.map(mapClick);
    const realClicks=allClicks.filter(c=>!c.isBot);
    const botClicks=allClicks.filter(c=>c.isBot);
    const uniqueVisitors=new Set(realClicks.map(c=>c.ipAddress).filter(Boolean)).size;

    const today=new Date();today.setHours(0,0,0,0);
    const chartDays=[];
    for(let i=13;i>=0;i--){
      const d=new Date(today);d.setDate(d.getDate()-i);
      const key=`${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}-${String(d.getDate()).padStart(2,'0')}`;
      chartDays.push({key,label:d.toLocaleDateString('en-GB',{day:'2-digit',month:'short'}),clicks:0});
    }
    const dayMap=new Map(chartDays.map((d,i)=>[d.key,i]));
    for(const c of realClicks){
      const d=new Date(c.createdAt);
      const key=`${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}-${String(d.getDate()).padStart(2,'0')}`;
      if(dayMap.has(key)) chartDays[dayMap.get(key)].clicks++;
    }

    const topLinks=topLinksR.rows.map(r=>{
      const l=mapLink(r);
      return {...l,realClicks:Number(r.real_clicks||0),botClicks:Number(r.bot_clicks||0),
        shortUrl:l.linkType==='google_style'?buildGoogleStyleShortUrl(l):buildShortUrl(l)};
    });
    const active=await getActiveOnlineUsers();

    res.render('index',{
      page:'admin-user-stats',
      user:req.session?.user?.id?await getUserById(req.session.user.id):null,
      targetUser,
      targetLinks:linksR.rows.map(mapLink),
      targetRealClicks:realClicks.length,
      targetBotClicks:botClicks.length,
      targetUniqueVisitors:uniqueVisitors,
      targetTopCountries:topCountriesR.rows,
      targetTopLinks:topLinks,
      targetRecentClicks:realClicks.slice(0,50),
      targetChartDays:chartDays,
      countries,
      onlineUsers:active.length,
      onlineUserList:active.map(u=>({name:u.displayName||u.username||'User'})),
      error:req.query.error||null,success:req.query.success||null,info:null,shortUrl:null,
      customDomains:CUSTOM_DOMAINS,availableDomains:AVAILABLE_DOMAINS,domainChoices:[],
      baseDomain:BASE_HOST,baseUrl:BASE_URL
    });
  }catch(e){
    console.error('Admin user stats error:',e);
    res.redirect('/admin?error='+encodeURIComponent('Could not load user statistics'));
  }
});

app.post('/admin/users/:id/block', adminMiddleware, async(req,res)=>{
  try{
    const id=Number(req.params.id),u=await getUserById(id); if(!u)return res.redirect('/admin?error='+encodeURIComponent('User not found'));
    const next=u.accountStatus==='blocked'?'active':'blocked';
    await pool.query('UPDATE users SET account_status=$1,blocked_reason=$2 WHERE id=$3',[next,next==='blocked'?String(req.body.reason||'Blocked by admin'):'',id]);
    if(next==='blocked') await pool.query('DELETE FROM online_users WHERE user_id=$1',[id]);
    await auditAdmin(req,'user_status','user',id,`status=${next}`);
    await notifyUser(id,'Account status updated',`Your account is now ${next}.`,next==='blocked'?'warning':'success');
    res.redirect('/admin?success='+encodeURIComponent(`User ${next}`));
  }catch(e){res.redirect('/admin?error='+encodeURIComponent('Could not update user'));}
});

app.post('/admin/users/:id/api-toggle', adminMiddleware, async(req,res)=>{
  try{
    const id=Number(req.params.id);
    const u=await getUserById(id);
    if(!u)return res.redirect('/admin?error='+encodeURIComponent('User not found'));

    const next=!u.apiAdminEnabled;
    await pool.query('UPDATE users SET api_admin_enabled=$1 WHERE id=$2',[next,id]);

    await auditAdmin(req,'api_admin_toggle','user',id,`api_admin_enabled=${next}`);
    await notifyUser(
      id,
      'API administrator access updated',
      next
        ? 'Administrator enabled API access for your account. You can turn your own API ON from API Access settings.'
        : 'Administrator disabled API access for your account. API requests will remain blocked until admin enables it again.',
      next ? 'success' : 'warning'
    );

    res.redirect('/admin?success='+encodeURIComponent(next?'User API admin access enabled':'User API admin access disabled'));
  }catch(e){
    console.error('Admin API toggle error:',e);
    res.redirect('/admin?error='+encodeURIComponent('Could not update user API access'));
  }
});

app.post('/admin/users/:id/plan', adminMiddleware, async(req,res)=>{
  try{
    const id=Number(req.params.id),months=Number(req.body.months||0);
    if(months===0) await pool.query("UPDATE users SET plan_type='free',premium_until=NULL WHERE id=$1",[id]);
    else if([1,3,6,12].includes(months)) await pool.query("UPDATE users SET plan_type='premium',premium_until=GREATEST(COALESCE(premium_until,NOW()),NOW()) + ($1 || ' months')::interval WHERE id=$2",[months,id]);
    else throw new Error('Invalid months');
    await auditAdmin(req,'user_plan','user',id,`months=${months}`);
    await notifyUser(id,'Plan updated',months===0?'Your account is now on the Free plan.':`Premium access was extended by ${months} month(s).`,'success');
    res.redirect('/admin?success='+encodeURIComponent('User plan updated'));
  }catch(e){res.redirect('/admin?error='+encodeURIComponent('Could not update plan'));}
});
app.post('/admin/links/:id/toggle', adminMiddleware, async(req,res)=>{
  try{const id=Number(req.params.id);await pool.query('UPDATE links SET is_active=NOT is_active,updated_at=NOW() WHERE id=$1',[id]);await auditAdmin(req,'link_toggle','link',id,'');res.redirect('/admin?success='+encodeURIComponent('Link status updated'));}catch(e){res.redirect('/admin?error='+encodeURIComponent('Could not update link'));}
});
app.post('/admin/links/:id/delete', adminMiddleware, async(req,res)=>{
  try{const id=Number(req.params.id);await pool.query('DELETE FROM links WHERE id=$1',[id]);await auditAdmin(req,'link_delete','link',id,'');res.redirect('/admin?success='+encodeURIComponent('Link deleted'));}catch(e){res.redirect('/admin?error='+encodeURIComponent('Could not delete link'));}
});
app.get('/admin/payments/:id/screenshot', adminMiddleware, async(req,res)=>{
  try{const q=await pool.query('SELECT screenshot,screenshot_mime FROM payments WHERE id=$1',[Number(req.params.id)]);if(!q.rowCount||!q.rows[0].screenshot)return res.status(404).send('No screenshot');res.type(q.rows[0].screenshot_mime||'image/jpeg').send(q.rows[0].screenshot);}catch(e){res.status(500).send('Screenshot error');}
});
app.post('/admin/payments/:id/approve', adminMiddleware, async(req,res)=>{
  const client=await pool.connect();
  try{
    await client.query('BEGIN');
    const q=await client.query("SELECT * FROM payments WHERE id=$1 FOR UPDATE",[Number(req.params.id)]);
    if(!q.rowCount)throw new Error('Payment not found');
    const p=q.rows[0];
    if(p.device_code){
      const device=await client.query("SELECT 1 FROM user_devices WHERE user_id=$1 AND device_code=$2 AND status='approved'",[p.user_id,p.device_code]);
      if(!device.rowCount) throw new Error('Payment device is not currently approved. Approve the submitted device first.');
    }
    if(p.status!=='approved'){
      await client.query("UPDATE users SET plan_type='premium',premium_until=GREATEST(COALESCE(premium_until,NOW()),NOW()) + ($1 || ' months')::interval WHERE id=$2",[p.plan_months,p.user_id]);
      await client.query("UPDATE payments SET status='approved',admin_note=$1,reviewed_at=NOW() WHERE id=$2",[String(req.body.note||''),p.id]);
    }
    await client.query('COMMIT'); await auditAdmin(req,'payment_approve','payment',p.id,`user=${p.user_id}; months=${p.plan_months}`); await notifyUser(p.user_id,'Payment approved',`Your ${p.plan_months}-month Premium plan is active.`,'success'); res.redirect('/admin?success='+encodeURIComponent('Payment approved and Premium activated'));
  }catch(e){await client.query('ROLLBACK');res.redirect('/admin?error='+encodeURIComponent(e.message));}finally{client.release();}
});
app.post('/admin/payments/:id/reject', adminMiddleware, async(req,res)=>{
  try{const id=Number(req.params.id);const q=await pool.query("UPDATE payments SET status='rejected',admin_note=$1,reviewed_at=NOW() WHERE id=$2 RETURNING user_id",[String(req.body.note||'Rejected by admin'),id]);await auditAdmin(req,'payment_reject','payment',id,'');if(q.rowCount)await notifyUser(q.rows[0].user_id,'Payment rejected','Your payment request was rejected. Check the admin note or contact support.','warning');res.redirect('/admin?success='+encodeURIComponent('Payment rejected'));}catch(e){res.redirect('/admin?error='+encodeURIComponent('Could not reject payment'));}
});



app.post('/admin/abuse-reports/:id/:action',adminMiddleware,async(req,res)=>{
  try{
    const id=Number(req.params.id),action=String(req.params.action||'');
    if(!['review','dismiss','block'].includes(action))return res.redirect('/admin?error='+encodeURIComponent('Invalid report action.'));
    const client=await pool.connect();
    try{
      await client.query('BEGIN');
      const report=await client.query('SELECT * FROM abuse_reports WHERE id=$1 FOR UPDATE',[id]);
      if(!report.rowCount)throw new Error('Report not found.');
      const r=report.rows[0];
      if(action==='block'&&r.link_id){
        const l=await client.query('UPDATE links SET is_active=FALSE,security_status=\'blocked\',updated_at=NOW() WHERE id=$1 RETURNING selected_domain,short_code,user_id',[r.link_id]);
        if(l.rowCount){invalidateRedirectCache(l.rows[0].selected_domain,l.rows[0].short_code);pool.query('INSERT INTO notifications(user_id,title,message,type) VALUES($1,$2,$3,$4)',[l.rows[0].user_id,'Short link suspended','A link you created was suspended after an abuse report review. Contact support if you believe this was a mistake.','warning']).catch(()=>{});}
      }
      const status=action==='block'?'blocked':(action==='dismiss'?'dismissed':'reviewed');
      await client.query('UPDATE abuse_reports SET status=$1,reviewed_at=NOW(),reviewed_by=$2 WHERE id=$3',[status,ADMIN_EMAIL||'admin',id]);
      await client.query('COMMIT');await auditAdmin(req,'abuse_report_'+action,'abuse_report',id,`link_id=${r.link_id||''}`);
      res.redirect('/admin?success='+encodeURIComponent('Abuse report '+status+'.'));
    }catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}
  }catch(e){res.redirect('/admin?error='+encodeURIComponent(e.message||'Could not update abuse report.'));}
});

// ===== ADMIN ANNOUNCEMENTS =====
app.post('/admin/announcement', adminMiddleware, async(req,res)=>{
  try{
    const message=String(req.body.message||'').trim();
    if(!message)return res.redirect('/admin?error='+encodeURIComponent('Announcement message is required.'));
    if(message.length>500)return res.redirect('/admin?error='+encodeURIComponent('Announcement is too long (max 500 characters).'));
    await pool.query('UPDATE announcements SET is_active=FALSE,updated_at=NOW() WHERE is_active=TRUE');
    const q=await pool.query('INSERT INTO announcements(message,is_active) VALUES($1,TRUE) RETURNING id',[message]);
    await auditAdmin(req,'announcement_publish','announcement',q.rows[0].id,message);
    res.redirect('/admin?success='+encodeURIComponent('Announcement published'));
  }catch(e){console.error('Announcement publish error:',e);res.redirect('/admin?error='+encodeURIComponent('Could not publish announcement'));}
});
app.post('/admin/announcement/:id/toggle', adminMiddleware, async(req,res)=>{
  try{
    const id=Number(req.params.id),q=await pool.query('SELECT is_active FROM announcements WHERE id=$1',[id]);
    if(!q.rowCount)return res.redirect('/admin?error='+encodeURIComponent('Announcement not found'));
    const next=!q.rows[0].is_active;
    if(next)await pool.query('UPDATE announcements SET is_active=FALSE,updated_at=NOW() WHERE is_active=TRUE');
    await pool.query('UPDATE announcements SET is_active=$1,updated_at=NOW() WHERE id=$2',[next,id]);
    await auditAdmin(req,'announcement_toggle','announcement',id,`active=${next}`);
    res.redirect('/admin?success='+encodeURIComponent(next?'Announcement activated':'Announcement turned off'));
  }catch(e){res.redirect('/admin?error='+encodeURIComponent('Could not update announcement'));}
});
app.post('/admin/announcement/:id/delete', adminMiddleware, async(req,res)=>{
  try{const id=Number(req.params.id);await pool.query('DELETE FROM announcements WHERE id=$1',[id]);await auditAdmin(req,'announcement_delete','announcement',id,'');res.redirect('/admin?success='+encodeURIComponent('Announcement deleted'));}
  catch(e){res.redirect('/admin?error='+encodeURIComponent('Could not delete announcement'));}
});

app.post('/admin/users/:id/delete', adminMiddleware, async(req,res)=>{
  try{
    const id=Number(req.params.id);
    await pool.query('DELETE FROM users WHERE id=$1',[id]);
    await auditAdmin(req,'user_delete','user',id,'Cascade deleted user data');
    res.redirect('/admin?success='+encodeURIComponent('User deleted'));
  }catch(e){res.redirect('/admin?error='+encodeURIComponent('Could not delete user'));}
});
app.post('/admin/domains/:domain/toggle', adminMiddleware, async(req,res)=>{
  try{
    const domain=normalizeHost(req.params.domain);
    if(domain===normalizeHost(BASE_HOST)) return res.redirect('/admin?error='+encodeURIComponent('Base domain cannot be disabled.'));
    const q=await pool.query('UPDATE domain_settings SET enabled=NOT enabled WHERE domain=$1 RETURNING enabled',[domain]);
    await auditAdmin(req,'domain_toggle','domain',domain,q.rowCount?`enabled=${q.rows[0].enabled}`:'not found');
    res.redirect('/admin?success='+encodeURIComponent('Domain status updated'));
  }catch(e){res.redirect('/admin?error='+encodeURIComponent('Could not update domain'));}
});
app.post('/admin/domains/:domain/maintenance', adminMiddleware, async(req,res)=>{
  try{
    const domain=normalizeHost(req.params.domain);
    const q=await pool.query('UPDATE domain_settings SET maintenance=NOT maintenance WHERE domain=$1 RETURNING maintenance',[domain]);
    await auditAdmin(req,'domain_maintenance','domain',domain,q.rowCount?`maintenance=${q.rows[0].maintenance}`:'not found');
    res.redirect('/admin?success='+encodeURIComponent('Domain maintenance status updated'));
  }catch(e){res.redirect('/admin?error='+encodeURIComponent('Could not update domain maintenance'));}
});
app.post('/admin/domains/check', adminMiddleware, async(req,res)=>{
  try{
    for(const domain of AVAILABLE_DOMAINS){
      let status='down';
      try{
        const controller=new AbortController();const timer=setTimeout(()=>controller.abort(),5000);
        const r=await fetch(`${domainOrigin(domain)}/health`,{method:'GET',signal:controller.signal,redirect:'manual'});
        clearTimeout(timer); status=r.ok?'healthy':`http-${r.status}`;
      }catch(e){status='down';}
      await pool.query('UPDATE domain_settings SET last_health=$1,last_checked_at=NOW() WHERE domain=$2',[status,normalizeHost(domain)]);
    }
    await auditAdmin(req,'domain_health_check','domain','','Checked all configured domains');
    res.redirect('/admin?success='+encodeURIComponent('Domain health check completed'));
  }catch(e){res.redirect('/admin?error='+encodeURIComponent('Domain health check failed'));}
});
app.post('/admin/backup/create', adminMiddleware, async(req,res)=>{
  try{await createBackupSnapshot(ADMIN_EMAIL||'admin');await auditAdmin(req,'backup_create','backup','','Manual snapshot created');res.redirect('/admin?success='+encodeURIComponent('Database snapshot created'));}catch(e){res.redirect('/admin?error='+encodeURIComponent('Backup failed'));}
});
app.get('/admin/backup/:id/download', adminMiddleware, async(req,res)=>{
  try{
    const q=await pool.query('SELECT backup_data,created_at FROM app_backups WHERE id=$1',[Number(req.params.id)]);
    if(!q.rowCount)return res.status(404).send('Backup not found');
    res.setHeader('Content-Type','application/json; charset=utf-8');
    res.setHeader('Content-Disposition',`attachment; filename="tpib-backup-${req.params.id}.json"`);
    res.send(JSON.stringify(q.rows[0].backup_data,null,2));
  }catch(e){res.status(500).send('Backup download failed');}
});


app.post('/admin/backup/:id/restore',adminMiddleware,async(req,res)=>{
  const client=await pool.connect();
  try{
    if(String(req.body.confirmation||'')!=='RESTORE')return res.redirect('/admin?error='+encodeURIComponent('Type RESTORE to confirm database restore.'));
    const backup=await pool.query('SELECT backup_data FROM app_backups WHERE id=$1',[Number(req.params.id)]);
    if(!backup.rowCount)return res.redirect('/admin?error='+encodeURIComponent('Backup not found.'));
    const data=backup.rows[0].backup_data;
    if(!Array.isArray(data.users)||!Array.isArray(data.links))throw new Error('This backup does not contain a complete user/link snapshot.');
    const allowed={
      users:['id','telegram_id','username','first_name','last_name','display_name','email','profile_photo','timezone','account_status','created_at','last_login','total_links','total_clicks','is_admin','plan_type','premium_until','blocked_reason','lifetime_links_created','api_key_hash','api_key_prefix','api_key_created_at','api_enabled','api_admin_enabled'],
      link_folders:['id','user_id','name','color','created_at'],
      links:['id','user_id','selected_domain','original_url','short_code','custom_slug','title','clicks','is_active','is_expired','expires_at','created_at','updated_at','password_hash','password_enabled','link_type','google_output_type','auto_update_url','auto_update_threshold','auto_update_enabled','auto_update_start_clicks','auto_update_switched_at','folder_id','tags','security_status','security_threats','security_checked_at'],
      clicks:['id','link_id','user_id','ip_address','user_agent','device','browser','os','country','country_code','city','region','referrer','is_bot','created_at'],
      payments:['id','user_id','plan_months','amount','method','transaction_id','screenshot_mime','status','admin_note','created_at','reviewed_at','device_code'],
      domain_settings:['domain','enabled','maintenance','last_health','last_checked_at'],
      notifications:['id','user_id','title','message','type','is_read','created_at'],
      user_devices:['id','user_id','device_code','token_hash','device_label','user_agent','ip_address','status','first_seen','last_seen','approved_at','approved_by'],
      abuse_reports:['id','reporter_user_id','link_id','reported_url','reason','details','status','created_at','reviewed_at','reviewed_by'],
      link_click_milestones:['link_id','milestone','notified_at'],
      api_usage_daily:['user_id','usage_date','request_count'],
      link_health_checks:['id','user_id','checked_url','dns_status','security_status','checked_at'],
      redeem_codes:['id','code','premium_days','max_uses','is_active','created_by','created_at'],
      redeem_code_uses:['id','redeem_code_id','user_id','redeemed_at'],
      announcements:['id','message','is_active','created_at','updated_at'],
      site_settings:['setting_key','setting_value','updated_at','updated_by'],
      admin_audit_logs:['id','admin_email','action','target_type','target_id','details','ip_address','created_at']
    };
    const insertRows=async(table,rows)=>{
      if(!Array.isArray(rows)||!rows.length)return;
      const cols=allowed[table];
      for(const row of rows){
        const keys=cols.filter(k=>Object.prototype.hasOwnProperty.call(row,k));
        if(!keys.length)continue;
        const vals=keys.map(k=>row[k]);
        if(table==='payments'&&row.screenshot_base64){keys.push('screenshot');vals.push(Buffer.from(row.screenshot_base64,'base64'));}
        const names=keys.map(k=>'"'+k+'"').join(',');
        const params=vals.map((_,i)=>'$'+(i+1)).join(',');
        await client.query(`INSERT INTO ${table}(${names}) VALUES(${params}) ON CONFLICT DO NOTHING`,vals);
      }
    };
    await client.query('BEGIN');
    for(const table of ['clicks','link_click_milestones','abuse_reports','link_health_checks','notifications','payments','user_devices','profile_avatars','links','link_folders','redeem_code_uses','redeem_codes','users','domain_settings','api_usage_daily','announcements','admin_audit_logs']){
      await client.query(`DELETE FROM ${table}`);
    }
    // Keep live OAuth/API secrets in place; restore only non-secret site settings.
    await client.query("DELETE FROM site_settings WHERE LOWER(setting_key) NOT LIKE '%token%' AND LOWER(setting_key) NOT LIKE '%secret%' AND LOWER(setting_key) NOT LIKE '%password%'");
    await insertRows('users',data.users);
    await insertRows('link_folders',data.folders||[]);
    await insertRows('redeem_codes',data.redeemCodes||[]);
    await insertRows('links',data.links);
    await insertRows('clicks',data.clicks||[]);
    await insertRows('payments',data.payments||[]);
    await insertRows('domain_settings',data.domains||[]);
    await insertRows('notifications',data.notifications||[]);
    await insertRows('user_devices',data.devices||[]);
    await insertRows('abuse_reports',data.abuseReports||[]);
    await insertRows('link_click_milestones',data.milestones||[]);
    await insertRows('api_usage_daily',data.apiUsage||[]);
    await insertRows('link_health_checks',data.healthChecks||[]);
    await insertRows('redeem_code_uses',data.redeemUses||[]);
    await insertRows('announcements',data.announcements||[]);
    await insertRows('site_settings',data.safeSettings||[]);
    await insertRows('admin_audit_logs',data.adminAudit||[]);
    for(const avatar of (data.avatars||[])){
      if(avatar.image_base64)await client.query('INSERT INTO profile_avatars(user_id,image_png,updated_at) VALUES($1,$2,$3) ON CONFLICT(user_id) DO UPDATE SET image_png=EXCLUDED.image_png,updated_at=EXCLUDED.updated_at',[avatar.user_id,Buffer.from(avatar.image_base64,'base64'),avatar.updated_at||new Date()]);
    }
    for(const table of ['users','link_folders','links','clicks','payments','notifications','user_devices','abuse_reports','link_health_checks','redeem_codes','redeem_code_uses','announcements','admin_audit_logs']){
      await client.query(`SELECT setval(pg_get_serial_sequence('${table}','id'),GREATEST(COALESCE((SELECT MAX(id) FROM ${table}),1),1),true)`).catch(()=>{});
    }
    await client.query('COMMIT');
    redirectCache.clear();
    await auditAdmin(req,'backup_restore','backup',req.params.id,`Restored snapshot version ${data.version||'legacy'}`);
    res.redirect('/admin?success='+encodeURIComponent('Backup restored. Active user sessions may need to refresh.'));
  }catch(e){await client.query('ROLLBACK').catch(()=>{});console.error('Backup restore error:',e);res.redirect('/admin?error='+encodeURIComponent(e.message||'Backup restore failed.'));}
  finally{client.release();}
});

// ===== HEALTH =====
app.get('/health',async(req,res)=>{
  try{const db=await pool.query('SELECT NOW() AS now');res.json({status:'ok',database:'postgresql',dbTime:db.rows[0].now,domains:AVAILABLE_DOMAINS,baseUrl:BASE_URL,uptime:process.uptime()});}catch(e){res.status(500).json({status:'error',database:'down',error:e.message});}
});

// ===== PASSWORD-PROTECTED SHORT LINKS =====
app.post('/unlock/:id', async(req,res)=>{
  try{
    const q=await pool.query('SELECT * FROM links WHERE id=$1',[Number(req.params.id)]);
    if(!q.rowCount)return res.status(404).send('Link not found');
    const row=q.rows[0],link=mapLink(row);
    if(!row.password_enabled || !row.password_hash)return res.redirect(buildShortUrl(link));
    if(!verifyLinkPassword(req.body.password,row.password_hash)){
      return res.redirect(`${buildShortUrl(link)}?unlockError=1`);
    }
    if(!req.session.unlockedLinks)req.session.unlockedLinks={};
    req.session.unlockedLinks[String(link.id)]=Date.now()+30*60*1000;
    req.session.save(()=>res.redirect(buildShortUrl(link)));
  }catch(e){res.status(500).send('Unlock failed');}
});

// ===== SHORT URL REDIRECT (keep after all named routes) =====
async function processRedirectAnalytics(req,row,link){
  try{
    const ip=getRealClientIp(req);
    const ua=req.headers['user-agent']||'';
    const ref=req.headers['referer']||req.headers['referrer']||'';
    const automated=isLikelyAutomatedRequest(req,ua);
    const duplicate=!automated && isDuplicateRealClick(link.id,ip,ua);
    const bot=automated || duplicate;
    const di=getDeviceInfo(ua);
    const geo=await resolveVisitorGeo(req,ip);

    await pool.query(
      `INSERT INTO clicks(link_id,user_id,ip_address,user_agent,device,browser,os,country,country_code,city,region,referrer,is_bot)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
      [link.id,link.userId,ip,ua,di.device,di.browser,di.os,geo.country,geo.countryCode,geo.city,geo.region,ref,bot]
    );

    if(!bot){
      const clickUpdate=await pool.query(
        `UPDATE links SET clicks=clicks+1,updated_at=NOW() WHERE id=$1 RETURNING *`,
        [link.id]
      );
      pool.query('UPDATE users SET total_clicks=total_clicks+1 WHERE id=$1',[link.userId]).catch(()=>{});
      const fresh=clickUpdate.rowCount?clickUpdate.rows[0]:row;
      const clickCount=Number(fresh.clicks||0);
      if([100,500,1000,5000,10000].includes(clickCount)){
        pool.query(`INSERT INTO link_click_milestones(link_id,milestone) VALUES($1,$2) ON CONFLICT DO NOTHING RETURNING milestone`,[link.id,clickCount])
          .then(async milestoneR=>{if(milestoneR.rowCount)await notifyUser(link.userId,'Short link milestone reached',`${buildShortUrl(link)} has reached ${clickCount.toLocaleString()} real clicks.`,'success');})
          .catch(err=>console.error('Click milestone notification error:',err.message));
      }

      if(fresh.auto_update_enabled && fresh.auto_update_url && Number(fresh.auto_update_threshold)>0 &&
         (Number(fresh.clicks)-Number(fresh.auto_update_start_clicks||0))>=Number(fresh.auto_update_threshold)){
        const switched=await pool.query(
          `UPDATE links
           SET original_url=auto_update_url,
               auto_update_enabled=FALSE,
               auto_update_switched_at=NOW(),
               updated_at=NOW()
           WHERE id=$1 AND auto_update_enabled=TRUE
           RETURNING original_url`,
          [link.id]
        );

        if(switched.rowCount){
          invalidateRedirectCache(link.selectedDomain||row.selected_domain,link.shortCode||row.short_code);
          notifyUser(
            link.userId,
            'Automatic link update completed',
            `Your short link ${buildShortUrl(link)} reached its click target and the destination was updated automatically.`,
            'success'
          ).catch(()=>{});
        }
      }
    }
  }catch(e){
    console.error('Background redirect analytics error:',e.message||e);
  }
}

async function handleStoredLinkRedirect(req,res,row){
  try{
    const link=mapLink(row);

    if(link.isExpired||(link.expiresAt&&new Date(link.expiresAt)<new Date())){
      pool.query('UPDATE links SET is_expired=TRUE WHERE id=$1',[link.id]).catch(()=>{});
      return res.status(410).send('This link has expired');
    }

    const ua=req.headers['user-agent']||'';

    if(row.password_enabled && row.password_hash && !isSocialPreviewBot(ua)){
      const unlocked=req.session?.unlockedLinks?.[String(link.id)];
      if(!unlocked || Number(unlocked)<Date.now()){
        const active=await getActiveOnlineUsers();
        const user=req.session?.user?.id?await getUserById(req.session.user.id):null;
        return res.status(401).render('index',{
          page:'link-password',user,link,unlockError:req.query.unlockError==='1',
          onlineUsers:active.length,
          onlineUserList:active.map(u=>({name:u.displayName||u.username||'User'})),
          countries,error:null,success:null,info:null,shortUrl:null,
          customDomains:CUSTOM_DOMAINS,availableDomains:AVAILABLE_DOMAINS,
          baseDomain:BASE_HOST,baseUrl:getBaseUrl(req)
        });
      }
    }

    if(isSocialPreviewBot(ua)){
      processRedirectAnalytics(req,row,link).catch(()=>{});
      return renderSocialPreview(req,res,link);
    }

    // Minimal header-only 302: no intermediate page/body. Keep it non-cacheable so edits take effect immediately.
    res.set('Cache-Control','no-store, no-cache, must-revalidate');
    res.set('Referrer-Policy','no-referrer');
    res.status(302).location(link.originalUrl).end();
    processRedirectAnalytics(req,row,link).catch(()=>{});
    return;
  }catch(e){
    console.error('Stored link redirect error:',e);
    if(!res.headersSent) return res.status(500).send('Error redirecting');
  }
}

// Google-style URL on YOUR OWN DOMAIN:
// https://your-domain/share.google?q=CODE
app.get('/share.google',async(req,res)=>{
  try{
    const code=String(req.query.q||'').trim();
    if(!code) return res.status(400).send('Missing q parameter');

    const requestHost=normalizeHost(req.get('host'));
    const row=await findRedirectRow(requestHost,code);
    if(!row) return res.status(404).send('Link not found or inactive');

    return handleStoredLinkRedirect(req,res,row);
  }catch(e){
    console.error('Google-style redirect error:',e);
    return res.status(500).send('Error redirecting');
  }
});

// Public SEO endpoints. Private dashboards, admin pages and API routes are never listed.
app.get('/robots.txt',(req,res)=>{
  res.type('text/plain').set('Cache-Control','public, max-age=3600').send(
    `User-agent: *\nAllow: /\nDisallow: /admin\nDisallow: /dashboard\nDisallow: /my-links\nDisallow: /api/\nSitemap: ${BASE_URL}/sitemap.xml\n`
  );
});
app.get('/sitemap.xml',(req,res)=>{
  const pages=['/','/faq','/privacy','/terms'];
  const lastmod=new Date().toISOString().slice(0,10);
  const items=pages.map(p=>`<url><loc>${escapeHtml(BASE_URL+p)}</loc><lastmod>${lastmod}</lastmod><changefreq>${p==='/'?'daily':'monthly'}</changefreq><priority>${p==='/'?'1.0':'0.4'}</priority></url>`).join('');
  res.type('application/xml').set('Cache-Control','public, max-age=3600').send(`<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${items}</urlset>`);
});


app.get('/:code',async(req,res)=>{
  try{
    const code=req.params.code;
    if(['favicon.ico','robots.txt','sitemap.xml'].includes(code)) return res.status(404).send('Not found');

    const requestHost=normalizeHost(req.get('host'));
    const row=await findRedirectRow(requestHost,code);
    if(!row) return res.status(404).send('Link not found or inactive');

    return handleStoredLinkRedirect(req,res,row);
  }catch(e){
    console.error('Redirect error:',e);
    return res.status(500).send('Error redirecting');
  }
});

// ===== 404 =====
app.use(async(req,res,next)=>{
  if(req.path==='/og-brand-card.png') return res.status(404).type('text/plain').send('Preview image not found');
  next();
});
app.use(async(req,res)=>{
  let user=null,active=[];try{if(req.session?.user?.id)user=await getUserById(req.session.user.id);active=await getActiveOnlineUsers();}catch(e){}
  res.status(404).render('index',{page:'404',user,onlineUsers:active.length,onlineUserList:active.map(u=>({name:u.displayName||u.username||'User'})),countries,error:'Page not found',success:null,info:null,shortUrl:null,customDomains:CUSTOM_DOMAINS,availableDomains:AVAILABLE_DOMAINS,baseDomain:BASE_HOST,baseUrl:getBaseUrl(req)});
});

async function start(){
  try{
    await pool.query('SELECT 1');
    console.log('✅ PostgreSQL connected');
    await initDatabase();
    await migrateLegacyJsonIfPossible();
    await maybeCreateAutomaticBackup();
    setInterval(()=>maybeCreateAutomaticBackup(), Math.min(AUTO_BACKUP_HOURS,6)*3600000).unref();
    console.log('✅ Session store: PostgreSQL');
    app.listen(PORT,'0.0.0.0',()=>{
      console.log(`🚀 Server running on port ${PORT}`);console.log(`📡 Base URL: ${BASE_URL}`);console.log('🌐 Available Domains:');AVAILABLE_DOMAINS.forEach((d,i)=>console.log(`   ${i+1}. https://${d}`));console.log(`✅ Health check: ${BASE_URL}/health`);console.log(`🔐 Login page: ${BASE_URL}/login`);console.log(`📊 Dashboard: ${BASE_URL}/dashboard`);
    });
  }catch(e){console.error('❌ Database startup failed:',e);process.exit(1);}
}
start();
