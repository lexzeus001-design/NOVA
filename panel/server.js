'use strict';

const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const PORT = Number(process.env.PORT || 3000);
const PASSWORD = process.env.PANEL_PASSWORD;
const SECRET = process.env.PANEL_SECRET;
const RENDER_API_KEY = process.env.RENDER_API_KEY;
const BOT_SERVICE_ID = process.env.NOVA_BOT_SERVICE_ID;
const OWNER_NUMBER = process.env.OWNER_NUMBER || '';
const RENDER_API = 'https://api.render.com/v1';
const sessions = new Map();
const attempts = new Map();
const MAX_BODY = 4096;
const SESSION_TTL = 8 * 60 * 60 * 1000;

if (!PASSWORD || PASSWORD.length < 12 || !SECRET || SECRET.length < 32) {
  console.error('Set PANEL_PASSWORD (12+ characters) and PANEL_SECRET (32+ characters) before starting.');
  process.exit(1);
}

const b64 = value => Buffer.from(value).toString('base64url');
const safeEqual = (a, b) => {
  const x = Buffer.from(String(a)); const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};
const sign = value => crypto.createHmac('sha256', SECRET).update(value).digest('base64url');
const cookie = (name, value, extra = '') => name + '=' + value + '; Path=/; HttpOnly; SameSite=Strict; Secure' + extra;
const parseCookies = header => Object.fromEntries((header || '').split(';').map(v => v.trim().split(/=(.*)/s).slice(0,2)).filter(v => v.length === 2));
const send = (res, code, data, headers = {}) => {
  const body = typeof data === 'string' ? data : JSON.stringify(data);
  res.writeHead(code, { 'Content-Type': typeof data === 'string' ? 'text/html; charset=utf-8' : 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY', 'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'", ...headers });
  res.end(body);
};
const readBody = req => new Promise((resolve, reject) => {
  let body = '';
  req.on('data', chunk => { body += chunk; if (body.length > MAX_BODY) { reject(new Error('too_large')); req.destroy(); } });
  req.on('end', () => { try { resolve(JSON.parse(body || '{}')); } catch { reject(new Error('bad_json')); } });
});
const getSession = req => {
  const token = parseCookies(req.headers.cookie).nova_panel;
  if (!token) return null;
  const [id, signature] = token.split('.');
  if (!id || !signature || !safeEqual(sign(id), signature)) return null;
  const session = sessions.get(id);
  if (!session || session.expires < Date.now()) { sessions.delete(id); return null; }
  return session;
};
const renderRequest = async (endpoint, options = {}) => {
  if (!RENDER_API_KEY) throw new Error('Panel setup incomplete: add RENDER_API_KEY in the panel service environment.');
  const response = await fetch(RENDER_API + endpoint, {
    ...options,
    signal: AbortSignal.timeout(12000),
    headers: {
      Accept: 'application/json',
      Authorization: 'Bearer ' + RENDER_API_KEY,
      ...(options.body ? { 'Content-Type': 'application/json' } : {}),
      ...(options.headers || {})
    }
  });
  const raw = await response.text();
  let data = {};
  try { data = raw ? JSON.parse(raw) : {}; } catch { data = {}; }
  if (!response.ok) {
    const message = response.status === 401 || response.status === 403
      ? 'Render rejected the API key or its permissions. Check the key permissions.'
      : 'Render API request failed (HTTP ' + response.status + ').';
    const error = new Error(message);
    error.status = response.status;
    throw error;
  }
  return data;
};
const page = fs.readFileSync(path.join(__dirname, 'public', 'index.html'));
const server = http.createServer(async (req, res) => {
  try {
    // Ignore query strings when matching routes (e.g. ?utm_source=...)
    const pathname = new URL(req.url, 'http://localhost').pathname;
    if (req.method === 'GET' && pathname === '/healthz') return send(res, 200, { ok: true, service: 'nova-panel' });
    if (req.method === 'GET' && pathname === '/') return send(res, 200, page.toString('utf8'));

    if (req.method === 'POST' && pathname === '/api/login') {
      const ip = req.socket.remoteAddress || 'unknown';
      const now = Date.now();
      const record = attempts.get(ip) || { count: 0, until: now + 15 * 60 * 1000 };
      if (now > record.until) { record.count = 0; record.until = now + 15 * 60 * 1000; }
      if (record.count >= 8) return send(res, 429, { error: 'Too many attempts. Try again later.' });
      const body = await readBody(req);
      if (!safeEqual(body.password || '', PASSWORD)) {
        record.count++; attempts.set(ip, record);
        return send(res, 401, { error: 'Incorrect password.' });
      }
      attempts.delete(ip);
      const id = crypto.randomBytes(32).toString('base64url');
      const csrf = crypto.randomBytes(24).toString('base64url');
      sessions.set(id, { csrf, expires: now + SESSION_TTL });
      return send(res, 200, { ok: true, csrf }, { 'Set-Cookie': cookie('nova_panel', id + '.' + sign(id), '; Max-Age=28800') });
    }

    const session = getSession(req);
    if (req.method === 'GET' && pathname === '/api/session') {
      if (!session) return send(res, 401, { error: 'Login required.' });
      return send(res, 200, { ok: true, csrf: session.csrf });
    }
    if (!session) return send(res, 401, { error: 'Login required.' });
    if (req.method === 'POST' && pathname === '/api/logout') {
      const body = await readBody(req);
      if (!safeEqual(body.csrf || '', session.csrf)) return send(res, 403, { error: 'Invalid request token.' });
      const token = parseCookies(req.headers.cookie).nova_panel;
      if (token) sessions.delete(token.split('.')[0]);
      return send(res, 200, { ok: true }, { 'Set-Cookie': cookie('nova_panel', '', '; Max-Age=0') });
    }

    if (req.method === 'GET' && pathname === '/api/status') {
      if (!RENDER_API_KEY || !BOT_SERVICE_ID) {
        return send(res, 200, { panel: 'online', integration: 'needs-setup', botConnected: false, message: 'Add the Render API key and NOVA bot service ID to connect this panel.' });
      }
      try {
        const result = await renderRequest('/services/' + encodeURIComponent(BOT_SERVICE_ID));
        const service = result.service || result;
        const envRows = await renderRequest('/services/' + encodeURIComponent(BOT_SERVICE_ID) + '/env-vars?limit=100');
        const envList = Array.isArray(envRows) ? envRows.map(row => row.envVar || row) : [];
        const botSession = envList.find(item => item.key === 'SESSION_ID');
        const botOwner = envList.find(item => item.key === 'OWNER_NUMBER');
        const panelSession = process.env.SESSION_ID || '';
        const sessionMatchesPanel = Boolean(botSession && panelSession && botSession.value === panelSession);
        return send(res, 200, {
          panel: 'online',
          integration: 'connected',
          botConnected: true,
          serviceName: service.name || 'NOVA bot',
          serviceType: service.type || 'Render service',
          serviceSuspended: service.suspended === 'suspended',
          sessionConfigured: Boolean(botSession && botSession.value),
          sessionMatchesPanel,
          ownerConfigured: Boolean(botOwner && botOwner.value),
          panelOwnerConfigured: Boolean(OWNER_NUMBER),
          serviceState: service.suspended === 'suspended' ? 'Suspended' : 'Service found',
          message: 'Connected to the existing NOVA bot service. The bot creates its own WhatsApp menu; this panel manages the hosting connection and owner settings.'
        });
      } catch (error) {
        return send(res, error.status || 502, { panel: 'online', integration: 'error', botConnected: false, error: error.message });
      }
    }

    if (req.method === 'POST' && pathname === '/api/sync-owner') {
      const body = await readBody(req);
      if (!safeEqual(body.csrf || '', session.csrf)) return send(res, 403, { error: 'Invalid request token.' });
      if (!BOT_SERVICE_ID || !OWNER_NUMBER) return send(res, 503, { error: 'The main panel is missing OWNER_NUMBER or NOVA_BOT_SERVICE_ID.' });
      try {
        await renderRequest('/services/' + encodeURIComponent(BOT_SERVICE_ID) + '/env-vars/OWNER_NUMBER', {
          method: 'PUT',
          body: JSON.stringify({ value: OWNER_NUMBER })
        });
        const result = await renderRequest('/services/' + encodeURIComponent(BOT_SERVICE_ID) + '/deploys', {
          method: 'POST',
          body: JSON.stringify({ clearCache: 'do_not_clear' })
        });
        return send(res, 202, {
          ok: true,
          message: 'Owner number sent from the main panel to the existing NOVA bot. Bot restart requested.',
          deployId: result.deploy && result.deploy.id ? result.deploy.id : result.id || null
        });
      } catch (error) {
        return send(res, error.status || 502, { error: error.message });
      }
    }

    if (req.method === 'POST' && pathname === '/api/redeploy') {
      const body = await readBody(req);
      if (!safeEqual(body.csrf || '', session.csrf)) return send(res, 403, { error: 'Invalid request token.' });
      if (!BOT_SERVICE_ID) return send(res, 503, { error: 'Add NOVA_BOT_SERVICE_ID to the panel environment first.' });
      try {
        const result = await renderRequest('/services/' + encodeURIComponent(BOT_SERVICE_ID) + '/deploys', {
          method: 'POST',
          body: JSON.stringify({ clearCache: 'do_not_clear' })
        });
        return send(res, 202, { ok: true, message: 'Redeploy request sent to Render.', deployId: result.deploy && result.deploy.id ? result.deploy.id : result.id || null });
      } catch (error) {
        return send(res, error.status || 502, { error: error.message });
      }
    }

    if (req.method === 'POST' && pathname.startsWith('/api/')) {
      const body = await readBody(req);
      if (!safeEqual(body.csrf || '', session.csrf)) return send(res, 403, { error: 'Invalid request token.' });
      return send(res, 404, { error: 'Unknown panel action.' });
    }
    return send(res, 404, { error: 'Not found.' });
  } catch (error) {
    if (!res.headersSent) send(res, 400, { error: 'Invalid request.' });
  }
});

server.listen(PORT, '0.0.0.0', () => console.log('NOVA Panel listening on port ' + PORT));
