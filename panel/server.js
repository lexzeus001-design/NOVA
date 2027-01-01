'use strict';

const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const PORT = Number(process.env.PORT || 3000);
const PASSWORD = process.env.PANEL_PASSWORD;
const SECRET = process.env.PANEL_SECRET;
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
const page = fs.readFileSync(path.join(__dirname, 'public', 'index.html'));
const server = http.createServer(async (req, res) => {
  try {
    if (req.method === 'GET' && req.url === '/healthz') return send(res, 200, { ok: true, service: 'nova-panel' });
    if (req.method === 'GET' && req.url === '/') return send(res, 200, page);

    if (req.method === 'POST' && req.url === '/api/login') {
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
    if (!session) return send(res, 401, { error: 'Login required.' });
    if (req.method === 'POST' && req.url === '/api/logout') {
      const token = parseCookies(req.headers.cookie).nova_panel;
      if (token) sessions.delete(token.split('.')[0]);
      return send(res, 200, { ok: true }, { 'Set-Cookie': cookie('nova_panel', '', '; Max-Age=0') });
    }
    if (req.method === 'GET' && req.url === '/api/status') {
      return send(res, 200, { panel: 'online', botBridge: 'not-configured', botConnected: false, message: 'The secure NOVA bot bridge has not been installed. No WhatsApp session or bot settings have been changed.' });
    }
    if (req.method === 'POST' && req.url.startsWith('/api/')) {
      const body = await readBody(req);
      if (!safeEqual(body.csrf || '', session.csrf)) return send(res, 403, { error: 'Invalid request token.' });
      return send(res, 409, { error: 'Bot controls are disabled until the NOVA bridge is safely integrated.' });
    }
    return send(res, 404, { error: 'Not found.' });
  } catch (error) {
    if (!res.headersSent) send(res, 400, { error: 'Invalid request.' });
  }
});

server.listen(PORT, '0.0.0.0', () => console.log('NOVA Panel listening on port ' + PORT));
