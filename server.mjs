/* SPDX-License-Identifier: GPL-3.0-only */
import { createServer } from 'node:http';
import { randomBytes, randomInt, createHash, createHmac } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync, chmodSync } from 'node:fs';
import { resolve, join, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { gzipSync, gunzipSync } from 'node:zlib';
import limits from './validation.js';

const projectDir = dirname(fileURLToPath(import.meta.url));
const alphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
const CODE_LENGTH = 8; // About 47 bits after requiring all three character classes.
const codePattern = new RegExp(`^[A-Za-z0-9]{${CODE_LENGTH}}$`);
const tokenPattern = /^[A-Za-z0-9_-]{43}$/;
const SESSION_AGE = 30 * 24 * 60 * 60;
const JSON_LIMIT = 1024 * 1024;
const nowSeconds = () => Math.floor(Date.now() / 1000);

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function createCode() {
  for (;;) {
    const code = Array.from({ length: CODE_LENGTH }, () => alphabet[randomInt(alphabet.length)]).join('');
    if (/\d/.test(code) && /[A-Z]/.test(code) && /[a-z]/.test(code)) return code;
  }
}

function loadSecret(dataDir) {
  const filename = join(dataDir, 'server.key');
  try {
    writeFileSync(filename, randomBytes(32), { flag: 'wx', mode: 0o600 });
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
  }
  const secret = readFileSync(filename);
  if (secret.length !== 32) throw new Error('server.key is invalid; restore the original key');
  chmodSync(filename, 0o600);
  return secret;
}

function initializeDatabase(dataDir) {
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const secret = loadSecret(dataDir);
  const filename = join(dataDir, 'todo.sqlite');
  const db = new DatabaseSync(filename);
  chmodSync(filename, 0o600);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;
    PRAGMA wal_autocheckpoint = 256;
    PRAGMA journal_size_limit = 1048576;
    CREATE TABLE IF NOT EXISTS owners (
      id INTEGER PRIMARY KEY,
      fingerprint_hash TEXT NOT NULL UNIQUE,
      code TEXT COLLATE BINARY NOT NULL UNIQUE,
      text BLOB NOT NULL DEFAULT '',
      revision INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      owner_id INTEGER NOT NULL REFERENCES owners(id) ON DELETE CASCADE,
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS sessions_owner_id ON sessions(owner_id);
    CREATE INDEX IF NOT EXISTS sessions_expires_at ON sessions(expires_at);
  `);
  // Earlier development versions stored template snapshots on the server. The
  // current data model retains only the todo.txt document and identity indexes.
  const columns = db.prepare('PRAGMA table_info(owners)').all();
  if (columns.some(column => column.name === 'templates')) db.exec('ALTER TABLE owners DROP COLUMN templates');
  const oldCodes = db.prepare('SELECT id FROM owners WHERE length(code) != ?').all(CODE_LENGTH);
  if (oldCodes.length) {
    const updateCode = db.prepare('UPDATE owners SET code = ? WHERE id = ?');
    db.exec('BEGIN IMMEDIATE');
    try {
      for (const owner of oldCodes) {
        for (;;) {
          try { updateCode.run(createCode(), owner.id); break; }
          catch (error) { if (!String(error.message).includes('owners.code')) throw error; }
        }
      }
      db.exec('COMMIT');
    } catch (error) { db.exec('ROLLBACK'); throw error; }
  }
  return { db, secret };
}

function parseOrigin(value) {
  const url = new URL(value);
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.pathname !== '/' || url.search || url.hash) {
    throw new Error('PUBLIC_ORIGIN must be an HTTP(S) origin without a path');
  }
  if (url.protocol !== 'https:' && !['127.0.0.1', '[::1]', 'localhost'].includes(url.hostname)) {
    throw new Error('A non-loopback PUBLIC_ORIGIN must use HTTPS');
  }
  return url;
}

function fixedWindowLimiter(limit, windowSeconds) {
  const entries = new Map();
  let lastCleanup = 0;
  return key => {
    const now = nowSeconds();
    if (now - lastCleanup >= 60) {
      for (const [id, entry] of entries) if (entry.until <= now) entries.delete(id);
      lastCleanup = now;
    }
    let entry = entries.get(key);
    if (!entry || entry.until <= now) {
      if (entries.size >= 10000 && !entry) throw new HttpError(429, '请求过多，请稍后重试');
      entry = { count: 0, until: now + windowSeconds };
      entries.set(key, entry);
    }
    if (++entry.count > limit) throw new HttpError(429, '请求过多，请稍后重试');
  };
}

function readJson(request, maxBytes) {
  const contentType = (request.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  if (contentType !== 'application/json') throw new HttpError(415, '请求必须使用 application/json');
  if (Number(request.headers['content-length']) > maxBytes) throw new HttpError(413, '请求体过大');
  return new Promise((resolveBody, reject) => {
    const chunks = [];
    let length = 0, failed = false;
    request.on('data', chunk => {
      if (failed) return;
      length += chunk.length;
      if (length > maxBytes) {
        failed = true;
        chunks.length = 0;
        reject(new HttpError(413, '请求体过大'));
        return;
      }
      chunks.push(chunk);
    });
    request.on('end', () => {
      if (failed) return;
      try {
        const text = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks));
        const body = JSON.parse(text);
        if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error('invalid JSON object');
        resolveBody(body);
      } catch {
        reject(new HttpError(400, '请求 JSON 格式无效'));
      }
    });
    request.on('error', reject);
    request.on('aborted', () => reject(new HttpError(400, '请求已中止')));
  });
}

function cookieValue(request, name) {
  for (const part of (request.headers.cookie || '').split(';')) {
    const separator = part.indexOf('=');
    if (separator < 0 || part.slice(0, separator).trim() !== name) continue;
    const token = part.slice(separator + 1).trim();
    return tokenPattern.test(token) ? token : null;
  }
  return null;
}

const hashToken = token => createHash('sha256').update(token).digest('hex');

// Small documents are cheaper to store raw. Larger ones use fast Gzip only
// when the disk-space savings justify decompression on reads.
function packDocument(text) {
  const bytes = Buffer.from(text, 'utf8');
  if (bytes.length < 1024) return text;
  const packed = gzipSync(bytes, { level: 1 });
  return packed.length + 32 < bytes.length ? packed : text;
}
function unpackDocument(value) {
  if (typeof value === 'string') return value;
  return new TextDecoder('utf-8', { fatal: true }).decode(gunzipSync(value, { maxOutputLength: limits.MAX_TEXT_BYTES }));
}


export function createApplication({
  host = process.env.HOST || '127.0.0.1',
  port = Number(process.env.PORT || '3000'),
  publicOrigin = process.env.PUBLIC_ORIGIN,
  dataDir = resolve(process.env.DATA_DIR || join(projectDir, 'data')),
} = {}) {
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error('Invalid PORT');
  const loopback = ['127.0.0.1', '::1', 'localhost'].includes(host);
  if (!loopback && !publicOrigin) throw new Error('A public listener requires an HTTPS PUBLIC_ORIGIN');
  let origin = parseOrigin(publicOrigin || `http://${host.includes(':') ? `[${host}]` : host}:${port}`);
  if (!loopback && origin.protocol !== 'https:') throw new Error('A public listener requires HTTPS');
  const { db, secret } = initializeDatabase(dataDir);
  const html = readFileSync(join(projectDir, 'index.html'), 'utf8');
  const validation = readFileSync(join(projectDir, 'validation.js'));
  const rateRequests = fixedWindowLimiter(600, 60);
  const rateRegistration = fixedWindowLimiter(60, 3600);
  const rateRegistrationGlobal = fixedWindowLimiter(300, 3600);
  const rateShare = fixedWindowLimiter(90, 60);
  const rateShareMiss = fixedWindowLimiter(15, 60);
  const rateShareMissGlobal = fixedWindowLimiter(120, 60);
  const rateWrites = fixedWindowLimiter(240, 60);
  const ownerByHash = db.prepare('SELECT * FROM owners WHERE fingerprint_hash = ?');
  const ownerByCode = db.prepare('SELECT code, text FROM owners WHERE code = ?');
  const ownerById = db.prepare('SELECT * FROM owners WHERE id = ?');
  const createOwner = db.prepare('INSERT INTO owners (fingerprint_hash, code, created_at, updated_at) VALUES (?, ?, ?, ?)');
  const createSession = db.prepare('INSERT INTO sessions (token_hash, owner_id, expires_at, created_at) VALUES (?, ?, ?, ?)');
  const findSession = db.prepare('SELECT owners.* FROM sessions JOIN owners ON sessions.owner_id = owners.id WHERE sessions.token_hash = ? AND sessions.expires_at > ?');
  const cleanSessions = db.prepare('DELETE FROM sessions WHERE expires_at <= ?');
  const limitSessions = db.prepare('DELETE FROM sessions WHERE owner_id = ? AND token_hash NOT IN (SELECT token_hash FROM sessions WHERE owner_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 20)');
  const updateOwner = db.prepare('UPDATE owners SET text = ?, revision = revision + 1, updated_at = ? WHERE id = ? AND revision = ?');

  const secure = () => origin.protocol === 'https:';
  const cookieName = () => secure() ? '__Host-todo_session' : 'todo_session';
  const fingerprintHash = credential => createHmac('sha256', secret).update(credential).digest('hex');
  const serializeOwner = owner => ({ shortCode: owner.code, text: unpackDocument(owner.text), revision: owner.revision });

  function identifyOwner(credential) {
    const fingerprint = fingerprintHash(credential);
    const existing = ownerByHash.get(fingerprint);
    if (existing) return { owner: existing, created: false };
    for (let attempt = 0; attempt < 16; attempt++) {
      const time = nowSeconds();
      try {
        const result = createOwner.run(fingerprint, createCode(), time, time);
        return { owner: ownerById.get(result.lastInsertRowid), created: true };
      } catch (error) {
        const concurrent = ownerByHash.get(fingerprint);
        if (concurrent) return { owner: concurrent, created: false };
        if (!String(error.message).includes('owners.code')) throw error;
      }
    }
    throw new HttpError(503, '暂时无法生成短链，请稍后重试');
  }

  function ownerFromSession(request) {
    const token = cookieValue(request, cookieName());
    return token ? findSession.get(hashToken(token), nowSeconds()) : null;
  }

  function setSession(response, owner) {
    const token = randomBytes(32).toString('base64url');
    const time = nowSeconds();
    cleanSessions.run(time);
    createSession.run(hashToken(token), owner.id, time + SESSION_AGE, time);
    limitSessions.run(owner.id, owner.id);
    response.setHeader('Set-Cookie', `${cookieName()}=${token}; Path=/; Max-Age=${SESSION_AGE}; HttpOnly; SameSite=Strict${secure() ? '; Secure' : ''}`);
  }

  function applyHeaders(response, nonce = null) {
    response.setHeader('Cache-Control', 'no-store');
    response.setHeader('X-Content-Type-Options', 'nosniff');
    response.setHeader('X-Frame-Options', 'DENY');
    response.setHeader('Referrer-Policy', 'no-referrer');
    response.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    response.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
    response.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
    response.setHeader('X-Robots-Tag', 'noindex, nofollow, noarchive');
    if (secure()) response.setHeader('Strict-Transport-Security', 'max-age=31536000');
    const scriptPolicy = nonce ? `script-src 'self' 'nonce-${nonce}'; style-src 'self' 'nonce-${nonce}'; style-src-attr 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self';` : "script-src 'none';";
    response.setHeader('Content-Security-Policy', `default-src 'none'; ${scriptPolicy} script-src-attr 'none'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'`);
  }

  function sendJson(response, status, body) {
    const result = JSON.stringify(body);
    response.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(result) });
    response.end(result);
  }

  function serveHtml(response, headOnly = false) {
    const nonce = randomBytes(18).toString('base64');
    const document = html.replace(/<(script|style)(?=[\s>])/g, `<$1 nonce="${nonce}"`);
    applyHeaders(response, nonce);
    response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': Buffer.byteLength(document) });
    response.end(headOnly ? undefined : document);
  }

  function requireMutationOrigin(request) {
    if (request.headers.origin !== origin.origin || request.headers['x-todo-client'] !== '1' || (request.headers['sec-fetch-site'] && request.headers['sec-fetch-site'] !== 'same-origin')) {
      throw new HttpError(403, '跨站请求已拒绝');
    }
  }

  async function handle(request, response) {
    applyHeaders(response);
    const ip = request.socket.remoteAddress || 'unknown';
    rateRequests(ip);
    if (request.headers.host !== origin.host) throw new HttpError(400, '请求主机无效');
    if (!request.url?.startsWith('/') || request.url.startsWith('//')) throw new HttpError(400, '请求路径无效');
    const url = new URL(request.url, origin);
    const path = url.pathname;
    const method = request.method;

    if ((method === 'GET' || method === 'HEAD') && (path === '/' || path === '/index.html')) {
      serveHtml(response, method === 'HEAD');
      return;
    }
    if ((method === 'GET' || method === 'HEAD') && codePattern.test(path.slice(1))) {
      rateShare(ip);
      const shared = ownerByCode.get(path.slice(1));
      if (!shared) { rateShareMiss(ip); rateShareMissGlobal('all'); throw new HttpError(404, '分享链接不存在'); }
      const text = unpackDocument(shared.text);
      const valid = limits.validateText(text);
      if (!valid.ok) throw new HttpError(422, '清单含有格式错误，暂时无法分享');
      response.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Content-Disposition': 'inline; filename="todo.txt"', 'Content-Length': Buffer.byteLength(text) });
      response.end(method === 'HEAD' ? undefined : text);
      return;
    }
    if ((method === 'GET' || method === 'HEAD') && path === '/validation.js') {
      response.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'Content-Length': validation.length });
      response.end(method === 'HEAD' ? undefined : validation);
      return;
    }
    if (method === 'GET' && path === '/health') { sendJson(response, 200, { ok: true }); return; }
    if (path === '/api/session' && method === 'POST') {
      requireMutationOrigin(request);
      const body = await readJson(request, 1024);
      if (typeof body.credential !== 'string' || !/^[a-f0-9]{64}$/.test(body.credential)) throw new HttpError(400, '浏览器凭证无效');
      const fingerprint = fingerprintHash(body.credential);
      const previous = ownerByHash.get(fingerprint);
      if (!previous) { rateRegistration(ip); rateRegistrationGlobal('all'); }
      const result = identifyOwner(body.credential);
      setSession(response, result.owner);
      sendJson(response, result.created ? 201 : 200, { ...serializeOwner(result.owner), created: result.created });
      return;
    }
    if (path === '/api/state' && method === 'GET') {
      const owner = ownerFromSession(request);
      if (!owner) throw new HttpError(401, '浏览器会话无效');
      sendJson(response, 200, serializeOwner(owner));
      return;
    }
    if (path === '/api/state' && method === 'PUT') {
      requireMutationOrigin(request);
      const owner = ownerFromSession(request);
      if (!owner) throw new HttpError(401, '浏览器会话无效');
      rateWrites(String(owner.id));
      const body = await readJson(request, JSON_LIMIT);
      if (!Number.isSafeInteger(body.revision) || body.revision < 0) throw new HttpError(400, '清单版本无效');
      if (Object.keys(body).some(key => key !== 'text' && key !== 'revision')) throw new HttpError(400, '仅接受清单原文与版本号');
      const result = limits.validateText(body.text);
      if (!result.ok) throw new HttpError(422, result.message);
      const updated = updateOwner.run(packDocument(result.text), nowSeconds(), owner.id, body.revision);
      if (Number(updated.changes) !== 1) {
        sendJson(response, 409, { error: '清单已在其他页面更新', current: serializeOwner(ownerById.get(owner.id)) });
        return;
      }
      sendJson(response, 200, { revision: body.revision + 1 });
      return;
    }
    throw new HttpError(404, '页面不存在');
  }

  const server = createServer({ requestTimeout: 15000, headersTimeout: 10000, keepAliveTimeout: 5000, maxHeaderSize: 8192 }, (request, response) => {
    handle(request, response).catch(error => {
      if (response.headersSent || response.destroyed) { response.destroy(); return; }
      const status = error instanceof HttpError ? error.status : 500;
      if (status === 429) response.setHeader('Retry-After', '60');
      if (status === 500) console.error('Request failed:', error.message);
      sendJson(response, status, { error: status === 500 ? '服务器暂时不可用' : error.message });
    });
  });
  server.maxHeadersCount = 50;
  server.on('listening', () => {
    if (!publicOrigin && port === 0) origin = parseOrigin(`http://${host.includes(':') ? `[${host}]` : host}:${server.address().port}`);
  });
  server.on('close', () => db.close());
  return { server, host, port, get origin() { return origin.origin; } };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const app = createApplication();
  app.server.listen(app.port, app.host, () => console.log(`便当的 todo.txt maker: ${app.origin}`));
  for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => app.server.close(() => process.exit(0)));
}
