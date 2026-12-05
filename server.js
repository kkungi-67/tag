const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const WebSocket = require('ws');

const PORT = process.env.PORT || 3000;
const ROOT = __dirname;
const rooms = new Map();
let nextId = 1;
const COOKIE_NAME = 'kkung_session';
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const SESSION_MS = 30 * 24 * 60 * 60 * 1000;
const authEnabled = !!process.env.DATABASE_URL;
let pool = null;
let dbReady = false;
let dbInitPromise = Promise.resolve();
const attempts = new Map();

if (authEnabled) {
  const { Pool } = require('pg');
  pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.PGSSLMODE === 'disable' ? false : { rejectUnauthorized: false },
    max: 5,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 10000
  });
  dbInitPromise = pool.query(`
    CREATE TABLE IF NOT EXISTS game_users (
      id BIGSERIAL PRIMARY KEY,
      username VARCHAR(16) NOT NULL UNIQUE,
      nickname VARCHAR(10) NOT NULL,
      password_salt TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `).then(() => {
    dbReady = true;
    console.log('Account database ready');
  }).catch(err => {
    dbReady = false;
    console.error('Account database is not ready:', err.message);
  });
  if (!process.env.SESSION_SECRET) console.warn('SESSION_SECRET is not set; sessions will reset when the server restarts.');
}

function json(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff'
  });
  res.end(JSON.stringify(data));
}
function cookieValue(req, name) {
  const raw = req.headers.cookie || '';
  for (const part of raw.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    if (part.slice(0, i).trim() === name) return decodeURIComponent(part.slice(i + 1).trim());
  }
  return '';
}
function readSession(req) {
  try {
    const token = cookieValue(req, COOKIE_NAME);
    const parts = token.split('.');
    if (parts.length !== 2) return null;
    const [body, signature] = parts;
    const expected = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
    const a = Buffer.from(signature);
    const b = Buffer.from(expected);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!payload.uid || !payload.username || !payload.nickname || payload.exp < Date.now()) return null;
    return { id: payload.uid, username: payload.username, nickname: payload.nickname };
  } catch (_) { return null; }
}
function makeSession(user) {
  const body = Buffer.from(JSON.stringify({
    uid: String(user.id), username: user.username, nickname: user.nickname,
    exp: Date.now() + SESSION_MS
  })).toString('base64url');
  const signature = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
  return body + '.' + signature;
}
function setSessionCookie(req, res, user) {
  const secure = process.env.NODE_ENV === 'production' || req.headers['x-forwarded-proto'] === 'https';
  res.setHeader('Set-Cookie', `${COOKIE_NAME}=${encodeURIComponent(makeSession(user))}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${Math.floor(SESSION_MS / 1000)}${secure ? '; Secure' : ''}`);
}
function clearSessionCookie(req, res) {
  const secure = process.env.NODE_ENV === 'production' || req.headers['x-forwarded-proto'] === 'https';
  res.setHeader('Set-Cookie', `${COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secure ? '; Secure' : ''}`);
}
function sameOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return true;
  try { return new URL(origin).host === req.headers.host; } catch (_) { return false; }
}
function readJson(req, maxBytes = 4096) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', chunk => {
      data += chunk;
      if (Buffer.byteLength(data) > maxBytes) {
        reject(new Error('요청이 너무 커.'));
        req.destroy();
      }
    });
    req.on('end', () => {
      try { resolve(JSON.parse(data || '{}')); }
      catch (_) { reject(new Error('입력 형식이 올바르지 않아.')); }
    });
    req.on('error', reject);
  });
}
function checkRate(req) {
  const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || 'unknown').split(',')[0].trim();
  const now = Date.now();
  const item = attempts.get(ip);
  if (!item || now - item.start > 15 * 60 * 1000) {
    attempts.set(ip, { start: now, count: 1 });
    return true;
  }
  item.count++;
  return item.count <= 12;
}
function scrypt(password, salt) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, 64, { N: 16384, r: 8, p: 1 }, (err, key) => {
      if (err) reject(err); else resolve(key);
    });
  });
}
async function handleApi(req, res, pathname) {
  if (pathname === '/api/config' && req.method === 'GET') {
    return json(res, 200, { authEnabled, ready: !authEnabled || dbReady });
  }
  if (pathname === '/api/me' && req.method === 'GET') {
    if (authEnabled && !dbReady) return json(res, 503, { error: '계정 데이터베이스가 아직 준비되지 않았어.' });
    const user = readSession(req);
    return json(res, 200, { authEnabled, user: user ? { username: user.username, nickname: user.nickname } : null });
  }
  if (pathname === '/api/logout' && req.method === 'POST') {
    clearSessionCookie(req, res);
    return json(res, 200, { ok: true });
  }
  if (pathname !== '/api/register' && pathname !== '/api/login') return false;
  if (req.method !== 'POST') return json(res, 405, { error: '지원하지 않는 요청이야.' });
  if (!authEnabled) return json(res, 503, { error: '계정 데이터베이스가 아직 연결되지 않았어.' });
  if (!dbReady) {
    await dbInitPromise;
    if (!dbReady) return json(res, 503, { error: '계정 데이터베이스 연결을 확인해 줘.' });
  }
  if (!sameOrigin(req)) return json(res, 403, { error: '허용되지 않은 요청이야.' });
  if (!String(req.headers['content-type'] || '').includes('application/json')) return json(res, 415, { error: 'JSON 요청만 사용할 수 있어.' });
  if (!checkRate(req)) return json(res, 429, { error: '시도가 너무 많아. 15분 뒤 다시 해 줘.' });
  let body;
  try { body = await readJson(req); }
  catch (err) { return json(res, 400, { error: err.message || '입력을 읽지 못했어.' }); }

  let username = String(body.username || '').trim().toLowerCase();
  const password = String(body.password || '');
  if (!/^[a-z0-9_]{3,16}$/.test(username)) return json(res, 400, { error: '아이디는 영문 소문자, 숫자, 밑줄(_)로 3~16자여야 해.' });
  if (password.length < 10 || password.length > 64) return json(res, 400, { error: '비밀번호는 10~64자로 만들어 줘.' });

  if (pathname === '/api/register') {
    const nickname = String(body.nickname || '').trim();
    const nickLength = Array.from(nickname).length;
    if (nickLength < 2 || nickLength > 10 || /[\u0000-\u001f<>]/.test(nickname)) {
      return json(res, 400, { error: '닉네임은 2~10자로 입력해 줘.' });
    }
    const salt = crypto.randomBytes(16).toString('hex');
    try {
      const passwordHash = (await scrypt(password, salt)).toString('hex');
      const result = await pool.query(
        'INSERT INTO game_users (username, nickname, password_salt, password_hash) VALUES ($1, $2, $3, $4) RETURNING id, username, nickname',
        [username, nickname, salt, passwordHash]
      );
      const user = result.rows[0];
      setSessionCookie(req, res, user);
      return json(res, 201, { user: { username: user.username, nickname: user.nickname } });
    } catch (err) {
      if (err.code === '23505') return json(res, 409, { error: '이미 사용 중인 아이디야. 다른 아이디를 골라 줘.' });
      console.error('Register failed:', err.message);
      return json(res, 500, { error: '회원가입 중 문제가 생겼어.' });
    }
  }

  try {
    const result = await pool.query(
      'SELECT id, username, nickname, password_salt, password_hash FROM game_users WHERE username = $1 LIMIT 1',
      [username]
    );
    const row = result.rows[0];
    const salt = row ? row.password_salt : '00000000000000000000000000000000';
    const actual = await scrypt(password, salt);
    const expected = Buffer.from(row ? row.password_hash : '00'.repeat(64), 'hex');
    const valid = !!row && expected.length === actual.length && crypto.timingSafeEqual(actual, expected);
    if (!valid) return json(res, 401, { error: '아이디 또는 비밀번호가 맞지 않아.' });
    setSessionCookie(req, res, row);
    return json(res, 200, { user: { username: row.username, nickname: row.nickname } });
  } catch (err) {
    console.error('Login failed:', err.message);
    return json(res, 500, { error: '로그인 중 문제가 생겼어.' });
  }
}

const server = http.createServer(async (req, res) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'same-origin');
  let pathname;
  try { pathname = decodeURIComponent(new URL(req.url, 'http://localhost').pathname); }
  catch { res.writeHead(400); return res.end('Bad request'); }
  if (pathname.startsWith('/api/')) {
    try {
      const handled = await handleApi(req, res, pathname);
      if (handled !== false) return;
      return json(res, 404, { error: '찾을 수 없는 API야.' });
    } catch (err) {
      console.error('API error:', err.message);
      if (!res.headersSent) return json(res, 500, { error: '서버 오류가 발생했어.' });
      return res.end();
    }
  }
  if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405); return res.end('Method not allowed'); }
  if (pathname === '/') pathname = '/index.html';
  const file = path.resolve(ROOT, '.' + pathname);
  if (!file.startsWith(ROOT + path.sep) && file !== path.join(ROOT, 'index.html')) {
    res.writeHead(403); return res.end('Forbidden');
  }
  fs.readFile(file, (err, data) => {
    if (err) { res.writeHead(404); return res.end('Not found'); }
    const ext = path.extname(file).toLowerCase();
    const types = { '.html':'text/html; charset=utf-8', '.js':'text/javascript; charset=utf-8', '.css':'text/css; charset=utf-8', '.png':'image/png', '.jpg':'image/jpeg', '.mp3':'audio/mpeg', '.ogg':'audio/ogg' };
    res.writeHead(200, { 'Content-Type': types[ext] || 'application/octet-stream' });
    res.end(req.method === 'HEAD' ? undefined : data);
  });
});

const wss = new WebSocket.Server({ server });
function send(ws, message) {
  if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(message));
}
function getRoom(name) {
  if (!rooms.has(name)) rooms.set(name, new Map());
  return rooms.get(name);
}
function broadcast(roomName, message, except) {
  const room = rooms.get(roomName);
  if (!room) return;
  for (const [client] of room) if (client !== except) send(client, message);
}
function leaveRoom(ws, roomName) {
  const room = rooms.get(roomName);
  if (!room || !room.has(ws)) return;
  room.delete(ws);
  broadcast(roomName, { t: 'left', room: roomName, peer: ws.peerId });
  if (room.size === 0) rooms.delete(roomName);
}

wss.on('connection', (ws, req) => {
  const account = authEnabled ? readSession(req) : null;
  if (authEnabled && !account) {
    ws.close(4401, 'Login required');
    return;
  }
  ws.account = account;
  ws.peerId = 'p' + nextId++;
  ws.joined = new Set();
  send(ws, { t: 'hello', id: ws.peerId });

  ws.on('message', raw => {
    let msg;
    try { msg = JSON.parse(raw.toString()); } catch { return; }
    if (!msg || typeof msg.t !== 'string') return;
    if (msg.t === 'ping') return;

    const roomName = typeof msg.room === 'string' ? msg.room.slice(0, 80) : '';
    if (msg.t === 'join' && roomName) {
      const room = getRoom(roomName);
      if (!room.has(ws)) room.set(ws, {});
      ws.joined.add(roomName);
      const peers = {};
      for (const [client, presence] of room) peers[client.peerId] = presence;
      send(ws, { t: 'snap', room: roomName, peers });
      return;
    }
    if (msg.t === 'pres' && roomName && ws.joined.has(roomName)) {
      const room = rooms.get(roomName);
      if (!room || !room.has(ws)) return;
      const old = room.get(ws) || {};
      const patch = msg.patch && typeof msg.patch === 'object' && !Array.isArray(msg.patch) ? { ...msg.patch } : {};
      if (ws.account) patch.nm = ws.account.nickname;
      const updated = { ...old };
      for (const [key, value] of Object.entries(patch)) {
        if (value === null) delete updated[key];
        else updated[key] = value;
      }
      room.set(ws, updated);
      broadcast(roomName, { t: 'p', room: roomName, peer: ws.peerId, patch }, ws);
      return;
    }
    if (msg.t === 'leave' && roomName) {
      leaveRoom(ws, roomName);
      ws.joined.delete(roomName);
    }
  });

  ws.on('close', () => {
    for (const roomName of ws.joined) leaveRoom(ws, roomName);
  });
});

server.listen(PORT, '0.0.0.0', () => console.log(`Game server listening on ${PORT}`));
