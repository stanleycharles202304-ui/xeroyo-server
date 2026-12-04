/* ==========================================================
   Xeroyo server
   Holds the YouTube Data API key, so people can search and browse
   without getting a key of their own. Also runs accounts
   (email + password, Discord, Google) and saves each account's library.

   Run:    YOUTUBE_API_KEY=your_key node server/index.js
   Needs:  Node 22.13 or newer (for the built-in SQLite). No packages to install.

   Endpoints:
     GET  /health
     GET  /api/search?q=...&type=video|channel
     GET  /api/artist?channelId=UC...
     GET  /api/trending
     POST /auth/register      {email, password, name?}  -> {token, user}
     POST /auth/login         {email, password}         -> {token, user}
     POST /auth/logout        (Bearer token)
     GET  /auth/me            (Bearer token)            -> {user}
     GET  /auth/providers                               -> {providers: ["discord", "google"]}
     POST /auth/tickets  (Bearer to connect an account) -> {ticket}
     POST /auth/unlink/:discord|google  (Bearer)        -> {user}
     GET  /auth/discord/start?ticket=...   and   /auth/discord/callback   (browser)
     GET  /auth/google/start?ticket=...    and   /auth/google/callback    (browser)
     GET  /auth/ticket/:ticket                          -> {status, token?, user?}
     GET  /api/me/data       (Bearer token)
     PUT  /api/me/data       (Bearer token)            liked, playlists, recent, prefs
     POST /auth/password     (Bearer) {current, next}   -> {user}   accounts with a password only
     POST /auth/logout-others (Bearer)                   signs out every other device
     PUT  /api/me/avatar     (Bearer) {avatar}          -> {user}   PNG/JPEG/WebP data URL, or null
     PUT  /api/me/name       (Bearer) {name}            -> {user}
     POST /api/report        {message, contact?, version?, os?, playing?, errors?}  -> {ok, id}
                             a bug report, sent to the Discord channel of BUG_REPORT_WEBHOOK
   ========================================================== */

const http = require('http');
const crypto = require('crypto');
const path = require('path');
const { createAccounts, HttpError } = require('./accounts');

const PORT = Number(process.env.PORT) || 8787;
const API_KEY = process.env.YOUTUBE_API_KEY || '';
const UPSTREAM = (process.env.YT_API_BASE || 'https://www.googleapis.com/youtube/v3').replace(/\/$/, '');
// Google gives each project 100 search calls a day by default. Stay under that, with a margin.
const SEARCH_BUDGET = Number(process.env.DAILY_SEARCH_BUDGET) || 90;
// Requests per minute from one address, so one person cannot use up the day's searches.
const RATE_PER_MIN = Number(process.env.RATE_PER_MIN) || 120;
// Sign-in attempts per minute from one address, to slow down password guessing.
const AUTH_PER_MIN = Number(process.env.AUTH_PER_MIN) || 20;
// Results are kept for one hour only, so stored YouTube data stays short-lived.
const CACHE_MS = 60 * 60 * 1000;
const CACHE_MAX = 500;
const JSON_BODY_MAX = 64 * 1024;
const DATA_BODY_MAX = 4 * 1024 * 1024; // a library with playlist pictures
const AVATAR_BODY_MAX = 300 * 1024;
// Behind Railway (or any proxy), the connection comes from the proxy. The proxy adds the real
// address as the last entry of X-Forwarded-For; earlier entries can be faked by the client.
const TRUST_PROXY = process.env.TRUST_PROXY === '1' || !!process.env.RAILWAY_ENVIRONMENT;
function clientIp(req) {
  if (TRUST_PROXY) {
    const chain = String(req.headers['x-forwarded-for'] || '').split(',').map((s) => s.trim()).filter(Boolean);
    if (chain.length) return chain[chain.length - 1].slice(0, 64);
  }
  return req.socket.remoteAddress || 'unknown';
}
// Headers on every reply: no sniffing, no framing, no referrer, HTTPS only once seen over HTTPS.
const SAFE_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Resource-Policy': 'cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
};
if (TRUST_PROXY) SAFE_HEADERS['Strict-Transport-Security'] = 'max-age=31536000';

/* ---------- bug reports ----------
   "Report a bug" in the app sends here; the server passes it to a Discord channel through a
   webhook. The webhook link stays in Railway's variables (BUG_REPORT_WEBHOOK), never in the app. */
const REPORT_WEBHOOK = process.env.BUG_REPORT_WEBHOOK || '';
const DISCORD_WEBHOOK = /^https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[\w-]+$/;
const REPORTS_PER_WINDOW = 3;
const REPORT_WINDOW_MS = 10 * 60 * 1000;
function reportAllowed(reportHits, ip) {
  const now = Date.now();
  if (reportHits.size > 10000) reportHits.clear();
  const list = (reportHits.get(ip) || []).filter((t) => now - t < REPORT_WINDOW_MS);
  if (list.length >= REPORTS_PER_WINDOW) { reportHits.set(ip, list); return false; }
  list.push(now);
  reportHits.set(ip, list);
  return true;
}
const clip = (v, n) => String(v ?? '').replace(/\u0000/g, '').trim().slice(0, n);
// Discord would turn @everyone and links into pings and previews; this keeps text as plain text.
const plain = (v, n) => clip(v, n).replace(/@/g, '@\u200b').replace(/`/g, "'");
function reportPayload(body, user, id) {
  const fields = [
    { name: 'Version', value: plain(body.version, 40) || 'unknown', inline: true },
    { name: 'Windows', value: plain(body.os, 80) || 'unknown', inline: true },
    { name: 'Account', value: user ? `${plain(user.name, 60)} · ID ${plain(user.public_id || '-', 20)}` : 'Not signed in', inline: true },
  ];
  if (clip(body.contact, 120)) fields.push({ name: 'Contact', value: plain(body.contact, 120), inline: true });
  if (clip(body.playing, 200)) fields.push({ name: 'Was playing', value: plain(body.playing, 200), inline: true });
  const errors = Array.isArray(body.errors) ? body.errors.slice(-12).map((e) => clip(e, 300).replace(/`/g, "'")).filter(Boolean) : [];
  if (errors.length) fields.push({ name: 'Recent errors', value: `\`\`\`\n${errors.join('\n').slice(0, 990)}\n\`\`\`` });
  return {
    username: 'Xeroyo bug reports',
    allowed_mentions: { parse: [] },
    embeds: [{
      title: `Bug report ${id}`,
      description: plain(body.message, 3500),
      color: 0x8c6eff,
      fields,
      timestamp: new Date().toISOString(),
    }],
  };
}

/* ---------- daily search budget (resets at midnight Pacific, like Google's quota) ---------- */
let budgetDay = '';
let searchesToday = 0;
function dayKey() {
  return new Date().toLocaleDateString('en-CA', { timeZone: 'America/Los_Angeles' });
}
function takeSearchSlot() {
  const d = dayKey();
  if (d !== budgetDay) { budgetDay = d; searchesToday = 0; }
  if (searchesToday >= SEARCH_BUDGET) return false;
  searchesToday++;
  return true;
}
const searchesLeft = () => {
  if (dayKey() !== budgetDay) return SEARCH_BUDGET;
  return Math.max(0, SEARCH_BUDGET - searchesToday);
};

/* ---------- per-address limits ---------- */
const hits = new Map();
const authHits = new Map();
function within(map, key, perMin) {
  const now = Date.now();
  if (map.size > 10000) map.clear();
  const rec = map.get(key);
  if (!rec || now - rec.start > 60000) {
    map.set(key, { start: now, count: 1 });
    return true;
  }
  rec.count++;
  return rec.count <= perMin;
}

/* ---------- short-lived cache ---------- */
const cache = new Map();
function cacheGet(key) {
  const e = cache.get(key);
  if (!e) return null;
  if (Date.now() - e.at > CACHE_MS) { cache.delete(key); return null; }
  return e.data;
}
function cacheSet(key, data) {
  if (cache.size >= CACHE_MAX) cache.delete(cache.keys().next().value);
  cache.set(key, { at: Date.now(), data });
}

/* ---------- input checks ---------- */
function parseQuery(raw) {
  const t = String(raw ?? '').replace(/[\u0000-\u001f]/g, ' ').trim();
  return t.length >= 1 && t.length <= 100 ? t : null;
}

/* ---------- talking to YouTube ---------- */
async function upstream(endpoint, params) {
  const url = new URL(`${UPSTREAM}/${endpoint}`);
  Object.entries({ ...params, key: API_KEY }).forEach(([k, v]) => url.searchParams.set(k, v));
  const res = await fetch(url, { signal: AbortSignal.timeout(8000) });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    const reason = body.error?.errors?.[0]?.reason || body.error?.status || String(res.status);
    const err = new Error(`YouTube answered ${res.status} (${reason})`); // never includes the key
    err.quota = ['quotaExceeded', 'dailyLimitExceeded', 'rateLimitExceeded'].includes(reason);
    throw err;
  }
  return body;
}

// Keep only the fields the app reads.
const slimItem = (it) => ({
  id: typeof it.id === 'string' ? it.id : { videoId: it.id?.videoId, channelId: it.id?.channelId },
  snippet: {
    title: it.snippet?.title,
    channelTitle: it.snippet?.channelTitle,
    channelId: it.snippet?.channelId,
    thumbnails: it.snippet?.thumbnails || {},
  },
});

const ok = (body) => ({ status: 200, body });
const fail = (status, error) => ({ status, body: { error } });

async function cachedCall(key, costsSearch, fetcher) {
  const hit = cacheGet(key);
  if (hit) return ok(hit);
  if (costsSearch && !takeSearchSlot()) {
    return fail(503, 'Xeroyo has used its search allowance for today. Try again tomorrow.');
  }
  try {
    const raw = await fetcher();
    const data = { items: (raw.items || []).map(slimItem) };
    cacheSet(key, data);
    return ok(data);
  } catch (err) {
    console.error('YouTube call failed:', err.message);
    if (err.quota) return fail(503, 'Xeroyo has hit its YouTube limit for now. Try again later.');
    return fail(502, 'YouTube did not answer. Try again in a moment.');
  }
}

async function youtubeRoute(pathname, params) {
  if (pathname === '/health') {
    return ok({ ok: true, searchesLeftToday: searchesLeft() });
  }
  if (pathname === '/api/trending') {
    return cachedCall('trending', false, () => upstream('videos', {
      part: 'snippet', chart: 'mostPopular', videoCategoryId: '10', regionCode: 'US', maxResults: '12',
    }));
  }
  if (pathname === '/api/search') {
    const term = parseQuery(params.get('q'));
    if (!term) return fail(400, 'Type something to search for (1 to 100 characters).');
    const type = params.get('type') || 'video';
    if (type === 'video') {
      return cachedCall(`search:video:${term.toLowerCase()}`, true, () => upstream('search', {
        part: 'snippet', type: 'video', videoCategoryId: '10', maxResults: '25', q: term,
      }));
    }
    if (type === 'channel') {
      return cachedCall(`search:channel:${term.toLowerCase()}`, true, () => upstream('search', {
        part: 'snippet', type: 'channel', maxResults: '15', q: term,
      }));
    }
    return fail(400, 'Unknown search type.');
  }
  if (pathname === '/api/artist') {
    const id = params.get('channelId') || '';
    if (!/^UC[A-Za-z0-9_-]{22}$/.test(id)) return fail(400, 'That artist id does not look right.');
    return cachedCall(`artist:${id}`, true, () => upstream('search', {
      part: 'snippet', type: 'video', channelId: id, order: 'viewCount', videoCategoryId: '10', maxResults: '25',
    }));
  }
  return fail(404, 'Not found.');
}

/* ---------- replies ---------- */
function send(res, status, body) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Cache-Control': 'no-store',
    'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
    ...SAFE_HEADERS,
  });
  res.end(status === 204 ? undefined : JSON.stringify(body));
}

// Pages the browser sees after Discord or Google sign-in.
function sendPage(res, status, message) {
  const safe = String(message).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
    'Cache-Control': 'no-store',
    ...SAFE_HEADERS,
  });
  res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Xeroyo</title></head>`
    + `<body style="margin:0;min-height:100vh;display:grid;place-items:center;background:#0b0b0d;color:#e8e8ea;font-family:system-ui,sans-serif">`
    + `<p style="font-size:18px;max-width:420px;text-align:center;line-height:1.5">${safe}</p></body></html>`);
}

/* ---------- reading request bodies ---------- */
function readBody(req, max) {
  return new Promise((resolve, reject) => {
    let size = 0;
    let tooBig = false;
    const chunks = [];
    req.on('data', (c) => {
      if (tooBig) return; // keep reading so the reply can still reach the client
      size += c.length;
      if (size > max) {
        tooBig = true;
        chunks.length = 0;
        reject(new HttpError(413, 'That is too much data.'));
      } else {
        chunks.push(c);
      }
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}
async function readJson(req, max = JSON_BODY_MAX) {
  const raw = await readBody(req, max);
  try {
    return raw ? JSON.parse(raw) : {};
  } catch {
    throw new HttpError(400, 'That did not look like valid data.');
  }
}

const bearer = (req) => {
  const m = /^Bearer (.+)$/.exec(req.headers.authorization || '');
  return m ? m[1] : '';
};

function accountsFromEnv() {
  return createAccounts({
    dbPath: process.env.DATABASE_PATH || path.join(__dirname, 'data', 'xeroyo.db'),
    publicUrl: process.env.PUBLIC_URL || `http://localhost:${PORT}`,
    discord: {
      clientId: process.env.DISCORD_CLIENT_ID || '',
      clientSecret: process.env.DISCORD_CLIENT_SECRET || '',
      authUrl: process.env.DISCORD_AUTH_URL,
      tokenUrl: process.env.DISCORD_TOKEN_URL,
      apiUrl: process.env.DISCORD_API_URL,
    },
    google: {
      clientId: process.env.GOOGLE_CLIENT_ID || '',
      clientSecret: process.env.GOOGLE_CLIENT_SECRET || '',
      authUrl: process.env.GOOGLE_AUTH_URL,
      tokenUrl: process.env.GOOGLE_TOKEN_URL,
      userinfoUrl: process.env.GOOGLE_USERINFO_URL,
    },
  });
}

function createServer(options = {}) {
  const accounts = options.accounts || accountsFromEnv();
  // Tests pass their own webhook; the real one must be a Discord webhook link.
  const webhook = options.reportWebhook !== undefined ? options.reportWebhook
    : (DISCORD_WEBHOOK.test(REPORT_WEBHOOK) ? REPORT_WEBHOOK : '');
  const reportHits = new Map();

  return http.createServer(async (req, res) => {
    try {
      if (req.method === 'OPTIONS') return send(res, 204, null);
      const ip = clientIp(req);
      if (!within(hits, ip, RATE_PER_MIN)) return send(res, 429, { error: 'Too many requests. Wait a minute and try again.' });

      const url = new URL(req.url, 'http://localhost');
      const p = url.pathname;
      const requireUser = () => {
        const user = accounts.userFromToken(bearer(req));
        if (!user) throw new HttpError(401, 'Please log in again.');
        return user;
      };

      /* ----- browser pages for Discord and Google sign-in ----- */
      const oauth =/^\/auth\/(discord|google)\/(start|callback)$/.exec(p);
      if (oauth && req.method === 'GET') {
        const [, provider, step] = oauth;
        try {
          if (step === 'start') {
            const authUrl = accounts.startSignIn(provider, url.searchParams.get('ticket'));
            res.writeHead(302, { Location: authUrl, 'Cache-Control': 'no-store' });
            return res.end();
          }
          if (url.searchParams.get('error')) return sendPage(res, 200, 'Sign-in was cancelled. You can close this tab.');
          await accounts.finishSignIn(provider, url.searchParams.get('code'), url.searchParams.get('state'));
          return sendPage(res, 200, "You're signed in. You can close this tab and go back to Xeroyo.");
        } catch (err) {
          if (err instanceof HttpError) return sendPage(res, err.status, err.message);
          throw err;
        }
      }

      /* ----- accounts ----- */
      if (p === '/auth/register' && req.method === 'POST') {
        if (!within(authHits, ip, AUTH_PER_MIN)) return send(res, 429, { error: 'Too many attempts. Wait a minute and try again.' });
        return send(res, 201, await accounts.register(await readJson(req)));
      }
      if (p === '/auth/login' && req.method === 'POST') {
        if (!within(authHits, ip, AUTH_PER_MIN)) return send(res, 429, { error: 'Too many attempts. Wait a minute and try again.' });
        return send(res, 200, await accounts.login(await readJson(req)));
      }
      if (p === '/auth/logout' && req.method === 'POST') {
        accounts.logout(bearer(req));
        return send(res, 204, null);
      }
      if (p === '/auth/tickets' && req.method === 'POST') {
        if (!within(authHits, ip, AUTH_PER_MIN)) return send(res, 429, { error: 'Too many attempts. Wait a minute and try again.' });
        // A signed-in app asks with its token, so the finished sign-in connects to that account.
        const who = accounts.userFromToken(bearer(req));
        return send(res, 201, { ticket: accounts.createTicket(who ? who.id : null) });
      }
      if (p === '/auth/providers' && req.method === 'GET') {
        return send(res, 200, { providers: accounts.providers });
      }
      const unlinkPath = /^\/auth\/unlink\/(discord|google)$/.exec(p);
      if (unlinkPath && req.method === 'POST') {
        return send(res, 200, { user: accounts.unlink(requireUser().id, unlinkPath[1]) });
      }
      if (p === '/auth/me' && req.method === 'GET') {
        return send(res, 200, { user: accounts.publicUser(requireUser()) });
      }
      if (p === '/auth/password' && req.method === 'POST') {
        if (!within(authHits, ip, AUTH_PER_MIN)) return send(res, 429, { error: 'Too many attempts. Wait a minute and try again.' });
        const user = requireUser();
        return send(res, 200, { user: await accounts.changePassword(user.id, await readJson(req), bearer(req)) });
      }
      if (p === '/auth/logout-others' && req.method === 'POST') {
        accounts.logoutOthers(requireUser().id, bearer(req));
        return send(res, 204, null);
      }
      if (p === '/api/me/avatar' && req.method === 'PUT') {
        const user = requireUser();
        return send(res, 200, { user: accounts.setAvatar(user.id, await readJson(req, AVATAR_BODY_MAX)) });
      }
      if (p === '/api/me/name' && req.method === 'PUT') {
        const user = requireUser();
        return send(res, 200, { user: accounts.setName(user.id, await readJson(req)) });
      }
      if (p.startsWith('/auth/ticket/') && req.method === 'GET') {
        return send(res, 200, accounts.pollTicket(p.slice('/auth/ticket/'.length)));
      }

      /* ----- each account's library ----- */
      if (p === '/api/report' && req.method === 'POST') {
        if (!webhook) return send(res, 503, { error: 'Bug reports are not turned on yet. Tell us on our Discord server instead.' });
        const body = await readJson(req, 32 * 1024);
        if (clip(body.message, 3500).length < 5) throw new HttpError(400, 'Say what went wrong, in a few words.');
        if (!reportAllowed(reportHits, ip)) return send(res, 429, { error: 'You sent a few reports already. Wait a few minutes, then try again.' });
        let user = null;
        try { user = accounts.userFromToken(bearer(req)); } catch { user = null; }
        const id = crypto.randomBytes(3).toString('hex').toUpperCase();
        let delivered = false;
        try {
          const r = await fetch(webhook, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(reportPayload(body, user, id)),
            signal: AbortSignal.timeout(10000),
          });
          delivered = r.ok;
        } catch { delivered = false; }
        if (!delivered) return send(res, 502, { error: 'The report could not be delivered right now. Try again later.' });
        return send(res, 201, { ok: true, id });
      }
      if (p === '/api/me/data' && req.method === 'GET') {
        // coversOk: this server keeps playlist pictures, so the app may send them.
        return send(res, 200, { ...accounts.getData(requireUser().id), coversOk: true });
      }
      if (p === '/api/me/data' && req.method === 'PUT') {
        const user = requireUser();
        return send(res, 200, accounts.putData(user.id, await readJson(req, DATA_BODY_MAX)));
      }

      /* ----- YouTube search, artists, trending ----- */
      if (req.method !== 'GET') return send(res, 405, { error: 'That method is not allowed here.' });
      const r = await youtubeRoute(p, url.searchParams);
      return send(res, r.status, r.body);
    } catch (err) {
      if (err instanceof HttpError) return send(res, err.status, { error: err.message });
      console.error('Unexpected error:', err.message);
      return send(res, 500, { error: 'Something went wrong on the server.' });
    }
  });
}

if (require.main === module) {
  if (!API_KEY) {
    console.error('Set YOUTUBE_API_KEY first, for example: YOUTUBE_API_KEY=... node server/index.js');
    process.exit(1);
  }
  const accounts = accountsFromEnv();
  if (!process.env.PUBLIC_URL) console.warn('PUBLIC_URL is not set. Discord and Google sign-in need it.');
  console.log(`Sign-in methods ready: email${accounts.providers.length ? ', ' + accounts.providers.join(', ') : ''}`);
  createServer({ accounts }).listen(PORT, () => console.log(`Xeroyo server listening on port ${PORT}`));
}

module.exports = { createServer };
