/* ==========================================================
   Xeroyo accounts
   Email + password, Discord, and Google sign-in.
   Everything is stored in one SQLite file, using node:sqlite,
   which ships with Node 22.13 and newer. No packages to install.

   Security notes:
   - Passwords are hashed with scrypt (salted, slow on purpose).
   - Session tokens are random and only their SHA-256 hash is stored.
   - Sign-in links for Discord and Google use a one-time state value.
   - Accounts from Discord or Google are never merged with email accounts
     automatically, so nobody can take over an email account that way.
   ========================================================== */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { promisify } = require('util');
const { DatabaseSync } = require('node:sqlite');

const scryptAsync = promisify(crypto.scrypt);
const SCRYPT = { N: 16384, r: 8, p: 1 };
const SESSION_MS = 30 * 24 * 60 * 60 * 1000; // stay signed in for 30 days
const FLOW_MS = 10 * 60 * 1000; // sign-in tickets and OAuth states last 10 minutes
const DATA_MAX_BYTES = 4 * 1024 * 1024; // room for playlist pictures (3 MB at most)
const AVATAR_MAX_BYTES = 200 * 1024; // a profile picture, already shrunk by the app
const LOCK_AFTER = 5; // wrong passwords in a row before the account pauses sign-in
const LOCK_MS = 15 * 60 * 1000;

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const randomToken = (bytes = 32) => crypto.randomBytes(bytes).toString('base64url');
const clean = (v, max) => String(v ?? '').replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, max);
const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,253}\.[^\s@]{2,}$/;
const TICKET_RE = /^[A-Za-z0-9_-]{32,128}$/;
const ID_RE = /^[A-Za-z0-9_-]{1,40}$/;
const TRACK_ID_RE = /^[A-Za-z0-9_-]{1,40}$/;

/* ---------- passwords ---------- */
async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const key = await scryptAsync(password, salt, 64, SCRYPT);
  return ['scrypt', SCRYPT.N, SCRYPT.r, SCRYPT.p, salt.toString('base64'), key.toString('base64')].join('$');
}
async function checkPassword(password, stored) {
  const [alg, N, r, p, saltB64, keyB64] = String(stored || '').split('$');
  if (alg !== 'scrypt' || !saltB64 || !keyB64) return false;
  const expected = Buffer.from(keyB64, 'base64');
  if (expected.length !== 64) return false;
  const key = await scryptAsync(password, Buffer.from(saltB64, 'base64'), expected.length, {
    N: Number(N), r: Number(r), p: Number(p),
  });
  return crypto.timingSafeEqual(key, expected);
}

/* ---------- talking to Discord and Google ---------- */
async function postForm(url, fields) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
    body: new URLSearchParams(fields),
    signal: AbortSignal.timeout(8000),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok || !body.access_token) throw new HttpError(502, 'The sign-in provider did not answer. Try again.');
  return body;
}
async function getJson(url, accessToken) {
  const res = await fetch(url, {
    headers: { Authorization: `Bearer ${accessToken}`, Accept: 'application/json' },
    signal: AbortSignal.timeout(8000),
  });
  const body = await res.json().catch(() => null);
  if (!res.ok || !body || typeof body !== 'object') throw new HttpError(502, 'The sign-in provider did not answer. Try again.');
  return body;
}
function withParams(base, params) {
  const url = new URL(base);
  Object.entries(params).forEach(([k, v]) => url.searchParams.set(k, v));
  return url.toString();
}

const PROVIDERS = {
  discord: {
    label: 'Discord',
    authorize(cfg, redirectUri, state) {
      return withParams(cfg.authUrl || 'https://discord.com/oauth2/authorize', {
        client_id: cfg.clientId, redirect_uri: redirectUri, response_type: 'code', scope: 'identify', state,
      });
    },
    async profile(cfg, code, redirectUri) {
      const tok = await postForm(cfg.tokenUrl || 'https://discord.com/api/oauth2/token', {
        client_id: cfg.clientId, client_secret: cfg.clientSecret, grant_type: 'authorization_code', code, redirect_uri: redirectUri,
      });
      const me = await getJson(cfg.apiUrl || 'https://discord.com/api/users/@me', tok.access_token);
      if (!me.id) throw new HttpError(502, 'Discord did not return an account.');
      return { subject: String(me.id), name: me.global_name || me.username };
    },
  },
  google: {
    label: 'Google',
    authorize(cfg, redirectUri, state) {
      return withParams(cfg.authUrl || 'https://accounts.google.com/o/oauth2/v2/auth', {
        client_id: cfg.clientId, redirect_uri: redirectUri, response_type: 'code', scope: 'openid email profile', state, prompt: 'select_account',
      });
    },
    async profile(cfg, code, redirectUri) {
      const tok = await postForm(cfg.tokenUrl || 'https://oauth2.googleapis.com/token', {
        client_id: cfg.clientId, client_secret: cfg.clientSecret, grant_type: 'authorization_code', code, redirect_uri: redirectUri,
      });
      const me = await getJson(cfg.userinfoUrl || 'https://openidconnect.googleapis.com/v1/userinfo', tok.access_token);
      if (!me.sub) throw new HttpError(502, 'Google did not return an account.');
      return { subject: String(me.sub), name: me.name || String(me.email || '').split('@')[0] };
    },
  },
};

/* ---------- user data: only known fields survive ---------- */
const emptyData = () => ({ liked: [], recent: [], playlists: [], prefs: {} });
const httpsOnly = (u) => {
  const s = clean(u, 500);
  return /^https:\/\//.test(s) ? s : '';
};
function cleanTrack(t) {
  if (!t || typeof t !== 'object') return null;
  const id = clean(t.id, 40);
  if (!TRACK_ID_RE.test(id)) return null;
  return { id, title: clean(t.title, 300) || 'Untitled', artist: clean(t.artist, 300), thumb: httpsOnly(t.thumb) };
}
const cleanList = (list, max) => (Array.isArray(list) ? list.slice(0, max * 2).map(cleanTrack).filter(Boolean).slice(0, max) : []);
const COVER_RE = /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/]+={0,2}$/;
const COVER_MAX_CHARS = 90000;
const COVERS_TOTAL_MAX = 3 * 1024 * 1024;
function cleanData(input) {
  const src = input && typeof input === 'object' ? input : {};
  const prefsIn = src.prefs && typeof src.prefs === 'object' ? src.prefs : {};
  const out = {
    liked: cleanList(src.liked, 2000),
    recent: cleanList(src.recent, 30),
    playlists: (Array.isArray(src.playlists) ? src.playlists.slice(0, 200) : [])
      .map((p) => {
        if (!p || typeof p !== 'object') return null;
        const id = clean(p.id, 40);
        if (!ID_RE.test(id)) return null;
        const out = { id, name: clean(p.name, 100) || 'Playlist', tracks: cleanList(p.tracks, 1000) };
        // A playlist picture: a small JPEG, PNG or WebP the app made (about 400 x 400).
        if (typeof p.cover === 'string' && p.cover.length <= COVER_MAX_CHARS && COVER_RE.test(p.cover)) out.cover = p.cover;
        return out;
      })
      .filter(Boolean),
    prefs: {},
  };
  if (/^#[0-9a-fA-F]{6}$/.test(prefsIn.accent)) out.prefs.accent = prefsIn.accent;
  if (Number.isFinite(prefsIn.volume)) out.prefs.volume = Math.min(100, Math.max(0, Math.round(prefsIn.volume)));
  for (const k of ['autoAdvance', 'glow', 'calm', 'xmas', 'xmasBeat']) {
    if (typeof prefsIn[k] === 'boolean') out.prefs[k] = prefsIn[k];
  }
  if (['off', 'light', 'normal', 'heavy'].includes(prefsIn.snow)) out.prefs.snow = prefsIn.snow;
  // Pictures past a few megabytes in total are left off, so one library can't grow without end.
  let coverChars = 0;
  for (const p of out.playlists) {
    if (!p.cover) continue;
    coverChars += p.cover.length;
    if (coverChars > COVERS_TOTAL_MAX) delete p.cover;
  }
  return out;
}

const cleanName = (v) => clean(v, 32);
function cleanAvatar(value) {
  if (value === null || value === undefined || value === '') return null;
  const m = /^data:image\/(png|jpeg|webp);base64,([A-Za-z0-9+/]+={0,2})$/.exec(String(value));
  if (!m) throw new HttpError(400, 'Pick a PNG, JPEG or WebP picture.');
  const bytes = Buffer.from(m[2], 'base64');
  if (bytes.length > AVATAR_MAX_BYTES) throw new HttpError(413, 'That picture is too big. Pick a smaller one.');
  const kind = m[1];
  const looksRight = (kind === 'png' && bytes.subarray(0, 4).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47])))
    || (kind === 'jpeg' && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff)
    || (kind === 'webp' && bytes.subarray(0, 4).toString('latin1') === 'RIFF' && bytes.subarray(8, 12).toString('latin1') === 'WEBP');
  if (!looksRight) throw new HttpError(400, 'That file is not really a picture.');
  return `data:image/${kind};base64,${bytes.toString('base64')}`;
}
const validTicket = (t) => typeof t === 'string' && TICKET_RE.test(t);

/* ---------- the account store ---------- */
function createAccounts(options = {}) {
  const dbPath = options.dbPath || path.join(__dirname, 'data', 'xeroyo.db');
  if (dbPath !== ':memory:') fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT UNIQUE,
      name TEXT NOT NULL,
      password_hash TEXT,
      created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS identities (
      provider TEXT NOT NULL,
      subject TEXT NOT NULL,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      PRIMARY KEY (provider, subject)
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS user_data (
      user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      data TEXT NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sign_in_tickets (
      ticket TEXT PRIMARY KEY,
      user_id TEXT,
      expires_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS oauth_states (
      state TEXT PRIMARY KEY,
      provider TEXT NOT NULL,
      ticket TEXT NOT NULL,
      expires_at INTEGER NOT NULL
    );
  `);

  // Columns added after the first release. CREATE TABLE IF NOT EXISTS does not add them to an old database.
  const hasColumn = (table, col) => db.prepare(`PRAGMA table_info(${table})`).all().some((c) => c.name === col);
  if (!hasColumn('identities', 'label')) db.exec('ALTER TABLE identities ADD COLUMN label TEXT');
  if (!hasColumn('sign_in_tickets', 'link_user_id')) db.exec('ALTER TABLE sign_in_tickets ADD COLUMN link_user_id TEXT');
  if (!hasColumn('users', 'public_id')) db.exec('ALTER TABLE users ADD COLUMN public_id TEXT');
  if (!hasColumn('users', 'avatar')) db.exec('ALTER TABLE users ADD COLUMN avatar TEXT');
  if (!hasColumn('users', 'failed_logins')) db.exec('ALTER TABLE users ADD COLUMN failed_logins INTEGER NOT NULL DEFAULT 0');
  if (!hasColumn('users', 'locked_until')) db.exec('ALTER TABLE users ADD COLUMN locked_until INTEGER NOT NULL DEFAULT 0');
  db.exec('CREATE UNIQUE INDEX IF NOT EXISTS users_public_id ON users(public_id)');

  // Every account has a 10-digit user ID that can be shown to people. It is worked out from the
  // account's own id (the app does the same sum, so it can show the ID even before this server
  // update), and only if two accounts ever land on the same number does one get a random one.
  const idTaken = db.prepare('SELECT 1 FROM users WHERE public_id = ?');
  const newPublicId = (userId) => {
    if (userId) {
      const n = crypto.createHash('sha256').update(`xeroyo-id:${userId}`).digest().readBigUInt64BE(0);
      const derived = String((n % 9000000000n) + 1000000000n);
      if (!idTaken.get(derived)) return derived;
    }
    for (;;) {
      const candidate = String(crypto.randomInt(1000000000, 10000000000));
      if (!idTaken.get(candidate)) return candidate;
    }
  };
  for (const row of db.prepare('SELECT id FROM users WHERE public_id IS NULL').all()) {
    db.prepare('UPDATE users SET public_id = ? WHERE id = ?').run(newPublicId(row.id), row.id);
  }

  const q = {
    userByEmail: db.prepare('SELECT id, name, email, password_hash, public_id, avatar, failed_logins, locked_until FROM users WHERE email = ?'),
    userById: db.prepare('SELECT id, name, email, password_hash, public_id, avatar, failed_logins, locked_until FROM users WHERE id = ?'),
    identitiesFor: db.prepare('SELECT provider, label FROM identities WHERE user_id = ?'),
    countIdentities: db.prepare('SELECT COUNT(*) AS n FROM identities WHERE user_id = ?'),
    setIdentityLabel: db.prepare('UPDATE identities SET label = ? WHERE provider = ? AND subject = ?'),
    deleteIdentity: db.prepare('DELETE FROM identities WHERE provider = ? AND user_id = ?'),
    insertUser: db.prepare('INSERT INTO users (id, email, name, password_hash, created_at, public_id) VALUES (?, ?, ?, ?, ?, ?)'),
    setPassword: db.prepare('UPDATE users SET password_hash = ?, failed_logins = 0, locked_until = 0 WHERE id = ?'),
    setAvatar: db.prepare('UPDATE users SET avatar = ? WHERE id = ?'),
    setName: db.prepare('UPDATE users SET name = ? WHERE id = ?'),
    failLogin: db.prepare('UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?'),
    okLogin: db.prepare('UPDATE users SET failed_logins = 0, locked_until = 0 WHERE id = ?'),
    deleteOtherSessions: db.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash != ?'),
    identity: db.prepare('SELECT user_id FROM identities WHERE provider = ? AND subject = ?'),
    insertIdentity: db.prepare('INSERT INTO identities (provider, subject, user_id, label) VALUES (?, ?, ?, ?)'),
    insertSession: db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)'),
    sessionRow: db.prepare('SELECT user_id, expires_at FROM sessions WHERE token_hash = ?'),
    deleteSession: db.prepare('DELETE FROM sessions WHERE token_hash = ?'),
    getData: db.prepare('SELECT data FROM user_data WHERE user_id = ?'),
    putData: db.prepare(`INSERT INTO user_data (user_id, data, updated_at) VALUES (?, ?, ?)
      ON CONFLICT(user_id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at`),
    insertTicket: db.prepare('INSERT OR REPLACE INTO sign_in_tickets (ticket, user_id, link_user_id, expires_at) VALUES (?, NULL, ?, ?)'),
    ticket: db.prepare('SELECT user_id, link_user_id, expires_at FROM sign_in_tickets WHERE ticket = ?'),
    setTicketUser: db.prepare('UPDATE sign_in_tickets SET user_id = ? WHERE ticket = ?'),
    deleteTicket: db.prepare('DELETE FROM sign_in_tickets WHERE ticket = ?'),
    insertState: db.prepare('INSERT INTO oauth_states (state, provider, ticket, expires_at) VALUES (?, ?, ?, ?)'),
    state: db.prepare('SELECT provider, ticket, expires_at FROM oauth_states WHERE state = ?'),
    deleteState: db.prepare('DELETE FROM oauth_states WHERE state = ?'),
    pruneSessions: db.prepare('DELETE FROM sessions WHERE expires_at < ?'),
    pruneTickets: db.prepare('DELETE FROM sign_in_tickets WHERE expires_at < ?'),
    pruneStates: db.prepare('DELETE FROM oauth_states WHERE expires_at < ?'),
  };

  const now = () => Date.now();
  const connectionsOf = (userId) => {
    const out = { discord: null, google: null };
    for (const r of q.identitiesFor.all(userId)) out[r.provider] = r.label || 'Connected';
    return out;
  };
  const publicUser = (u) => ({
    id: u.id,
    publicId: u.public_id || null,
    name: u.name,
    email: u.email || null,
    avatar: u.avatar || null,
    hasPassword: !!u.password_hash,
    connections: connectionsOf(u.id),
    createdAt: u.created_at, // lets the app tell a brand-new account from a returning one
  });
  const redirectUri = (provider) => `${(options.publicUrl || 'http://localhost:8787').replace(/\/$/, '')}/auth/${provider}/callback`;

  function tx(fn) {
    db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      db.exec('COMMIT');
      return result;
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  function openSession(userId) {
    const token = randomToken(32);
    q.insertSession.run(sha256(token), userId, now() + SESSION_MS);
    return token;
  }

  function userFromToken(token) {
    if (typeof token !== 'string' || !token) return null;
    const row = q.sessionRow.get(sha256(token));
    if (!row) return null;
    if (row.expires_at < now()) {
      q.deleteSession.run(sha256(token));
      return null;
    }
    const user = q.userById.get(row.user_id);
    if (!user) return null;
    return user;
  }

  function logout(token) {
    if (typeof token === 'string' && token) q.deleteSession.run(sha256(token));
  }

  /* ----- email and password ----- */
  async function register(input) {
    const email = clean(input?.email, 254).toLowerCase();
    const password = String(input?.password ?? '');
    if (!EMAIL_RE.test(email)) throw new HttpError(400, 'Enter a valid email address.');
    if (password.length < 8 || password.length > 200) throw new HttpError(400, 'Use a password of 8 to 200 characters.');
    const name = cleanName(input?.name) || email.split('@')[0].slice(0, 32) || 'Xeroyo user';
    const hash = await hashPassword(password); // slow, so it runs before the check below
    try {
      return tx(() => {
        if (q.userByEmail.get(email)) throw new HttpError(409, 'That email already has an account. Log in instead.');
        const id = `u_${randomToken(12)}`;
        q.insertUser.run(id, email, name, hash, now(), newPublicId(id));
        return { token: openSession(id), user: publicUser(q.userById.get(id)) };
      });
    } catch (err) {
      if (err instanceof HttpError) throw err;
      if (/UNIQUE/.test(err.message)) throw new HttpError(409, 'That email already has an account. Log in instead.');
      throw err;
    }
  }

  const dummyHash = hashPassword('a-password-nobody-uses');
  async function login(input) {
    const email = clean(input?.email, 254).toLowerCase();
    const password = String(input?.password ?? '');
    const row = EMAIL_RE.test(email) ? q.userByEmail.get(email) : null;
    // Check a hash even when the account does not exist, so the reply takes about the same time.
    const ok = await checkPassword(password, row?.password_hash || (await dummyHash));
    // After several wrong passwords in a row the account stops accepting passwords for a while,
    // even the right one, so guessing gets nowhere.
    if (row && row.locked_until > now()) {
      const mins = Math.max(1, Math.ceil((row.locked_until - now()) / 60000));
      throw new HttpError(429, `Too many wrong passwords. Try again in ${mins} minute${mins === 1 ? '' : 's'}.`);
    }
    if (!row || !row.password_hash || !ok) {
      if (row && row.password_hash) {
        const fails = (row.failed_logins || 0) + 1;
        if (fails >= LOCK_AFTER) q.failLogin.run(0, now() + LOCK_MS, row.id);
        else q.failLogin.run(fails, 0, row.id);
      }
      throw new HttpError(401, 'Wrong email or password.');
    }
    q.okLogin.run(row.id);
    return { token: openSession(row.id), user: publicUser(q.userById.get(row.id)) };
  }

  /* ----- Discord and Google sign-in, started from the app ----- */
  // The app asks for a ticket first, then opens the sign-in page with it. The server makes the ticket.
  // With a user id, the finished sign-in is connected to that account instead of starting a new one.
  function createTicket(linkUserId = null) {
    const ticket = randomToken(24);
    q.insertTicket.run(ticket, linkUserId, now() + FLOW_MS);
    return ticket;
  }

  function startSignIn(providerName, ticket) {
    const provider = PROVIDERS[providerName];
    if (!provider) throw new HttpError(404, 'Unknown sign-in method.');
    if (!validTicket(ticket)) throw new HttpError(400, 'That sign-in link has expired. Start again from Xeroyo.');
    const row = q.ticket.get(ticket);
    if (!row || row.expires_at < now()) throw new HttpError(400, 'That sign-in link has expired. Start again from Xeroyo.');
    const cfg = options[providerName] || {};
    if (!cfg.clientId || !cfg.clientSecret) throw new HttpError(503, `${provider.label} sign-in is not set up on this server yet.`);
    const state = randomToken(24);
    q.insertState.run(state, providerName, ticket, now() + FLOW_MS);
    return provider.authorize(cfg, redirectUri(providerName), state);
  }

  async function finishSignIn(providerName, code, state) {
    const provider = PROVIDERS[providerName];
    const row = typeof state === 'string' && state ? q.state.get(state) : null;
    if (row) q.deleteState.run(state); // one use only, even if the rest fails
    if (!provider || !row || row.provider !== providerName || row.expires_at < now()) {
      throw new HttpError(400, 'That sign-in link has expired. Start again from Xeroyo.');
    }
    if (typeof code !== 'string' || !code || code.length > 512) throw new HttpError(400, 'Sign-in was not completed. Start again from Xeroyo.');
    const ticket = q.ticket.get(row.ticket);
    if (!ticket || ticket.expires_at < now()) throw new HttpError(400, 'That sign-in has expired. Start again from Xeroyo.');

    const profile = await provider.profile(options[providerName] || {}, code, redirectUri(providerName));
    const label = cleanName(profile.name) || '';
    tx(() => {
      const link = q.identity.get(providerName, profile.subject);
      if (ticket.link_user_id) {
        if (link && link.user_id !== ticket.link_user_id) {
          throw new HttpError(409, `That ${provider.label} account is already linked to another Xeroyo account.`);
        }
        if (link) q.setIdentityLabel.run(label, providerName, profile.subject);
        else q.insertIdentity.run(providerName, profile.subject, ticket.link_user_id, label);
        q.setTicketUser.run(ticket.link_user_id, row.ticket);
        return;
      }
      let userId = link?.user_id;
      if (!userId) {
        userId = `u_${randomToken(12)}`;
        q.insertUser.run(userId, null, cleanName(profile.name) || 'Xeroyo user', null, now(), newPublicId(userId));
        q.insertIdentity.run(providerName, profile.subject, userId, label);
      } else {
        q.setIdentityLabel.run(label, providerName, profile.subject);
      }
      q.setTicketUser.run(userId, row.ticket);
    });
  }

  // The app polls this until the browser finishes. The ticket works once.
  function pollTicket(ticket) {
    if (!validTicket(ticket)) throw new HttpError(400, 'Sign-in ticket is not valid.');
    const row = q.ticket.get(ticket);
    if (!row || row.expires_at < now()) {
      if (row) q.deleteTicket.run(ticket);
      return { status: 'expired' };
    }
    if (!row.user_id) return { status: 'pending' };
    return tx(() => {
      q.deleteTicket.run(ticket);
      const user = q.userById.get(row.user_id);
      if (!user) throw new HttpError(403, 'This account has been removed.');
      if (row.link_user_id) return { status: 'linked', user: publicUser(user) };
      return { status: 'ready', token: openSession(user.id), user: publicUser(user) };
    });
  }

  // Disconnects Discord or Google. The last way to sign in cannot be removed.
  function unlink(userId, providerName) {
    if (!PROVIDERS[providerName]) throw new HttpError(404, 'Unknown sign-in method.');
    return tx(() => {
      const user = q.userById.get(userId);
      if (!user) throw new HttpError(401, 'Sign in again.');
      if (!connectionsOf(userId)[providerName]) throw new HttpError(404, `${PROVIDERS[providerName].label} is not connected.`);
      const methods = q.countIdentities.get(userId).n + (user.password_hash ? 1 : 0);
      if (methods <= 1) throw new HttpError(409, 'Connect another way to sign in before you disconnect this one.');
      q.deleteIdentity.run(providerName, userId);
      return publicUser(q.userById.get(userId));
    });
  }

  /* ----- account changes ----- */
  // Only accounts made with an email and password have a password to change. Discord and Google
  // accounts sign in through those services instead.
  async function changePassword(userId, input, keepToken) {
    const user = q.userById.get(userId);
    if (!user) throw new HttpError(401, 'Please log in again.');
    if (!user.password_hash) throw new HttpError(409, 'This account signs in with Discord or Google, so it has no password to change.');
    const current = String(input?.current ?? '');
    const next = String(input?.next ?? '');
    if (next.length < 8 || next.length > 200) throw new HttpError(400, 'Use a new password of 8 to 200 characters.');
    if (next === current) throw new HttpError(400, 'The new password must be different from the old one.');
    if (user.email && next.toLowerCase() === user.email.toLowerCase()) throw new HttpError(400, 'Do not use your email as your password.');
    if (!(await checkPassword(current, user.password_hash))) throw new HttpError(403, 'Your current password is not right.');
    const hash = await hashPassword(next);
    q.setPassword.run(hash, userId);
    // Every other signed-in device has to log in again with the new password.
    q.deleteOtherSessions.run(userId, sha256(String(keepToken || '')));
    return publicUser(q.userById.get(userId));
  }

  function setAvatar(userId, input) {
    const avatar = cleanAvatar(input?.avatar);
    q.setAvatar.run(avatar, userId);
    return publicUser(q.userById.get(userId));
  }

  function setName(userId, input) {
    const name = cleanName(input?.name);
    if (name.length < 2) throw new HttpError(400, 'Use a name of 2 to 32 characters.');
    q.setName.run(name, userId);
    return publicUser(q.userById.get(userId));
  }

  // Signs out everywhere except this device.
  function logoutOthers(userId, keepToken) {
    q.deleteOtherSessions.run(userId, sha256(String(keepToken || '')));
  }

  /* ----- per-account data ----- */
  function getData(userId) {
    const row = q.getData.get(userId);
    if (!row) return emptyData();
    try { return cleanData(JSON.parse(row.data)); } catch { return emptyData(); }
  }
  function putData(userId, input) {
    const data = cleanData(input);
    const json = JSON.stringify(data);
    if (Buffer.byteLength(json) > DATA_MAX_BYTES) throw new HttpError(413, 'Your library is too big to save.');
    q.putData.run(userId, json, now());
    return data;
  }

  const sweep = () => {
    const t = now();
    q.pruneSessions.run(t);
    q.pruneTickets.run(t);
    q.pruneStates.run(t);
  };
  const timer = setInterval(sweep, 10 * 60 * 1000);
  timer.unref();

  return {
    register,
    login,
    logout,
    userFromToken,
    publicUser,
    createTicket,
    startSignIn,
    finishSignIn,
    pollTicket,
    unlink,
    changePassword,
    setAvatar,
    setName,
    logoutOthers,
    getData,
    putData,
    providers: Object.keys(PROVIDERS).filter((p) => options[p]?.clientId && options[p]?.clientSecret),
    close() {
      clearInterval(timer);
      db.close();
    },
  };
}

module.exports = { createAccounts, HttpError, cleanData, hashPassword, checkPassword, EMAIL_RE };
