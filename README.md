# Xeroyo server

The server does three jobs for the Windows app:

- **YouTube search, artist pages, and trending.** It holds one YouTube Data API key, so people do not need a key of their own.
- **Accounts.** Email and password, plus Discord and Google sign-in.
- **Saved libraries.** Each account's liked songs, playlists, recent songs, and the app's preferences.

It uses only Node.js built-ins, so there are no packages to install. It needs **Node 22.13 or newer** for the built-in SQLite database.

## Run it on your PC

```
YOUTUBE_API_KEY=your_key DATABASE_PATH=./xeroyo.db node index.js
```

Then set `window.XEROYO_SERVER_URL = 'http://127.0.0.1:8787';` in `config.js` in the app folder.

## Settings

| Variable | Needed | What it does |
| --- | --- | --- |
| `YOUTUBE_API_KEY` | yes | The YouTube Data API v3 key. The server will not start without it. |
| `PUBLIC_URL` | yes, live | The address people reach, such as `https://xeroyo.example.com`. Discord and Google sign-in send people back here. |
| `DATABASE_PATH` | yes, live | Where the SQLite file lives. On Railway, use `/data/xeroyo.db` with a volume mounted at `/data`. Defaults to `server/data/xeroyo.db`. |
| `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET` | for Discord sign-in | From the Discord developer portal. |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | for Google sign-in | From Google Cloud Console. |
| `PORT` | no | Defaults to 8787. Railway sets this for you. |
| `DAILY_SEARCH_BUDGET` | no | New YouTube searches per day. Default 90, under Google's default of 100. |
| `RATE_PER_MIN` | no | Requests per minute from one address. Default 120. |
| `AUTH_PER_MIN` | no | Sign-in attempts per minute from one address. Default 20. |
| `BUG_REPORT_WEBHOOK` | for bug reports | A Discord webhook link (Server Settings › Integrations › Webhooks › New Webhook › Copy Webhook URL). "Report a bug" in the app posts there. Keep it secret. |

A sign-in method is only offered in the app when its two keys are set.


## Deploy on Railway

1. Create a project, then **Deploy from GitHub** and pick the repo. Set the **Root Directory** to `server`. Railway reads `railway.json` and `package.json` from there.
2. Add a **Volume** mounted at `/data`.
3. Set the variables from the table: `YOUTUBE_API_KEY`, `DATABASE_PATH=/data/xeroyo.db`, and `PUBLIC_URL` (the public domain from Railway's Networking tab, with `https://`).
4. Keep **one instance**. SQLite runs in one process, so two copies would fight over the same file.
5. Put the public address into `config.js` in the app, then rebuild the Windows app.

Health check: `GET /health` returns `{"ok":true,...}`.

## Discord sign-in

1. In the Discord developer portal, create an application. Copy the **Client ID** and **Client Secret**.
2. Under **OAuth2 → Redirects**, add `https://YOUR-DOMAIN/auth/discord/callback`.
3. Set `DISCORD_CLIENT_ID` and `DISCORD_CLIENT_SECRET` on the server.

Xeroyo asks only for the `identify` scope, which gives the user's id and display name.

## Google sign-in

1. In Google Cloud Console, create an **OAuth client ID** of type **Web application**.
2. Add `https://YOUR-DOMAIN/auth/google/callback` as an authorized redirect URI.
3. Set `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` on the server.
4. While the consent screen is in **Testing**, only the test users you add can sign in. Publish it before launch.

Xeroyo asks for `openid email profile`, which are basic scopes rather than sensitive ones, so they do not need Google's sensitive-scope review.

## How sign-in works in the app

Discord and Google sign-in open the user's browser. The browser finishes the sign-in with the provider, and the app picks up the result by itself. The app never sees a provider secret, and each sign-in link works once and expires after 10 minutes.

Accounts from Discord or Google are kept separate from email accounts, even when the email address matches. This stops someone from taking over an email account by signing in with a matching address.

## Stored data

- **Passwords** are hashed with scrypt, which is salted and slow on purpose. The plain password is never stored.
- **Session tokens** are random. Only their SHA-256 hash is stored. A session lasts 30 days, and logging out ends it.
- **YouTube results** are cached in memory for one hour only.
- **Libraries** are stored as JSON per account. Track titles and thumbnails only, with no YouTube data beyond what the app shows.

## Not built yet (check before launch)

- **Email confirmation and self-service password reset.** An account can be created with any address. There is no password reset yet.
- **Backups** of the database file on the volume.
- **YouTube quota.** Each Google project gets 100 searches a day by default. More needs Google's audit and a privacy policy and terms of service.
- **YouTube caching rules.** Check the current API Services policy before lengthening the one-hour cache.
