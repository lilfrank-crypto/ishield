# iShield by Frank Enterprises

A passive website security scanner with two modes in one codebase:

- **Public web app** (from `D:\Shield`) — Express API + polished frontend + admin dashboard + report history.
- **Local-first CLI** (from `vibescan`) — scan a web app running on `127.0.0.1` from the terminal and export HTML/JSON/MD reports.

Merged into one product under the name **iShield**. All checks are **passive** (normal GET requests and one TLS handshake); no exploitation, brute force, or port scanning.

## What's included

| Check | Source |
|---|---|
| HTTP security headers | `D:\Shield` |
| TLS version, cipher, cert trust/expiry, HTTP→HTTPS redirect | `D:\Shield` |
| Exposed sensitive files (`.env`, `.git/config`, backups…) | `D:\Shield` |
| Cookie flags (`Secure`, `HttpOnly`, `SameSite`) | `D:\Shield` |
| Exposed personal data in HTML (phone/email/ID) | `D:\Shield` |
| **Exposed secrets / API keys in HTML + same-origin JS** | `vibescan` (ported, with redaction) |
| **Local-first CLI + HTML/JSON/MD report export** | `vibescan` (ported) |

Safety guardrails kept from `D:\Shield`: consent gate on public scans, SSRF guard blocking private/loopback/metadata targets on the public route, rate limiting, Helmet, local-only admin. The unused `database.js` active port/credential-guessing module from `D:\Shield` was **deliberately not included**.

## Run locally (no credentials needed)

```bash
cd backend
npm install
npm start
```

Open `http://localhost:5000/` (main UI) and `http://localhost:5000/admin` (local-only admin).
Without Firebase credentials, scans are stored in memory and you'll see `(storage: memory)` in the startup log.

### Enable persistent scan history (Firebase)

1. In Firebase Console → Project settings → Service accounts, download a service-account JSON.
2. Save it **outside** source control (e.g. `backend/serviceAccountKey.json`, which is gitignored).
3. In `backend/.env`, set:
   ```
   GOOGLE_APPLICATION_CREDENTIALS=./serviceAccountKey.json
   FIREBASE_PROJECT_ID=your-project-id
   ALLOWED_ORIGINS=http://localhost:5000
   ```
   Never commit or share the service-account key. If a key was on a lost/stolen laptop or flash drive, rotate it in Firebase Console.

## Local-first CLI

```bash
cd backend
node cli.js http://127.0.0.1:3000
node cli.js http://127.0.0.1:3000 --no-secrets --output-dir ./out
node cli.js http://127.0.0.1:3000 --json
```

Writes `report.html`, `report.json`, and `report.md` to `ishield-report/` by default.

## Tests

```bash
cd backend
npm test
```
(The test harness starts its own server on port 5099; make sure no server is running on that port.)
CI runs this automatically on every push/PR via `.github/workflows/test.yml`.

## Deploying

### Vercel (full app: website + scanner API)

The repo is Vercel-ready via `vercel.json` and `api/index.js` (which exports the
Express app to `@vercel/node`). `frontend/**` is bundled with the function via `includeFiles`,
and `maxDuration` is set to 60s.

1. Push this repo to GitHub, then on [vercel.com](https://vercel.com) click **Add New → Project**
   and import `lilfrank-crypto/ishield` (keep the default project root = repository root).
2. Vercel auto-detects `vercel.json`; click **Deploy**. No build command or env vars are
   required for the app to run (storage falls back to in-memory).
3. Optional: set `ALLOWED_ORIGINS` to your Vercel domain if you serve a frontend from a
   different origin. Same-origin needs no CORS entry.

> **Free-tier note:** `vercel.json` sets `"maxDuration": 60` so scans of larger sites can finish.
> On Vercel Hobby, function duration may be capped lower than 60s depending on your plan — if
> heavy scans time out, upgrade or use an always-on Node host.

### Website on GitHub Pages (static, default)

The public marketing website is deployed automatically to
**https://lilfrank-crypto.github.io/ishield/** on every push to `main` via
`.github/workflows/pages.yml`. Only `frontend/index.html` and `frontend/assets/`
are published — `admin.html` is excluded.

GitHub Pages is **static hosting only**: it can serve the website but cannot run
the Node.js scan engine. So on the Pages URL, the "Free Scan" button shows a
clear "Scanner Offline" notice instead of an error. You have two ways to enable
live scans for that site:

1. **Run the full app locally** — `cd backend && npm start`, then open
   `http://localhost:5000` (website + working scanner together).
2. **Attach a backend to the Pages site** — deploy the backend to Render/Railway
   (below), then set `API_BASE` at the top of the `<script>` in `frontend/index.html`
   to that backend's URL and add the Pages origin to `ALLOWED_ORIGINS`.

### Full app (website + scanner API) on a Node host

The backend serves both the frontend and the API, so one service hosts everything.
`API_BASE` uses `window.location.origin`, so no frontend edit is needed when deploying.

### Locking down `ALLOWED_ORIGINS` (CORS)

`ALLOWED_ORIGINS` is a comma-separated list of **exact** origins (scheme + host + port,
no trailing slash) permitted to call the API from a browser. It is read by `backend/server.js`
and set as an environment variable on your host:

- **Render:** `render.yaml` → `envVars` → `ALLOWED_ORIGINS`
- **Railway / Docker / other host:** set `ALLOWED_ORIGINS` in the host's environment variables
- **Local:** `backend/.env` (copied from `backend/.env.example`; not committed)

Because the backend serves the frontend itself, same-origin requests need no CORS entry.
**Leave `ALLOWED_ORIGINS` empty to deny all cross-origin browser calls** (the default here),
or list your exact domains when serving the frontend separately, e.g.
`https://ishield.co.ke,https://www.ishield.co.ke`. Never put `*` — that allows any site to
drive scans through your API.

- **Render** — click **New → Blueprint** and point at `render.yaml` (or import the repo).
  The free tier is fine to start.
- **Railway** — import the repo; `railway.json` sets the build/start commands and
  healthcheck automatically.
- **Docker** — `docker build -t ishield . && docker run -p 5000:5000 ishield`.

For persistent scan history in production, mount your Firebase service-account key
as a secret file and set `GOOGLE_APPLICATION_CREDENTIALS` + `FIREBASE_PROJECT_ID`
in the host's environment. **Never** put the key in the repo or image. Without it,
scans still work but history is kept in memory only.

> Note: `/admin` and `/api/admin` are restricted to loopback requests by design.
> The guard inspects forwarded client IPs (`x-forwarded-for` / `x-real-ip`) so reverse
> proxies (Vercel, Render, nginx) cannot make remote visitors look local. To enable
> controlled admin access on a hosted deployment, set `ADMIN_TOKEN` in the host's
> environment and send `x-admin-token: <token>` with admin requests. Without it, admin
> is not reachable from the internet.

## Name note

"iShield" was chosen by the owner. Before commercial launch, run a trademark clearance search (KIPI in Kenya, plus WIPO/USPTO/EUIPO for international markets) and check domain/social availability — "iShield" and "shield" variants are used by other security products (e.g. Swissbit iShield Key). This file is not legal advice.
