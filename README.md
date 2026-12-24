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

## Name note

"iShield" was chosen by the owner. Before commercial launch, run a trademark clearance search (KIPI in Kenya, plus WIPO/USPTO/EUIPO for international markets) and check domain/social availability — "iShield" and "shield" variants are used by other security products (e.g. Swissbit iShield Key). This file is not legal advice.
