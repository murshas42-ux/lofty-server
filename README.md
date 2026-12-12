# Lofty Donuts Server (free Render + Neon)

Backend for the Lofty Donuts demo so orders/sales, stock, staff, expenses,
complaints, menu/offers/branches/payments settings and owner profile are shared
across phones instead of living in one phone's localStorage.

## What it provides
- `GET /healthz`
- Real owner auth: scrypt-hashed password in Postgres, hashed 7-day session
  tokens, login rate limit, password change (invalidates sessions).
- `GET /api/state` — public keys for visitors (menu, branches, offers…),
  all owner keys when logged in (staff, stock, expenses, profile, orders state…).
- `PUT /api/state/:key` — owner-only, allowlisted keys, optimistic version
  check (409 instead of silently overwriting newer data from another phone).
- `POST /api/orders`, `POST /api/complaints` — public creation;
  `GET` versions are owner-only. Sales reports derive from orders.
- Credential/session localStorage keys are never accepted for sync.

## Free deployment (no card, $0)
1. Neon (free): create project `lofty-donuts` (Frankfurt), copy its
   `DATABASE_URL` connection string. Do not commit it.
2. Render (free): New → Blueprint/Web Service from this folder (`render.yaml`),
   plan **Free**, region Frankfurt.
3. Set env vars in Render only: `DATABASE_URL`, `OWNER_EMAIL`,
   `OWNER_PASSWORD` (strong, owner-chosen), `ALLOWED_ORIGINS`
   (the site origin, e.g. `https://lofty-donut-demo.pages.dev`).
4. Verify `https://<service>.onrender.com/healthz` → `{"ok":true,...}`.
5. Frontend: set `window.LOFTY_API_BASE='https://<service>.onrender.com'`
   before `public/lofty-sync.js`, or `localStorage.loftyApiBase`.
   Do not update the live Cloudflare link until the user explicitly says so.

Free-tier honesty: Render free services sleep when idle (first request can
take ~30–60s) and Neon free has storage/compute limits. Fine for demo/pilot;
real payment charging still needs the owner's payment gateway accounts —
this server does not charge money.

## Local test
`npm test` (in-memory store; production refuses to boot without DATABASE_URL).
