# Deployment

Backend and PostgreSQL on Railway, web app on Cloudflare Pages, both on free plans. The configuration has been prepared but
**not yet deployed**. The Docker image has not been built either, because no Docker service was available. Allow an hour for
the first attempt. The app also works fully on one computer with `python start.py`, which is the backup for a demonstration.

## What the free plans allow

Checked on 27 December 2026. Look again before you rely on it.

- **Railway:** one project with up to three services, each with up to 1 vCPU and 0.5 GB of memory, and a 0.5 GB volume. Services sleep after 5 to 10 minutes without outbound traffic and wake on the next request, so the first page can be slow. Railway's own pages give the monthly credit as both $1 and $5. When it runs out, services stop until the next month. New accounts start with a 30-day trial.
- **Cloudflare Pages:** 500 builds a month.

In our local load test the server used about 128 MB of memory.

## 1. Push to GitHub

```
git init -b main
git add .
git status        # check that no .env, .db or .dev-audit-key file is listed
git commit -m "Add Tripwire prototype"
git remote add origin https://github.com/YOUR-NAME/tripwire.git
git push -u origin main
```

## 2. Backend on Railway

`railway.json` no longer works for new services, so use the dashboard, or the project file described below.

1. Create a project and add a **PostgreSQL** database.
2. Add a service from your GitHub repository. In its settings, set the **root directory** to `backend`. Railway finds the Dockerfile there.
3. Set the **pre-deploy command** to `sh -c 'alembic upgrade head && python -m scripts.seed'`.
4. Set the **health check path** to `/health/ready` and the timeout to 120 seconds.
5. Add these variables:

| Variable | Value |
| --- | --- |
| `ENVIRONMENT` | `production` |
| `DATABASE_URL` | `${{Postgres.DATABASE_URL}}` (use your database service's name) |
| `AUDIT_HMAC_KEY` | Output of `python -c "import secrets; print(secrets.token_hex(32))"`. Never change it afterwards |
| `CORS_ORIGINS` | Your Pages address, for example `https://tripwire.pages.dev`, without a slash at the end |
| `CLIENT_IP_HEADER` | `X-Real-IP` |
| `SEED_ADMIN_PASSWORD`, `SEED_ANALYST_PASSWORD`, `SEED_REVIEWER_PASSWORD`, `SEED_VIEWER_PASSWORD` | Strong passwords. Set them before the first deployment |

6. Under networking, generate a public domain. `https://YOUR-SERVICE.up.railway.app/health/ready` should answer `{"status":"ok"}`.

Railway supplies `PORT`, and the Dockerfile uses it. The start command is
`uvicorn app.main:app --host 0.0.0.0 --port $PORT --workers 1`.

**Alternative:** `.railway/railway.ts` describes the same setup. Replace its two placeholders, then run `npm install railway`,
`railway login`, `railway link`, `railway config plan` and `railway config apply`. Its types were checked, but it has not been applied.

`CLIENT_IP_HEADER` is safe here because Railway's public edge overwrites that header. Do not set it where visitors can reach the
server directly. If many visitors hit the limit together, the edge may be sending its own address: raise the limits.

## 3. Web app on Cloudflare Pages

1. Create a Pages project from the same repository.
2. Root directory: `frontend`. Build command: `npm run build`. Output directory: `dist`.
3. Add the variable `VITE_API_URL` = `https://YOUR-SERVICE.up.railway.app`, and `NODE_VERSION` = `22`.
4. Deploy, then put the final Pages address in Railway's `CORS_ORIGINS` and redeploy the backend.

The build stops if `VITE_API_URL` is missing or not `https`. The WebSocket address is derived from it and uses `wss://`.
`public/_redirects` handles page addresses, and `public/_headers` sets caching and the content security policy. The policy allows
`*.up.railway.app`; change it if your backend is elsewhere.

## 4. Check it

- [ ] `/health/ready` answers `ok`
- [ ] **Try demo** opens the Overview, and the status at the top says **Live**
- [ ] The poisoned invoice shows "Compromised" on one side and "Threat blocked" on the other
- [ ] A genuine payment can be approved as the reviewer
- [ ] Reloading `/analytics` does not give a 404
- [ ] The backend's log shows no errors

Open the site a few minutes before judging, so that it is awake.

## Rolling back

Redeploy the previous version from Railway's deployment list, and likewise in Cloudflare Pages. If a migration was part of the
release, check first that the older code still works with the newer tables.

## Optional Redis

Create a free Upstash database and set `REDIS_URL` to its `rediss://` address. It is not needed for one instance.
