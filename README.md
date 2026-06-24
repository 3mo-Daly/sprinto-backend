# Sprinto API — backend

A small FastAPI service for the Sprinto client: real JWT auth with **refresh-token rotation**, server-side logout revocation, and persistent projects/tasks. Matches the client's §15 contract exactly.

## Endpoints

| Method | Path | Auth | Notes |
|---|---|---|---|
| GET | `/` | — | health check |
| POST | `/auth/register` | — | `{name,email,password}` → tokens + user; seeds starter data |
| POST | `/auth/login` | — | `{email,password}` → tokens + user |
| POST | `/auth/refresh` | — | `{refresh_token}` → new pair (rotates; old token revoked) |
| GET | `/auth/me` | Bearer | `{id,name,email}` |
| POST | `/auth/logout` | — | `{refresh_token}` → revokes it server-side (idempotent) |
| GET | `/projects` | Bearer | includes `task_count` + `done_count` |
| GET | `/projects/{id}/tasks` | Bearer | |
| POST | `/projects/{id}/tasks` | Bearer | `{title,priority}`; new task starts `pending` |
| PATCH | `/tasks/{id}` | Bearer | `{status}`; mark-done = `{"status":"done"}` |

Enums: project `status ∈ {active,on_hold,completed}` · task `status ∈ {pending,in_progress,done}` · `priority ∈ {low,medium,high}`.

## Run locally

```bash
pip install -r requirements.txt
uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

Confirm it's up: open `http://localhost:8000/` → `{"status":"ok","service":"sprinto-api"}`, or browse the auto-docs at `http://localhost:8000/docs`.

> `--host 0.0.0.0` matters — without it, uvicorn only binds to localhost and your **phone cannot reach it**.

## Point the Flutter app at it

The base URL is injected at run time (the app has a placeholder default):

```bash
flutter run --dart-define=API_BASE_URL=<base-url>
```

Which `<base-url>` to use depends on where the app runs:

| Where the app runs | base URL |
|---|---|
| Android **emulator** | `http://10.0.2.2:8000` (the emulator's alias for your PC) |
| **Physical phone** (your case) | `http://<your-PC-LAN-IP>:8000` — e.g. `http://192.168.1.23:8000` |
| Deployed to Render | `https://<your-app>.onrender.com` |

Find your PC's LAN IP: Windows `ipconfig` → the IPv4 address on your Wi-Fi adapter. Phone and PC must be on the **same Wi-Fi**.

### ⚠️ Physical-device gotcha: Android blocks plain HTTP

On a physical phone over `http://…` (not https), Android blocks "cleartext" traffic by default, which surfaces in the app as a connection error. Two ways through:

- **Easiest:** deploy to Render (below) and use the **https** URL — no cleartext issue at all. Recommended for the demo/recording.
- **For fast local iteration:** have Claude Code allow cleartext for the **debug** build — add `android:usesCleartextTraffic="true"` to the `<application>` tag in `android/app/src/main/AndroidManifest.xml` (debug manifest), or a debug `network_security_config`. Don't ship it in release.

## Deploy free on Render

1. Put this `backend/` folder in a Git repo (its own repo, or a `backend/` subfolder of the Sprinto repo).
2. Render → **New → Web Service** → point at the repo (set the root dir to `backend/` if it's a subfolder).
3. **Build command:** `pip install -r requirements.txt`
4. **Start command:** `uvicorn main:app --host 0.0.0.0 --port $PORT`
5. **Environment:** set `SECRET_KEY` to a long random string.
6. Deploy → use the resulting `https://…onrender.com` as `API_BASE_URL`.

Free tier sleeps when idle, so the first request after a while is slow — the app's generous timeouts and shimmer loading states already cover this.

## Two coordination notes

- **Wire logout to the server (Phase 6, for Claude Code):** the client's logout currently just clears local tokens. To actually revoke server-side, have logout `POST /auth/logout` with the stored refresh token *before* clearing storage (best-effort: ignore its result so logout still succeeds offline).
- **To watch the refresh flow happen live** without waiting 15 minutes, temporarily set `ACCESS_TOKEN_TTL = timedelta(seconds=30)` in `main.py`. After ~30s the next request 401s, the client's interceptor refreshes once, and the request replays — exactly the path the interceptor tests cover. Put it back to 15 min afterwards.

## Persistence

In-memory: data resets when the process restarts. Intentional for an assessment — a fresh registration re-seeds populated data, and everything persists for the life of the running server (add-task / mark-done survive a pull-to-refresh). Moving to SQLite/Postgres later means replacing four module-level dicts with a small data-access layer; the routes don't change shape.

## Verification

The security-critical core (PBKDF2 hashing, JWT create/validate, refresh rotation, revocation, expiry, type-guarding) was checked in isolation — 18/18 assertions, including *rotated token is rejected on reuse* and *a second concurrent use of the same refresh token fails* (the server-side guarantee the client's single-flight interceptor depends on). Passwords use stdlib PBKDF2-HMAC-SHA256, so there's no native dependency to compile.
