# Troubleshooting

| Problem | Cause and fix |
| --- | --- |
| `python` is not found (Windows) | Try `py start.py`. If that fails, install Python from python.org and tick "Add to PATH" |
| "Node.js was not found" | Install version 20.19 or newer from nodejs.org, then open a new terminal |
| "Port 8000 is in use" | Another program, or an earlier Tripwire, is using it. Close it and try again |
| I lost the staff passwords | Stop the server, delete `backend/tripwire.db` and start again. This deletes all local runs. **Try demo** needs no password |
| "The Tripwire server did not answer" | The backend is not running, or a hosted one is waking up. Wait half a minute and try again |
| Status says "Offline, retrying" | The live connection dropped. It reconnects by itself, and the page refetches what it missed |
| Status never becomes Live on the hosted site | `CORS_ORIGINS` must contain the exact web address: `https`, no slash at the end |
| Browser console shows a CORS error | The same fix as above |
| Hosted site works but requests are refused by the content security policy | The backend is not on `*.up.railway.app`. Edit `frontend/public/_headers` |
| `/health/ready` gives 503 with `policy: error` | The database is empty. Run `python -m scripts.seed` |
| "no such table" or "relation does not exist" | Run `alembic upgrade head` |
| Start fails with "AUDIT_HMAC_KEY must be set" | Production needs a key of at least 32 characters |
| Verification says "invalid seal" for old runs | `AUDIT_HMAC_KEY` changed, or `.dev-audit-key` was deleted while the database was kept |
| "This invoice has already been paid" | Each invoice can be paid once per workspace. Start a new demo, or use another invoice |
| "Someone else must approve it" | By design. Use **Switch to Demo reviewer**, or sign in as `reviewer` |
| Local model shows "Not responding" | Start Ollama, and check that `OLLAMA_MODEL` matches a name from `ollama list` |
| "Too many requests" | A rate limit. Wait a minute, or raise the `RATE_` values in `backend/.env` |
| A PDF gives "No selectable text" | It is a scan. Tripwire does not do OCR |

If none of this helps, find the `request_id` in the error and search for it in the backend's output.
