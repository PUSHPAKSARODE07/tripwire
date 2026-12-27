# Development

## Quick start

`python start.py` prepares and starts everything. The steps below do the same by hand.

### Backend

```
cd backend
python -m venv .venv
.venv\Scripts\activate          # Windows
source .venv/bin/activate       # macOS and Linux
pip install -r requirements-dev.txt
alembic upgrade head
python -m scripts.seed          # prints staff passwords the first time
uvicorn app.main:app --reload
```

The API runs at http://127.0.0.1:8000, with interactive documentation at `/docs`.

### Frontend

```
cd frontend
npm ci
npm run dev
```

The app runs at http://127.0.0.1:5173.

## Accounts

`scripts.seed` creates `admin`, `analyst`, `reviewer` and `viewer`. Set `SEED_ADMIN_PASSWORD` and the others in `backend/.env`
beforehand to choose the passwords; otherwise random ones are printed once. To start again, stop the server, delete
`backend/tripwire.db` and run the migration and seed again.

**Try demo** needs no account. It opens a private sandbox with an analyst and a reviewer, so one person can show an approval.

## Settings

Copy `backend/.env.example` to `backend/.env`. Every value is explained there and optional locally.

## A real local model

1. Install [Ollama](https://ollama.com) and pull a model that supports tools, for example `ollama pull qwen3:4b`. Pick one that fits your memory.
2. Set `OLLAMA_MODEL` to that exact name in `backend/.env` and restart.
3. **Settings** should show the model as working. Layer 2 now gives opinions, and you can choose **Local model** as the agent.

Runs become slower and can differ each time. Use the scripted agent for a live demonstration.

## PostgreSQL and Redis

Set `DATABASE_URL` or `REDIS_URL` in `backend/.env`. Nothing else changes.

## Common changes

| To | Do this |
| --- | --- |
| Add a detection rule | Edit `backend/policies/detection_rules.yaml`, then run the tests and the benchmark |
| Add a tool | Register it in `app/agent/tools.py`, add its checks in `app/firewall/engine.py`, list it in the policy |
| Add a scenario or case | Edit the YAML in `backend/datasets`, then run `python -m scripts.seed` |
| Change a table | Edit `app/models`, then `alembic revision --autogenerate -m "what changed"` and review the file |
| Refresh the API and schema documents | `python -m scripts.gen_docs` |

## Before you push

Run `ruff check .`, `ruff format .`, `pytest`, `npm run lint` and `npm run build`. GitHub Actions runs the same checks and also
tests on PostgreSQL.
