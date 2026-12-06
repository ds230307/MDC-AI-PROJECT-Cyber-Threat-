# CTI Risk Intelligence System

A college-project Cyber Threat Intelligence dashboard with an HTML/CSS/JavaScript frontend, FastAPI backend, SQLAlchemy ORM, and SQLite for local development. The backend can also use hosted PostgreSQL through the `DATABASE_URL` environment variable.

## Run locally

Python 3.10+ is required.

```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
uvicorn Backend.main:app --reload
```

Open http://127.0.0.1:8000. API documentation: http://127.0.0.1:8000/docs.

## Deploy on Vercel

The repository is configured for Vercel's FastAPI runtime. The root `main.py` exports `Backend.main:app`; `pyproject.toml` declares the Python runtime dependencies.

### Database configuration

- For local development, the app uses `./cti.db` unless `DATABASE_URL` is set.
- On Vercel, if `DATABASE_URL` is not set, the app uses `/tmp/cti.db` so the demo can run on Vercel's read-only deployment filesystem. This fallback is **temporary and not durable**: records can disappear when instances restart or requests reach another instance.
- For persistent production data, attach a hosted PostgreSQL database (for example, a Neon Postgres integration) to this Vercel project and add its connection string as the `DATABASE_URL` environment variable for Production and Preview. Do not commit database credentials to GitHub.
- The application normalizes standard `postgres://` and `postgresql://` URLs to the installed Psycopg 3 SQLAlchemy driver. Existing SQLite installations remain supported.

After adding or changing `DATABASE_URL`, redeploy the project. The `/api/health` endpoint reports the active database type and whether storage is persistent.

## Application flow

1. The browser loads the frontend served by FastAPI.
2. JavaScript sends JSON requests to same-origin `/api/...` routes.
3. FastAPI validates submitted data; Email input requires a valid email ID.
4. The local rule-based classifier categorizes the report and extracts supported indicators.
5. SQLAlchemy stores analysis and scan history in the configured database.
6. Dashboard metrics and history are read from the database.

## Important limitations

- Classification uses transparent local keyword/rule matching; it is not a trained ML model.
- The IOC scanner is a demonstration simulation and does not query VirusTotal, MISP, Shodan, or other live services.
- Dashboard sample feed items and fallback chart values are demonstration data.
- This is an educational prototype, not a production security product. Do not submit confidential incident data.
- A persistent hosted database and appropriate authentication, access controls, and rate limiting are required before using it for real users or sensitive data.
