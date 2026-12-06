# CTI Risk Intelligence System

A college-project Cyber Threat Intelligence dashboard with an HTML/CSS/JavaScript frontend, FastAPI backend, and SQLite persistence.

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

## Application flow

1. The browser loads the frontend served by FastAPI.
2. JavaScript sends JSON requests to same-origin `/api/...` routes.
3. FastAPI validates submitted data; Email input requires a valid email ID.
4. The local rule-based classifier categorizes the report and extracts supported indicators.
5. SQLAlchemy stores analysis history in SQLite.
6. Dashboard metrics and history are read from the database.

## Important limitations

- Classification uses transparent local keyword/rule matching; it is not a trained ML model.
- The IOC scanner is a demonstration simulation and does not query VirusTotal, MISP, Shodan, or other live services.
- This is an educational prototype, not a production security product. Do not submit confidential incident data.
- SQLite is intended for local development here. Public serverless deployment requires a persistent hosted database and suitable security controls.
