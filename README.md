# Portable Network Lab

A modular desktop-first network engineering and cybersecurity application. The
current milestone establishes the FastAPI and React foundations; future network
features will be added as independently testable modules.

## Requirements

- Python 3.12+
- Node.js 20+
- npm

## Run locally

### Backend

From the project root, create and activate a virtual environment, then install
the backend dependencies:

```powershell
py -3.12 -m venv backend\.venv
backend\.venv\Scripts\Activate.ps1
python -m pip install -r backend\requirements.txt
python -m uvicorn app.main:app --app-dir backend --reload
```

The API is available at `http://localhost:8000`; its health endpoint is
`http://localhost:8000/api/health`.

### Frontend

In a second terminal:

```powershell
cd frontend
npm install
npm run dev
```

Open the URL printed by Vite (normally `http://localhost:5173`). Vite proxies
`/api` requests to the backend. Set `VITE_API_BASE_URL` only when the API is
served from a different origin.

### Tests

```powershell
py -3.12 -m pip install -r backend\requirements-dev.txt
py -3.12 -m pytest backend\tests
```

## Architecture

- `backend/app/api` contains HTTP route definitions.
- `backend/app/schemas` contains typed API response models.
- `backend/app/core` contains application configuration.
- `frontend/src/services` isolates HTTP communication from presentation.
- `frontend/src/pages` contains page-level UI.

The health endpoint is implemented. The other navigation pages are clearly
marked as not yet implemented; they do not display simulated network data.
SQLite, network interface inspection, and diagnostics are planned for later
Phase 1 increments.
