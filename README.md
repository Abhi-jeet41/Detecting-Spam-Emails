# EmailGuard — AI-Powered Email Spam & Phishing Detection

EmailGuard is a complete React and FastAPI application for AI-assisted email threat analysis. It combines a trained scikit-learn classifier with passive phishing rules, private analysis history, charts, bulk uploads, reports, notifications, profile controls, and an administrator dashboard.

> This application provides decision support. A result is an estimate, not proof of malicious intent.

## Technology

- React 19, TypeScript, Vite, Tailwind CSS 4, Recharts, Lucide, React Router, Axios
- FastAPI, Pydantic, SQLAlchemy, Alembic-ready PostgreSQL/SQLite architecture
- Argon2 password hashing, JWT access tokens, rotating refresh tokens
- scikit-learn TF-IDF, Logistic Regression, Naive Bayes, SVM and Random Forest-ready training
- Joblib model artifacts
- ReportLab PDF and CSV/JSON exports
- Docker Compose with PostgreSQL, React/Nginx, and FastAPI

## Features

- Registration, login, refresh, logout, forgot/reset-password flow, profile management
- Real database-backed dashboard statistics and charts
- Single-email analysis for subject, sender, recipient, body, and optional headers
- Spam probability, phishing score, confidence, risk level, processing time, and text metadata
- Explainable threat indicators, suspicious URLs, sender mismatch, urgency and sensitive-information language
- Bulk TXT, EML, and CSV uploads plus safe in-memory ZIP processing
- Searchable, filterable, paginated-style history with delete and bulk export
- PDF, CSV, and JSON reports
- Passive URL analysis; URLs are never opened
- In-app notifications and security center
- Profile privacy, theme, password change, and account deletion
- Administrator-only user management, analytics, audit activity, model metrics, and system health
- Per-user data isolation and audit records
- PostgreSQL for Docker and SQLite for local development

## Project Structure

```text
frontend/
  src/
    components/ services/ pages/ layouts/ hooks/ context/ types/ styles
backend/
  app/
    api/ core/ models/ schemas/ services/ repositories/ security/ ml/
    main.py
  tests/
  requirements.txt
  Dockerfile
ml/
  datasets/
  preprocessing/
  training/
  evaluation/
  models/
  reports/
artifacts/
data/
docker-compose.yml
.env.example
```

The existing Django implementation remains in the repository for reference. The new React/FastAPI application is the recommended entry point.

## Local Development

### Requirements

- Python 3.12
- Node.js 22 or newer
- PostgreSQL only if you choose it instead of SQLite

### Backend

```powershell
py -3.12 -m venv .venv312
.\.venv312\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r backend\requirements.txt
Copy-Item .env.example .env
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --reload
```

FastAPI and Swagger: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)

Health endpoint: [http://127.0.0.1:8000/api/health](http://127.0.0.1:8000/api/health)

### Frontend

```powershell
cd frontend
npm install
npm run dev
```

Open [http://127.0.0.1:5173](http://127.0.0.1:5173).

Windows Application Control may block native Rollup/esbuild binaries. This project includes a WASM Rollup configuration for reliable builds, while a normal supported build environment may use native packages.

## Environment

Copy `.env.example` to `.env`.

Set at least:

- `SECRET_KEY`: long random production signing key
- `DATABASE_URL`: SQLite or PostgreSQL SQLAlchemy URL
- `CORS_ORIGINS`: comma-separated approved frontend origins
- `ENVIRONMENT`: `development` or `production`
- `ADMIN_EMAIL`, `ADMIN_USERNAME`, `ADMIN_PASSWORD`: optional initial administrator
- `VITE_API_URL`: frontend API base URL

For PostgreSQL:

```text
DATABASE_URL=postgresql+psycopg://email_guard:password@localhost:5432/email_guard
```

Do not commit `.env`, databases, corpora, or trained model artifacts.

## Machine-Learning Workflow

1. Download or place a labeled CSV under `data/`.
2. Clean missing, duplicate, short, unsupported, and conflicting records.
3. Split training and held-out testing data with stratification.
4. Fit TF-IDF only on training data.
5. Compare Logistic Regression, Naive Bayes, linear SVM, and Random Forest.
6. Select using cross-validation and macro F1 or the project's chosen production metric.
7. Evaluate held-out accuracy, precision, recall, F1, ROC-AUC, and confusion matrix.
8. Save the preprocessing and classifier pipeline to `artifacts/email_spam_pipeline.joblib`.
9. Save actual metrics to `artifacts/evaluation.json`.

An existing local run selected Logistic Regression and measured 97.77% held-out accuracy on the processed SpamAssassin corpus. This is corpus-specific and not a real-world guarantee.

## API

Interactive Swagger: `/docs`

Authentication:

- `POST /api/auth/register`
- `POST /api/auth/login`
- `POST /api/auth/refresh`
- `POST /api/auth/logout`
- `POST /api/auth/forgot-password`
- `POST /api/auth/reset-password`
- `GET /api/auth/me`

Analysis:

- `POST /api/analyze`
- `POST /api/analyze/bulk`
- `GET /api/analysis/history`
- `GET /api/analysis/{id}`
- `DELETE /api/analysis/{id}`
- `POST /api/analysis/bulk-delete`
- `POST /api/analysis/export`

Dashboard, security, profile, notifications, and administrator endpoints follow the documented `/api/dashboard`, `/api/security`, `/api/profile`, `/api/notifications`, and `/api/admin` namespaces.

## Testing

Backend:

```powershell
.venv312\Scripts\python.exe -m pip install -r backend\requirements.txt
.venv312\Scripts\python.exe -m pytest backend/tests -q
```

Frontend:

```powershell
cd frontend
npm run build
npm test
```

## Docker

```powershell
Copy-Item .env.example .env
docker compose up --build
```

Services:

- Frontend: `http://localhost`
- FastAPI: `http://localhost:8000`
- Swagger: `http://localhost:8000/docs`
- PostgreSQL: internal `db:5432`

Run database migrations or create tables on startup according to the selected deployment migration policy. Use Alembic migrations before deploying a versioned database schema change.

## Security

- Argon2 password hashing
- Signed JWT access tokens
- Refresh tokens are hashed in the database and can be revoked
- Role checks protect administrator endpoints
- SQLAlchemy parameterization and Pydantic validation
- CORS allowlist
- Rate limiting
- Secure response headers
- File-size/count limits
- Safe ZIP validation without extraction
- Per-user database filtering
- No raw passwords or refresh tokens in application audit logs
- No automatic URL requests or attachment execution

Configure SMTP separately if production forgot-password email delivery is required. The development API exposes a reset token for local testing but does not send email.

## Deployment

- Use HTTPS at the reverse proxy or hosting platform.
- Set a strong unique `SECRET_KEY`.
- Restrict `CORS_ORIGINS`.
- Set `ENVIRONMENT=production`.
- Supply PostgreSQL through `DATABASE_URL`.
- Configure persistent volumes and database backups.
- Build the React application and run FastAPI with multiple workers behind HTTPS.
- Keep model artifacts mounted or included by a controlled release process.
- Never commit credentials or local database files.

## Screenshots

Capture the dashboard, analyzer, result report, history, security center, profile, and admin panel after running locally.

## Future Scope

- Gmail Chrome extension with explicit consent
- VirusTotal or Google Safe Browsing integration
- SHAP explanations
- Real-time WebSocket threat alerts
- SMTP notification delivery
- Production Alembic migration history
- E2E browser tests and CI/CD
