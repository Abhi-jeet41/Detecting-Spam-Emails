# SpamGuard — AI-Powered Email Spam Detection

SpamGuard is a responsive Django application that classifies email text as **spam** or **likely safe (ham)**. It combines Django authentication and per-user history with an evaluated scikit-learn text-classification pipeline.

> **Important:** A trained model and email corpus are not committed. Follow the setup below to download the public dataset and train your own model. Until training is complete, the analysis page explains how to set it up. Model metrics are generated from your local training run; no accuracy is claimed in advance.

## What it includes

- User registration, password validation, sign-in, and POST-only sign-out.
- Responsive dashboard with private totals, spam/safe counts, recent predictions, and a summary chart.
- Email analysis with spam probability, prediction confidence, validation, character count, clear action, and a loading state.
- Paginated prediction history scoped to the signed-in user.
- Privacy-conscious persistence: full message text is processed in memory; only a 280-character preview and prediction scores are stored.
- A reproducible training command that cleans a labeled dataset, separates a stratified test split, compares Multinomial Naive Bayes and Logistic Regression with cross-validation, evaluates the selected model on the held-out test set, and saves its pipeline and metrics.
- SQLite for local development and PostgreSQL support through `DATABASE_URL`.

This is a server-rendered Django application; a separate REST API is not needed for its current workflow.

## Technology

Python, Django, SQLite/PostgreSQL, scikit-learn, pandas, NumPy, NLTK tokenization, TF-IDF, Multinomial Naive Bayes, Logistic Regression, Joblib, WhiteNoise, Bootstrap 5, HTML, CSS, and JavaScript.

## Architecture

```text
Browser (Django templates, Bootstrap, CSS, JavaScript)
                │ CSRF-protected requests
                ▼
Django views and forms ───── Django authentication
        │                           │
        ├── EmailPrediction model ── SQLite / PostgreSQL
        │
        └── Joblib inference pipeline
               ├── Email normalization (NLTK word tokenizer)
               ├── Word and character TF-IDF features
               └── Selected Naive Bayes / Logistic Regression classifier

SpamAssassin corpus → CSV preparation → train/test evaluation → Joblib artifact
```

### Project layout

```text
config/                       Django project settings and entry points
detector/                     Views, forms, prediction model, admin, tests
detector/management/commands/ Corpus download and model training commands
spam_ml/                      Email parsing, feature pipeline, inference
templates/                    Shared layout, authentication, and pages
static/css/                   Responsive application styles
data/                         Downloaded corpus and local dataset (not committed)
artifacts/                    Locally trained model and evaluation report (not committed)
requirements.txt              Runtime and training dependencies
.env.example                  Environment variable template
```

## Requirements

- Python 3.12 or newer (Python 3.14 is supported by current dependency releases).
- Internet access to download the SpamAssassin corpus and install packages.
- Git.

## Install and run (Windows PowerShell)

From the repository root:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
```

Edit `.env` and set `DJANGO_SECRET_KEY` to a unique random value before deploying. For local development, set `DJANGO_DEBUG=True`. Then initialize the database and create the model:

```powershell
python -c "from django.core.management.utils import get_random_secret_key; print(get_random_secret_key())"
python manage.py migrate
python manage.py download_spamassassin
python manage.py train_spam_model
python manage.py runserver
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000), register an account, and analyze an email. The corpus command downloads the SpamAssassin **easy ham, easy ham 2, hard ham, spam, and spam 2** archives from the [Apache SpamAssassin public corpus](https://spamassassin.apache.org/old/publiccorpus/), extracts readable message text, and writes `data/spamassassin.csv`. The raw corpus and trained artifacts remain local and are excluded from Git.

To use a different labeled dataset:

```powershell
python manage.py train_spam_model --dataset path\to\emails.csv
```

The CSV must have a message column named `text`, `message`, or `email` and a label column named `label`, `category`, or `class`. Labels can be `spam` / `ham` (also `safe`, `not spam`, `legitimate`, `0`, or `1`). Messages shorter than 20 characters, missing rows, duplicate records, conflicting labels for identical text, and unsupported labels are removed.

Training writes:

- `artifacts/email_spam_pipeline.joblib` — fitted TF-IDF and classifier pipeline.
- `artifacts/evaluation.json` — selected model, cross-validation scores, and held-out test metrics.

Re-train after changing the dataset. Treat Joblib artifacts as trusted local files: **never load a model supplied by an untrusted source**.

## Machine-learning workflow

1. Parse email message bodies from SpamAssassin's MIME files.
2. Clean missing/short/unsupported records and remove duplicates.
3. Split the labeled examples into a stratified training and held-out test set **before fitting the feature pipeline**.
4. Build word-level (unigrams/bigrams) and character n-gram TF-IDF features inside each scikit-learn pipeline.
5. Compare Multinomial Naive Bayes and Logistic Regression using stratified cross-validation on training data only; select by mean macro F1.
6. Fit the selected pipeline on the training partition and evaluate it once on the held-out test partition.
7. Print and save accuracy, spam precision/recall/F1, macro F1, per-class report, and a confusion matrix.
8. Save the fitted pipeline with Joblib and use class probabilities for the web prediction.

The resulting report describes only the dataset and split used for that run. Spam patterns change over time, and probabilities are estimates rather than calibrated guarantees.

### Reference evaluation

The initial run in this repository's development environment selected Logistic Regression. On its stratified held-out split of 1,166 messages, it measured **97.77% accuracy**, **97.03% spam precision**, **95.34% spam recall**, **96.18% spam F1**, and **97.30% macro F1**. The confusion matrix (rows: actual ham, spam; columns: predicted ham, spam) was `[[813, 10], [16, 327]]`. These are a reproducible reference for the downloaded corpus and default random seed, not a guarantee of real-world performance. Your local `artifacts/evaluation.json` is authoritative for your run.

## Configuration and deployment notes

Settings are read from environment variables or a local `.env` file:

| Variable | Purpose |
|---|---|
| `DJANGO_SECRET_KEY` | Django signing key; replace the example value before deployment. |
| `DJANGO_DEBUG` | `True` only for local development. |
| `DJANGO_ALLOWED_HOSTS` | Comma-separated allowed host names. |
| `DATABASE_URL` | Optional PostgreSQL URL; SQLite is the development default. |
| `SECURE_SSL_REDIRECT` | HTTPS redirect in production; defaults to enabled when debug is off. |
| `SECURE_HSTS_SECONDS` | Production HSTS lifetime; defaults to one year. Review before deployment. |
| `EMAIL_HOST`, `EMAIL_PORT`, `EMAIL_HOST_USER`, `EMAIL_HOST_PASSWORD`, `EMAIL_USE_TLS` | SMTP settings if email delivery is added. |

Production deployments must use HTTPS, a strong secret key, restricted allowed hosts, persistent PostgreSQL storage, and a secured WSGI server such as Gunicorn. Run `python manage.py collectstatic --noinput` to build WhiteNoise-served static assets. HSTS is enabled for one year when debug is off; confirm HTTPS is correctly configured before deployment, and opt into subdomain HSTS or browser preloading only when the domain and all affected subdomains are permanently HTTPS-capable. `check --deploy` reports warnings for these deliberate opt-in choices. Never commit `.env`, downloaded data, databases, or model artifacts.

## Tests

Run the Django test suite:

```powershell
python manage.py test
```

Tests cover public pages, account creation and duplicate-email validation, authentication gates, per-user history isolation, POST-only logout, message-length validation, prediction persistence/privacy, MIME extraction, text preprocessing, and model probability output.

## Screenshots

No screenshots are included yet. Start the application locally and capture the home page, dashboard, analysis result, and prediction history here.

## Future enhancements

- Add a user-selectable confidence threshold and explainability aids.
- Schedule retraining and monitor data/model drift.
- Add an optional REST API with explicit versioning and rate limits.
- Add database-backed retention settings and user-controlled deletion.
- Add accessibility and end-to-end browser tests.
- Evaluate on newer, independently sourced email datasets and report precision/recall by time period.
