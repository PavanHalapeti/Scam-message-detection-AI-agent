# Scam Detector V3.0

**Intelligent Email Security. Complete Privacy.**

Scam Detector V3.0 is a Gmail security monitoring, multi-layer phishing detection, and email forensic investigation platform built around a modular, explainable **Python rule-based Security Agent** with **zero permanent storage**, **zero databases**, and **zero external LLM/AI APIs**.

---

## Core Architecture

1. **Zero-Permanent-Storage Privacy Model**
   - No database (no SQL, NoSQL, Firebase Firestore, Supabase, or Redis).
   - No `localStorage`, `sessionStorage`, or `IndexedDB` for email content, scan reports, or access tokens.
   - All Gmail fetching, MIME parsing, security scanning, and campaign clustering run strictly in volatile RAM and are wiped immediately on **Clear Session Data**, **Disconnect Gmail**, TTL expiry, or server restart.
   - **Disclosure**: When scanning live Gmail messages, message data is temporarily transmitted to this application's backend in RAM for Python security analysis, even though nothing is ever permanently stored. Gmail and any optional external threat-intelligence services operate under their own separate privacy policies.

2. **Intelligent Python Security Agent (`backend/agent/`)**
   - **Module A — Sender Analyzer**: Display-name spoofing, Reply-To mismatch, Return-Path misalignment, free-webmail corporate impersonation, suspicious TLDs & algorithmic sender patterns.
   - **Module B — Header & Auth Analyzer**: SPF, DKIM, DMARC verification and routing anomaly detection. Explicitly separates *failed* checks from *unavailable* headers (0 penalty for missing data).
   - **Module C — URL Analyzer**: Safe static extraction (never auto-opens attacker links), HTML anchor mismatch, raw IP URLs, shorteners, `@` obfuscation, percent-encoding, open-redirect parameters, and defanged preview (`hxxps://`, `[.]`).
   - **Module D — Domain Intelligence**: Levenshtein typosquatting, homoglyph/leetspeak normalization, Punycode/IDN detection, and credential-lure registration patterns.
   - **Module E — Content Analyzer**: Password/OTP theft, banking/KYC scams, fake prizes, refund lures, job scams, parcel delivery scams, fake invoices, confidential ID harvesting.
   - **Module F — Social Engineering Detector**: Artificial urgency, fear/threats, authority impersonation, financial pressure, secrecy/isolation, emotional manipulation.
   - **Module G — Brand Impersonation Detector**: Configurable local brand library (`backend/agent/brand_library.py`) spanning Banks, Payment Platforms, Tech, Delivery, Social Media, Government, and Universities.
   - **Module H — Attachment Analyzer**: Strictly metadata-only inspection (filename, double extensions, risky executables/macros/HTML, MIME mismatches). Never executes, renders, or downloads payloads.
   - **Module I — QR Phishing ("Quishing") Detector**: Detects mobile QR scan lures, QR image attachments, and analyzes isolated decoded QR URLs without opening them.
   - **Module J — Campaign Detector**: Ephemeral RAM clustering by shared sender domains, subject token overlap, shared URL hosts, and attack techniques.
   - **Module K — Threat Intelligence Engine**: Reputable feed attribution (OpenPhish, abuse.ch URLhaus, PhishTank, Spamhaus DBL), indicator-only policy (never transmits private email content), and explicit non-safe default for unknown domains.
   - **Explainable Risk Scoring Engine**: Configurable 100-point weighted breakdown (`Sender/Domain 20`, `URL 25`, `Auth/Headers 20`, `Social Engineering 15`, `Brand 10`, `Attachments/QR 10`) with evidence deduplication, separate Risk Score / Evidence Strength / Analysis Coverage metrics, and Beginner + Technical explanations.

---

## Integrating Your Existing Scam Detector V2.0 Engine

The upstream repository (`https://github.com/PavanHalapeti/scam_detector_V2.0`) was not publicly accessible during scaffolding. V3.0 preserves V2.0 compatibility via a dedicated non-destructive adapter at:

`backend/agent/v2_legacy_adapter.py`

To mount your local V2.0 Python code:
1. Create `backend/legacy_v2/detector.py` containing `def analyze_email(subject: str, body: str) -> dict: ...` returning `{"score": int, "reasons": list[str]}`.
2. `ScamDetectorV2Adapter` automatically discovers and executes `backend.legacy_v2.detector.analyze_email` in parallel alongside all V3.0 modules.
3. The Evidence Correlation Engine deduplicates overlapping signals via `dedup_key` so findings are never double-counted.

---

## Running & Testing Locally

### 1. Run Python Security Agent Tests & Synthetic Evaluation Benchmark
```bash
python3 -m unittest discover -s backend/tests -v
```

### 2. Run Full-Stack Web App (Express + Live Python Agent + React UI)
```bash
npm install
npm run dev
# Opens on http://localhost:3000
```

### 3. Run Standalone FastAPI Backend (Windows / Linux / Cloud Run)
**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
copy .env.example .env
uvicorn backend.main:app --host 0.0.0.0 --port 8000 --reload
```

**Linux / macOS:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
cp .env.example .env
uvicorn backend.main:app --host 0.0.0.0 --port 8000
```

### 4. Configuring Google Cloud Pub/Sub for Automatic Push Monitoring
1. Enable the **Gmail API** and **Cloud Pub/Sub API** in your Google Cloud project.
2. Create a Pub/Sub topic (e.g., `projects/<PROJECT_ID>/topics/scam-detector-gmail`) and grant `serviceAccount:gmail-api-push@system.gserviceaccount.com` the **Pub/Sub Publisher** role.
3. Create a Push Subscription targeting `https://<YOUR_DOMAIN>/api/pubsub/notifications?token=<PUBSUB_VERIFICATION_TOKEN>`.
4. Set `GMAIL_PUBSUB_TOPIC` and `PUBSUB_VERIFICATION_TOKEN` in your server environment. Until configured, live monitoring transparently uses periodic `history.list` synchronization rather than claiming Pub/Sub push is active.

---

## Deploying to Vercel

This project is pre-configured for single-project full-stack deployment on **Vercel**:
- **Frontend**: Built with Vite (`npm run build`) and served from `dist/`.
- **Backend API**: Runs natively as a Vercel Python Serverless Function at `api/index.py` (FastAPI wrapping `backend/main.py` + the 11-module rule-based Python Security Agent) with dependencies in root `requirements.txt`.
- **Routing**: `vercel.json` routes `/api/*` to `/api/index.py` and all other paths to `/index.html`.

### Deployment Steps
1. Push this repository to GitHub (or install Vercel CLI with `npm i -g vercel` and run `vercel --prod`).
2. In **Vercel → Add New Project**, import your repository. Vercel automatically detects `vercel.json`, `package.json`, `requirements.txt`, and `api/index.py` — no custom build overrides are required.
3. *(Required for Gmail Sign-In)* After Vercel assigns your live domain (e.g. `your-app.vercel.app`), open **Firebase Console → Authentication → Settings → Authorized domains** and add your Vercel domain so Google Sign-In works on your deployed URL.
4. *(Optional)* Add `SESSION_TTL_MINUTES`, `GMAIL_PUBSUB_TOPIC`, and `PUBSUB_VERIFICATION_TOKEN` in **Vercel → Project Settings → Environment Variables**.

