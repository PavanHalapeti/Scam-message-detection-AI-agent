# ScamLens

**Intelligent Email Security. Complete Privacy.**

ScamLens is a privacy-first Gmail security monitoring, multi-layer phishing detection, and email forensic investigation platform powered by a modular, explainable **11-module Python rule-based Security Agent** with **zero permanent storage**, **zero databases**, and **zero external LLM/AI APIs**.

---

## Key Features

- **Full-Mailbox & Live Gmail Monitoring (`gmail.readonly`)** — Connect any authorized Gmail account with strictly read-only permissions. Scan all existing mailbox messages in concurrent batches with live progress tracking and cancellation, or monitor newly arriving emails automatically.
- **Tab-Scoped Refresh Persistence** — Keeps your Gmail connection active across page reloads using a short-lived, tab-scoped OAuth token (`sessionStorage`, ~55-minute expiry) with zero email content or reports ever persisted to disk. Disconnecting or closing the tab wipes the session immediately.
- **Raw Email / `.eml` Forensic Scanner** — Paste raw RFC-2822 email headers and bodies for instant in-memory analysis without connecting a mailbox.
- **Client-Side PDF Forensic Report Export** — Export any active Email Investigation directly to a structured, multi-page `.pdf` report (`scamlens-report-<id>.pdf`) generated entirely in browser RAM. All URLs (including displayed link text) are safely defanged (`hxxps://`, `[.]`) so PDF viewers cannot auto-linkify phishing links.
- **Beginner & Technical Forensic Views** — Switch seamlessly between plain-language security summaries and full RFC-2822 header, deduplication key, and Python module execution telemetry.
- **Campaign Clustering & Session Analytics** — Real-time RAM-only aggregation of risk distributions, authentication outcomes, top attack techniques, and multi-email phishing campaigns.

---

## Privacy & Architecture

1. **Zero-Permanent-Storage Model**
   - No database (no SQL, NoSQL, Firestore, Supabase, or Redis).
   - No `localStorage` or `IndexedDB`, and no email bodies, subjects, headers, or scan reports ever written to browser storage or server disk.
   - Only the short-lived Gmail OAuth access token, active session ID, and monitoring toggle are held in tab-scoped `window.sessionStorage` so refreshing the tab preserves your connection; closing the tab or clicking **Disconnect Gmail** / **Clear Session Data** purges everything immediately.
   - **Disclosure**: When scanning live Gmail messages, message data is temporarily transmitted to this application's backend in volatile RAM for Python security analysis and discarded immediately afterward. Gmail and any optional external threat-intelligence feeds operate under their own separate privacy policies.

2. **11-Module Python Security Agent (`backend/agent/`)**
   - **Module A — Sender Analyzer**: Display-name spoofing, Reply-To mismatch, Return-Path misalignment, free-webmail corporate impersonation, suspicious TLDs, and algorithmic sender patterns.
   - **Module B — Header & Auth Analyzer**: SPF, DKIM, and DMARC verification plus routing anomaly detection. Separates *failed* checks from *unavailable* headers (0 penalty for missing data).
   - **Module C — URL Analyzer**: Static extraction (never auto-opens attacker links), HTML anchor mismatch, raw IP URLs, shorteners, `@` obfuscation, percent-encoding, open-redirect parameters, and defanged previews (`hxxps://`, `[.]`).
   - **Module D — Domain Intelligence**: Levenshtein typosquatting, homoglyph/leetspeak normalization, Punycode/IDN detection, and credential-lure patterns.
   - **Module E — Content Analyzer**: Password/OTP theft, banking/KYC scams, fake prizes, refund lures, job scams, parcel delivery scams, fake invoices, and confidential ID harvesting.
   - **Module F — Social Engineering Detector**: Artificial urgency, fear/threats, authority impersonation, financial pressure, secrecy/isolation, and emotional manipulation.
   - **Module G — Brand Impersonation Detector**: Configurable local brand library (`backend/agent/brand_library.py`) covering banks, payment platforms, tech, delivery, social media, government, and universities.
   - **Module H — Attachment Analyzer**: Strictly metadata-only inspection (filename, double extensions, risky executables/macros/HTML, MIME mismatches). Never executes, renders, or downloads payloads.
   - **Module I — QR Phishing ("Quishing") Detector**: Detects mobile QR scan lures, QR image attachments, and isolated decoded QR URLs without opening them.
   - **Module J — Campaign Detector**: Ephemeral RAM clustering by shared sender domains, subject token overlap, shared URL hosts, and attack techniques.
   - **Module K — Threat Intelligence Engine**: Attribution to reputable feeds (OpenPhish, abuse.ch URLhaus, PhishTank, Spamhaus DBL) using an indicator-only policy and explicit non-safe defaults for unknown domains.
   - **Explainable Risk Scoring Engine**: 100-point weighted breakdown (`Sender/Domain 20`, `URL 25`, `Auth/Headers 20`, `Social Engineering 15`, `Brand 10`, `Attachments/QR 10`) with evidence deduplication and separate Risk Score, Evidence Strength, and Analysis Coverage metrics.

---

## Tech Stack & Project Structure

- **Frontend (`src/`)**: Pure JavaScript React 19, Vite, Tailwind CSS v4, Chart.js, Lucide Icons, and jsPDF (client-side PDF generation).
- **Local Dev Server (`server.js`)**: Express + Vite middleware bridging the React UI to the live Python Security Agent.
- **Python Backend (`backend/`, `api/index.py`)**: FastAPI application and 11-module rule-based Security Agent deployed natively as a Vercel Python Serverless Function.

```text
├── api/index.py                 # Vercel FastAPI serverless entrypoint
├── backend/
│   ├── main.py                  # FastAPI routes (Gmail proxy, batch scan, raw scan, health)
│   ├── session_store.py         # Ephemeral RAM-only session store
│   ├── agent/                   # 11-module Python rule-based Security Agent
│   └── tests/                   # Python unit tests & synthetic benchmark suite
├── src/
│   ├── App.jsx                  # App shell, navigation, Gmail session restore & full-mailbox scan
│   ├── pages/                   # Overview, Connect Mailbox, Live Monitoring, Scanner, Investigation, etc.
│   ├── services/                # Firebase Google Sign-In (gmail.readonly) & API client
│   └── utils/                   # PDF exporter, session analytics, batch scan, storage & unit tests
├── server.js                    # Local Node/Express full-stack dev server (port 3000)
├── requirements.txt             # Python dependencies for Vercel serverless deployment
└── vercel.json                  # Vite build + /api/* Python rewrite + security headers
```

---

## Running & Testing Locally

### 1. Install Dependencies & Start Full-Stack App
```bash
npm install
npm run dev
# Opens on http://localhost:3000
```

### 2. Run Automated Tests & Checks
```bash
# Frontend utility & PDF export unit tests (Node built-in test runner)
node --test src/utils/*.test.js

# Python Security Agent unit tests & synthetic evaluation benchmark
python3 -m unittest discover -s backend/tests -v

# Lint & production bundle check
npm run lint
npm run build
```

### 3. Run Standalone FastAPI Backend (Optional)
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

---

## Deploying to Vercel

ScamLens is pre-configured for single-project full-stack deployment on **Vercel**:
- **Frontend**: Built with Vite (`npm run build`) and served from `dist/`.
- **Backend API**: Runs natively as a Vercel Python Serverless Function at `api/index.py` with dependencies declared in root `requirements.txt`.
- **Routing**: `vercel.json` routes `/api/*` to `/api/index.py` and SPA routes to `/index.html`, with `Cache-Control: no-store` on API responses.

### Deployment Checklist
1. Push this repository to GitHub (or deploy via `vercel --prod`).
2. Import the repository in **Vercel → Add New Project**. Vercel automatically applies `vercel.json`, `package.json`, `requirements.txt`, and `api/index.py`.
3. **Authorize Your Vercel Domain in Firebase**: Open **Firebase Console → Authentication → Settings → Authorized domains** and add your Vercel domain (e.g. `your-app.vercel.app`) so Google Sign-In works on your live URL.
4. **Google OAuth Consent Screen (Non-Test Gmail Accounts)**: While your Google Cloud OAuth app is in **Testing** mode, only emails listed under **Google Cloud Console → APIs & Services → OAuth consent screen → Test users** can sign in. To allow any Gmail user, publish the app to **Production** (note that `gmail.readonly` is a restricted scope requiring Google OAuth verification for public release).
5. *(Optional)* Configure `SESSION_TTL_MINUTES`, `GMAIL_PUBSUB_TOPIC`, and `PUBSUB_VERIFICATION_TOKEN` in **Vercel → Project Settings → Environment Variables**.

---

## Optional Integrations

### Mounting a Legacy Scam Detector V2.0 Engine
ScamLens preserves backwards compatibility via `backend/agent/v2_legacy_adapter.py`:
1. Add `backend/legacy_v2/detector.py` defining `def analyze_email(subject: str, body: str) -> dict` returning `{"score": int, "reasons": list[str]}`.
2. `ScamDetectorV2Adapter` automatically discovers and executes it alongside all 11 modules, deduplicating overlapping findings via `dedup_key`.

### Google Cloud Pub/Sub Push Monitoring
1. Enable the **Gmail API** and **Cloud Pub/Sub API** in your Google Cloud project.
2. Create a Pub/Sub topic (e.g. `projects/<PROJECT_ID>/topics/scamlens-gmail`) and grant `serviceAccount:gmail-api-push@system.gserviceaccount.com` the **Pub/Sub Publisher** role.
3. Create a Push Subscription targeting `https://<YOUR_DOMAIN>/api/pubsub/notifications?token=<PUBSUB_VERIFICATION_TOKEN>`.
4. Set `GMAIL_PUBSUB_TOPIC` and `PUBSUB_VERIFICATION_TOKEN` in your server environment. Until configured, live monitoring uses periodic `history.list` synchronization.
## ⚠️ Disclaimer

This project is built strictly for **educational and learning purposes only**. The developer has no commercial or business intent associated with this software.

---

## 👨‍💻 Developer

- **Name:** Pavan Halapeti
- **GitHub:** [@PavanHalapeti](https://github.com/PavanHalapeti)
- **Institution:** Dr. Ambedkar Institute of Technology, Bengaluru
- **Location:** Bengaluru, Karnataka, India
