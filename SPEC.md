# Project Specification: Scam Graph Track (EnfoldAI Hackathon)

## 1. Goal & Constraints

Build an offline, reproducible infrastructure investigation and scam-campaign unmasking application in Python 3.11+ (FastAPI) with a single-page HTML/Tailwind/Cytoscape.js UI (`static/index.html`), launched via a single command (`python run.py` on `http://127.0.0.1:8000`).

### Strict Rules (Investigator Code)

- **Zero real people:** Never generate, link, or profile individual names, personal emails, or real phone numbers. Use only RFC 2606 `.example` domains, RFC 5737 TEST-NET IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`), `.example` UPI handles, and `+91-90000-XXXXX` test numbers.
- **Zero live internet lookups:** Every query must operate strictly on local synthetic datasets in `data/`.
- **Strict Ground-Truth Isolation:** `app/graph_engine.py` must NEVER read, import, or reference `data/answer_key.json`. Only `app/evaluator.py` may read `data/answer_key.json` to score unsupervised clusters.
- **Honest Confidence & Cautious Labels:** Never fabricate registration numbers, GSTINs, or handles. Never label an entity `"fraud"`; use cautious classifications (`Verified entity`, `Likely impersonation`, `Unverified`).
- **No extra markdown files:** Do not create any `.md` files other than `README.md`.

---

## 2. Current Workspace & Remaining Work

Already created in repo:

- `app/__init__.py`, `app/graph_engine.py`, `app/evaluator.py`, `app/case_file.py`, `app/kundli.py`, `app/main.py`
- `scripts/generate_world.py`

Remaining tasks to complete and verify:

1. Ensure `requirements.txt` (`fastapi`, `uvicorn`, `fpdf2`, `networkx`) exists and execute `python scripts/generate_world.py` to generate `data/world.json`, `data/registry_records.json`, and `data/answer_key.json`.
2. Verify all backend modules in `app/` match the functional specs below (fix any missing imports, routes, or edge cases).
3. Create `static/index.html` (4-tab single-page investigation dashboard).
4. Create `run.py` (auto-runs `scripts/generate_world.py` if `data/` files are missing, then starts Uvicorn on `127.0.0.1:8000`).
5. Run automated end-to-end tests covering Parts A, B, C, and D, record the exact B-cubed F1 score, write `README.md`, and commit to Git.

---

## 3. Data Specification (`scripts/generate_world.py` -> `data/`)

- **`data/world.json` (360+ indicators):**
  - Indicator types: `domain`, `ip`, `upi_id`, `phone`, `cert_fingerprint`, `phishing_kit_hash`, `analytics_id`, `telegram_channel`.
  - **4 Indian Scam Campaigns:**
    1. Fake E-Challan Payment Portal
    2. Fake Bank KYC / PAN Update
    3. Fake India Post / Courier Customs Hold
    4. Prepaid Telegram Task / Part-Time Job Scam
  - **4 Realistic Decoy Traps:**
    1. Shared hosting IP (`198.51.100.10`) hosting 45+ benign `.example` businesses alongside 2 scam domains (weak signal; must NOT pull benign domains into scam pivots).
    2. Two separate scam campaigns reusing commodity phishing kit `kit_hash_generic_v1` while maintaining distinct UPI IDs, TLS certs, and analytics IDs.
    3. Benign websites sharing a common registrar or CDN edge node.
    4. Recycled parked domains with historical benign records.
- **`data/registry_records.json` (12+ fictional Indian businesses):**
  - Must include: (a) a genuine SEBI/MCA-registered company (`Active`), (b) an unrelated legitimate company sharing the exact same name (`same-name collision`), (c) a genuine company actively being impersonated by one of the scam campaigns, (d) a struck-off company (`Status: Strike Off`), and (e) an unregistered fake entity absent from registries.
- **`data/answer_key.json`:**
  - Maps every indicator ID to its ground-truth `campaign_id` or `"benign_decoy"`.

---

## 4. Functional Requirements (Parts A–D)

### Part A — Fast Pivot Engine (`POST /api/pivot`, `POST /api/ingest`)

- Input: Any seed indicator (`domain`, `upi_id`, `ip`, `phone`, `cert_fingerprint`, etc.).
- Output (<1s): Connected infrastructure subgraph (`nodes`, `edges`), plain-English `reason` per link, `confidence` score (`0.0–1.0`), and step-by-step explanation trace.
- Weighting & Decoy Suppression:
  - Strong signals (`shared_upi`, `shared_cert_fingerprint`, `shared_analytics_id`, `exclusive_kit_hash`) -> confidence `0.85–0.98`, traverse multi-hop.
  - Weak signals (`shared_hosting_ip`, `same_registrar`, `commodity_kit_hash`) -> confidence `<= 0.25`, suppressed from multi-hop expansion so decoy traps do not pollute results.
- Live Ingestion (`POST /api/ingest`): Adds new indicators/edges dynamically to the in-memory graph without restarting.

### Part B — Campaign Unmasker & B-Cubed Evaluation (`GET /api/campaigns`)

- Clusters the graph into distinct scam campaigns using strong-edge connected components / community detection WITHOUT accessing `data/answer_key.json`.
- Outputs per-campaign profile (suspected theme, core UPI/domain/cert anchors, indicator count, confidence).
- Calls `app/evaluator.py` to compute element-wise **B-cubed Precision, Recall, and F1** against `data/answer_key.json`.

### Part C — One-Click Case File & Takedown Generator (`POST /api/case-file`)

- Input: `campaign_id` or seed indicator.
- Output: Downloadable **JSON** and **PDF** (`fpdf2`) evidence package containing:
  1. Plain-language executive summary
  2. Structured indicator & confidence evidence table
  3. Activity timeline
  4. Actionable escalation checklist (Domain Registrar, NPCI/PSP Bank, CERT-In, Telecom/Telegram)
  5. Pre-drafted takedown/freeze notices with exact
