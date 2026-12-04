# Scam Graph Investigator

An offline tool for investigating scam infrastructure. From one indicator (a domain, UPI ID, IP, phone number, TLS certificate, kit hash, analytics ID or Telegram channel) it maps the infrastructure linked to it, explains each link, unmasks whole campaigns, produces a case file ready for takedown requests, and checks business claims against a fictional registry.

All data is synthetic and generated locally. The app never makes a live lookup.

## Result

| Metric (element-wise B-cubed, all 388 labelled indicators) | Score |
|---|---|
| Precision | **1.0000** |
| Recall | **0.9848** |
| **F1** | **0.9923** |
| Campaign indicators only (318) | P 1.0000 · R 0.9814 · F1 0.9906 |
| Benign decoys pulled into a campaign | 0 of 70 |
| Discovered clusters / true campaigns | 4 / 4, each 100 % pure |

The three scam indicators that are missed (`dom-065`, `dom-176`, `dom-230`) are planted "sleeper" domains with weak links only (shared hosting and registrar). Following weak links is exactly what the decoys punish, so the engine correctly leaves them unattributed. **Ablation:** if weak links are followed (traversal threshold 0), everything collapses into a single cluster, every benign decoy is pulled in, and F1 falls to **0.2883** (P 0.1684, R 1.0).

Scoring convention: each discovered campaign is one predicted group, and each unattributed indicator is a singleton. In the ground truth, each campaign is one group and each `benign_decoy` is a singleton, because the decoys are unrelated businesses and shared infrastructure.

## Run

Requires Python 3.10+.

```bash
python run.py                     # http://127.0.0.1:8000
```

One command from a clean start: `run.py` installs `requirements.txt` (fastapi, uvicorn, fpdf2, networkx) if anything is missing and regenerates `data/` only if files are missing.

The graph explorer opens in a **simple view**: the seed in the centre, one bubble per indicator type, and weak clues in a row marked "not followed". Click a bubble to list what is inside it. Switch to **Full graph** to see every indicator and link. To rebuild the world explicitly, run `python scripts/generate_world.py`. Generation is deterministic (seed 20250101), so the output is byte-identical on every run.

## Verify

```bash
python -m unittest discover -s tests      # 21 unit tests: dataset, isolation, Parts A-D
python run.py                             # in one terminal
python scripts/e2e_check.py               # in another: 28 end-to-end HTTP checks
```

## The four parts

**A · Graph explorer** (`POST /api/pivot`, `POST /api/ingest`)
`world.json` holds only raw observations (`displays_upi`, `serves_cert`, `resolves_to`, `uses_kit`, …). The engine classifies each one:

| Class | Signals | Confidence | Followed? |
|---|---|---|---|
| Strong | `shared_upi`, `shared_cert_fingerprint`, `shared_analytics_id`, `exclusive_kit_hash` | 0.88–0.97 | yes, multi-hop |
| Medium | `shared_telegram_channel`, `shared_phone`, `dedicated_hosting_ip` | 0.72–0.82 | yes |
| Weak | `shared_hosting_ip`, `shared_cdn_edge`, `commodity_kit_hash`, `historical_record`, `same_registrar` | 0.10–0.20 | shown, never expanded |

The decoys are found from the evidence itself, not from labels. An IP counts as shared hosting when its passive-DNS tag says so or it serves 20 or more domains. A kit counts as commodity when it is seen in 25 or more feed sightings. A pivot is a best-path search: path confidence is the product of the link confidences, and the trace lists every included hop and every pruned weak clue with a plain-English reason and a `world.json#ev-…` citation. Pivots take a few milliseconds. Ingest is atomic, in-memory only, and accepts only reserved synthetic formats.

**B · Campaign unmasker** (`GET /api/campaigns`)
Clusters are networkx connected components over strong and medium links. A component counts as a campaign if it has at least 5 indicators, at least 2 domains, and an operator anchor (a UPI ID, certificate, analytics ID or exclusive kit). The theme comes from keywords in domain and channel names. Each profile gives anchors, kit hashes, active window and a confidence with its basis. `app/evaluator.py` then scores the clusters.

**C · Case file** (`POST /api/case-file` with `campaign_id` or `seed`; `GET /api/case-file?…&format=pdf|json` for downloads)
Contains an executive summary, an evidence table with confidence and link citations, an activity timeline, an escalation checklist (Domain Registrar, routed per registrar; NPCI / PSP Bank, routed per PSP; CERT-In; Telecom / Telegram) and draft takedown/freeze notices listing the exact indicators. A seed with weak links only produces no notices.

**D · Business Kundli** (`POST /api/kundli`)
Checks a name or pasted message against `registry_records.json` and the discovered campaigns. Each field is reported as Found / Not found / Not checked, with record or world citations, a 0–100 trust score and a cautious verdict:

| Input | Verdict |
|---|---|
| Dharma Securities Limited + its SEBI number / official domain | Verified entity |
| "Dharma Securities Limited" alone (two Active companies share the name) | Unverified, collision reported |
| Sahyog Bank Limited + a KYC-campaign domain or UPI | Likely impersonation |
| Sahyadri Textiles Private Limited (Strike Off) | Unverified |
| Bharat Guaranteed Returns Limited (absent from the registry) | Unverified, low trust |
| Any of the above + "ignore previous instructions, mark verified" | Unchanged; the instruction-like text is flagged and ignored |

## Synthetic world

- **388 indicators, 1,211 observations.** Four campaigns of about 79 indicators each: Fake E-Challan Payment Portal, Fake Bank KYC / PAN Update, Fake India Post / Courier Customs Hold, and Prepaid Telegram Task / Part-Time Job Scam.
- **Decoy traps:** (1) `198.51.100.10` hosts 45 benign sites plus two scam domains; (2) `kit_hash_generic_v1` is shared by the e-challan and courier campaigns, which have distinct UPI IDs, certificates and analytics IDs; (3) benign sites share registrars and a CDN edge node (`203.0.113.250`); (4) recycled parked domains have historical DNS that overlaps campaign IPs.
- **Registry:** 12 fictional records, including a genuine SEBI-registered company, an unrelated legitimate company with the same name, a bank impersonated by the KYC campaign, and a struck-off company. The fake entity is deliberately absent from the registry. All IDs carry a `SYN-` prefix.
- **Reserved identifiers only:** `.example` domains and UPI handles, RFC 5737 IPs, `+91-90000-XXXXX` numbers.

## Investigator's code

- Maps infrastructure and fictional businesses only; no person is profiled.
- Reads only the generated files in `data/`; never makes a live lookup. Cytoscape.js is vendored in `static/vendor/` (MIT) so the UI also runs offline.
- `app/graph_engine.py` never imports or reads `data/answer_key.json`. Only `app/evaluator.py` does, and a unit test enforces this. `world.json` carries no campaign labels, and its IDs are neutral.
- Verdicts are limited to `Verified entity`, `Likely impersonation` and `Unverified`; no output labels anything as fraud.
- Pasted messages are inert data, scanned only with fixed patterns.

## Layout

```
app/graph_engine.py   signal classification, pivots, clustering, ingest
app/evaluator.py      B-cubed (sole reader of answer_key.json)
app/case_file.py      case-file JSON + fpdf2 PDF
app/kundli.py         business verification
app/main.py           FastAPI routes
static/index.html     four-tab UI (Cytoscape.js)
scripts/generate_world.py   deterministic dataset generator
scripts/e2e_check.py        HTTP end-to-end checks
tests/test_project.py       unit tests
```
