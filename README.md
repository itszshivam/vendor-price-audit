# Vendor Price Audit

An autonomous procurement invoice and contract watchdog with persistent **Hindsight** agent memory, cryptographic audit integrity, RBAC approvals, and memory-aware supplier dispute drafting.

## What It Does

Companies buying from 50+ vendors routinely lose margin to subtle 1–5% price creep, unauthorized surcharges, unit switches (`kg` to `lb`), FX drift, incoterm changes, and shortened payment terms. Vendor Price Audit:

1. **Verifies** contract integrity via SHA-256 baselines and maintains an append-only hash-chained audit log (`CYBERSECURITY/`).
2. **Standardizes** units and currencies using same-date FX rates before comparing invoices against contracts, purchase orders, CPI/Brent escalation allowances, and historical drift.
3. **Remembers** every contract baseline, price lock, cumulative drift event, incoming amendment, and prior dispute outcome via **Hindsight** (`hindsight_memory.py`).
4. **Drafts** evidence-backed supplier dispute emails (`dispute_email.py`) that adapt tone (`collaborative` / `firm` / `escalation`) based on which tactic actually won credit notes with each vendor in the past.
5. **Visualizes** everything in a live dark/light interactive dashboard (`dashboard.py`) with zero mandatory third-party dependencies.
> **Note on evaluation:** The 100% precision/recall/F1 reported in `TEST_RESULTS.md` is measured against a **synthetic labeled dataset** generated for this project. It demonstrates that the detection logic works as designed, not that it will reach 100% accuracy on real-world invoices. Contract interpretation is deliberately limited and all findings are meant for human review before any dispute is sent.

## Demo

## 🚀 Live Demo

**Try it here: [https://YOUR-APP-NAME.onrender.com](https://vendor-price-audit.onrender.com)**

> The demo runs on **synthetic data** (50 vendors, 921 invoices) and is connected to a Hindsight memory bank.
> It's hosted on Render's free tier, so the **first load can take 30-60 seconds** while the server wakes up. Please wait for it to load.

### Dashboard (connected to Hindsight)
![Dashboard](screenshots/dashboard.png)

### Vendor detail with remembered history
![Vendor detail](screenshots/vendor_detail.png)

### Memory-grounded dispute email
![Dispute email](screenshots/dispute_email.png)

### Teaching Hindsight from vendor replies
![Learning loop](screenshots/learning_loop.png)

### Memory in action
The first dispute with a vendor uses a default tone. After a vendor reply or credit note is logged, Hindsight remembers which tactic worked, and the next dispute automatically uses it. For example: *"Hindsight memory recalls 1/1 successful 'collaborative' disputes with this vendor (100% concession rate, $620.00 credited)."*

## Architecture

```text
data/full/*.json
   │
   ▼
[CYBERSECURITY]  SHA-256 contract baseline + hash-chained audit log
   │
   ▼
data_loader.py → data_validator.py → data_standardizer.py
   │
   ▼
discrepancy_engine.py + amendment_review.py + contract_interpreter.py
   │
   ├──► report_generator.py + evidence_generator.py (hashed evidence packets)
   ├──► hindsight_memory.py (Retain / Recall / Vendor Learning Loop)
   ├──► dispute_email.py (Groq LLM or deterministic template + memory citations)
   └──► metrics.py (single source of truth for USD exposure & trust scores)
           │
           ├──► main.py       (CLI & Band AI Desktop automation entrypoints)
           ├──► dashboard.py  (Live interactive web UI, zero pip deps)
           └──► api.py        (FastAPI REST backend)
```

## Quick Start (Zero Extra Dependencies for Pipeline & Dashboard)

Python 3.9+ required (tested on Python 3.15).

### 1. Run the batch screening & Hindsight memory pipeline
```bash
python main.py
```

### 2. Launch the interactive dashboard
```bash
python main.py --mode dashboard
# or directly:
python dashboard.py --port 8500
```
Open `http://127.0.0.1:8500`.

### 3. Generate a memory-grounded dispute email
```bash
python main.py --mode dispute --invoice V014-INV-00009
```

### 4. Compare stateless vs Hindsight-backed reasoning
```bash
python main.py --mode compare --vendor V001
```

### 5. Run ground-truth evaluation (separate from runtime detection)
```bash
python main.py --mode evaluate --data data/full
```

### 6. Optional: Run the FastAPI backend
```bash
pip install -r requirements.txt
uvicorn api:app --reload
```

## Connecting Hindsight Cloud / OSS & Groq

Copy `.env.example` to `.env` and set your keys:

```env
HINDSIGHT_API_URL=https://api.hindsight.vectorize.io
HINDSIGHT_API_KEY=your_hindsight_key
HINDSIGHT_BANK_ID=vendor-price-audit-v1

GROQ_API_KEY=your_groq_key
GROQ_MODEL=openai/gpt-oss-120b
```

Then push operational history into your live Hindsight bank:
```bash
python main.py --mode sync-memory --push-remote
```

When no remote Hindsight key is configured, `hindsight_memory.py` transparently falls back to a persistent local store at `reports/hindsight_local_bank.json` and labels the mode in both the CLI and dashboard.

## How Hindsight Memory Is Integrated

- **Retain (`POST /v1/default/banks/{bank_id}/memories/retain`)**: Stores contract price locks, baseline line items, amendment proposals, high-signal violations, cumulative drift events, and recorded vendor dispute outcomes.
- **Recall (`POST /v1/default/banks/{bank_id}/memories/recall`)**: Retrieves relevant vendor history whenever inspecting alerts, viewing a vendor profile, running the side-by-side comparison, or drafting a dispute email.
- **Learning Loop**: Recording a vendor reply or credit note (`Disputes → Log vendor reply / credit`) retains the winning/losing tactic back into Hindsight so future disputes automatically recommend the highest-converting approach for that supplier.

## Band AI Desktop Compatibility

All workflows expose non-interactive CLI entrypoints (`main.py --mode <batch|dashboard|api|dispute|sync-memory|compare|evaluate>`), typed JSON endpoints, isolated `.env.example` configuration, and modular file boundaries so coding agents collaborating inside Band AI Desktop rooms can safely inspect, run, test, and extend each deliverable independently.

## Project Modules

| File | Responsibility |
|---|---|
| `main.py` | Unified execution pipeline & CLI entrypoint |
| `dashboard.py` | Interactive web dashboard (Dashboard, Month plan, Upload, Vendors, Vendor Detail, Contract watch, Disputes, Notifications, Reports & Audit) |
| `api.py` | FastAPI backend exposing screening, metrics, memory, dispute, and RBAC endpoints |
| `hindsight_memory.py` | Hindsight Cloud/OSS retain & recall client with transparent local fallback |
| `dispute_email.py` | Supplier dispute email generator (Groq LLM + deterministic evidence-backed fallback) |
| `metrics.py` | Shared analytics (USD overcharge exposure, trust scores, drift series, monthly trend) |
| `CYBERSECURITY/` | SHA-256 contract baseline check, hash-chained audit log, hashed evidence packets, RBAC & approval workflow |
| `data_loader.py` / `data_validator.py` / `data_standardizer.py` | Data loading, structural validation, FX & unit normalization |
| `discrepancy_engine.py` / `contract_interpreter.py` / `amendment_review.py` | Detection engine, clause extraction, and proposal review |
| `evaluation.py` | Separate benchmark evaluator (never imported by runtime modules) |

## 👥 Team

Built by a team of six for the Hindsight Hackathon.

| Member | Role | Responsibility | Key files |
|---|---|---|---|
| [Sai Karthik](https://github.com/SaiKarthik-09) | Cybersecurity | SHA-256 contract integrity, hash-chained audit log, RBAC, approval workflow, evidence packets | `CYBERSECURITY/` |
| [Aryan Addagiri](https://github.com/aryanwizz) | Data Pipeline | Data loading, validation, FX and unit standardization | `data_loader.py`, `data_validator.py`, `data_standardizer.py` |
| [Sohan Gurlanka](https://github.com/sohangurlanka) | Detection Engine | Discrepancy detection, contract clause interpretation, amendment review | `discrepancy_engine.py`, `contract_interpreter.py`, `amendment_review.py` |
| [Abhishek Kumar](https://github.com/abhishekkumar240707) | Hindsight Memory | Retain/recall integration, vendor learning loop | `hindsight_memory.py` |
| [Shivam Kumar](https://github.com/itszshivam) | Application Lead | Architecture, execution pipeline, dashboard, dispute emails, API, Render server hosting, Band AI Desktop compatibility | `main.py`, `dashboard.py`, `dispute_email.py`, `api.py` |
| [Sahithi Lasya](https://github.com/Sahithi2424) | Data Science / Evaluation, Frontend | Metrics, trust scores, ground-truth evaluation, frontend | `metrics.py`, `evaluation.py` |

## 🙏 Acknowledgements

- [Hindsight](https://hindsight.vectorize.io) by Vectorize for the agent memory platform and the hackathon
- [Groq](https://groq.com) for fast LLM inference used in email drafting
