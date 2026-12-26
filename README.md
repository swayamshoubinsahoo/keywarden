# KeyWarden

> **Early-Warning Triage & Containment Engine for Exposed Credentials**  

---

## Executive Summary

When an API key, database password, or access token leaks onto a paste site, stealer log, or public commit, traditional security teams face two problems: **slow manual monitoring** across scattered feeds and **alert fatigue** from duplicate breach dumps.

**KeyWarden** turns raw exposure alerts into immediate containment. It ingests synthetic breach feeds, collapses duplicate sightings into a single incident card using deterministic hashing, scores blast-radius risk by privilege level, and executes **one-click credential rotation and session invalidation** with a timestamped SQLite audit trail.

---

## What Makes KeyWarden Different

| Traditional Leak Checkers | KeyWarden |
| :--- | :--- |
| Spam one alert per sighting across every feed | **SHA-256 deduplication** collapses repeated leaks into one incident card |
| Treat every leaked secret with equal urgency | **Blast-radius scoring (0–100)** combines secret type and privilege level |
| Stop at passive detection and manual tickets | **One-click containment** rotates tokens, revokes sessions, and logs the action |
| Hard to verify during a short review | **Live simulation button** runs ingestion, triage, and containment in seconds |

---

## Core Capabilities

- **Synthetic Breach Feed Ingestion:** Simulates real-time leaks from onion paste dumps, stealer feeds, public commits, and combo lists through `POST /api/simulate-leak`.
- **SHA-256 Deduplication Engine:** Computes a fingerprint from `domain + identifier + secret_type`. Repeated sightings increment the incident's `duplicate_count`, update `last_seen`, and log a deduplicated event instead of cluttering the queue.
- **Privilege & Blast-Radius Risk Scoring:** Combines secret sensitivity (e.g., `AWS Production Key`, `Database Root Password`, `Payment Gateway Live Key`) with access scope (`CRITICAL_ADMIN`, `SERVICE_WRITE`, `ELEVATED_READ`, `STANDARD_USER`) to sort the queue by real impact (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`).
- **One-Click Containment & Bulk Revocation:** Operators can click **Revoke & Rotate** on a single incident or **Revoke All Critical** to issue a fresh rotated token, mark the incident `CONTAINED`, simulate session invalidation, and record the operator action.
- **Live Containment Audit Log:** Every new detection, deduplicated sighting, and rotation event is persisted in SQLite (`keywarden.db`) and surfaced in reverse chronological order.

---

## Architecture & Data Flow

```text
Synthetic Breach Feeds (Paste / Stealer / Commit / ComboList)
                           │
                           ▼
             POST /api/simulate-leak (Flask)
                           │
              ┌────────────┴────────────┐
              ▼                         ▼
    SHA-256 Fingerprint         Blast-Radius Scorer
  (domain:id:secret_type)     (Secret Type + Privilege)
              │                         │
              └────────────┬────────────┘
                           ▼
         SQLite Database (keywarden.db)
        [incidents]               [audit_logs]
                           │
                           ▼
        SecOps Triage Dashboard (index.html)
      One-Click "Revoke & Rotate" / Bulk Contain
```

---

## Tech Stack

- **Backend:** Python, Flask, Flask-CORS
- **Database:** SQLite (`keywarden.db`, auto-initialized with realistic seed data)
- **Frontend:** HTML5, Tailwind CSS (Dark Mode), Vanilla JavaScript
- **Deployment:** Vercel (`@vercel/python` for `/api/*` + `@vercel/static` for `index.html`)

---

## Project Structure

```text
KeyWarden/
├── server.py          # Flask API, deduplication, risk scoring, SQLite & seeding
├── index.html         # Dark-mode SecOps command dashboard
├── requirements.txt   # Python dependencies (flask, flask-cors)
├── vercel.json        # Vercel routing config
└── keywarden.db       # Auto-created SQLite database on first run
```

---

## Quick Start (Local)

1. **Install dependencies:**
   ```bash
   py -m pip install -r requirements.txt
   ```

2. **Run the server:**
   ```bash
   py server.py
   ```

3. **Open the dashboard:**
   Visit `http://127.0.0.1:5000` in your browser.

---

## API Reference

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/incidents` | Returns prioritized incidents, KPI metrics, and the latest 20 audit log entries |
| `POST` | `/api/simulate-leak` | Ingests a synthetic leak record (~35% chance to trigger a duplicate sighting) |
| `POST` | `/api/contain/<id>` | Rotates the leaked token, marks the incident `CONTAINED`, and logs the action |
| `POST` | `/api/contain-all-critical` | Bulk-contains all active `CRITICAL` incidents in one request |

---

## 90-Second Judge Demo Flow

1. **Highlight Alert-Fatigue Reduction:** Point to the **Deduplicated Noise** KPI card showing multiple raw sightings already collapsed into one critical incident.
2. **Trigger Live Ingestion:** Click **+ Simulate Live Leak** 2–3 times so judges see real-time ingestion, risk scoring, and deduplication update on screen.
3. **Execute Live Containment:** Click **Revoke & Rotate** on a `CRITICAL` incident (or **Revoke All Critical**) and point to the newly generated `rot_...` token alongside the updated **Live Containment Audit Log**.

---

## Roadmap

- Live webhook alerts to Slack, Microsoft Teams, and PagerDuty for `CRITICAL` incidents.
- Direct API connectors for automated secret rotation across AWS IAM, GitHub PATs, and managed databases.
- Role-based access control (RBAC) and MFA confirmation for bulk containment actions.
