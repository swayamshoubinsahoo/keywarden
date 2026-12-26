from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS
import os
import sqlite3
import hashlib
import random
import re
import string
from datetime import datetime

app = Flask(__name__, static_folder='.')
CORS(app)
DB_NAME = "/tmp/keywarden.db" if os.environ.get("VERCEL") else "keywarden.db"

def get_db():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            fingerprint TEXT UNIQUE,
            domain TEXT,
            identifier TEXT,
            secret_preview TEXT,
            secret_type TEXT,
            source_feed TEXT,
            privilege_level TEXT,
            severity TEXT,
            risk_score INTEGER,
            duplicate_count INTEGER DEFAULT 1,
            status TEXT DEFAULT 'ACTIVE',
            first_seen TEXT,
            last_seen TEXT,
            contained_at TEXT,
            rotated_token TEXT
        )
    ''')
    c.execute('''
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id INTEGER,
            action TEXT,
            actor TEXT,
            timestamp TEXT
        )
    ''')
    # Ensure contained_at column exists on older DBs
    cols = [r["name"] for r in c.execute("PRAGMA table_info(incidents)").fetchall()]
    if "contained_at" not in cols:
        c.execute("ALTER TABLE incidents ADD COLUMN contained_at TEXT")
    # Rebrand old audit actor entries if present
    c.execute("UPDATE audit_logs SET actor = 'KeyWardenEngine' WHERE actor = 'SentinelEngine'")
    conn.commit()
    conn.close()

def calculate_risk(secret_type, privilege_level):
    base = {
        "AWS Production Key": 65,
        "Database Root Password": 70,
        "Admin JWT Signing Secret": 68,
        "Payment Gateway Live Key": 72,
        "GitHub PAT (repo:admin)": 55,
        "Staging API Token": 25,
        "Internal Email Password": 35,
        "Stripe Live Secret Key": 72,
        "Generic Env Secret": 42
    }.get(secret_type, 45)

    priv_bonus = {
        "CRITICAL_ADMIN": 28,
        "SERVICE_WRITE": 20,
        "ELEVATED_READ": 12,
        "STANDARD_USER": 5
    }.get(privilege_level, 10)

    score = min(100, base + priv_bonus)
    if score >= 85:
        severity = "CRITICAL"
    elif score >= 65:
        severity = "HIGH"
    elif score >= 40:
        severity = "MEDIUM"
    else:
        severity = "LOW"
    return score, severity

def make_fingerprint(domain, identifier, secret_type):
    raw = f"{domain.lower()}:{identifier.lower()}:{secret_type.lower()}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]

def mask_secret(val):
    if len(val) <= 8:
        return val[:2] + "••••" + val[-2:]
    return val[:4] + "•••••••" + val[-4:]

def ingest_record(domain, identifier, secret_preview, secret_type, source_feed, privilege_level):
    conn = get_db()
    c = conn.cursor()
    fp = make_fingerprint(domain, identifier, secret_type)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    existing = c.execute("SELECT * FROM incidents WHERE fingerprint = ?", (fp,)).fetchone()
    if existing:
        c.execute('''
            UPDATE incidents
            SET duplicate_count = duplicate_count + 1, last_seen = ?
            WHERE id = ?
        ''', (now, existing["id"]))
        c.execute('''
            INSERT INTO audit_logs (incident_id, action, actor, timestamp)
            VALUES (?, ?, ?, ?)
        ''', (existing["id"], f"DEDUPED duplicate sighting from {source_feed}", "KeyWardenEngine", now))
        row = c.execute("SELECT * FROM incidents WHERE id = ?", (existing["id"],)).fetchone()
        is_duplicate = True
    else:
        score, severity = calculate_risk(secret_type, privilege_level)
        c.execute('''
            INSERT INTO incidents (
                fingerprint, domain, identifier, secret_preview, secret_type,
                source_feed, privilege_level, severity, risk_score,
                duplicate_count, status, first_seen, last_seen, contained_at, rotated_token
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'ACTIVE', ?, ?, NULL, NULL)
        ''', (fp, domain, identifier, secret_preview, secret_type, source_feed,
              privilege_level, severity, score, now, now))
        incident_id = c.lastrowid
        c.execute('''
            INSERT INTO audit_logs (incident_id, action, actor, timestamp)
            VALUES (?, ?, ?, ?)
        ''', (incident_id, f"NEW {severity} exposure detected via {source_feed} (Risk {score}/100)", "KeyWardenEngine", now))
        row = c.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        is_duplicate = False

    conn.commit()
    conn.close()
    return dict(row), is_duplicate

def seed_initial_data():
    conn = get_db()
    count = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
    conn.close()
    if count == 0:
        samples = [
            ("finbank.in", "prod-deploy@finbank.in", "AKIA•••••••X92Q", "AWS Production Key", "PasteBin Dark Mirror", "CRITICAL_ADMIN"),
            ("finbank.in", "db-svc@finbank.in", "pg_live_•••••77aF", "Database Root Password", "Telegram Breach Channel", "CRITICAL_ADMIN"),
            ("finbank.in", "payments@finbank.in", "rzp_live_•••••1kL", "Payment Gateway Live Key", "GitHub Public Commit", "SERVICE_WRITE"),
            ("finbank.in", "ci-bot@finbank.in", "ghp_•••••••9mNp", "GitHub PAT (repo:admin)", "Dark-Web Forum Dump", "SERVICE_WRITE"),
            ("finbank.in", "qa-env@finbank.in", "stg_tok_•••••22bC", "Staging API Token", "ComboList Leak #402", "STANDARD_USER"),
        ]
        for s in samples:
            ingest_record(*s)
        ingest_record("finbank.in", "prod-deploy@finbank.in", "AKIA•••••••X92Q", "AWS Production Key", "Dark-Web Market #14", "CRITICAL_ADMIN")
        ingest_record("finbank.in", "prod-deploy@finbank.in", "AKIA•••••••X92Q", "AWS Production Key", "Stealer Log Dump", "CRITICAL_ADMIN")

init_db()
seed_initial_data()

def compute_posture(incidents):
    penalty = 0
    for i in incidents:
        if i["status"] == "ACTIVE":
            if i["severity"] == "CRITICAL":
                penalty += 22
            elif i["severity"] == "HIGH":
                penalty += 12
            elif i["severity"] == "MEDIUM":
                penalty += 6
            else:
                penalty += 2
    score = max(12, 100 - penalty)
    if score >= 90: grade = "A+"
    elif score >= 80: grade = "A"
    elif score >= 68: grade = "B"
    elif score >= 52: grade = "C"
    elif score >= 35: grade = "D"
    else: grade = "F"
    return score, grade

@app.route("/")
def serve_index():
    return send_from_directory('.', 'index.html')

@app.route("/api/incidents", methods=["GET"])
def get_incidents():
    conn = get_db()
    rows = conn.execute("SELECT * FROM incidents ORDER BY CASE status WHEN 'ACTIVE' THEN 0 ELSE 1 END, risk_score DESC").fetchall()
    logs = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 25").fetchall()
    conn.close()

    incidents = [dict(r) for r in rows]
    total_raw = sum(i["duplicate_count"] for i in incidents)
    deduped_saved = total_raw - len(incidents)
    active_critical = sum(1 for i in incidents if i["status"] == "ACTIVE" and i["severity"] == "CRITICAL")
    contained = sum(1 for i in incidents if i["status"] == "CONTAINED")
    hours_saved = round((deduped_saved * 12) / 60.0, 1)

    mttc_samples = []
    for i in incidents:
        if i["status"] == "CONTAINED" and i.get("contained_at") and i.get("first_seen"):
            try:
                t1 = datetime.strptime(i["first_seen"], "%Y-%m-%d %H:%M:%S")
                t2 = datetime.strptime(i["contained_at"], "%Y-%m-%d %H:%M:%S")
                mttc_samples.append(max(1, int((t2 - t1).total_seconds())))
            except Exception:
                pass
    avg_mttc = f"{round(sum(mttc_samples) / len(mttc_samples))}s" if mttc_samples else "—"
    posture_score, posture_grade = compute_posture(incidents)

    return jsonify({
        "incidents": incidents,
        "audit_logs": [dict(l) for l in logs],
        "metrics": {
            "total_incidents": len(incidents),
            "raw_sightings": total_raw,
            "deduped_saved": deduped_saved,
            "active_critical": active_critical,
            "contained": contained,
            "hours_saved": hours_saved,
            "avg_mttc": avg_mttc,
            "posture_score": posture_score,
            "posture_grade": posture_grade
        }
    })

@app.route("/api/simulate-leak", methods=["POST"])
def simulate_leak():
    domains = ["finbank.in", "medcore.org", "cloudpay.co.in"]
    types = [
        ("Admin JWT Signing Secret", "CRITICAL_ADMIN", "jwt_sec_•••••"),
        ("AWS Production Key", "CRITICAL_ADMIN", "AKIA•••••••"),
        ("Database Root Password", "SERVICE_WRITE", "sql_p@ss_••••"),
        ("Internal Email Password", "STANDARD_USER", "mail_•••••••"),
    ]
    feeds = ["Onion Paste Dump", "Telegram Stealer Feed", "Public GitHub Gist", "ComboList #889"]

    if random.random() < 0.35:
        domain, ident, stype, priv, prev = (
            "finbank.in", "prod-deploy@finbank.in", "AWS Production Key", "CRITICAL_ADMIN", "AKIA•••••••X92Q"
        )
    else:
        domain = random.choice(domains)
        ident = f"{random.choice(['ops', 'auth', 'root', 'billing', 'dev'])}@{domain}"
        stype, priv, prefix = random.choice(types)
        suffix = ''.join(random.choices(string.ascii_uppercase + string.digits, k=4))
        prev = f"{prefix}{suffix}"

    feed = random.choice(feeds)
    incident, is_dup = ingest_record(domain, ident, prev, stype, feed, priv)
    return jsonify({
        "status": "ok",
        "incident": incident,
        "is_duplicate": is_dup
    })

@app.route("/api/bulk-ingest", methods=["POST"])
def bulk_ingest():
    payload = request.get_json(silent=True) or {}
    findings = payload.get("findings", [])
    domain = payload.get("domain", "uploaded-env.local")
    added = 0
    for f in findings:
        val = f.get("value", "")
        stype = f.get("secret_type", "Generic Env Secret")
        priv = f.get("privilege_level", "SERVICE_WRITE")
        ident = f.get("identifier", f"scanner@{domain}")
        ingest_record(domain, ident, mask_secret(val), stype, "Live .env Scanner", priv)
        added += 1
    return jsonify({"status": "ok", "ingested_count": added})

@app.route("/api/contain/<int:incident_id>", methods=["POST"])
def contain_incident(incident_id):
    conn = get_db()
    c = conn.cursor()
    row = c.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "Not found"}), 404

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    new_token = "rot_" + ''.join(random.choices(string.ascii_letters + string.digits, k=12))
    c.execute('''
        UPDATE incidents
        SET status = 'CONTAINED', rotated_token = ?, last_seen = ?, contained_at = ?
        WHERE id = ?
    ''', (new_token, now, now, incident_id))
    c.execute('''
        INSERT INTO audit_logs (incident_id, action, actor, timestamp)
        VALUES (?, ?, ?, ?)
    ''', (incident_id, f"CONTAINED: Rotated key ({new_token}) & invalidated all active sessions", "SecOps-Operator", now))
    conn.commit()
    conn.close()
    return jsonify({"status": "CONTAINED", "rotated_token": new_token})

@app.route("/api/contain-all-critical", methods=["POST"])
def contain_all_critical():
    conn = get_db()
    c = conn.cursor()
    rows = c.execute("SELECT id FROM incidents WHERE status = 'ACTIVE' AND severity = 'CRITICAL'").fetchall()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    count = 0
    for r in rows:
        new_token = "rot_" + ''.join(random.choices(string.ascii_letters + string.digits, k=12))
        c.execute("UPDATE incidents SET status = 'CONTAINED', rotated_token = ?, last_seen = ?, contained_at = ? WHERE id = ?",
                  (new_token, now, now, r["id"]))
        c.execute("INSERT INTO audit_logs (incident_id, action, actor, timestamp) VALUES (?, ?, ?, ?)",
                  (r["id"], f"BULK CONTAIN: Key rotated ({new_token}) & sessions revoked", "SecOps-Operator", now))
        count += 1
    conn.commit()
    conn.close()
    return jsonify({"contained_count": count})

if __name__ == "__main__":
    app.run(debug=True, port=5000)
