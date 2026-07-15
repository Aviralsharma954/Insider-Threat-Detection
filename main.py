import asyncio
import sqlite3
import json
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from typing import Optional
from fastapi import FastAPI, Request, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import detection_engine

# ── Pydantic models ──────────────────────────────────────────────────────────

class LogEvent(BaseModel):
    log_id: str
    user_id: str
    timestamp: str
    action: str
    ticket_id: Optional[str] = None
    source_ip: str
    device_id: str
    target_account_id: Optional[str] = None
    txn_amount: Optional[float] = None
    ground_truth_anomaly: Optional[int] = 0

class ResolutionBody(BaseModel):
    decision: str  # "false_positive" | "confirmed_risk" | "open"

# ── Background worker ─────────────────────────────────────────────────────────

async def background_worker(queue: asyncio.Queue, db_path: str):
    while True:
        event = await queue.get()
        try:
            conn = sqlite3.connect(db_path, check_same_thread=False)
            cursor = conn.cursor()

            # Ensure alerts table exists
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY,
                    user_id TEXT, user_name TEXT, role TEXT,
                    timestamp TEXT, score REAL, severity TEXT,
                    reasons TEXT, status TEXT DEFAULT 'open', log_id TEXT
                )
            """)

            # Run all 5 scoring pillars
            alert = detection_engine.run_all_pillars(event, conn)

            # Upsert log event
            cursor.execute("""
                INSERT OR REPLACE INTO access_logs
                (log_id, user_id, timestamp, action, ticket_id, source_ip,
                 device_id, target_account_id, txn_amount, ground_truth_anomaly)
                VALUES (?,?,?,?,?,?,?,?,?,?)
            """, (
                event['log_id'], event['user_id'], event['timestamp'],
                event['action'], event.get('ticket_id'), event['source_ip'],
                event['device_id'], event.get('target_account_id'),
                event.get('txn_amount'), event.get('ground_truth_anomaly', 0)
            ))

            # Persist alert if score > 50
            if alert['score'] > 50.0:
                cursor.execute("""
                    INSERT OR REPLACE INTO alerts
                    (alert_id, user_id, user_name, role, timestamp, score,
                     severity, reasons, status, log_id)
                    VALUES (?,?,?,?,?,?,?,?,?,?)
                """, (
                    f"ALT_{event['log_id'][-6:]}",
                    alert['user_id'], alert['user_name'], alert['role'],
                    alert['timestamp'], alert['score'], alert['severity'],
                    json.dumps(alert['reasons']), 'open', event['log_id']
                ))

            conn.commit()
            conn.close()

        except asyncio.CancelledError:
            queue.task_done()
            break
        except Exception as e:
            print(f"[worker] Error processing event: {e}")
        finally:
            queue.task_done()

# ── App lifespan ──────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    try:
        conn = sqlite3.connect(detection_engine.DB_PATH, check_same_thread=False)
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                alert_id TEXT PRIMARY KEY,
                user_id TEXT, user_name TEXT, role TEXT,
                timestamp TEXT, score REAL, severity TEXT,
                reasons TEXT, status TEXT DEFAULT 'open', log_id TEXT
            )
        """)
        conn.commit()
        print("[startup] Initialising in-memory detection caches...")
        detection_engine.initialize_caches(conn)
        print(f"[startup] Caches ready. {len(detection_engine._user_roles_cache)} users loaded.")
    except Exception as e:
        print(f"[startup] ERROR during initialisation: {e}")
        import traceback; traceback.print_exc()
        raise

    app.state.db_conn = conn
    app.state.queue   = asyncio.Queue()
    app.state.workers = [
        asyncio.create_task(background_worker(app.state.queue, detection_engine.DB_PATH))
        for _ in range(4)
    ]
    print("[OK] Apex Shield backend ready -- 4 worker coroutines active")
    yield

    # Shutdown
    for w in app.state.workers:
        w.cancel()
    if hasattr(app.state, 'db_conn'):
        app.state.db_conn.close()

# ── FastAPI app ────────────────────────────────────────────────────────────────

app = FastAPI(title="Apex Shield – Insider Threat Detection", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Endpoints ─────────────────────────────────────────────────────────────────

@app.post("/ingest/log")
async def ingest_log(event: LogEvent, request: Request):
    await request.app.state.queue.put(event.model_dump())
    return {"status": "enqueued", "log_id": event.log_id}

@app.get("/api/alerts/recent")
def get_recent_alerts(request: Request):
    cursor = request.app.state.db_conn.cursor()
    cursor.execute("""
        SELECT alert_id, user_id, user_name, role, timestamp,
               score, severity, reasons, status, log_id
        FROM alerts
        ORDER BY timestamp DESC, score DESC
        LIMIT 50
    """)
    cols = ['alert_id','user_id','user_name','role','timestamp',
            'score','severity','reasons','status','log_id']
    rows = cursor.fetchall()
    result = []
    for r in rows:
        d = dict(zip(cols, r))
        d['reasons'] = json.loads(d['reasons'])
        result.append(d)
    return result

@app.get("/api/users/{user_id}/profile")
def get_user_profile(user_id: str, request: Request):
    conn = request.app.state.db_conn
    cursor = conn.cursor()

    cursor.execute("SELECT name, role, home_branch, hire_date FROM users WHERE user_id=?", (user_id,))
    u = cursor.fetchone()
    if not u:
        raise HTTPException(status_code=404, detail="User not found")

    cursor.execute("""
        SELECT resignation_date, disciplinary_flag, role_change_date
        FROM hr_records WHERE user_id=?
    """, (user_id,))
    hr_row = cursor.fetchone()

    cursor.execute("""
        SELECT date(timestamp) as d, COUNT(*) as c
        FROM access_logs WHERE user_id=?
        GROUP BY d ORDER BY d ASC
    """, (user_id,))
    daily = [{"date": r[0], "count": r[1]} for r in cursor.fetchall()]

    cursor.execute("""
        SELECT CAST(strftime('%H', timestamp) AS INTEGER) as h, COUNT(*) as c
        FROM access_logs WHERE user_id=?
        GROUP BY h ORDER BY h ASC
    """, (user_id,))
    hours = [{"hour": r[0], "count": r[1]} for r in cursor.fetchall()]

    cursor.execute("""
        SELECT alert_id, score, severity, reasons, status, timestamp
        FROM alerts WHERE user_id=?
        ORDER BY timestamp DESC
    """, (user_id,))
    alerts = []
    for r in cursor.fetchall():
        alerts.append({
            "alert_id": r[0], "score": r[1], "severity": r[2],
            "reasons": json.loads(r[3]), "status": r[4], "timestamp": r[5]
        })

    return {
        "user_id": user_id, "name": u[0], "role": u[1],
        "home_branch": u[2], "hire_date": u[3],
        "hr": {
            "resignation_date": hr_row[0],
            "disciplinary_flag": bool(hr_row[1]),
            "role_change_date": hr_row[2]
        } if hr_row else None,
        "daily_activity": daily,
        "hour_distribution": hours,
        "alerts": alerts
    }

@app.post("/api/alerts/{alert_id}/resolve")
def resolve_alert(alert_id: str, body: ResolutionBody, request: Request):
    cursor = request.app.state.db_conn.cursor()
    cursor.execute("UPDATE alerts SET status=? WHERE alert_id=?", (body.decision, alert_id))
    request.app.state.db_conn.commit()
    return {"status": "resolved", "alert_id": alert_id, "decision": body.decision}

# ── Demo Replay ───────────────────────────────────────────────────────────────

async def _replay_worker(app):
    """Re-ingest the last 2 days of logs to simulate a live stream."""
    conn = sqlite3.connect(detection_engine.DB_PATH)
    cursor = conn.cursor()

    cursor.execute("SELECT MAX(timestamp) FROM access_logs")
    max_ts = cursor.fetchone()[0]
    if not max_ts:
        conn.close()
        return

    max_dt = datetime.strptime(max_ts, "%Y-%m-%d %H:%M:%S")
    replay_from = (max_dt - timedelta(days=2)).strftime("%Y-%m-%d %H:%M:%S")

    cursor.execute("""
        SELECT log_id, user_id, timestamp, action, ticket_id, source_ip,
               device_id, target_account_id, txn_amount, ground_truth_anomaly
        FROM access_logs WHERE timestamp >= ?
        ORDER BY timestamp ASC
    """, (replay_from,))
    cols = ['log_id','user_id','timestamp','action','ticket_id','source_ip',
            'device_id','target_account_id','txn_amount','ground_truth_anomaly']
    rows = [dict(zip(cols, r)) for r in cursor.fetchall()]
    log_ids = [r['log_id'] for r in rows]

    # Delete so we can re-ingest them
    if log_ids:
        placeholders = ','.join(['?'] * len(log_ids))
        cursor.execute(f"DELETE FROM access_logs WHERE log_id IN ({placeholders})", log_ids)
        cursor.execute(f"DELETE FROM alerts WHERE log_id IN ({placeholders})", log_ids)
        conn.commit()

    # Reset detection caches so they rebuild on the replay
    detection_engine._caches_initialized = False

    conn.close()

    print(f"[replay] streaming {len(rows)} log events...")
    for row in rows:
        await app.state.queue.put(row)
        await asyncio.sleep(0.15)          # 150 ms between events for live-feed effect
    print("[replay] done")

@app.post("/demo/replay")
def start_demo_replay(background_tasks: BackgroundTasks, request: Request):
    background_tasks.add_task(_replay_worker, request.app)
    return {"status": "replay_started"}
