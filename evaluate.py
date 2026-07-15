"""
evaluate.py — Offline accuracy check for the Apex Shield detection engine.

Strategy:
  • Build a clean baseline from the first 28 days of logs (ground_truth_anomaly=0 only).
  • Score every event in the final 2 days (where the injected anomalies live).
  • Report precision/recall against the ground_truth_anomaly column.
"""

import sqlite3
import time
import detection_engine

DB_PATH = "bank_threat_demo.db"

def evaluate_performance():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    # ── Find the first injected anomaly timestamp ──────────────────────────
    cursor.execute("""
        SELECT MIN(timestamp) FROM access_logs WHERE ground_truth_anomaly = 1
    """)
    first_anomaly_ts = cursor.fetchone()[0]
    if not first_anomaly_ts:
        print("No anomaly rows found. Run generate_data.py first.")
        return

    print(f"First anomaly timestamp: {first_anomaly_ts}")
    print(f"Building baseline from logs BEFORE {first_anomaly_ts} …")

    # ── Build baseline from clean history (before anomalies start) ──────────
    detection_engine._caches_initialized = False
    detection_engine.initialize_caches(conn, baseline_before_ts=first_anomaly_ts)

    # ── Load eval window: last 2 days of logs (includes anomalies) ───────────
    cursor.execute("""
        SELECT log_id, user_id, timestamp, action, ticket_id, source_ip,
               device_id, target_account_id, txn_amount, ground_truth_anomaly
        FROM access_logs
        WHERE timestamp >= ?
        ORDER BY timestamp ASC
    """, (first_anomaly_ts,))
    cols = ['log_id','user_id','timestamp','action','ticket_id','source_ip',
            'device_id','target_account_id','txn_amount','ground_truth_anomaly']
    eval_logs = [dict(zip(cols, r)) for r in cursor.fetchall()]

    cursor.execute("SELECT COUNT(*) FROM access_logs WHERE ground_truth_anomaly=1")
    total_injected = cursor.fetchone()[0]

    print(f"Scoring {len(eval_logs)} events in the evaluation window "
          f"({total_injected} are ground-truth anomalies) …")

    tp = fp = tn = fn = 0
    caught, false_alarms = [], []
    anomaly_users_caught = set()

    start = time.time()
    for idx, log in enumerate(eval_logs):
        res = detection_engine.run_all_pillars(log, conn)
        is_anom  = (log['ground_truth_anomaly'] == 1)
        alerted  = (res['severity'] in ['MEDIUM', 'HIGH'])

        if is_anom and alerted:
            tp += 1
            anomaly_users_caught.add(log['user_id'])
            if len(caught) < 20:
                caught.append((log['log_id'], log['user_id'],
                               res['score'], res['severity'], res['reasons']))
        elif not is_anom and alerted:
            fp += 1
            if len(false_alarms) < 5:
                false_alarms.append((log['log_id'], log['user_id'],
                                     res['score'], res['severity'], res['reasons']))
        elif is_anom and not alerted:
            fn += 1
        else:
            tn += 1

    elapsed = time.time() - start

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall    = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1        = 2*precision*recall / (precision+recall) if (precision+recall) > 0 else 0.0
    fpr       = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    print(f"\n================ EVALUATION SUMMARY ================")
    print(f"Evaluation window logs:            {len(eval_logs)}")
    print(f"True Positives (caught anomalies): {tp} / {total_injected}")
    print(f"False Positives (false alarms):    {fp}")
    print(f"True Negatives:                    {tn}")
    print(f"False Negatives (missed):          {fn}")
    print(f"Precision:                         {precision:.1%}")
    print(f"Recall:                            {recall:.1%}")
    print(f"F1 Score:                          {f1:.1%}")
    print(f"False Positive Rate:               {fpr:.2%}")
    print(f"Evaluation time:                   {elapsed:.1f}s")
    print(f"Anomaly users caught:  {sorted(anomaly_users_caught)}")
    print(f"====================================================")

    print("\n--- CAUGHT ANOMALY DETAIL ---")
    for log_id, uid, score, sev, reasons in caught:
        print(f"  {log_id} | {uid} | {score} ({sev})")
        for r in reasons[:4]:
            print(f"    • {r}")

    print("\n--- FALSE ALARM DETAIL (first 5) ---")
    for log_id, uid, score, sev, reasons in false_alarms:
        print(f"  {log_id} | {uid} | {score} ({sev})")
        for r in reasons[:3]:
            print(f"    • {r}")

    conn.close()

if __name__ == "__main__":
    evaluate_performance()
