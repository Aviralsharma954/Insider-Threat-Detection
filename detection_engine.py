import sqlite3
import pandas as pd
import numpy as np
import networkx as nx
from datetime import datetime, timedelta
from sklearn.ensemble import IsolationForest

DB_PATH = "bank_threat_demo.db"

# Global Caches for High-Performance In-Memory Detection
_user_roles_cache = {}
_user_names_cache = {}
_user_hr_cache = {}        # user_id -> hr_record (dict with resignation_date_obj)
_user_badges_cache = {}    # user_id -> list of badge swipes (dicts with swipe_time_obj)
_user_history_cache = {}   # user_id -> list of access logs (dicts with datetime_obj)
_user_accounts_cache = {}
_user_ips_cache = {}
_user_devices_cache = {}
_user_hours_cache = {}
_user_iforest_cache = {}
_peer_features_cache = {}
_role_centroids_cache = {}
_role_max_dist_cache = {}
_caches_initialized = False

def get_branch_from_ip(ip):
    if not ip:
        return "Unknown"
    if ip.startswith("10.0.1.") or ip.startswith("10.0.2."):
        return "HQ"
    elif ip.startswith("192.168.1."):
        return "Branch_North"
    elif ip.startswith("192.168.2."):
        return "Branch_South"
    elif ip.startswith("192.168.3."):
        return "Branch_East"
    elif ip.startswith("192.168.4."):
        return "Branch_West"
    else:
        return "Remote"

def initialize_caches(conn, baseline_before_ts=None):
    """Build all in-memory caches.
    If baseline_before_ts is provided (ISO timestamp string), only access logs
    BEFORE that timestamp are used to build the normal baseline.  This lets
    evaluate.py train on clean history and then score anomaly-period events.
    """
    global _caches_initialized
    cursor = conn.cursor()
    
    # Check if tables exist
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='users'")
    if not cursor.fetchone():
        return
        
    # Clear existing caches
    _user_roles_cache.clear()
    _user_names_cache.clear()
    _user_hr_cache.clear()
    _user_badges_cache.clear()
    _user_history_cache.clear()
    _user_accounts_cache.clear()
    _user_ips_cache.clear()
    _user_devices_cache.clear()
    _user_hours_cache.clear()
    _user_iforest_cache.clear()
    _peer_features_cache.clear()
    _role_centroids_cache.clear()
    _role_max_dist_cache.clear()
    
    # 1. Load users metadata
    cursor.execute("SELECT user_id, role, name FROM users")
    users = cursor.fetchall()
    for uid, role, name in users:
        _user_roles_cache[uid] = role
        _user_names_cache[uid] = name
        _user_history_cache[uid] = []
        _user_accounts_cache[uid] = set()
        _user_ips_cache[uid] = set()
        _user_devices_cache[uid] = set()
        _user_hours_cache[uid] = []
        _user_badges_cache[uid] = []
        
    # 2. Load HR records
    cursor.execute("SELECT user_id, resignation_date, disciplinary_flag, role_change_date FROM hr_records")
    hr_cols = ['user_id', 'resignation_date', 'disciplinary_flag', 'role_change_date']
    for row in cursor.fetchall():
        hr = dict(zip(hr_cols, row))
        uid = hr['user_id']
        if hr.get('resignation_date'):
            try:
                hr['resignation_date_obj'] = datetime.strptime(hr['resignation_date'], "%Y-%m-%d")
            except Exception:
                hr['resignation_date_obj'] = None
        else:
            hr['resignation_date_obj'] = None
        _user_hr_cache[uid] = hr
        
    # 3. Load Badge logs
    cursor.execute("SELECT user_id, swipe_time, branch FROM badge_logs")
    for uid, swipe_time_str, branch in cursor.fetchall():
        if uid not in _user_badges_cache:
            _user_badges_cache[uid] = []
        try:
            swipe_time_obj = datetime.strptime(swipe_time_str, "%Y-%m-%d %H:%M:%S")
        except Exception:
            continue
        _user_badges_cache[uid].append({
            'user_id': uid,
            'swipe_time': swipe_time_str,
            'swipe_time_obj': swipe_time_obj,
            'branch': branch
        })
        
    # 4. Load access logs sorted by timestamp (baseline window only)
    if baseline_before_ts:
        cursor.execute("""
            SELECT log_id, user_id, timestamp, action, ticket_id, source_ip,
                   device_id, target_account_id, txn_amount
            FROM access_logs
            WHERE timestamp < ?
            ORDER BY timestamp ASC
        """, (baseline_before_ts,))
    else:
        cursor.execute("""
            SELECT log_id, user_id, timestamp, action, ticket_id, source_ip,
                   device_id, target_account_id, txn_amount
            FROM access_logs
            ORDER BY timestamp ASC
        """)

    cols = ['log_id', 'user_id', 'timestamp', 'action', 'ticket_id', 'source_ip', 'device_id', 'target_account_id', 'txn_amount']
    all_logs = [dict(zip(cols, row)) for row in cursor.fetchall()]
    
    for log in all_logs:
        uid = log['user_id']
        if uid not in _user_history_cache:
            continue
        try:
            dt = datetime.strptime(log['timestamp'], "%Y-%m-%d %H:%M:%S")
            log['datetime_obj'] = dt
        except Exception:
            continue
            
        _user_history_cache[uid].append(log)
        _user_hours_cache[uid].append(dt.hour)
        if log.get('target_account_id'):
            _user_accounts_cache[uid].add(log['target_account_id'])
        if log.get('source_ip'):
            _user_ips_cache[uid].add(log['source_ip'])
        if log.get('device_id'):
            _user_devices_cache[uid].add(log['device_id'])
            
    # 5. Fit Isolation Forests and compute baseline features
    user_features = []
    for uid, role, name in users:
        hist = _user_history_cache[uid]
        hours = _user_hours_cache[uid]
        avg_hour = np.mean(hours) if hours else 12.0
        
        # Calculate active days
        dates = {h['datetime_obj'].date() for h in hist if 'datetime_obj' in h}
        active_days = len(dates) if dates else 1
        
        txns = [h for h in hist if h['action'] == 'approve_txn']
        txn_rate = len(txns) / active_days
        
        accs = _user_accounts_cache[uid]
        acc_rate = len(accs) / active_days
        
        _peer_features_cache[uid] = {
            'avg_login_hour': avg_hour,
            'txn_count_per_day': txn_rate,
            'distinct_accounts_per_day': acc_rate
        }
        user_features.append((uid, role, avg_hour, txn_rate, acc_rate))
        
        # Fit IsolationForest using linear sliding window
        if len(hist) >= 15:
            features_list = []
            left = 0
            left_day = 0
            q_cnt = 0
            t_vol = 0.0
            
            for right in range(len(hist)):
                h_right = hist[right]
                t_right = h_right['datetime_obj']
                
                if h_right.get('action') == 'query':
                    q_cnt += 1
                if h_right.get('action') == 'approve_txn' and h_right.get('txn_amount') is not None:
                    t_vol += h_right['txn_amount']
                    
                # Slide 1-hour lookback window
                limit_time = t_right - timedelta(hours=1)
                while left < right and hist[left]['datetime_obj'] < limit_time:
                    h_left = hist[left]
                    if h_left.get('action') == 'query':
                        q_cnt -= 1
                    if h_left.get('action') == 'approve_txn' and h_left.get('txn_amount') is not None:
                        t_vol -= h_left['txn_amount']
                    left += 1
                    
                # Slide start of day window
                day_start = t_right.replace(hour=0, minute=0, second=0)
                while left_day < right and hist[left_day]['datetime_obj'] < day_start:
                    left_day += 1
                    
                # Compute distinct accounts today
                distinct_accs = {hist[k]['target_account_id'] for k in range(left_day, right + 1) if hist[k].get('target_account_id')}
                
                features_list.append([q_cnt, t_vol, len(distinct_accs), t_right.hour])
                
            if features_list:
                X = np.array(features_list)
                clf = IsolationForest(n_estimators=50, random_state=42)
                clf.fit(X)
                _user_iforest_cache[uid] = clf
            
    # Compute role centroids and max distances
    df = pd.DataFrame(user_features, columns=['user_id', 'role', 'avg_login_hour', 'txn_count_per_day', 'distinct_accounts_per_day'])
    feature_cols = ['avg_login_hour', 'txn_count_per_day', 'distinct_accounts_per_day']
    
    for role in df['role'].unique():
        role_df = df[df['role'] == role]
        centroid = role_df[feature_cols].mean().values
        _role_centroids_cache[role] = centroid
        
        distances = []
        for _, row in role_df.iterrows():
            vec = row[feature_cols].values
            distances.append(np.linalg.norm(vec - centroid))
        _role_max_dist_cache[role] = max(distances) if distances else 0.0
        
    _caches_initialized = True

def update_caches_with_event(event):
    uid = event['user_id']
    if 'datetime_obj' not in event:
        try:
            event['datetime_obj'] = datetime.strptime(event['timestamp'], "%Y-%m-%d %H:%M:%S")
        except Exception:
            event['datetime_obj'] = datetime.now()
            
    if uid not in _user_history_cache:
        _user_history_cache[uid] = []
        _user_accounts_cache[uid] = set()
        _user_ips_cache[uid] = set()
        _user_devices_cache[uid] = set()
        _user_hours_cache[uid] = []
        _peer_features_cache[uid] = {
            'avg_login_hour': event['datetime_obj'].hour,
            'txn_count_per_day': 0.0,
            'distinct_accounts_per_day': 0.0
        }
        
    _user_history_cache[uid].append(event)
    _user_hours_cache[uid].append(event['datetime_obj'].hour)
    if event.get('target_account_id'):
        _user_accounts_cache[uid].add(event['target_account_id'])
    if event.get('source_ip'):
        _user_ips_cache[uid].add(event['source_ip'])
    if event.get('device_id'):
        _user_devices_cache[uid].add(event['device_id'])

def score_log_rules_and_ml(event, user_id, event_time):
    reasons = []
    rule_score = 0.0
    
    if not event.get('ticket_id'):
        rule_score += 25.0
        reasons.append("Missing ticket ID on access event (+25)")
        
    hours = _user_hours_cache.get(user_id, [])
    ips = _user_ips_cache.get(user_id, set())
    devices = _user_devices_cache.get(user_id, set())
    
    off_hours = False
    if len(hours) >= 10:
        p10 = np.percentile(hours, 10)
        p90 = np.percentile(hours, 90)
        if event_time.hour < p10 or event_time.hour > p90:
            off_hours = True
    else:
        if event_time.hour < 8 or event_time.hour >= 18:
            off_hours = True
            
    if off_hours:
        rule_score += 20.0
        reasons.append(f"Access outside typical hours (hour: {event_time.hour}) (+20)")
        
    new_ip_dev = False
    if len(ips) > 0 and event.get('source_ip') not in ips:
        new_ip_dev = True
    if len(devices) > 0 and event.get('device_id') not in devices:
        new_ip_dev = True
        
    if new_ip_dev:
        rule_score += 15.0
        reasons.append(f"Access from unusual/new IP ({event.get('source_ip')}) or Device ({event.get('device_id')}) (+15)")

    ml_score = 0.0
    clf = _user_iforest_cache.get(user_id)
    hist = _user_history_cache.get(user_id, [])
    
    if clf and len(hist) >= 15:
        one_hour_ago = event_time - timedelta(hours=1)
        day_start = event_time.replace(hour=0, minute=0, second=0)
        
        curr_q_cnt = 0
        curr_t_vol = 0.0
        curr_accs = set()
        
        for h in hist:
            h_time = h.get('datetime_obj')
            if not h_time:
                continue
            if one_hour_ago <= h_time <= event_time:
                if h.get('action') == 'query':
                    curr_q_cnt += 1
                if h.get('action') == 'approve_txn' and h.get('txn_amount') is not None:
                    curr_t_vol += h['txn_amount']
            if day_start <= h_time <= event_time:
                if h.get('target_account_id'):
                    curr_accs.add(h['target_account_id'])
                    
        curr_features = [curr_q_cnt, curr_t_vol, len(curr_accs), event_time.hour]
        
        decision_val = clf.decision_function([curr_features])[0]
        if decision_val < 0:
            ml_score = min(40.0, abs(decision_val) * 200.0)
            reasons.append(f"Tabular ML anomaly detected via IsolationForest (score: {abs(decision_val):.2f})")
            
    combined_score = min(100.0, rule_score + ml_score)
    return combined_score, reasons

def score_physical_digital_mismatch(event, user_id, event_time):
    user_swipes = _user_badges_cache.get(user_id, [])
    if not user_swipes:
        return 95.0, ["Digital log registered with no physical badge records for this employee"]

    # Group swipes by date, find daily min/max window (badge-in to badge-out)
    event_date = event_time.date()
    day_swipes = [s for s in user_swipes if s['swipe_time_obj'].date() == event_date]

    if not day_swipes:
        # No badge entry at all on this day - ghost access
        return 95.0, [f"Digital activity on {event_date} with no physical badge entry recorded for that day"]

    # Check if event_time falls within [earliest_swipe - 30min, latest_swipe + 30min]
    day_times = [s['swipe_time_obj'] for s in day_swipes]
    window_start = min(day_times) - timedelta(minutes=30)
    window_end   = max(day_times) + timedelta(minutes=30)

    if event_time < window_start or event_time > window_end:
        return 90.0, [f"Digital activity at {event_time.strftime('%H:%M')} is outside badge presence window ({min(day_times).strftime('%H:%M')}-{max(day_times).strftime('%H:%M')}) on {event_date}"]

    # Check IP branch vs badge branch (location mismatch)
    ip_branch = get_branch_from_ip(event.get('source_ip'))
    swipe_branch = day_swipes[0]['branch']

    if ip_branch not in ("Remote", "Unknown") and ip_branch != swipe_branch:
        return 90.0, [f"Location mismatch: IP branch is {ip_branch} but physical badge was swiped at {swipe_branch}"]

    return 0.0, []

def score_graph_anomaly(event, user_id):
    target_account = event.get('target_account_id')
    if not target_account:
        return 0.0, []

    normal_accounts = _user_accounts_cache.get(user_id, set())
    hist_len = len(_user_history_cache.get(user_id, []))

    # Only apply graph anomaly when user has sufficient historical baseline (100+ events)
    # Prevents early-history false positives when the account set is still building up
    if hist_len < 100:
        return 0.0, []

    if len(normal_accounts) > 0 and target_account not in normal_accounts:
        return 100.0, [f"Access to new account ({target_account}) not in user's historical 30-day baseline ({hist_len} prior events)"]

    return 0.0, []

def score_peer_cluster_deviation(user_id, role):
    if not role or user_id not in _peer_features_cache:
        return 0.0, []

    # Only apply peer scoring when user has enough baseline events
    hist_len = len(_user_history_cache.get(user_id, []))
    if hist_len < 50:
        return 0.0, []

    user_feat = _peer_features_cache[user_id]
    feature_cols = ['avg_login_hour', 'txn_count_per_day', 'distinct_accounts_per_day']
    user_vector = np.array([user_feat[c] for c in feature_cols])

    centroid = _role_centroids_cache.get(role)
    max_dist = _role_max_dist_cache.get(role, 0.0)

    if centroid is None or max_dist == 0.0:
        return 0.0, []

    distance = np.linalg.norm(user_vector - centroid)
    score = (distance / max_dist) * 100.0
    score = min(100.0, score)

    reasons = []
    if score > 80.0:
        reasons.append(f"High deviation ({score:.1f}/100) from peer role ({role}) centroid on baseline activity")

    return score, reasons

def get_hr_risk_multiplier(user_id, event_time):
    hr = _user_hr_cache.get(user_id)
    if not hr:
        return 1.0, []
        
    multiplier = 1.0
    reasons = []
    
    res_date = hr.get('resignation_date_obj')
    if res_date:
        diff_days = abs((event_time - res_date).days)
        if diff_days <= 60:
            multiplier = max(multiplier, 2.5)
            reasons.append(f"HR Alert: Log event is within 60 days of resignation date ({hr['resignation_date']}) [x2.5 multiplier]")
            
    if hr.get('disciplinary_flag') == 1:
        multiplier = max(multiplier, 1.8)
        reasons.append("HR Alert: Employee has an active disciplinary action flag [x1.8 multiplier]")
        
    return multiplier, reasons

def fuse_scores(log_score, physical_score, graph_score, peer_score, privilege_score, hr_multiplier):
    combined = (log_score * 0.30 +
                physical_score * 0.20 +
                graph_score * 0.20 +
                peer_score * 0.20 +
                privilege_score * 0.10) * hr_multiplier
                
    combined = min(100.0, combined)
    severity = "HIGH" if combined > 80 else "MEDIUM" if combined > 50 else "LOW"
    return combined, severity

def run_all_pillars(event, conn):
    global _caches_initialized
    if not _caches_initialized:
        initialize_caches(conn)
        
    user_id = event['user_id']
    timestamp = event['timestamp']
    
    # Parse event time
    if 'datetime_obj' in event:
        event_time = event['datetime_obj']
    else:
        try:
            event_time = datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S")
            event['datetime_obj'] = event_time
        except Exception:
            event_time = datetime.now()
            event['datetime_obj'] = event_time
            
    # Resolve metadata from in-memory caches
    role = _user_roles_cache.get(user_id, "Unknown")
    name = _user_names_cache.get(user_id, "Unknown")
    
    # 1. Log rules & ML
    log_score, log_reasons = score_log_rules_and_ml(event, user_id, event_time)
    
    # 2. Physical-digital mismatch
    physical_score, physical_reasons = score_physical_digital_mismatch(event, user_id, event_time)
    
    # 3. Graph anomaly
    graph_score, graph_reasons = score_graph_anomaly(event, user_id)
    
    # 4. Peer cluster deviation
    peer_score, peer_reasons = score_peer_cluster_deviation(user_id, role)
    
    # 5. Privilege Escalation score
    privilege_score = 0.0
    privilege_reasons = []
    if event.get('action') == 'grant_privilege' and event.get('target_account_id') == user_id:
        privilege_score = 100.0
        privilege_reasons.append("Self-escalation detected: user granted privileges to themselves (+100)")
    elif event.get('action') in ['grant_privilege', 'reset_password'] and not event.get('ticket_id'):
        privilege_score = 50.0
        privilege_reasons.append(f"Privileged action ({event['action']}) performed without ticket ID (+50)")
        
    # HR Risk multiplier
    hr_multiplier, hr_reasons = get_hr_risk_multiplier(user_id, event_time)
    
    # Fuse
    combined, severity = fuse_scores(log_score, physical_score, graph_score, peer_score, privilege_score, hr_multiplier)
    
    # Gather reasons
    all_reasons = []
    if log_score > 0:
        all_reasons.extend(log_reasons)
    if physical_score > 0:
        all_reasons.extend(physical_reasons)
    if graph_score > 0:
        all_reasons.extend(graph_reasons)
    if peer_score > 70.0:
        all_reasons.extend(peer_reasons)
    if privilege_score > 0:
        all_reasons.extend(privilege_reasons)
    if hr_multiplier > 1.0:
        all_reasons.extend(hr_reasons)
        
    # Update cache dynamically with the new event
    update_caches_with_event(event)
    
    return {
        "user_id": user_id,
        "user_name": name,
        "role": role,
        "timestamp": timestamp,
        "score": round(combined, 1),
        "severity": severity,
        "reasons": all_reasons
    }
