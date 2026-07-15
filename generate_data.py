import sqlite3
import random
import pandas as pd
import numpy as np
from datetime import datetime, timedelta
from faker import Faker

# Initialize Faker with seed for reproducibility
fake = Faker()
Faker.seed(42)
random.seed(42)
np.random.seed(42)

DB_PATH = "bank_threat_demo.db"

# List of typical roles and their profiles
ROLES = ["DBA", "teller", "branch_manager", "admin"]
BRANCHES = ["HQ", "Branch_North", "Branch_South", "Branch_East", "Branch_West"]
ACTIONS = ["query", "approve_txn", "export_data", "reset_password", "grant_privilege"]

def create_db_schema(conn):
    cursor = conn.cursor()
    
    cursor.execute("DROP TABLE IF EXISTS users")
    cursor.execute("DROP TABLE IF EXISTS access_logs")
    cursor.execute("DROP TABLE IF EXISTS badge_logs")
    cursor.execute("DROP TABLE IF EXISTS hr_records")
    
    cursor.execute("""
    CREATE TABLE users (
        user_id TEXT PRIMARY KEY,
        name TEXT,
        role TEXT,
        home_branch TEXT,
        hire_date TEXT
    )
    """)
    
    cursor.execute("""
    CREATE TABLE access_logs (
        log_id TEXT PRIMARY KEY,
        user_id TEXT,
        timestamp TEXT,
        action TEXT,
        ticket_id TEXT,
        source_ip TEXT,
        device_id TEXT,
        target_account_id TEXT,
        txn_amount REAL,
        ground_truth_anomaly INTEGER
    )
    """)
    
    cursor.execute("""
    CREATE TABLE badge_logs (
        badge_id TEXT PRIMARY KEY,
        user_id TEXT,
        swipe_time TEXT,
        branch TEXT,
        floor TEXT
    )
    """)
    
    cursor.execute("""
    CREATE TABLE hr_records (
        user_id TEXT PRIMARY KEY,
        resignation_date TEXT,
        disciplinary_flag INTEGER,
        role_change_date TEXT
    )
    """)
    
    conn.commit()

def generate_synthetic_data():
    conn = sqlite3.connect(DB_PATH)
    create_db_schema(conn)
    
    # 1. Generate ~25 Users
    users = []
    user_ids = [f"USR_{i:03d}" for i in range(1, 26)]
    
    # Pre-determined roles to make sure we have a good distribution
    role_dist = ["DBA"] * 3 + ["teller"] * 12 + ["branch_manager"] * 6 + ["admin"] * 4
    
    for i, user_id in enumerate(user_ids):
        role = role_dist[i]
        name = fake.name()
        # DBA/Admin work at HQ mostly. Tellers/Managers work at branches.
        home_branch = "HQ" if role in ["DBA", "admin"] else random.choice(BRANCHES[1:])
        hire_date = (datetime.now() - timedelta(days=random.randint(365, 3650))).strftime("%Y-%m-%d")
        users.append((user_id, name, role, home_branch, hire_date))
        
    cursor = conn.cursor()
    cursor.executemany("INSERT INTO users VALUES (?, ?, ?, ?, ?)", users)
    conn.commit()
    
    # 2. Generate HR Records
    hr_records = []
    # Most employees have resignation_date = NULL, disciplinary_flag = 0, role_change_date = NULL
    for user_id, name, role, home_branch, hire_date in users:
        hr_records.append((user_id, None, 0, None))
        
    # We will inject some custom values in HR records later for anomalies.
    
    # 3. Generate normal access logs and badge logs
    # Normal behavior spans over 30 days
    start_date = datetime.now() - timedelta(days=30)
    
    access_logs = []
    badge_logs = []
    
    # Typical IPs and Devices per user
    user_ips = {}
    user_devices = {}
    for user_id, _, role, home_branch, _ in users:
        if role in ["DBA", "admin"]:
            # HQ IPs
            user_ips[user_id] = [f"10.0.1.{random.randint(10, 250)}" for _ in range(2)]
        else:
            # Branch IPs (different subnet per branch)
            b_idx = BRANCHES.index(home_branch)
            user_ips[user_id] = [f"192.168.{b_idx}.{random.randint(10, 250)}" for _ in range(2)]
        user_devices[user_id] = [f"DEV_{user_id[-3:]}_{random.choice(['A', 'B'])}"]

    log_id_counter = 1
    badge_id_counter = 1
    
    # Accounts that are accessed normally (shared pool)
    accounts = [f"ACC_{random.randint(100000, 999999)}" for _ in range(500)]
    
    # Generate ~5,000 logs of normal behavior
    for day in range(30):
        current_day = start_date + timedelta(days=day)
        # Skip weekends for branches, but maybe DBAs/Admins do a tiny bit of weekend work
        is_weekend = current_day.weekday() >= 5
        
        for user_id, name, role, home_branch, hire_date in users:
            # DBA/Admin check
            if is_weekend and role not in ["DBA", "admin"]:
                continue
            if is_weekend and random.random() > 0.1: # 10% chance for DBA/Admin on weekend
                continue
                
            # Number of events per day
            if role == "teller":
                num_events = random.randint(15, 25)
            elif role == "DBA":
                num_events = random.randint(30, 50)
            elif role == "branch_manager":
                num_events = random.randint(10, 20)
            else: # admin
                num_events = random.randint(5, 15)
                
            # Typical work hours: Tellers 8-17, Branch Managers 8-18, DBA/Admin 8-18
            work_start = 8
            work_end = 17 if role == "teller" else 18
            
            # Badge Swipe In
            if not is_weekend:
                swipe_in_time = current_day.replace(hour=work_start, minute=random.randint(0, 45), second=random.randint(0, 59))
                badge_logs.append((
                    f"BDG_{badge_id_counter:06d}",
                    user_id,
                    swipe_in_time.strftime("%Y-%m-%d %H:%M:%S"),
                    home_branch,
                    "Floor_1" if role == "teller" else "Floor_2"
                ))
                badge_id_counter += 1
                
                # Badge Swipe Out
                swipe_out_time = current_day.replace(hour=work_end, minute=random.randint(0, 45), second=random.randint(0, 59))
                badge_logs.append((
                    f"BDG_{badge_id_counter:06d}",
                    user_id,
                    swipe_out_time.strftime("%Y-%m-%d %H:%M:%S"),
                    home_branch,
                    "Floor_1" if role == "teller" else "Floor_2"
                ))
                badge_id_counter += 1
            
            for _ in range(num_events):
                # Log hour during work hours
                log_hour = random.randint(work_start, work_end - 1)
                log_minute = random.randint(0, 59)
                log_time = current_day.replace(hour=log_hour, minute=log_minute, second=random.randint(0, 59))
                
                # Action distribution
                if role == "teller":
                    action = random.choice(["query"] * 7 + ["approve_txn"] * 3)
                elif role == "DBA":
                    action = random.choice(["query"] * 8 + ["export_data"] * 1 + ["reset_password"] * 1)
                elif role == "branch_manager":
                    action = random.choice(["query"] * 6 + ["approve_txn"] * 3 + ["export_data"] * 1)
                else: # admin
                    action = random.choice(["query"] * 4 + ["reset_password"] * 4 + ["grant_privilege"] * 2)
                    
                # Ticket ID rate (ticket_id nullable)
                # Tellers/Branch Managers have tickets 90% of the time, DBA/Admin 40% of the time
                ticket_id = f"TCK-{random.randint(10000, 99999)}" if random.random() < (0.9 if role in ["teller", "branch_manager"] else 0.4) else None
                
                # Transaction Amount
                txn_amount = None
                if action == "approve_txn":
                    if role == "teller":
                        txn_amount = round(random.uniform(50, 9500), 2) # under $10,000
                    elif role == "branch_manager":
                        txn_amount = round(random.uniform(5000, 48000), 2) # under $50,000
                        
                target_account = random.choice(accounts)
                
                access_logs.append((
                    f"LOG_{log_id_counter:06d}",
                    user_id,
                    log_time.strftime("%Y-%m-%d %H:%M:%S"),
                    action,
                    ticket_id,
                    random.choice(user_ips[user_id]),
                    random.choice(user_devices[user_id]),
                    target_account,
                    txn_amount,
                    0 # ground_truth_anomaly
                ))
                log_id_counter += 1

    print(f"Generated {len(access_logs)} normal access logs.")
    print(f"Generated {len(badge_logs)} normal badge logs.")
    
    # 4. Inject 15-20 Labeled Anomalies in the last 2 days
    # Let's target specific users for specific anomalies to be deterministic and reproducible.
    
    # Day 29 & 30 for anomalies
    anomaly_base_time = start_date + timedelta(days=29)
    
    # Anomaly 1: access with no ticket_id on a sensitive account
    # User USR_004 (teller) accesses sensitive account ACC_SENSITIVE with NO ticket_id
    sensitive_account = "ACC_SENSITIVE_999"
    log_time_1 = anomaly_base_time.replace(hour=11, minute=20, second=15)
    access_logs.append((
        f"LOG_{log_id_counter:06d}",
        "USR_004",
        log_time_1.strftime("%Y-%m-%d %H:%M:%S"),
        "query",
        None, # No ticket
        user_ips["USR_004"][0],
        user_devices["USR_004"][0],
        sensitive_account,
        None,
        1 # ground_truth_anomaly
    ))
    log_id_counter += 1
    
    # Anomaly 2: login at 2-4am from a new/unusual IP
    # User USR_001 (DBA) logs in at 3:15 AM from IP 198.51.100.42 (unusual IP for HQ DBA)
    log_time_2 = anomaly_base_time.replace(hour=3, minute=15, second=45)
    access_logs.append((
        f"LOG_{log_id_counter:06d}",
        "USR_001",
        log_time_2.strftime("%Y-%m-%d %H:%M:%S"),
        "query",
        "TCK-88123",
        "198.51.100.42",
        "DEV_UNUSUAL_99",
        random.choice(accounts),
        None,
        1 # ground_truth_anomaly
    ))
    log_id_counter += 1
    
    # Anomaly 3: user with query volume 5-10x their normal average
    # User USR_002 (DBA) normal query volume is ~40/day. We will inject 250 queries within a single hour (14:00 to 15:00)
    log_time_3_base = anomaly_base_time.replace(hour=14, minute=0, second=0)
    for q_idx in range(250):
        log_time_q = log_time_3_base + timedelta(seconds=q_idx * 14)
        access_logs.append((
            f"LOG_{log_id_counter:06d}",
            "USR_002",
            log_time_q.strftime("%Y-%m-%d %H:%M:%S"),
            "query",
            "TCK-VOLUME",
            user_ips["USR_002"][0],
            user_devices["USR_002"][0],
            random.choice(accounts),
            None,
            1 # ground_truth_anomaly
        ))
        log_id_counter += 1
        
    # Anomaly 4: rapid sequence of >=5 small transactions within 10 minutes, each just under a plausible approval threshold
    # User USR_005 (teller) limit is $10,000. Inject 6 approvals of $9,800, $9,950, $9,900, $9,750, $9,990, $9,850 between 15:00 and 15:08.
    log_time_4_base = anomaly_base_time.replace(hour=15, minute=0, second=0)
    amounts = [9800.0, 9950.0, 9900.0, 9750.0, 9990.0, 9850.0]
    for idx, amt in enumerate(amounts):
        log_time_a = log_time_4_base + timedelta(minutes=idx, seconds=random.randint(0, 50))
        access_logs.append((
            f"LOG_{log_id_counter:06d}",
            "USR_005",
            log_time_a.strftime("%Y-%m-%d %H:%M:%S"),
            "approve_txn",
            f"TCK-SPLIT-{idx}",
            user_ips["USR_005"][0],
            user_devices["USR_005"][0],
            random.choice(accounts),
            amt,
            1 # ground_truth_anomaly
        ))
        log_id_counter += 1
        
    # Anomaly 5: user with a role_change_date > 30 days ago who still has old-role access patterns
    # User USR_006 (promoted from teller to branch_manager 45 days ago)
    # We will set their role to 'branch_manager' in users table, but update their HR record to show role_change_date = 45 days ago.
    # We will inject 20 teller-sized txns ($100-$500) for USR_006 on day 30.
    log_time_5_base = anomaly_base_time.replace(hour=10, minute=0, second=0)
    for idx in range(20):
        log_time_a = log_time_5_base + timedelta(minutes=idx * 5)
        access_logs.append((
            f"LOG_{log_id_counter:06d}",
            "USR_006",
            log_time_a.strftime("%Y-%m-%d %H:%M:%S"),
            "approve_txn",
            f"TCK-ROLE-{idx}",
            user_ips["USR_006"][0],
            user_devices["USR_006"][0],
            random.choice(accounts),
            250.0, # Teller size
            1 # ground_truth_anomaly
        ))
        log_id_counter += 1
        
    # Update USR_006's HR record to have role_change_date
    role_change_dt = (datetime.now() - timedelta(days=45)).strftime("%Y-%m-%d")
    
    # Anomaly 6: a grant_privilege action where the target is the same as the actor (self-escalation)
    # User USR_022 (admin) performs grant_privilege target_account_id = USR_022
    log_time_6 = anomaly_base_time.replace(hour=16, minute=45, second=10)
    access_logs.append((
        f"LOG_{log_id_counter:06d}",
        "USR_022",
        log_time_6.strftime("%Y-%m-%d %H:%M:%S"),
        "grant_privilege",
        None,
        user_ips["USR_022"][0],
        user_devices["USR_022"][0],
        "USR_022", # Self target
        None,
        1 # ground_truth_anomaly
    ))
    log_id_counter += 1
    
    # Anomaly 7: at least 2 users whose access_logs show digital activity with no matching badge_logs entry in the same time window
    # User USR_007 (teller) and USR_008 (teller)
    # Inject digital activity for USR_007 on day 29, but do NOT add a badge log entry for that day at all.
    # Inject digital activity for USR_008 on day 30, but do NOT add a badge log entry.
    log_time_7a = anomaly_base_time.replace(hour=22, minute=15, second=0)
    access_logs.append((
        f"LOG_{log_id_counter:06d}",
        "USR_007",
        log_time_7a.strftime("%Y-%m-%d %H:%M:%S"),
        "query",
        "TCK-BADGE-1",
        user_ips["USR_007"][0],
        user_devices["USR_007"][0],
        random.choice(accounts),
        None,
        1 # ground_truth_anomaly
    ))
    log_id_counter += 1
    
    log_time_7b = anomaly_base_time.replace(hour=11, minute=30, second=0)
    access_logs.append((
        f"LOG_{log_id_counter:06d}",
        "USR_008",
        log_time_7b.strftime("%Y-%m-%d %H:%M:%S"),
        "query",
        "TCK-BADGE-2",
        user_ips["USR_008"][0],
        user_devices["USR_008"][0],
        random.choice(accounts),
        None,
        1 # ground_truth_anomaly
    ))
    log_id_counter += 1
    
    # Anomaly 8: at least 1 user whose access continues after their resignation_date
    # User USR_009 (teller) resigned 5 days ago (Day 25).
    resignation_dt = (datetime.now() - timedelta(days=5)).strftime("%Y-%m-%d")
    log_time_8 = anomaly_base_time.replace(hour=10, minute=45, second=0)
    access_logs.append((
        f"LOG_{log_id_counter:06d}",
        "USR_009",
        log_time_8.strftime("%Y-%m-%d %H:%M:%S"),
        "query",
        "TCK-POST-RESIGN",
        user_ips["USR_009"][0],
        user_devices["USR_009"][0],
        random.choice(accounts),
        None,
        1 # ground_truth_anomaly
    ))
    log_id_counter += 1

    # Apply HR records updates for specific users
    hr_dict = {uid: (None, 0, None) for uid, _, _, _, _ in users}
    # USR_006: role change 45 days ago
    hr_dict["USR_006"] = (None, 0, role_change_dt)
    # USR_009: resigned 5 days ago
    hr_dict["USR_009"] = (resignation_dt, 0, None)
    # Let's add a user with disciplinary flag = True to test HR risk multiplier (USR_010)
    hr_dict["USR_010"] = (None, 1, None)
    # Let's add another user with resignation_date in future (e.g. resigning in 10 days)
    future_resign_dt = (datetime.now() + timedelta(days=10)).strftime("%Y-%m-%d")
    hr_dict["USR_011"] = (future_resign_dt, 0, None)
    
    cursor.execute("DELETE FROM hr_records")
    for uid, (res_dt, disc_f, role_ch_dt) in hr_dict.items():
        cursor.execute("INSERT INTO hr_records VALUES (?, ?, ?, ?)", (uid, res_dt, disc_f, role_ch_dt))
    conn.commit()
    
    # We also need to clean up badge logs for USR_008 on Day 30
    badge_logs_filtered = []
    anomaly_date_str = anomaly_base_time.strftime("%Y-%m-%d")
    for bdg in badge_logs:
        if bdg[1] == "USR_008" and bdg[2].startswith(anomaly_date_str):
            continue
        badge_logs_filtered.append(bdg)
        
    cursor.executemany("INSERT INTO badge_logs VALUES (?, ?, ?, ?, ?)", badge_logs_filtered)
    conn.commit()
    
    # Sort access logs by timestamp
    access_logs.sort(key=lambda x: x[2])
    
    cursor.executemany("INSERT INTO access_logs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", access_logs)
    conn.commit()
    
    # Let's also save them as CSV files for easy reference
    users_df = pd.DataFrame(users, columns=["user_id", "name", "role", "home_branch", "hire_date"])
    users_df.to_csv("users.csv", index=False)
    
    access_df = pd.DataFrame(access_logs, columns=["log_id", "user_id", "timestamp", "action", "ticket_id", "source_ip", "device_id", "target_account_id", "txn_amount", "ground_truth_anomaly"])
    access_df.to_csv("access_logs.csv", index=False)
    
    badge_df = pd.DataFrame(badge_logs_filtered, columns=["badge_id", "user_id", "swipe_time", "branch", "floor"])
    badge_df.to_csv("badge_logs.csv", index=False)
    
    hr_rows = [(uid, res, disc, r_ch) for uid, (res, disc, r_ch) in hr_dict.items()]
    hr_df = pd.DataFrame(hr_rows, columns=["user_id", "resignation_date", "disciplinary_flag", "role_change_date"])
    hr_df.to_csv("hr_records.csv", index=False)
    
    conn.close()
    print("Database and CSV files generated successfully.")

if __name__ == "__main__":
    generate_synthetic_data()
