import time
import json
import logging
from collections import defaultdict
from colorama import Fore, init

init(autoreset=True)

# ---------------- CONFIG ----------------
TIME_WINDOW = 180            # seconds
ATTEMPT_THRESHOLD = 20       # attempts per window
UNIQUE_USER_THRESHOLD = 8    # usernames targeted
UNIQUE_IP_THRESHOLD = 5      # IP spread detection
SUCCESS_RATIO_THRESHOLD = 0.2  # unusual low success %

# ---------------- STORAGE ----------------
ip_activity = defaultdict(lambda: {
    "attempts": [],
    "usernames": set(),
    "success_count": 0
})

user_activity = defaultdict(lambda: {
    "ips": set(),
    "attempts": []
})

logging.basicConfig(
    filename="credential_stuffing.log",
    level=logging.INFO,
    format="%(message)s"
)

# ---------------- LOGGING ----------------
def log_event(event):
    logging.info(json.dumps(event))

# ---------------- DETECTION ENGINE ----------------
def analyze_login(event):

    ip = event.get("ip")
    username = event.get("username")
    success = event.get("success")
    timestamp = event.get("timestamp")

    if not ip or not username or timestamp is None:
        return

    ip_entry = ip_activity[ip]
    user_entry = user_activity[username]

    # Record attempt
    ip_entry["attempts"].append(timestamp)
    ip_entry["usernames"].add(username)

    user_entry["ips"].add(ip)
    user_entry["attempts"].append(timestamp)

    if success:
        ip_entry["success_count"] += 1

    # Cleanup old entries
    ip_entry["attempts"] = [
        t for t in ip_entry["attempts"]
        if timestamp - t <= TIME_WINDOW
    ]

    user_entry["attempts"] = [
        t for t in user_entry["attempts"]
        if timestamp - t <= TIME_WINDOW
    ]

    # Metrics
    total_attempts = len(ip_entry["attempts"])
    unique_users = len(ip_entry["usernames"])
    unique_ips = len(user_entry["ips"])
    success_ratio = (
        ip_entry["success_count"] / total_attempts
        if total_attempts > 0 else 0
    )

    suspicious_volume = total_attempts > ATTEMPT_THRESHOLD
    wide_user_spread = unique_users > UNIQUE_USER_THRESHOLD
    distributed_ips = unique_ips > UNIQUE_IP_THRESHOLD
    abnormal_success_ratio = success_ratio < SUCCESS_RATIO_THRESHOLD

    if any([suspicious_volume, wide_user_spread, distributed_ips, abnormal_success_ratio]):

        alert = {
            "alert": "CREDENTIAL_STUFFING_DETECTED",
            "ip": ip,
            "total_attempts": total_attempts,
            "unique_users_targeted": unique_users,
            "unique_ips_on_user": unique_ips,
            "success_ratio": round(success_ratio, 3),
            "timestamp": timestamp
        }

        print(Fore.RED + f"[ALERT] Credential Stuffing Detected from {ip}")
        log_event(alert)

        # Reset for IP to avoid duplicate alerts
        ip_activity[ip] = {
            "attempts": [],
            "usernames": set(),
            "success_count": 0
        }

# ---------------- WRAPPER ----------------
def run_credential_stuffing_module(event):
    analyze_login(event)

# ---------------- TEST ----------------
if __name__ == "__main__":

    print("=== Credential Stuffing Detector Test ===")

    for i in range(25):
        test_event = {
            "ip": "10.0.0.5",
            "username": f"user{i}",
            "success": False,
            "timestamp": time.time()
        }
        analyze_login(test_event)