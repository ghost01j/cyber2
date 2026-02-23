import time
import json
import logging
from collections import defaultdict
from colorama import Fore, init

init(autoreset=True)

# ---------------- CONFIG ----------------
TIME_WINDOW = 180              # seconds
USER_THRESHOLD = 6             # same password across users
ATTEMPT_THRESHOLD = 15         # attempts per window

# ---------------- STORAGE ----------------
password_activity = defaultdict(lambda: {
    "usernames": set(),
    "attempts": [],
    "ips": set()
})

logging.basicConfig(
    filename="password_spraying.log",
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
    password = event.get("password")
    success = event.get("success")
    timestamp = event.get("timestamp")

    if not ip or not username or not password or timestamp is None:
        return

    if success:
        return  # Focus on failed attempts only

    entry = password_activity[password]

    entry["usernames"].add(username)
    entry["ips"].add(ip)
    entry["attempts"].append(timestamp)

    # Cleanup old attempts
    entry["attempts"] = [
        t for t in entry["attempts"]
        if timestamp - t <= TIME_WINDOW
    ]

    unique_users = len(entry["usernames"])
    total_attempts = len(entry["attempts"])

    suspicious_user_spread = unique_users >= USER_THRESHOLD
    high_attempt_volume = total_attempts >= ATTEMPT_THRESHOLD

    if suspicious_user_spread and high_attempt_volume:

        alert = {
            "alert": "PASSWORD_SPRAYING_DETECTED",
            "password_used": password,
            "unique_users_targeted": unique_users,
            "total_attempts": total_attempts,
            "ips_involved": list(entry["ips"]),
            "timestamp": timestamp
        }

        print(Fore.RED + f"[ALERT] Password Spraying Attack Detected")
        log_event(alert)

        # Reset tracking for that password
        password_activity[password] = {
            "usernames": set(),
            "attempts": [],
            "ips": set()
        }

# ---------------- WRAPPER ----------------
def run_password_spraying_module(event):
    analyze_login(event)

# ---------------- TEST ----------------
if __name__ == "__main__":

    print("=== Password Spraying Detector Test ===")

    for i in range(10):
        test_event = {
            "ip": "192.168.1.50",
            "username": f"user{i}",
            "password": "Password123",
            "success": False,
            "timestamp": time.time()
        }
        analyze_login(test_event)