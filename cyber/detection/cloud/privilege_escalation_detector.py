import logging
import time
from collections import defaultdict
from colorama import Fore, init

init(autoreset=True)

# ---------------- CONFIG ----------------
FAILED_ATTEMPT_THRESHOLD = 5
ADMIN_USERS = ["admin", "root", "SYSTEM"]
SENSITIVE_FILES = ["/etc/shadow", "C:\\Windows\\System32\\config"]

logging.basicConfig(
    filename="privilege_escalation_detection.log",
    level=logging.INFO,
    format="%(message)s"
)

# ---------------- STORAGE ----------------
failed_attempts = defaultdict(int)

# ---------------- LOGGING ----------------
def log_event(event):
    logging.info(str(event))


# ---------------- DETECTION ----------------
def analyze_event(event):

    username = event.get("username")
    action = event.get("action")
    target_user = event.get("target_user")
    file_access = event.get("file")
    success = event.get("success")
    timestamp = event.get("timestamp")

    if not username:
        return

    print(Fore.CYAN + f"[SCAN] Checking Privilege Escalation for {username}")

    # 1️⃣ Failed privilege attempts
    if action == "privilege_change" and not success:
        failed_attempts[username] += 1

        if failed_attempts[username] >= FAILED_ATTEMPT_THRESHOLD:
            print(Fore.RED + f"[ALERT] Multiple Failed Privilege Escalation Attempts by {username}")
            log_event({
                "alert": "PRIVILEGE_ESCALATION_FAILED_ATTEMPTS",
                "user": username,
                "attempts": failed_attempts[username]
            })
            failed_attempts[username] = 0

    # 2️⃣ Non-admin accessing admin account
    if target_user in ADMIN_USERS and username not in ADMIN_USERS:
        print(Fore.RED + f"[ALERT] Unauthorized Admin Access Attempt by {username}")
        log_event({
            "alert": "PRIVILEGE_ESCALATION_ADMIN_ACCESS",
            "user": username,
            "target": target_user
        })

    # 3️⃣ Access to sensitive files
    if file_access in SENSITIVE_FILES and username not in ADMIN_USERS:
        print(Fore.RED + f"[ALERT] Unauthorized Sensitive File Access by {username}")
        log_event({
            "alert": "PRIVILEGE_ESCALATION_FILE_ACCESS",
            "user": username,
            "file": file_access
        })

    # 4️⃣ Suspicious direct admin success
    if action == "privilege_change" and success and username not in ADMIN_USERS:
        print(Fore.RED + f"[ALERT] Sudden Privilege Escalation Success by {username}")
        log_event({
            "alert": "PRIVILEGE_ESCALATION_SUCCESS",
            "user": username
        })


# ---------------- WRAPPER ----------------
def run_privilege_escalation_module(event):
    analyze_event(event)


# ---------------- TEST ----------------
if __name__ == "__main__":

    print("=== Privilege Escalation Detector Test Mode ===")

    test_event = {
        "username": "guest",
        "action": "privilege_change",
        "target_user": "admin",
        "file": "/etc/shadow",
        "success": False,
        "timestamp": time.time()
    }

    run_privilege_escalation_module(test_event)