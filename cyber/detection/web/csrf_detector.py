import logging
from colorama import Fore, init

init(autoreset=True)

# ---------------- CONFIG ----------------
PROTECTED_METHODS = ["POST", "PUT", "DELETE"]
TRUSTED_ORIGIN = "https://mysecureapp.com"

logging.basicConfig(
    filename="csrf_detection.log",
    level=logging.INFO,
    format="%(message)s"
)

# ---------------- LOGGING ----------------
def log_event(event):
    logging.info(str(event))


# ---------------- CORE DETECTION ----------------
def analyze_request(event):

    method = event.get("method")
    origin = event.get("origin")
    referer = event.get("referer")
    csrf_token = event.get("csrf_token")
    endpoint = event.get("endpoint")

    if method not in PROTECTED_METHODS:
        return

    print(Fore.CYAN + f"[SCAN] Checking CSRF protection for {endpoint}")

    risk_flags = []

    # 1️⃣ Missing CSRF token
    if not csrf_token:
        risk_flags.append("Missing CSRF token")

    # 2️⃣ Origin mismatch
    if origin and origin != TRUSTED_ORIGIN:
        risk_flags.append("Origin mismatch")

    # 3️⃣ Suspicious Referer
    if referer and TRUSTED_ORIGIN not in referer:
        risk_flags.append("Suspicious referer")

    # Decision
    if risk_flags:
        print(Fore.RED + f"[ALERT] Possible CSRF Attack Detected on {endpoint}")
        print(Fore.YELLOW + f"Risk Factors: {risk_flags}")

        log_event({
            "alert": "CSRF_ATTACK_DETECTED",
            "endpoint": endpoint,
            "risk_factors": risk_flags
        })
    else:
        print(Fore.GREEN + "[SAFE] CSRF Protection Looks Valid")


# ---------------- WRAPPER ----------------
def run_csrf_module(event):
    analyze_request(event)


# ---------------- TEST ----------------
if __name__ == "__main__":

    print("=== CSRF Detector Test Mode ===")

    test_event = {
        "method": "POST",
        "endpoint": "/transfer-funds",
        "origin": "http://malicious-site.com",
        "referer": "http://malicious-site.com/form",
        "csrf_token": None
    }

    run_csrf_module(test_event)