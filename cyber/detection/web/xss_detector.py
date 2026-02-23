import re
import logging
from colorama import Fore, init

init(autoreset=True)

# ---------------- CONFIG ----------------
XSS_PATTERNS = [
    r"<\s*script.*?>.*?<\s*/\s*script\s*>",    # <script> tag
    r"javascript:",                             # javascript: protocol
    r"on\w+\s*=",                               # onerror= onclick= etc.
    r"<\s*iframe.*?>",                          # iframe injection
    r"<\s*img.*?on\w+\s*=",                     # image event handler
    r"document\.cookie",                        # cookie theft
    r"eval\(",                                  # eval() usage
    r"alert\("                                  # alert() test injection
]

RISK_THRESHOLD = 2

logging.basicConfig(
    filename="xss_detection.log",
    level=logging.INFO,
    format="%(message)s"
)

# ---------------- LOGGING ----------------
def log_event(event):
    logging.info(str(event))


# ---------------- CORE DETECTION ----------------
def analyze_input(event):

    input_data = event.get("input")
    endpoint = event.get("endpoint")

    if not input_data:
        return

    print(Fore.CYAN + f"[SCAN] Checking input for XSS: {input_data}")

    risk_score = 0

    for pattern in XSS_PATTERNS:
        if re.search(pattern, input_data, re.IGNORECASE | re.DOTALL):
            risk_score += 1

    if risk_score >= RISK_THRESHOLD:

        print(Fore.RED + f"[ALERT] XSS Attack Detected on {endpoint}")
        log_event({
            "alert": "XSS_ATTACK_DETECTED",
            "endpoint": endpoint,
            "input": input_data,
            "risk_score": risk_score
        })
    else:
        print(Fore.GREEN + "[SAFE] No XSS Detected")


# ---------------- WRAPPER ----------------
def run_xss_module(event):
    analyze_input(event)


# ---------------- TEST ----------------
if __name__ == "__main__":

    print("=== XSS Detector Test Mode ===")

    test_event = {
        "input": "<script>alert('xss')</script>",
        "endpoint": "/comment"
    }

    run_xss_module(test_event)