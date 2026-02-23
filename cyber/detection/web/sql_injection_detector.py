import re
import logging
from colorama import Fore, init

init(autoreset=True)

# ---------------- CONFIG ----------------
SQL_PATTERNS = [
    r"(\%27)|(\')|(\-\-)|(\%23)|(#)",  # SQL comment characters
    r"(\bOR\b|\bAND\b)\s+\d=\d",        # OR 1=1
    r"\bUNION\b\s+\bSELECT\b",          # UNION SELECT
    r"\bSELECT\b.*\bFROM\b",            # SELECT ... FROM
    r"\bDROP\b\s+\bTABLE\b",            # DROP TABLE
    r"\bINSERT\b\s+\bINTO\b",           # INSERT INTO
    r"\bUPDATE\b\s+\w+",                # UPDATE table
    r"\bDELETE\b\s+\bFROM\b"            # DELETE FROM
]

RISK_THRESHOLD = 2  # patterns matched

logging.basicConfig(
    filename="sql_injection_detection.log",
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

    print(Fore.CYAN + f"[SCAN] Checking input for SQL Injection: {input_data}")

    risk_score = 0

    for pattern in SQL_PATTERNS:
        if re.search(pattern, input_data, re.IGNORECASE):
            risk_score += 1

    if risk_score >= RISK_THRESHOLD:

        print(Fore.RED + f"[ALERT] SQL Injection Attempt Detected on {endpoint}")
        log_event({
            "alert": "SQL_INJECTION_DETECTED",
            "endpoint": endpoint,
            "input": input_data,
            "risk_score": risk_score
        })
    else:
        print(Fore.GREEN + "[SAFE] No SQL Injection Detected")


# ---------------- WRAPPER ----------------
def run_sql_injection_module(event):
    analyze_input(event)


# ---------------- TEST ----------------
if __name__ == "__main__":

    print("=== SQL Injection Detector Test Mode ===")

    test_event = {
        "input": "' OR 1=1 --",
        "endpoint": "/login"
    }

    run_sql_injection_module(test_event)