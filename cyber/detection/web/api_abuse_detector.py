import time
import logging
from collections import defaultdict
from colorama import Fore, init

init(autoreset=True)

# ---------------- CONFIG ----------------
TIME_WINDOW = 60
REQUEST_THRESHOLD = 100
FORBIDDEN_ENDPOINTS = ["/admin", "/internal", "/config"]
ENUMERATION_THRESHOLD = 20

logging.basicConfig(
    filename="api_abuse_detection.log",
    level=logging.INFO,
    format="%(message)s"
)

# ---------------- STORAGE ----------------
ip_requests = defaultdict(list)
resource_access_pattern = defaultdict(list)

# ---------------- LOGGING ----------------
def log_event(event):
    logging.info(str(event))


# ---------------- RATE LIMIT DETECTION ----------------
def detect_rate_abuse(ip, timestamp):

    ip_requests[ip].append(timestamp)

    ip_requests[ip] = [
        t for t in ip_requests[ip]
        if timestamp - t <= TIME_WINDOW
    ]

    if len(ip_requests[ip]) > REQUEST_THRESHOLD:
        print(Fore.RED + f"[ALERT] API Rate Abuse Detected from IP {ip}")
        log_event({
            "alert": "API_RATE_ABUSE",
            "ip": ip,
            "request_count": len(ip_requests[ip])
        })
        ip_requests[ip] = []


# ---------------- FORBIDDEN ACCESS DETECTION ----------------
def detect_forbidden_access(endpoint):

    if endpoint in FORBIDDEN_ENDPOINTS:
        print(Fore.RED + f"[ALERT] Unauthorized Access Attempt to {endpoint}")
        log_event({
            "alert": "API_FORBIDDEN_ACCESS",
            "endpoint": endpoint
        })


# ---------------- TOKEN VALIDATION ----------------
def detect_invalid_token(token):

    if token == "invalid" or token is None:
        print(Fore.RED + "[ALERT] Invalid or Missing API Token Detected")
        log_event({
            "alert": "API_INVALID_TOKEN"
        })


# ---------------- ENUMERATION DETECTION ----------------
def detect_enumeration(ip, resource_id, timestamp):

    resource_access_pattern[ip].append(resource_id)

    if len(resource_access_pattern[ip]) > ENUMERATION_THRESHOLD:
        print(Fore.RED + f"[ALERT] API Enumeration Attack Suspected from {ip}")
        log_event({
            "alert": "API_ENUMERATION",
            "ip": ip,
            "accessed_resources": len(resource_access_pattern[ip])
        })
        resource_access_pattern[ip] = []


# ---------------- CORE ANALYSIS ----------------
def analyze_api_request(event):

    ip = event.get("ip")
    endpoint = event.get("endpoint")
    token = event.get("api_token")
    timestamp = event.get("timestamp")
    resource_id = event.get("resource_id")

    if not ip or timestamp is None:
        return

    print(Fore.CYAN + f"[SCAN] Checking API Request: {endpoint}")

    detect_rate_abuse(ip, timestamp)
    detect_forbidden_access(endpoint)
    detect_invalid_token(token)

    if resource_id is not None:
        detect_enumeration(ip, resource_id, timestamp)


# ---------------- WRAPPER ----------------
def run_api_abuse_module(event):
    analyze_api_request(event)


# ---------------- TEST ----------------
if __name__ == "__main__":

    print("=== API Abuse Detector Test Mode ===")

    test_event = {
        "ip": "10.0.0.5",
        "endpoint": "/admin",
        "api_token": "invalid",
        "timestamp": time.time(),
        "resource_id": 1001
    }

    run_api_abuse_module(test_event)