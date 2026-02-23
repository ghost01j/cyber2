import time
import logging
from collections import defaultdict
from colorama import Fore, init

init(autoreset=True)

# ---------------- CONFIG ----------------
TIME_WINDOW = 120                   # seconds
OUTBOUND_THRESHOLD_MB = 200         # large upload threshold
DESTINATION_BLACKLIST = ["unknown.com", "suspicious.ru"]
SMALL_CHUNK_THRESHOLD = 50          # small repeated transfers
SMALL_CHUNK_LIMIT = 20              # number of small transfers

logging.basicConfig(
    filename="data_exfiltration_detection.log",
    level=logging.INFO,
    format="%(message)s"
)

# ---------------- STORAGE ----------------
user_transfer_data = defaultdict(list)
small_transfers = defaultdict(int)

# ---------------- LOGGING ----------------
def log_event(event):
    logging.info(str(event))


# ---------------- LARGE DATA TRANSFER ----------------
def detect_large_transfer(user, size_mb, destination, timestamp):

    if size_mb >= OUTBOUND_THRESHOLD_MB:
        print(Fore.RED + f"[ALERT] Large Data Upload Detected from {user} to {destination}")
        log_event({
            "alert": "DATA_EXFIL_LARGE_TRANSFER",
            "user": user,
            "size_mb": size_mb,
            "destination": destination
        })


# ---------------- REPEATED SMALL TRANSFER ----------------
def detect_small_transfer_pattern(user, size_mb):

    if size_mb < SMALL_CHUNK_THRESHOLD:
        small_transfers[user] += 1

        if small_transfers[user] >= SMALL_CHUNK_LIMIT:
            print(Fore.RED + f"[ALERT] Repeated Small Data Transfers Detected from {user}")
            log_event({
                "alert": "DATA_EXFIL_SMALL_CHUNK_PATTERN",
                "user": user,
                "count": small_transfers[user]
            })
            small_transfers[user] = 0


# ---------------- BLACKLISTED DESTINATION ----------------
def detect_blacklisted_destination(user, destination):

    if destination in DESTINATION_BLACKLIST:
        print(Fore.RED + f"[ALERT] Data Transfer to Suspicious Destination: {destination}")
        log_event({
            "alert": "DATA_EXFIL_SUSPICIOUS_DESTINATION",
            "user": user,
            "destination": destination
        })


# ---------------- CORE ANALYSIS ----------------
def analyze_transfer(event):

    user = event.get("user")
    size_mb = event.get("size_mb")
    destination = event.get("destination")
    timestamp = event.get("timestamp")

    if not user or size_mb is None or not destination:
        return

    print(Fore.CYAN + f"[SCAN] Checking Data Transfer from {user}")

    detect_large_transfer(user, size_mb, destination, timestamp)
    detect_small_transfer_pattern(user, size_mb)
    detect_blacklisted_destination(user, destination)


# ---------------- WRAPPER ----------------
def run_data_exfiltration_module(event):
    analyze_transfer(event)


# ---------------- TEST ----------------
if __name__ == "__main__":

    print("=== Data Exfiltration Detector Test Mode ===")

    test_event = {
        "user": "employee1",
        "size_mb": 250,
        "destination": "unknown.com",
        "timestamp": time.time()
    }

    run_data_exfiltration_module(test_event)