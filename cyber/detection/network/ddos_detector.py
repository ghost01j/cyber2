import time
import logging
from collections import defaultdict
from colorama import Fore, init

init(autoreset=True)

# ---------------- CONFIG ----------------
TIME_WINDOW = 60                 # seconds
REQUEST_THRESHOLD = 200          # per IP
GLOBAL_REQUEST_THRESHOLD = 1000  # total traffic spike
IP_SPREAD_THRESHOLD = 20         # number of IPs attacking same port

logging.basicConfig(
    filename="ddos_detection.log",
    level=logging.INFO,
    format="%(message)s"
)

# ---------------- STORAGE ----------------
ip_requests = defaultdict(list)
port_targeting = defaultdict(set)
global_requests = []

# ---------------- LOGGING ----------------
def log_event(event):
    logging.info(str(event))


# ---------------- CORE DETECTION ----------------
def analyze_traffic(event):

    ip = event.get("ip")
    port = event.get("port")
    timestamp = event.get("timestamp")

    if not ip or not port or timestamp is None:
        return

    # Track per-IP request
    ip_requests[ip].append(timestamp)

    # Track port targeting
    port_targeting[port].add(ip)

    # Track global traffic
    global_requests.append(timestamp)

    # Cleanup old data
    ip_requests[ip] = [
        t for t in ip_requests[ip]
        if timestamp - t <= TIME_WINDOW
    ]

    global_requests[:] = [
        t for t in global_requests
        if timestamp - t <= TIME_WINDOW
    ]

    # ---------------- Detection Logic ----------------

    # 1️⃣ Single IP flood (DoS style)
    if len(ip_requests[ip]) > REQUEST_THRESHOLD:
        print(Fore.RED + f"[ALERT] DoS Attack Detected from IP {ip}")
        log_event({
            "alert": "DOS_ATTACK",
            "ip": ip,
            "requests": len(ip_requests[ip])
        })
        ip_requests[ip] = []

    # 2️⃣ Distributed attack (many IPs hitting same port)
    if len(port_targeting[port]) > IP_SPREAD_THRESHOLD:
        print(Fore.RED + f"[ALERT] DDoS Attack Detected on Port {port}")
        log_event({
            "alert": "DDOS_ATTACK",
            "port": port,
            "unique_ips": len(port_targeting[port])
        })
        port_targeting[port] = set()

    # 3️⃣ Global traffic spike
    if len(global_requests) > GLOBAL_REQUEST_THRESHOLD:
        print(Fore.RED + "[ALERT] Massive Traffic Spike Detected (Possible DDoS)")
        log_event({
            "alert": "GLOBAL_TRAFFIC_SPIKE",
            "traffic": len(global_requests)
        })
        global_requests.clear()


# ---------------- WRAPPER ----------------
def run_ddos_module(event):
    analyze_traffic(event)


# ---------------- TEST ----------------
if __name__ == "__main__":

    print("=== DDoS Detector Test Mode ===")

    now = time.time()

    # Simulate attack
    for i in range(300):
        test_event = {
            "ip": "10.0.0.5",
            "port": 80,
            "timestamp": now
        }
        analyze_traffic(test_event)