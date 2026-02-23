import logging
from collections import defaultdict
from colorama import Fore, init

init(autoreset=True)

# ---------------- CONFIG ----------------
ARP_CHANGE_THRESHOLD = 5
SSL_DOWNGRADE_ALERT = True

logging.basicConfig(
    filename="mitm_detection.log",
    level=logging.INFO,
    format="%(message)s"
)

# ---------------- STORAGE ----------------
arp_table = {}
arp_change_counter = defaultdict(int)

# ---------------- LOGGING ----------------
def log_event(event):
    logging.info(str(event))

# ---------------- ARP SPOOF DETECTION ----------------
def detect_arp_spoof(event):

    ip = event.get("ip")
    mac = event.get("mac")

    if not ip or not mac:
        return

    # First observation
    if ip not in arp_table:
        arp_table[ip] = mac
        return

    # If MAC changes for same IP
    if arp_table[ip] != mac:
        arp_change_counter[ip] += 1

        print(Fore.RED + f"[WARNING] ARP change detected for IP {ip}")

        if arp_change_counter[ip] >= ARP_CHANGE_THRESHOLD:
            print(Fore.RED + f"[ALERT] Possible ARP Spoofing / MITM Detected for IP {ip}")
            log_event({
                "alert": "MITM_ARP_SPOOF",
                "ip": ip,
                "original_mac": arp_table[ip],
                "new_mac": mac
            })

        arp_table[ip] = mac


# ---------------- SSL DOWNGRADE DETECTION ----------------
def detect_ssl_downgrade(event):

    protocol = event.get("protocol")
    redirected = event.get("redirected")

    if protocol == "HTTP" and redirected is False and SSL_DOWNGRADE_ALERT:
        print(Fore.RED + "[ALERT] Possible SSL Downgrade Attack Detected")
        log_event({
            "alert": "MITM_SSL_DOWNGRADE"
        })


# ---------------- DUPLICATE MAC DETECTION ----------------
def detect_duplicate_mac(event):

    mac = event.get("mac")
    ip = event.get("ip")

    if not mac or not ip:
        return

    # Check if same MAC seen on multiple IPs
    duplicates = [i for i, m in arp_table.items() if m == mac and i != ip]

    if duplicates:
        print(Fore.RED + f"[ALERT] MAC Address Appearing on Multiple IPs: {mac}")
        log_event({
            "alert": "MITM_DUPLICATE_MAC",
            "mac": mac,
            "ips": duplicates
        })


# ---------------- WRAPPER ----------------
def run_mitm_module(event):

    print(Fore.YELLOW + "[INFO] MITM Detection Running...")

    detect_arp_spoof(event)
    detect_ssl_downgrade(event)
    detect_duplicate_mac(event)


# ---------------- TEST ----------------
if __name__ == "__main__":

    print("=== MITM Detector Test Mode ===")

    test_event = {
        "ip": "192.168.1.1",
        "mac": "AA:BB:CC:DD:EE:FF",
        "protocol": "HTTP",
        "redirected": False
    }

    run_mitm_module(test_event)