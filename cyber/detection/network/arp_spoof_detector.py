import logging
from collections import defaultdict
from colorama import Fore, init

init(autoreset=True)

# ---------------- CONFIG ----------------
ARP_CHANGE_THRESHOLD = 3
GATEWAY_IP = "192.168.1.1"  # adjust if needed

logging.basicConfig(
    filename="arp_spoof_detection.log",
    level=logging.INFO,
    format="%(message)s"
)

# ---------------- STORAGE ----------------
arp_table = {}
arp_change_counter = defaultdict(int)
mac_ip_map = defaultdict(set)

# ---------------- LOGGING ----------------
def log_event(event):
    logging.info(str(event))


# ---------------- ARP CHANGE DETECTION ----------------
def detect_ip_mac_change(ip, mac):

    if ip not in arp_table:
        arp_table[ip] = mac
        mac_ip_map[mac].add(ip)
        return

    if arp_table[ip] != mac:

        arp_change_counter[ip] += 1

        print(Fore.YELLOW + f"[WARNING] ARP change detected for {ip}")

        if arp_change_counter[ip] >= ARP_CHANGE_THRESHOLD:
            print(Fore.RED + f"[ALERT] Possible ARP Spoofing Detected for IP {ip}")
            log_event({
                "alert": "ARP_SPOOF_IP_MAC_CHANGE",
                "ip": ip,
                "old_mac": arp_table[ip],
                "new_mac": mac
            })

        arp_table[ip] = mac
        mac_ip_map[mac].add(ip)


# ---------------- DUPLICATE MAC DETECTION ----------------
def detect_duplicate_mac(mac):

    associated_ips = mac_ip_map.get(mac, set())

    if len(associated_ips) > 1:
        print(Fore.RED + f"[ALERT] MAC Address Used by Multiple IPs: {mac}")
        log_event({
            "alert": "ARP_DUPLICATE_MAC",
            "mac": mac,
            "ips": list(associated_ips)
        })


# ---------------- GATEWAY SPOOF DETECTION ----------------
def detect_gateway_spoof(ip, mac):

    if ip == GATEWAY_IP and arp_table.get(GATEWAY_IP) != mac:
        print(Fore.RED + "[ALERT] Gateway MAC Address Changed – Possible ARP Spoofing!")
        log_event({
            "alert": "ARP_GATEWAY_SPOOF",
            "gateway_ip": ip,
            "new_mac": mac
        })


# ---------------- WRAPPER ----------------
def run_arp_spoof_module(event):

    print(Fore.CYAN + "[INFO] ARP Spoof Detection Running...")

    ip = event.get("ip")
    mac = event.get("mac")

    if not ip or not mac:
        return

    detect_ip_mac_change(ip, mac)
    detect_duplicate_mac(mac)
    detect_gateway_spoof(ip, mac)


# ---------------- TEST ----------------
if __name__ == "__main__":

    print("=== ARP Spoof Detector Test Mode ===")

    test_event = {
        "ip": "192.168.1.100",
        "mac": "AA:BB:CC:DD:EE:FF"
    }

    run_arp_spoof_module(test_event)