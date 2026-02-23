import logging
from collections import defaultdict
from colorama import Fore, init

init(autoreset=True)

# ---------------- CONFIG ----------------
DEAUTH_THRESHOLD = 10
KNOWN_SSIDS = ["HomeWiFi", "OfficeNet"]
TRUSTED_GATEWAY_MAC = "AA:BB:CC:DD:EE:FF"

logging.basicConfig(
    filename="wifi_attack_detection.log",
    level=logging.INFO,
    format="%(message)s"
)

# ---------------- STORAGE ----------------
deauth_counter = defaultdict(int)
ssid_mac_map = defaultdict(set)

# ---------------- LOGGING ----------------
def log_event(event):
    logging.info(str(event))


# ---------------- DEAUTH ATTACK DETECTION ----------------
def detect_deauth_attack(client_mac, deauth_event):

    if deauth_event:
        deauth_counter[client_mac] += 1

        if deauth_counter[client_mac] >= DEAUTH_THRESHOLD:
            print(Fore.RED + f"[ALERT] Possible Deauthentication Attack on {client_mac}")
            log_event({
                "alert": "WIFI_DEAUTH_ATTACK",
                "client": client_mac,
                "count": deauth_counter[client_mac]
            })
            deauth_counter[client_mac] = 0


# ---------------- ROGUE ACCESS POINT DETECTION ----------------
def detect_rogue_ap(ssid, mac):

    ssid_mac_map[ssid].add(mac)

    if ssid in KNOWN_SSIDS and len(ssid_mac_map[ssid]) > 1:
        print(Fore.RED + f"[ALERT] Possible Rogue AP Detected for SSID: {ssid}")
        log_event({
            "alert": "WIFI_ROGUE_AP",
            "ssid": ssid,
            "mac_addresses": list(ssid_mac_map[ssid])
        })


# ---------------- GATEWAY SPOOF DETECTION ----------------
def detect_fake_gateway(gateway_mac):

    if gateway_mac != TRUSTED_GATEWAY_MAC:
        print(Fore.RED + "[ALERT] Gateway MAC Mismatch – Possible WiFi MITM")
        log_event({
            "alert": "WIFI_FAKE_GATEWAY",
            "observed_mac": gateway_mac
        })


# ---------------- ENCRYPTION CHECK ----------------
def detect_weak_encryption(encryption):

    if encryption in ["WEP", "OPEN"]:
        print(Fore.RED + f"[ALERT] Weak WiFi Encryption Detected: {encryption}")
        log_event({
            "alert": "WIFI_WEAK_ENCRYPTION",
            "encryption": encryption
        })


# ---------------- CORE ANALYSIS ----------------
def analyze_wifi_event(event):

    ssid = event.get("ssid")
    ap_mac = event.get("ap_mac")
    client_mac = event.get("client_mac")
    deauth_event = event.get("deauth")
    gateway_mac = event.get("gateway_mac")
    encryption = event.get("encryption")

    print(Fore.CYAN + "[SCAN] Checking WiFi Security Event")

    if client_mac and deauth_event is not None:
        detect_deauth_attack(client_mac, deauth_event)

    if ssid and ap_mac:
        detect_rogue_ap(ssid, ap_mac)

    if gateway_mac:
        detect_fake_gateway(gateway_mac)

    if encryption:
        detect_weak_encryption(encryption)


# ---------------- WRAPPER ----------------
def run_wifi_attack_module(event):
    analyze_wifi_event(event)


# ---------------- TEST ----------------
if __name__ == "__main__":

    print("=== WiFi Attack Detector Test Mode ===")

    test_event = {
        "ssid": "HomeWiFi",
        "ap_mac": "11:22:33:44:55:66",
        "client_mac": "77:88:99:AA:BB:CC",
        "deauth": True,
        "gateway_mac": "00:11:22:33:44:55",
        "encryption": "OPEN"
    }

    run_wifi_attack_module(test_event)