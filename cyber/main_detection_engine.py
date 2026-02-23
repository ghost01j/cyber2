import time
import threading
import logging

# ---------------- IMPORT ALL MODULES ----------------

# Authentication
from detection.authentication.brute_force_detector import run_bruteforce_module
from detection.authentication.credential_stuffing_detector import run_credential_stuffing_module
from detection.authentication.password_spraying_detector import run_password_spraying_module
from detection.authentication.vpn_detector import run_vpn_module

# Malware
from detection.malware.malware_detector import run_malware_module
from detection.malware.virus_detector import run_virus_module
from detection.malware.ransomware_detector import run_ransomware_module
from detection.malware.trojan_detector import run_trojan_module
from detection.malware.spyware_detector import run_spyware_module
from detection.malware.rootkit_detector import run_rootkit_module

# Network
from detection.network.port_scan_detector import run_port_scan_module
from detection.network.ddos_detector import run_ddos_module
from detection.network.mitm_detector import run_mitm_module
from detection.network.arp_spoof_detector import run_arp_spoof_module
from detection.network.data_exfiltration_detector import run_data_exfiltration_module
from detection.wireless.wifi_attack_detector import  run_wifi_attack_module

# Web / API
from detection.web.sql_injection_detector import run_sql_injection_module
from detection.web.xss_detector import run_xss_module
from detection.web.csrf_detector import run_csrf_module
from detection.web.api_abuse_detector import run_api_abuse_module

# System
from detection.cloud.privilege_escalation_detector import run_privilege_escalation_module

# AI
from detection.anomaly_ai_detector import run_anomaly_module

# ---------------- LOGGING ----------------
logging.basicConfig(
    filename="central_engine.log",
    level=logging.INFO,
    format="%(asctime)s - %(message)s"
)

def log_event(message):
    logging.info(message)

# ---------------- EVENT ROUTER ----------------
def event_router(event):

    event_type = event.get("type")

    print(f"\n🚨 Processing Event Type: {event_type}\n")

    # ---------------- AUTHENTICATION ----------------
    if event_type == "login":

        run_bruteforce_module(event)
        run_credential_stuffing_module(event)
        run_password_spraying_module(event)
        run_vpn_module(event)
        run_anomaly_module(event)

    # ---------------- FILE / MALWARE ----------------
    elif event_type == "file":

        path = event.get("path")
        run_malware_module(path)
        run_virus_module(path)
        run_ransomware_module(path)
        run_trojan_module()
        run_spyware_module()
        run_rootkit_module()

    # ---------------- NETWORK ----------------
    elif event_type == "network":

        run_port_scan_module(event)
        run_ddos_module(event)
        run_mitm_module(event)
        run_arp_spoof_module(event)
        run_anomaly_module(event)

    # ---------------- DATA TRANSFER ----------------
    elif event_type == "network_transfer":

        run_data_exfiltration_module(event)

    # ---------------- WIFI ----------------
    elif event_type == "wifi":

        run_wifi_attack_module(event)

    # ---------------- WEB ----------------
    elif event_type == "web":

        run_sql_injection_module(event)
        run_xss_module(event)
        run_csrf_module(event)
        run_api_abuse_module(event)

    # ---------------- SYSTEM ----------------
    elif event_type == "system":

        run_privilege_escalation_module(event)

    else:
        print("⚠ Unknown Event Type")

# ---------------- TEST SIMULATION ----------------
if __name__ == "__main__":

    print("🔥 UNIFIED CYBER DEFENSE ENGINE STARTED 🔥")

    # LOGIN TEST
    login_event = {
        "type": "login",
        "ip": "185.220.101.1",
        "username": "admin",
        "password": "Password123",
        "success": False,
        "timestamp": time.time(),
        "failed_logins": 25,
        "requests_per_minute": 300,
        "data_transfer_kb": 1500
    }

    event_router(login_event)

    # WEB TEST
    web_event = {
        "type": "web",
        "method": "POST",
        "endpoint": "/login",
        "input": "' OR 1=1 --",
        "origin": "http://attacker.com",
        "referer": "http://attacker.com/form",
        "csrf_token": None,
        "ip": "192.168.1.10",
        "api_token": "invalid",
        "timestamp": time.time()
    }

    event_router(web_event)

    # DATA EXFIL TEST
    transfer_event = {
        "type": "network_transfer",
        "user": "employee1",
        "size_mb": 300,
        "destination": "suspicious.ru",
        "timestamp": time.time()
    }

    event_router(transfer_event)

    # WIFI TEST
    wifi_event = {
        "type": "wifi",
        "ssid": "HomeWiFi",
        "ap_mac": "11:22:33:44:55:66",
        "client_mac": "77:88:99:AA:BB:CC",
        "deauth": True,
        "gateway_mac": "00:11:22:33:44:55",
        "encryption": "WEP"
    }

    event_router(wifi_event)