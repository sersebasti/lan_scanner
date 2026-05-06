import os
import threading
import time
import requests

from flask import Flask, jsonify, request
from models import db, Device
from scanner import sweep_lan
from datetime import datetime


DB_DIR = "/src/data"
DB_PATH = "/src/data/lan_scanner.db"
SCAN_INTERVAL_SECONDS = int(os.getenv("SCAN_INTERVAL_SECONDS", "60"))

os.makedirs(DB_DIR, exist_ok=True)

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{DB_PATH}"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db.init_app(app)

lan_status = []
lan_details = []


def normalize_mac(mac):
    if not mac:
        return None

    mac = str(mac).strip().lower().replace("-", ":")

    if ":" not in mac and len(mac) == 12:
        mac = ":".join(mac[i:i + 2] for i in range(0, 12, 2))

    return mac


def get_json(ip, endpoint, timeout=2):
    try:
        url = f"http://{ip}/{endpoint.lstrip('/')}"
        r = requests.get(url, timeout=timeout)

        if r.status_code != 200:
            return None

        return r.json()

    except Exception:
        return None


def detect_device(ip):
    """
    Secondo livello di verifica:

    - ESP32:
      endpoint: /status
      esempio:
      {
        "name": "esp32",
        "mac_sta": "80:f3:da:63:60:c4"
      }

    - Shelly:
      endpoint: /shelly
      esempio:
      {
        "type": "SHEM-3",
        "mac": "EC64C9C6BB08"
      }
    """

    # 1 - ESP32
    esp_status = get_json(ip, "/status")

    if isinstance(esp_status, dict) and (
        esp_status.get("name") == "esp32" or "mac_sta" in esp_status
    ):
        return {
            "ip": ip,
            "detected_type": "esp32",
            "macaddress": normalize_mac(esp_status.get("mac_sta")),
            "name": esp_status.get("name"),
            "ssid": esp_status.get("ssid"),
            "rssi": esp_status.get("rssi"),
            "uptime_s": esp_status.get("uptime_s"),
            "version": esp_status.get("version"),
            "heap_free": esp_status.get("heap_free"),
            "source": "/status",
        }

    # 2 - Shelly
    shelly_info = get_json(ip, "/shelly")

    if isinstance(shelly_info, dict) and (
        "mac" in shelly_info or str(shelly_info.get("type", "")).startswith("SHE")
    ):
        return {
            "ip": ip,
            "detected_type": "shelly",
            "macaddress": normalize_mac(shelly_info.get("mac")),
            "name": shelly_info.get("type"),
            "version": shelly_info.get("fw"),
            "auth": shelly_info.get("auth"),
            "num_outputs": shelly_info.get("num_outputs"),
            "num_meters": shelly_info.get("num_meters"),
            "num_emeters": shelly_info.get("num_emeters"),
            "source": "/shelly",
        }

    return {
        "ip": ip,
        "detected_type": "unknown",
        "macaddress": None,
        "source": None,
    }


def enrich_with_db(device_info):
    mac = normalize_mac(device_info.get("macaddress"))

    device_info["registered"] = False
    device_info["configured_type"] = None
    device_info["description"] = None

    if not mac:
        return device_info

    saved = Device.query.filter_by(macaddress=mac).first()

    if saved:
        device_info["registered"] = True
        device_info["configured_type"] = saved.device_type
        device_info["description"] = saved.description

    return device_info


def update_lan_status():
    global lan_status, lan_details

    while True:
        try:
            ips = sweep_lan()
            lan_status = ips

            details = []

            with app.app_context():
                for ip in ips:
                    detected = detect_device(ip)
                    enriched = enrich_with_db(detected)
                    details.append(enriched)

                # Dopo la scansione, controlla anche i dispositivi registrati
                check_result = check_registered_devices_on_lan()

                print(
                    f"[LAN CHECK] ok={check_result.get('ok')} "
                    f"registered={check_result.get('registered_count')} "
                    f"found={check_result.get('found_registered_count')} "
                    f"missing={check_result.get('missing_count')}",
                    flush=True
                )

            lan_details = details

        except Exception as e:
            print("Errore update_lan_status:", e, flush=True)

        time.sleep(SCAN_INTERVAL_SECONDS)


def check_registered_devices_on_lan():
    """
    Controlla se tutti i dispositivi registrati nella tabella device
    sono presenti nella LAN.

    Strategia:
    1. Prima prova veloce sugli ultimi IP noti: last_ip
    2. Se trova tutti i dispositivi, non fa sweep_lan()
    3. Se manca qualcosa, fa scansione completa LAN
    4. Quando trova un dispositivo, aggiorna:
       - last_ip
       - last_ip_seen_at
    """

    registered_devices = Device.query.order_by(Device.macaddress.asc()).all()

    registered = []
    registered_by_mac = {}

    for d in registered_devices:
        mac = normalize_mac(d.macaddress)

        item = {
            "id": d.id,
            "macaddress": mac,
            "device_type": d.device_type,
            "description": d.description,
            "last_ip": d.last_ip,
            "last_ip_seen_at": d.last_ip_seen_at,
        }

        registered.append(item)

        if mac:
            registered_by_mac[mac] = item

    pending_macs = set(registered_by_mac.keys())

    detected_devices = []
    found_registered = []

    def mark_found(ip, detected, matched_device, check_mode):
        mac = normalize_mac(detected.get("macaddress"))
        now = datetime.now().isoformat(timespec="seconds")

        db_device = Device.query.filter_by(macaddress=mac).first()

        if db_device:
            db_device.last_ip = ip
            db_device.last_ip_seen_at = now
            db.session.commit()

            matched_device["last_ip"] = ip
            matched_device["last_ip_seen_at"] = now

        found_registered.append({
            "ip": ip,
            "macaddress": mac,
            "detected_type": detected.get("detected_type"),
            "configured_type": matched_device.get("device_type"),
            "description": matched_device.get("description"),
            "last_ip": matched_device.get("last_ip"),
            "last_ip_seen_at": matched_device.get("last_ip_seen_at"),
            "source": detected.get("source"),
            "check_mode": check_mode,
        })

    # 1 - Prova veloce sugli ultimi IP noti
    all_have_last_ip = all(d.get("last_ip") for d in registered)

    if registered and all_have_last_ip:
        checked_last_ips = set()

        for d in registered:
            ip = d.get("last_ip")

            if not ip or ip in checked_last_ips:
                continue

            checked_last_ips.add(ip)

            detected = detect_device(ip)
            mac = normalize_mac(detected.get("macaddress"))

            matched_device = None

            if mac and mac in pending_macs:
                matched_device = registered_by_mac[mac]
                pending_macs.remove(mac)
                mark_found(ip, detected, matched_device, "last_ip")

            detected_devices.append({
                "ip": ip,
                "detected_type": detected.get("detected_type"),
                "macaddress": mac,
                "source": detected.get("source"),
                "registered": matched_device is not None,
                "device": matched_device,
                "check_mode": "last_ip",
            })

            if not pending_macs:
                missing_devices = []

                return {
                    "ok": True,
                    "registered_count": len(registered),
                    "found_registered_count": len(found_registered),
                    "missing_count": 0,
                    "online_ip_count": len(checked_last_ips),
                    "checked_ip_count": len(detected_devices),
                    "check_strategy": "last_ip_only",
                    "found_registered_devices": found_registered,
                    "missing_devices": missing_devices,
                    "detected_devices": detected_devices,
                }

    # 2 - Se la prova veloce non basta, fa scansione completa
    ips = sweep_lan()

    for ip in ips:
        if not pending_macs:
            break

        detected = detect_device(ip)
        mac = normalize_mac(detected.get("macaddress"))

        matched_device = None

        if mac and mac in pending_macs:
            matched_device = registered_by_mac[mac]
            pending_macs.remove(mac)
            mark_found(ip, detected, matched_device, "sweep_lan")

        detected_devices.append({
            "ip": ip,
            "detected_type": detected.get("detected_type"),
            "macaddress": mac,
            "source": detected.get("source"),
            "registered": matched_device is not None,
            "device": matched_device,
            "check_mode": "sweep_lan",
        })

    missing_devices = [registered_by_mac[mac] for mac in pending_macs]

    return {
        "ok": len(missing_devices) == 0,
        "registered_count": len(registered),
        "found_registered_count": len(found_registered),
        "missing_count": len(missing_devices),
        "online_ip_count": len(ips),
        "checked_ip_count": len(detected_devices),
        "check_strategy": "last_ip_then_sweep_lan",
        "found_registered_devices": found_registered,
        "missing_devices": missing_devices,
        "detected_devices": detected_devices,
    }


@app.route("/")
def index():
    return jsonify({
        "ok": True,
        "service": "lan-scanner",
        "endpoints": [
            "/lan_status",
            "/lan_details",
            "/lan_check",
            "/devices",
        ],
    })


@app.route("/lan_status")
def get_lan_status():
    return jsonify(lan_status)


@app.route("/lan_details")
def get_lan_details():
    return jsonify(lan_details)


@app.route("/lan_check")
def lan_check():
    try:
        result = check_registered_devices_on_lan()
        status_code = 200 if result["ok"] else 404
        return jsonify(result), status_code

    except Exception as e:
        return jsonify({
            "ok": False,
            "error": str(e),
        }), 500


@app.route("/devices")
def list_devices():
    devices = Device.query.order_by(Device.macaddress.asc()).all()

    return jsonify([
        {
            "id": d.id,
            "macaddress": d.macaddress,
            "device_type": d.device_type,
            "description": d.description,
        }
        for d in devices
    ])


@app.route("/devices", methods=["POST"])
def add_or_update_device():
    data = request.get_json(force=True)

    mac = normalize_mac(data.get("macaddress"))

    if not mac:
        return jsonify({
            "ok": False,
            "error": "macaddress mancante",
        }), 400

    device_type = data.get("device_type")
    description = data.get("description")

    device = Device.query.filter_by(macaddress=mac).first()

    if not device:
        device = Device(macaddress=mac)
        db.session.add(device)

    device.device_type = device_type
    device.description = description

    db.session.commit()

    return jsonify({
        "ok": True,
        "device": {
            "macaddress": device.macaddress,
            "device_type": device.device_type,
            "description": device.description,
        },
    })


@app.route("/devices/<int:device_id>", methods=["DELETE"])
def delete_device_by_id(device_id):
    device = Device.query.get(device_id)

    if not device:
        return jsonify({
            "ok": False,
            "error": "dispositivo non trovato",
        }), 404

    db.session.delete(device)
    db.session.commit()

    return jsonify({
        "ok": True,
        "deleted_id": device_id,
    })


@app.route("/devices/by-mac/<path:macaddress>", methods=["DELETE"])
def delete_device_by_mac(macaddress):
    mac = normalize_mac(macaddress)

    device = Device.query.filter_by(macaddress=mac).first()

    if not device:
        return jsonify({
            "ok": False,
            "error": "dispositivo non trovato",
            "macaddress": mac,
        }), 404

    db.session.delete(device)
    db.session.commit()

    return jsonify({
        "ok": True,
        "deleted_macaddress": mac,
    })


with app.app_context():
    db.create_all()
    print("Database creato/verificato!", flush=True)
    print("DB_PATH =", DB_PATH, flush=True)


if __name__ == "__main__":
    t = threading.Thread(target=update_lan_status, daemon=True)
    t.start()

    app.run(host="0.0.0.0", port=5000)