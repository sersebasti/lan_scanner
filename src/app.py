import os
import platform
import socket
import struct
import fcntl
import threading
import time
import requests

from flask import Flask, jsonify, request
from sqlalchemy import inspect, text
from models import db, Device, HostNetworkStatus
from scanner import resolve_mdns_hostname
from datetime import datetime


DB_DIR = "/src/data"
DB_PATH = "/src/data/lan_scanner.db"
SCAN_INTERVAL_SECONDS = int(os.getenv("SCAN_INTERVAL_SECONDS", "60"))
PORT = int(os.getenv("PORT", "5000"))
HOST_NETWORK_TARGET = os.getenv("HOST_NETWORK_TARGET", "192.168.1.1")

os.makedirs(DB_DIR, exist_ok=True)

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{DB_PATH}"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db.init_app(app)

lan_status = []
lan_details = []


def migrate_database():
    inspector = inspect(db.engine)

    if "device" not in inspector.get_table_names():
        return

    column_names = {column["name"] for column in inspector.get_columns("device")}

    if "mdns_hostname" not in column_names:
        db.session.execute(text("ALTER TABLE device ADD COLUMN mdns_hostname VARCHAR(255)"))
        db.session.commit()


def normalize_mac(mac):
    if not mac:
        return None

    mac = str(mac).strip().lower().replace("-", ":")

    if ":" not in mac and len(mac) == 12:
        mac = ":".join(mac[i:i + 2] for i in range(0, 12, 2))

    return mac


def get_interface_details(ipaddress):
    for _, interface in socket.if_nameindex():
        try:
            encoded_interface = struct.pack("256s", interface.encode()[:15])
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                interface_ip = socket.inet_ntoa(
                    fcntl.ioctl(sock.fileno(), 0x8915, encoded_interface)[20:24]
                )
                if interface_ip != ipaddress:
                    continue

                mac = fcntl.ioctl(sock.fileno(), 0x8927, encoded_interface)[18:24]
                return interface, ":".join(f"{byte:02x}" for byte in mac)
        except OSError:
            continue

    return None, None


def update_host_network_status():
    status = HostNetworkStatus.query.get(1)
    now = datetime.now().isoformat(timespec="seconds")

    if not status:
        status = HostNetworkStatus(id=1, hostname=platform.node(), target_ip=HOST_NETWORK_TARGET,
                                   checked_at=now)
        db.session.add(status)

    status.hostname = platform.node()
    status.target_ip = HOST_NETWORK_TARGET
    status.checked_at = now

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect((HOST_NETWORK_TARGET, 80))
            ipaddress = sock.getsockname()[0]

        interface, macaddress = get_interface_details(ipaddress)
        status.ipaddress = ipaddress
        status.interface = interface
        status.macaddress = macaddress
        status.active = bool(interface and macaddress)
    except OSError:
        status.ipaddress = None
        status.interface = None
        status.macaddress = None
        status.active = False

    db.session.commit()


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


def resolve_registered_devices_mdns():
    """Resolve and verify only the mDNS hostnames stored in the device table."""
    devices = Device.query.order_by(Device.macaddress.asc()).all()
    checked_devices = []

    for device in devices:
        expected_mac = normalize_mac(device.macaddress)
        hostname = device.mdns_hostname
        item = {
            "id": device.id,
            "macaddress": expected_mac,
            "device_type": device.device_type,
            "description": device.description,
            "mdns_hostname": hostname,
            "last_ip": device.last_ip,
            "last_ip_seen_at": device.last_ip_seen_at,
            "check_mode": "mdns_hostname",
            "online": False,
        }

        if not hostname:
            item["error"] = "mdns_hostname mancante"
            checked_devices.append(item)
            continue

        ip = resolve_mdns_hostname(hostname)
        if not ip:
            item["error"] = "hostname mDNS non risolto"
            checked_devices.append(item)
            continue

        detected = detect_device(ip)
        detected_mac = normalize_mac(detected.get("macaddress"))
        item.update({
            "ip": ip,
            "detected_type": detected.get("detected_type"),
            "detected_macaddress": detected_mac,
            "source": detected.get("source"),
        })

        if detected_mac != expected_mac:
            item["error"] = "MAC rilevato non corrispondente"
            checked_devices.append(item)
            continue

        now = datetime.now().isoformat(timespec="seconds")
        device.last_ip = ip
        device.last_ip_seen_at = now
        item["last_ip"] = ip
        item["last_ip_seen_at"] = now
        item["online"] = True
        checked_devices.append(item)

    db.session.commit()
    found_devices = [device for device in checked_devices if device["online"]]
    missing_devices = [device for device in checked_devices if not device["online"]]

    return {
        "ok": not missing_devices,
        "registered_count": len(checked_devices),
        "found_registered_count": len(found_devices),
        "missing_count": len(missing_devices),
        "online_ip_count": len(found_devices),
        "checked_ip_count": len(checked_devices),
        "check_strategy": "mdns_hostname",
        "found_registered_devices": found_devices,
        "missing_devices": missing_devices,
        "detected_devices": checked_devices,
    }


def update_lan_status():
    global lan_status, lan_details

    while True:
        try:
            with app.app_context():
                update_host_network_status()
                result = resolve_registered_devices_mdns()
                lan_details = result["detected_devices"]
                lan_status = [device["ip"] for device in lan_details if device["online"]]
        except Exception as error:
            print("Errore update_lan_status:", error, flush=True)

        time.sleep(SCAN_INTERVAL_SECONDS)


@app.route("/")
def index():
    return jsonify({
        "ok": True,
        "service": "lan-scanner",
        "endpoints": [
            "/lan_status",
            "/lan_details",
            "/host_status",
            "/devices",
        ],
    })


@app.route("/lan_status")
def get_lan_status():
    return jsonify(lan_status)


@app.route("/host_status")
def get_host_status():
    status = HostNetworkStatus.query.filter_by(id=1).first()

    if not status:
        return jsonify({
            "ok": False,
            "error": "host status not available",
        }), 404

    return jsonify({
        "ok": True,
        "hostname": status.hostname,
        "target_ip": status.target_ip,
        "interface": status.interface,
        "macaddress": status.macaddress,
        "ipaddress": status.ipaddress,
        "active": bool(status.active),
        "checked_at": status.checked_at,
    })


@app.route("/lan_details")
def get_lan_details():
    return jsonify(lan_details)


@app.route("/devices")
def list_devices():
    devices = Device.query.order_by(Device.macaddress.asc()).all()

    return jsonify([
        {
            "id": d.id,
            "macaddress": d.macaddress,
            "device_type": d.device_type,
            "description": d.description,
            "mdns_hostname": d.mdns_hostname,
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
    mdns_hostname = data.get("mdns_hostname")

    if mdns_hostname:
        mdns_hostname = str(mdns_hostname).strip().rstrip(".")

    device = Device.query.filter_by(macaddress=mac).first()

    if not device:
        device = Device(macaddress=mac)
        db.session.add(device)

    device.device_type = device_type
    device.description = description
    device.mdns_hostname = mdns_hostname

    db.session.commit()

    return jsonify({
        "ok": True,
        "device": {
            "macaddress": device.macaddress,
            "device_type": device.device_type,
            "description": device.description,
            "mdns_hostname": device.mdns_hostname,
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
    migrate_database()
    print("Database creato/verificato!", flush=True)
    print("DB_PATH =", DB_PATH, flush=True)


if __name__ == "__main__":
    t = threading.Thread(target=update_lan_status, daemon=True)
    t.start()

    app.run(host="0.0.0.0", port=PORT)