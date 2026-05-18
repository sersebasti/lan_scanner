import os
import threading
import time
import requests
from urllib.parse import urlencode

from flask import Flask, jsonify, request
from flask_cors import CORS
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

CORS(app)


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

        #
        # endpoint custom con porta
        # esempio:
        # :5000/api/device-info
        #

        if endpoint.startswith(":"):

            url = f"http://{ip}{endpoint}"

        else:

            endpoint = endpoint.lstrip("/")

            url = f"http://{ip}/{endpoint}"

        print("GET_JSON URL =", url)

        r = requests.get(
            url,
            timeout=timeout,
        )

        if r.status_code != 200:
            return None

        return r.json()

    except Exception as e:

        print("GET_JSON ERROR =", e)

        return None


def detect_device(ip):
    """
    Secondo livello di verifica:

    - ESP32:
      endpoint: /status

    - Shelly:
      endpoint: /shelly

    - Esprimo Backend Host:
      endpoint: :5000/api/device-info
    """

    # ==========================================================
    # 1 - ESP32 / Shelly via /status
    # ==========================================================

    status = get_json(
        ip,
        "/status"
    )

    # ----------------------------------------------------------
    # ESP32
    # ----------------------------------------------------------

    if isinstance(status, dict) and (
        status.get("name") == "esp32"
        or "mac_sta" in status
    ):

        return {

            "ip": ip,

            "detected_type": "esp32",

            "macaddress":
                normalize_mac(
                    status.get("mac_sta")
                ),

            "name":
                status.get("name"),

            "source":
                "/status",
        }

    # ----------------------------------------------------------
    # Shelly via /status
    # ----------------------------------------------------------

    if isinstance(status, dict) and (
        "mac" in status
        or "emeters" in status
        or "relays" in status
    ):

        return {

            "ip": ip,

            "detected_type": "shelly",

            "macaddress":
                normalize_mac(
                    status.get("mac")
                ),

            "name":
                status.get("type")
                or "Shelly",

            "source":
                "/status",
        }

    # ==========================================================
    # 2 - Shelly via /shelly
    # ==========================================================

    shelly_info = get_json(
        ip,
        "/shelly"
    )

    if isinstance(shelly_info, dict) and (

        "mac" in shelly_info

        or str(
            shelly_info.get(
                "type",
                ""
            )
        ).startswith("SHE")

    ):

        return {

            "ip": ip,

            "detected_type": "shelly",

            "macaddress":
                normalize_mac(
                    shelly_info.get("mac")
                ),

            "name":
                shelly_info.get("type"),

            "source":
                "/shelly",
        }

    # ==========================================================
    # 3 - ESPRIMO BACKEND HOST
    # ==========================================================

    backend_info = get_json(
        ip,
        ":5000/api/device-info"
    )

    if isinstance(backend_info, dict) and (

        backend_info.get("device_type")
        == "backend_host"

    ):

        return {

            "ip": ip,

            "detected_type":
                "backend_host",

            "macaddress":
                normalize_mac(
                    backend_info.get(
                        "macaddress"
                    )
                ),

            "name":
                backend_info.get(
                    "hostname"
                ),

            "source":
                ":5000/api/device-info",
        }

    # ==========================================================
    # UNKNOWN
    # ==========================================================

    return {

        "ip": ip,

        "detected_type":
            "unknown",

        "macaddress":
            None,

        "source":
            None,
    }






def resolve_device_ip(device):
    """
    Prova a risolvere l'IP corrente del dispositivo:
    1) last_ip salvato nel DB
    2) fallback con sweep LAN e match MAC
    """
    normalized_mac = normalize_mac(device.macaddress)

    if device.last_ip:
        detected = detect_device(device.last_ip)
        if normalize_mac(detected.get("macaddress")) == normalized_mac:
            return device.last_ip

    for ip in sweep_lan():
        detected = detect_device(ip)
        if normalize_mac(detected.get("macaddress")) == normalized_mac:
            now = datetime.now().isoformat(timespec="seconds")
            device.last_ip = ip
            device.last_ip_seen_at = now
            db.session.commit()
            return ip

    return None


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
            "/<id_dispositivo>/<tipo_chiamata>?endpoint=<endpoint_device>",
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


@app.route(
    "/<int:device_id>/<string:call_type>",
    methods=["GET", "POST", "OPTIONS"],
    defaults={"channel_id": None},
)

@app.route(
    "/<int:device_id>/<string:call_type>/channel/<int:channel_id>",
    methods=["GET", "POST", "OPTIONS"],
)
def call_device_endpoint(device_id, call_type, channel_id):

    ####################################################################
    # CORS PREFLIGHT
    ####################################################################

    if request.method == "OPTIONS":

        return jsonify({
            "ok": True
        }), 200

    ####################################################################
    # DEVICE
    ####################################################################

    device = Device.query.get(device_id)

    if not device:

        return jsonify({
            "ok": False,
            "error": "dispositivo non trovato",
            "device_id": device_id,
        }), 404

    ####################################################################
    # RESOLVE DEVICE IP
    ####################################################################

    ip = resolve_device_ip(device)

    if not ip:

        return jsonify({
            "ok": False,
            "error": "impossibile risolvere IP del dispositivo",
            "device_id": device_id,
            "macaddress": device.macaddress,
        }), 404

    ####################################################################
    # ENDPOINT
    ####################################################################

    endpoint_name = request.args.get("endpoint")

    if not endpoint_name:

        return jsonify({
            "ok": False,
            "error": "parametro endpoint mancante",
            "example":
                f"/{device_id}/{call_type}?endpoint=status",
        }), 400

    ####################################################################
    # BACKWARD COMPATIBILITY
    ####################################################################

    if endpoint_name == "power_sensors":

        endpoint_name = "power_sensor"

    ####################################################################
    # BUILD REMOTE ENDPOINT
    ####################################################################

    pass_through_params = []

    for key in request.args:

        if key == "endpoint":
            continue

        values = request.args.getlist(key)

        for value in values:

            pass_through_params.append(
                (key, value)
            )

    ####################################################################
    # SUPPORTO PORTA CUSTOM
    ####################################################################

    if endpoint_name.startswith(":"):

        remote_endpoint = endpoint_name

    else:

        remote_endpoint = endpoint_name.lstrip("/")

    ####################################################################
    # QUERYSTRING
    ####################################################################

    if pass_through_params:

        separator = (
            "&"
            if "?" in remote_endpoint
            else "?"
        )

        remote_endpoint = (
            f"{remote_endpoint}"
            f"{separator}"
            f"{urlencode(pass_through_params, doseq=True)}"
        )

    ####################################################################
    # REMOTE URL
    ####################################################################

    #
    # BACKEND HOST SPECIAL CASE
    #

    if (
        device.device_type == "backend_host"
        and endpoint_name == "host_info"
    ):

        url = (
            "http://host.docker.internal:5000"
            "/api/device-info"
        )

    else:

        if remote_endpoint.startswith(":"):

            url = f"http://{ip}{remote_endpoint}"

        else:

            url = f"http://{ip}/{remote_endpoint}"

    ####################################################################
    # HTTP REQUEST
    ####################################################################

    try:

        if request.method == "POST":

            forward_payload = (
                request.get_json(silent=True)
                or {}
            )

            r = requests.post(
                url,
                json=forward_payload,
                timeout=20,
            )

        else:

            r = requests.get(
                url,
                timeout=20,
            )

        ################################################################
        # HTTP STATUS
        ################################################################

        if r.status_code != 200:

            return jsonify({
                "ok": False,
                "error": "device returned error",
                "status_code": r.status_code,
                "device_id": device_id,
                "ip": ip,
                "endpoint": endpoint_name,
                "remote_endpoint": remote_endpoint,
                "url": url,
            }), 502

        ################################################################
        # JSON RESPONSE
        ################################################################

        try:

            payload = r.json()

        except Exception:

            payload = {
                "raw_text": r.text
            }

        ################################################################
        # RESPONSE
        ################################################################

        return jsonify({
            "ok": True,
            "device_id": device_id,
            "device_type": device.device_type,
            "macaddress": device.macaddress,
            "ip": ip,
            "call_type": call_type,
            "endpoint": endpoint_name,
            "remote_endpoint": remote_endpoint,
            "url": url,
            "http_method": request.method,
            "forward_payload": (
                request.get_json(silent=True)
                if request.method == "POST"
                else None
            ),
            "response": payload,
        })

    except Exception as e:

        return jsonify({
            "ok": False,
            "error": str(e),
            "device_id": device_id,
            "ip": ip,
            "endpoint": endpoint_name,
            "remote_endpoint": remote_endpoint,
            "url": url,
        }), 502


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