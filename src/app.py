import os
import threading
import time
import requests

from datetime import datetime
from urllib.parse import urlencode

from flask import Flask, jsonify, request
from flask_cors import CORS

from models import db, Device
from scanner import sweep_lan

##########################################################################
# CONFIG
##########################################################################

DB_DIR = "/src/data"

DB_PATH = "/src/data/lan_scanner.db"

SCAN_INTERVAL_SECONDS = int(
    os.getenv(
        "SCAN_INTERVAL_SECONDS",
        "60",
    )
)

os.makedirs(
    DB_DIR,
    exist_ok=True,
)

##########################################################################
# FLASK
##########################################################################

app = Flask(__name__)

app.config["SQLALCHEMY_DATABASE_URI"] = (
    f"sqlite:///{DB_PATH}"
)

app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

CORS(app)

db.init_app(app)

##########################################################################
# GLOBALS
##########################################################################

lan_status = []

lan_details = []

##########################################################################
# HELPERS
##########################################################################


def normalize_mac(mac):

    if not mac:
        return None

    mac = (
        str(mac)
        .strip()
        .lower()
        .replace("-", ":")
    )

    if ":" not in mac and len(mac) == 12:

        mac = ":".join(
            mac[i:i + 2]
            for i in range(0, 12, 2)
        )

    return mac


def get_json(
    ip,
    endpoint,
    timeout=2,
):

    try:

        ##################################################################
        # CUSTOM PORT ENDPOINT
        ##################################################################

        if endpoint.startswith(":"):

            url = f"http://{ip}{endpoint}"

        else:

            endpoint = endpoint.lstrip("/")

            url = f"http://{ip}/{endpoint}"

        print(
            "GET_JSON URL =",
            url,
            flush=True,
        )

        r = requests.get(
            url,
            timeout=timeout,
        )

        if r.status_code != 200:
            return None

        return r.json()

    except Exception as e:

        print(
            "GET_JSON ERROR =",
            e,
            flush=True,
        )

        return None

##########################################################################
# DEVICE DETECTION
##########################################################################


def detect_device(ip):

    ######################################################################
    # 1 - ESP32 / SHELLY VIA /status
    ######################################################################

    status = get_json(
        ip,
        "/status",
    )

    ######################################################################
    # ESP32
    ######################################################################

    if isinstance(status, dict) and (

        status.get("name") == "esp32"

        or "mac_sta" in status

    ):

        return {

            "ip": ip,

            "detected_type":
                "esp32",

            "macaddress":
                normalize_mac(
                    status.get("mac_sta")
                ),

            "name":
                status.get("name"),

            "source":
                "/status",
        }


    ##########################################################################
    # SHELLY GEN1 VIA /status
    ##########################################################################

    if isinstance(status, dict) and (
        "mac" in status
        or "emeters" in status
        or "relays" in status
    ):

        return {
            "ip": ip,
            "detected_type": "shelly",
            "macaddress": normalize_mac(
                status.get("mac")
            ),
            "name": (
                status.get("type")
                or status.get("name")
                or "Shelly"
            ),
            "source": "/status",
        }

    ##########################################################################
    # 2 - SHELLY VIA /shelly
    ##########################################################################

    shelly_info = get_json(
        ip,
        "/shelly",
    )

    if isinstance(shelly_info, dict) and (
        "mac" in shelly_info
        or str(
            shelly_info.get("type", "")
        ).startswith("SHE")
        or str(
            shelly_info.get("model", "")
        ).startswith("S")
    ):

        shelly_gen = shelly_info.get("gen")

        print(
            "SHELLY DEBUG",
            ip,
            shelly_info,
            shelly_gen,
            type(shelly_gen),
            flush=True,
        )

        detected_type = (
            "shelly_gen2"
            if str(shelly_gen) == "2"
            else "shelly"
        )

        return {
            "ip": ip,
            "detected_type": detected_type,
            "macaddress": normalize_mac(
                shelly_info.get("mac")
            ),
            "name": (
                shelly_info.get("model")
                or shelly_info.get("type")
                or shelly_info.get("app")
                or shelly_info.get("id")
                or "Shelly"
            ),
            "source": "/shelly",
        }

    # ##########################################################################
    # # 3 - SHELLY GEN2 / RPC
    # ##########################################################################

    # shelly_rpc = get_json(
    #     ip,
    #     "/rpc/Shelly.GetDeviceInfo",
    # )

    # if isinstance(shelly_rpc, dict) and (
    #     shelly_rpc.get("mac")
    # ):
    #     return {

    #         "ip": ip,

    #         "detected_type":
    #             "shelly_gen2",

    #         "macaddress":
    #             normalize_mac(
    #                 shelly_rpc.get("mac")
    #             ),

    #         "name":
    #             shelly_rpc.get("model")
    #             or shelly_rpc.get("app")
    #             or "Shelly Gen2",

    #         "source":
    #             "/rpc/Shelly.GetDeviceInfo",
    #     }


    ######################################################################
    # 3 - BACKEND HOST
    ######################################################################

    backend_info = get_json(
        ip,
        ":5000/api/device-info",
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



    ######################################################################
    # UNKNOWN
    ######################################################################

    return {

        "ip": ip,

        "detected_type":
            "unknown",

        "macaddress":
            None,

        "source":
            None,
    }

##########################################################################
# RESOLVE DEVICE IP
##########################################################################


def resolve_device_ip(device):

    normalized_mac = normalize_mac(
        device.macaddress
    )

    ######################################################################
    # LAST IP FAST CHECK
    ######################################################################

    if device.last_ip:

        detected = detect_device(
            device.last_ip
        )

        detected_mac = normalize_mac(
            detected.get("macaddress")
        )

        ##################################################################
        # MATCH VIA MAC
        ##################################################################

        if (
            detected_mac
            and detected_mac == normalized_mac
        ):

            return device.last_ip

        ##################################################################
        # BACKEND HOST FALLBACK
        ##################################################################

        if (
            device.device_type == "backend_host"
            and detected.get("detected_type")
            == "backend_host"
        ):

            return device.last_ip

    ######################################################################
    # SWEEP LAN
    ######################################################################

    for ip in sweep_lan():

        detected = detect_device(ip)

        detected_mac = normalize_mac(
            detected.get("macaddress")
        )

        matched = False

        ##################################################################
        # NORMAL DEVICES MATCH VIA MAC
        ##################################################################

        if (
            detected_mac
            and detected_mac == normalized_mac
        ):

            matched = True

        ##################################################################
        # BACKEND HOST FALLBACK
        ##################################################################

        elif (
            device.device_type == "backend_host"
            and device.last_ip == ip
        ):

            matched = True

        ##################################################################
        # UPDATE DB
        ##################################################################

        if matched:

            now = datetime.now().isoformat(
                timespec="seconds"
            )

            device.last_ip = ip

            device.last_ip_seen_at = now

            db.session.commit()

            return ip

    return None

##########################################################################
# ENRICH DEVICE
##########################################################################


def enrich_with_db(device_info):

    mac = normalize_mac(
        device_info.get("macaddress")
    )

    device_info["registered"] = False

    device_info["configured_type"] = None

    device_info["description"] = None

    if not mac:
        return device_info

    saved = Device.query.filter_by(
        macaddress=mac
    ).first()

    if saved:

        device_info["registered"] = True

        device_info["configured_type"] = (
            saved.device_type
        )

        device_info["description"] = (
            saved.description
        )

    return device_info

##########################################################################
# LAN STATUS UPDATE
##########################################################################


def update_lan_status():

    global lan_status
    global lan_details

    while True:

        try:

            ips = sweep_lan()

            lan_status = ips

            details = []

            with app.app_context():

                for ip in ips:

                    detected = detect_device(ip)

                    enriched = enrich_with_db(
                        detected
                    )

                    details.append(
                        enriched
                    )

                check_result = (
                    check_registered_devices_on_lan()
                )

                print(
                    f"[LAN CHECK] "
                    f"ok={check_result.get('ok')} "
                    f"registered={check_result.get('registered_count')} "
                    f"found={check_result.get('found_registered_count')} "
                    f"missing={check_result.get('missing_count')}",
                    flush=True,
                )

            lan_details = details

        except Exception as e:

            print(
                "Errore update_lan_status:",
                e,
                flush=True,
            )

        time.sleep(
            SCAN_INTERVAL_SECONDS
        )

##########################################################################
# LAN CHECK
##########################################################################


def check_registered_devices_on_lan():

    registered_devices = Device.query.order_by(
        Device.macaddress.asc()
    ).all()

    found_registered = []

    missing_devices = []

    detected_devices = []

    checked_ips = set()

    for device in registered_devices:

        ip = resolve_device_ip(device)

        if ip:

            checked_ips.add(ip)

            detected = detect_device(ip)

            found_registered.append({

                "id":
                    device.id,

                "ip":
                    ip,

                "macaddress":
                    device.macaddress,

                "device_type":
                    device.device_type,

                "description":
                    device.description,

                "last_ip":
                    device.last_ip,

                "last_ip_seen_at":
                    device.last_ip_seen_at,

                "detected_type":
                    detected.get(
                        "detected_type"
                    ),

                "source":
                    detected.get(
                        "source"
                    ),
            })

            detected_devices.append({

                "ip":
                    ip,

                "detected_type":
                    detected.get(
                        "detected_type"
                    ),

                "macaddress":
                    detected.get(
                        "macaddress"
                    ),

                "source":
                    detected.get(
                        "source"
                    ),

                "registered":
                    True,
            })

        else:

            missing_devices.append({

                "id":
                    device.id,

                "macaddress":
                    device.macaddress,

                "device_type":
                    device.device_type,

                "description":
                    device.description,

                "last_ip":
                    device.last_ip,

                "last_ip_seen_at":
                    device.last_ip_seen_at,
            })

    return {

        "ok":
            len(missing_devices) == 0,

        "registered_count":
            len(registered_devices),

        "found_registered_count":
            len(found_registered),

        "missing_count":
            len(missing_devices),

        "online_ip_count":
            len(checked_ips),

        "checked_ip_count":
            len(checked_ips),

        "check_strategy":
            "resolve_device_ip",

        "found_registered_devices":
            found_registered,

        "missing_devices":
            missing_devices,

        "detected_devices":
            detected_devices,
    }

##########################################################################
# INDEX
##########################################################################


@app.route("/")
def index():

    return jsonify({

        "ok": True,

        "service":
            "lan-scanner",

        "endpoints": [

            "/lan_status",

            "/lan_details",

            "/lan_check",

            "/devices",

            "/<id_dispositivo>/<tipo_chiamata>?endpoint=<endpoint_device>",
        ],
    })

##########################################################################
# LAN STATUS
##########################################################################


@app.route("/lan_status")
def get_lan_status():

    return jsonify(
        lan_status
    )

##########################################################################
# LAN DETAILS
##########################################################################


@app.route("/lan_details")
def get_lan_details():

    return jsonify(
        lan_details
    )

##########################################################################
# LAN CHECK ENDPOINT
##########################################################################


@app.route("/lan_check")
def lan_check():

    try:

        result = (
            check_registered_devices_on_lan()
        )

        status_code = (
            200
            if result["ok"]
            else 404
        )

        return jsonify(
            result
        ), status_code

    except Exception as e:

        return jsonify({

            "ok": False,

            "error":
                str(e),

        }), 500

##########################################################################
# DEVICE PROXY CALL
##########################################################################


@app.route(
    "/<int:device_id>/<string:call_type>",
    methods=[
        "GET",
        "POST",
        "OPTIONS",
    ],
    defaults={
        "channel_id": None
    },
)

@app.route(
    "/<int:device_id>/<string:call_type>/channel/<int:channel_id>",
    methods=[
        "GET",
        "POST",
        "OPTIONS",
    ],
)
def proxy_device_call(
    device_id,
    call_type,
    channel_id,
):

    try:

        ##################################################################
        # DEVICE
        ##################################################################

        device = Device.query.get(
            device_id
        )

        if not device:

            return jsonify({

                "ok": False,

                "error":
                    "device non trovato",

            }), 404

        ##################################################################
        # RESOLVE IP
        ##################################################################

        ip = resolve_device_ip(
            device
        )

        if not ip:

            return jsonify({

                "ok": False,

                "error":
                    "ip non risolto",

            }), 404

        ##################################################################
        # ENDPOINT
        ##################################################################

        endpoint = request.args.get(
            "endpoint"
        )

        if not endpoint:

            return jsonify({

                "ok": False,

                "error":
                    "endpoint mancante",

            }), 400

        endpoint = endpoint.lstrip("/")

        url = f"http://{ip}/{endpoint}"

        if channel_id is not None:

            separator = (
                "&"
                if "?" in url
                else "?"
            )

            url += (
                f"{separator}channel="
                f"{channel_id}"
            )

        ##################################################################
        # PARAMS
        ##################################################################

        params = request.args.to_dict()

        params.pop(
            "endpoint",
            None,
        )

        ##################################################################
        # METHOD
        ##################################################################

        method = request.method.upper()

        if method == "GET":

            r = requests.get(
                url,
                params=params,
                timeout=10,
            )

        elif method == "POST":

            r = requests.post(
                url,
                json=request.get_json(
                    silent=True
                ),
                timeout=10,
            )

        else:

            return jsonify({

                "ok": False,

                "error":
                    "metodo non supportato",

            }), 400

        ##################################################################
        # RESPONSE
        ##################################################################

        return (

            r.text,

            r.status_code,

            {
                "Content-Type":
                    r.headers.get(
                        "Content-Type",
                        "text/plain",
                    )
            },
        )

    except Exception as e:

        return jsonify({

            "ok": False,

            "error":
                str(e),

        }), 500

##########################################################################
# DEVICES LIST
##########################################################################


@app.route("/devices")
def list_devices():

    devices = Device.query.order_by(
        Device.macaddress.asc()
    ).all()

    return jsonify([

        {

            "id":
                d.id,

            "macaddress":
                d.macaddress,

            "device_type":
                d.device_type,

            "description":
                d.description,

            "last_ip":
                d.last_ip,

            "last_ip_seen_at":
                d.last_ip_seen_at,
        }

        for d in devices
    ])

##########################################################################
# ADD / UPDATE DEVICE
##########################################################################


@app.route(
    "/devices",
    methods=["POST"],
)
def add_or_update_device():

    data = request.get_json(
        force=True
    )

    mac = normalize_mac(
        data.get("macaddress")
    )

    if not mac:

        return jsonify({

            "ok": False,

            "error":
                "macaddress mancante",

        }), 400

    device_type = data.get(
        "device_type"
    )

    description = data.get(
        "description"
    )

    device = Device.query.filter_by(
        macaddress=mac
    ).first()

    if not device:

        device = Device(
            macaddress=mac
        )

        db.session.add(
            device
        )

    device.device_type = device_type

    device.description = description

    db.session.commit()

    return jsonify({

        "ok": True,

        "device": {

            "id":
                device.id,

            "macaddress":
                device.macaddress,

            "device_type":
                device.device_type,

            "description":
                device.description,

            "last_ip":
                device.last_ip,

            "last_ip_seen_at":
                device.last_ip_seen_at,
        },
    })

##########################################################################
# DELETE DEVICE BY ID
##########################################################################


@app.route(
    "/devices/<int:device_id>",
    methods=["DELETE"],
)
def delete_device_by_id(device_id):

    device = Device.query.get(
        device_id
    )

    if not device:

        return jsonify({

            "ok": False,

            "error":
                "dispositivo non trovato",

        }), 404

    db.session.delete(
        device
    )

    db.session.commit()

    return jsonify({

        "ok": True,

        "deleted_id":
            device_id,
    })

##########################################################################
# DELETE DEVICE BY MAC
##########################################################################


@app.route(
    "/devices/by-mac/<path:macaddress>",
    methods=["DELETE"],
)
def delete_device_by_mac(macaddress):

    mac = normalize_mac(
        macaddress
    )

    device = Device.query.filter_by(
        macaddress=mac
    ).first()

    if not device:

        return jsonify({

            "ok": False,

            "error":
                "dispositivo non trovato",

            "macaddress":
                mac,

        }), 404

    db.session.delete(
        device
    )

    db.session.commit()

    return jsonify({

        "ok": True,

        "deleted_macaddress":
            mac,
    })

##########################################################################
# INIT DB
##########################################################################


with app.app_context():

    db.create_all()

    print(
        "Database creato/verificato!",
        flush=True,
    )

    print(
        "DB_PATH =",
        DB_PATH,
        flush=True,
    )

##########################################################################
# MAIN
##########################################################################


if __name__ == "__main__":

    t = threading.Thread(
        target=update_lan_status,
        daemon=True,
    )

    t.start()

    app.run(
        host="0.0.0.0",
        port=5000,
    )