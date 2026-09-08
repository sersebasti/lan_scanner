from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


class Device(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    macaddress = db.Column(db.String(32), unique=True, nullable=False)
    device_type = db.Column(db.String(64), nullable=True)
    description = db.Column(db.String(255), nullable=True)
    mdns_hostname = db.Column(db.String(255), nullable=True)

    last_ip = db.Column(db.String(64), nullable=True)
    last_ip_seen_at = db.Column(db.String(32), nullable=True)


class HostNetworkStatus(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    hostname = db.Column(db.String(255), nullable=False)
    target_ip = db.Column(db.String(64), nullable=False)
    interface = db.Column(db.String(64), nullable=True)
    macaddress = db.Column(db.String(32), nullable=True)
    ipaddress = db.Column(db.String(64), nullable=True)
    active = db.Column(db.Boolean, nullable=False, default=False)
    checked_at = db.Column(db.String(32), nullable=False)