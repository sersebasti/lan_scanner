from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


class Device(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    macaddress = db.Column(db.String(32), unique=True, nullable=False)
    device_type = db.Column(db.String(64), nullable=True)
    description = db.Column(db.String(255), nullable=True)

    last_ip = db.Column(db.String(64), nullable=True)
    last_ip_seen_at = db.Column(db.String(32), nullable=True)