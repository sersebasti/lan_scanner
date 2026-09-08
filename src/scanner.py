import socket
import subprocess


def resolve_mdns_hostname(hostname):
    """Resolve a hostname registered in the device table to an IPv4 address."""
    if not hostname:
        return None

    try:
        return socket.gethostbyname(hostname.rstrip("."))
    except socket.gaierror:
        try:
            result = subprocess.run(
                ["avahi-resolve", "-4", "-n", hostname.rstrip(".")],
                check=True,
                capture_output=True,
                text=True,
                timeout=5,
            )
            return result.stdout.strip().split()[-1]
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, IndexError):
            return None