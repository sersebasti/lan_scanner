import subprocess

def sweep_lan(cidr="192.168.1.0/24", timeout=45):
    cmd = ["nsenter", "-t", "1", "-m", "-n", "fping", "-a", "-g", cidr]
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=timeout,
        )
        if proc.returncode not in (0, 1):
            return []
        return [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    except Exception as e:
        print("Errore sweep_lan:", e)
        return []