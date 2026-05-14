# LAN Scanner - Gestione dispositivi

## 1 - Scopo

Il progetto esegue una scansione della LAN, rileva gli IP attivi e associa alcuni dispositivi noti tramite MAC address.

Attualmente può riconoscere:

- ESP32 tramite endpoint `/stats`
- Shelly tramite endpoint `/status`
- altri dispositivi configurati manualmente nel database

---

## 2 - Endpoint disponibili

### 2.1 - Lista IP online

```bash
curl http://localhost:5001/lan_status
```

### 2.2 - Lista dettagliata dispositivi rilevati

```bash
curl http://localhost:5001/lan_details
```

### 2.3 - Lista dispositivi salvati nel database

```bash
curl http://localhost:5001/devices
```

---

## 3 - Inserire o aggiornare dispositivi

### 3.1 - Endpoint

```text
POST http://localhost:5001/devices
```

### 3.2 - Campi richiesti

```json
{
  "macaddress": "MAC_ADDRESS",
  "device_type": "TIPO_DISPOSITIVO",
  "description": "DESCRIZIONE_LIBERA"
}
```

### 3.3 - Inserire ESP32

```bash
curl -X POST http://localhost:5001/devices \
-H "Content-Type: application/json" \
-d '{
  "macaddress": "80:f3:da:63:60:c4",
  "device_type": "esp32",
  "description": "ESP32 misura tensione/corrente"
}'
```

### 3.4 - Inserire Shelly EM3

```bash
curl -X POST http://localhost:5001/devices \
-H "Content-Type: application/json" \
-d '{
  "macaddress": "ec:64:c9:c6:bb:08",
  "device_type": "shelly",
  "description": "Shelly EM3 quadro elettrico"
}'
```

### 3.5 - Inserire router

```bash
curl -X POST http://localhost:5001/devices \
-H "Content-Type: application/json" \
-d '{
  "macaddress": "aa:bb:cc:dd:ee:ff",
  "device_type": "router",
  "description": "Router principale"
}'
```

### 3.6 - Inserire inverter

```bash
curl -X POST http://localhost:5001/devices \
-H "Content-Type: application/json" \
-d '{
  "macaddress": "aa:bb:cc:dd:ee:11",
  "device_type": "inverter",
  "description": "Modulo Wi-Fi inverter"
}'
```

---

## 4 - Verificare i dati

### 4.1 - Verificare dispositivi salvati

```bash
curl http://localhost:5001/devices
```

### 4.2 - Verificare associazione IP / MAC / descrizione

```bash
curl http://localhost:5001/lan_details
```

---

## 5 - Cancellare un dispositivo

### 5.1 - Entrare nella cartella progetto

```bash
cd ~/Scrivania/docker/gestione_impianto/lan_scanner
```

### 5.2 - Cancellare per ID

```bash
sqlite3 src/data/lan_scanner.db 'DELETE FROM device WHERE id=1;'
```

### 5.3 - Cancellare per MAC address

```bash
sqlite3 src/data/lan_scanner.db "DELETE FROM device WHERE macaddress='80:f3:da:63:60:c4';"
```

---

## 6 - Permessi database

### 6.1 - Se compare errore readonly database

```bash
sudo chown -R sergio:sergio src/data
chmod -R u+rwX,g+rwX src/data
```

### 6.2 - Verificare permessi

```bash
ls -lan src/data
```

Il file `lan_scanner.db` deve essere scrivibile dall’utente `sergio`.

---

## 7 - Comandi Docker

### 7.1 - Avviare il progetto

```bash
docker compose up -d --build
```

### 7.2 - Fermare il progetto

```bash
docker compose down
```

### 7.3 - Vedere i log

```bash
docker compose logs -f
```

### 7.4 - Entrare nel container

```bash
docker compose exec lan_scanner bash
```

---

## 8 - Note

- `/lan_status` restituisce solo gli IP online.
- `/lan_details` restituisce IP, MAC, tipo rilevato e descrizione salvata.
- ESP32 viene riconosciuto se risponde a `http://IP/stats`.
- Shelly viene riconosciuto se risponde a `http://IP/status`.
- Il MAC address è la chiave usata per associare il dispositivo al database.



Endpoint proxy dispositivi

Il servizio espone un endpoint proxy per richiamare automaticamente gli endpoint HTTP dei dispositivi ESP32/Shelly registrati nel database.

Formato:

http://localhost:5001/<device_id>/<call_type>?endpoint=<endpoint_device>

Esempio funzionante:

http://localhost:5001/1/measurment?endpoint=status

Questa chiamata:

cerca il dispositivo con ID 1
risolve automaticamente il suo IP corrente tramite MAC address
richiama sul dispositivo remoto:
http://DEVICE_IP/status
restituisce la risposta JSON incapsulata nel server LAN scanner

Esempio risposta:

{
  "ok": true,
  "device_id": 1,
  "device_type": "esp32",
  "macaddress": "80:f3:da:63:60:c4",
  "ip": "192.168.1.9",
  "call_type": "measurment",
  "endpoint": "status",
  "response": {
    "name": "esp32",
    "mac_sta": "80:f3:da:63:60:c4"
  }
}
Parametri pass-through

Tutti i parametri aggiuntivi vengono inoltrati automaticamente al dispositivo remoto.

Esempio:

http://localhost:5001/1/measurment?endpoint=power&n=1600&sr=4000

diventa:

http://DEVICE_IP/power?n=1600&sr=4000
Endpoint tipici ESP32
endpoint=status
endpoint=power
endpoint=volts
endpoint=amps
endpoint=measurement
endpoint=adc/scope_counts
Endpoint tipici Shelly
endpoint=status
endpoint=shelly
