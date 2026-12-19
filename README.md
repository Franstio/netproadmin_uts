# Network Programming & Administration — UTS Project (OTP Client-Server)

Client-server OTP verification demo built for **UTS Network Programming & Administration (IFN41/IFN42, Ganjil 2026/2027)** at Universitas Siber Asia.

It compares two implementations over a local lab/LAN network using dummy data:
1. **Unsecured (`port 5000`)** — plaintext JSON containing OTP and sending timestamp.
2. **Secured (`port 5001`)** — **AES-128-GCM** authenticated encryption with **AAD** (`timestamp` + `seq`), unique random nonces, replay detection, and expiration checks.

> **Disclaimer:** Run strictly inside an isolated lab or personal LAN using dummy OTP values. Never commit or display your real `SECRET_KEY` in screenshots, reports, or presentation videos.

---

## Project Structure

```text
.
├── .env                  # Local secret key (do not commit/share)
├── requirements.txt      # Python dependencies
├── unsecured_server.py   # Plaintext TCP server (default port 5000)
├── unsecured_client.py   # Plaintext TCP client (sends otp + sent_at)
├── secured_server.py     # AES-128-GCM + AAD server (default port 5001)
├── secured_client.py     # AES-128-GCM + AAD client
└── test_attack.py        # Helper to test replay, tamper, and expiry rejections
```

---

## Setup

1. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

2. **Configure `.env` (for the secured version):**
   Generate a fresh 128-bit (16-byte / 32-hex-character) key:
   ```bash
   python3 -c "import os; print('SECRET_KEY=' + os.urandom(16).hex())" > .env
   ```
   *(Real environment variables take precedence over `.env`.)*

---

## Usage

### 1. Unsecured Version (Soal 2 & 3)
Start the server:
```bash
python3 unsecured_server.py --host 0.0.0.0 --port 5000
```
Send a dummy OTP from the client:
```bash
python3 unsecured_client.py 123456 --host <server-ip> --port 5000
```
* **Wire format:** JSON line `{"otp": "123456", "sent_at": "YYYY-MM-DD HH:MM:SS"}\n`
* **Default valid OTP:** `123456`
* **Wireshark filter:** `tcp.port == 5000`

### 2. Secured Version (Soal 4)
Start the server:
```bash
python3 secured_server.py --host 0.0.0.0 --port 5001 --max-age 30
```
Send an encrypted OTP from the client:
```bash
python3 secured_client.py 123456 --host <server-ip> --port 5001 --seq 1
```
* **Frame format:** `[2B length][8B unix timestamp][4B seq][12B random nonce][ciphertext + 16B GCM tag]`
* **Authenticated Data (AAD):** 12-byte `timestamp + seq` header (`!QI`)
* **Rejection checks:**
  * Tampered ciphertext, tag, or AAD → `reason=decrypt_failed`
  * Older/skewed beyond `--max-age` (default `30s`) → `reason=expired`
  * Duplicate `nonce` or `(ts, seq)` pair → `reason=replayed_nonce` / `reason=replayed_ts_seq`
* **Wireshark filter:** `tcp.port == 5001`

### 3. Replay, Tamper & Expiry Test (Soal 4)
With `secured_server.py` running, execute:
```bash
python3 test_attack.py --host <server-ip> --port 5001
```
This sends five test cases in order:
1. Valid packet (`result=ok`)
2. Exact replay of packet #1 (`reason=replayed_nonce`)
3. Tampered ciphertext/tag (`reason=decrypt_failed`)
4. Tampered AAD sequence byte (`reason=decrypt_failed`)
5. Expired timestamp (`reason=expired`)

---

## Optional Flags

| Script | Flag | Default | Description |
| :--- | :--- | :--- | :--- |
| Servers | `--host` | `0.0.0.0` | Bind address |
| Servers | `--log-file` | `None` | Also write server logs to a file |
| Clients | `--host` | `127.0.0.1` | Target server IP |
| Secured | `--env-file` | `.env` | Path to env file containing `SECRET_KEY` |
| `secured_client.py` | `--seq` | `1` | Message sequence number |
| `secured_server.py` | `--max-age` | `30` | Maximum allowed message age in seconds |
