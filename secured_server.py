#!/usr/bin/env python3

import argparse
import logging
import os
import socket
import struct
import sys
import threading
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dotenv import load_dotenv

VALID_OTPS = {"123456"}
NONCE_LEN = 12
AAD_FMT = "!QI"  # 8-byte unix timestamp + 4-byte sequence number
AAD_LEN = struct.calcsize(AAD_FMT)

log = logging.getLogger("secured_server")

seen_nonces = set()
seen_messages = set()  # (ts, seq) pairs
seen_lock = threading.Lock()


def setup_logging(log_file):
    log.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(message)s", "%Y-%m-%d %H:%M:%S")
    handlers = [logging.StreamHandler()]
    if log_file:
        handlers.append(logging.FileHandler(log_file, encoding="utf-8"))
    for h in handlers:
        h.setFormatter(fmt)
        log.addHandler(h)


def port_type(value):
    port = int(value)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be 1-65535")
    return port


def load_key(env_file):
    load_dotenv(env_file)
    key_hex = os.environ.get("SECRET_KEY", "").strip()
    if not key_hex:
        sys.exit(f"Error: SECRET_KEY not found (looked in {env_file} and environment).")
    try:
        key = bytes.fromhex(key_hex)
    except ValueError:
        sys.exit("Error: SECRET_KEY must be a hex string.")
    if len(key) != 16:
        sys.exit("Error: SECRET_KEY must be 32 hex characters (16 bytes) for AES-128.")
    return key


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def send_msg(conn, aesgcm, plaintext: bytes, seq: int):
    aad = struct.pack(AAD_FMT, int(time.time()), seq)
    nonce = os.urandom(NONCE_LEN)
    payload = aad + nonce + aesgcm.encrypt(nonce, plaintext, aad)
    conn.sendall(struct.pack("!H", len(payload)) + payload)


def handle_client(conn, addr, aesgcm, max_age):
    prefix = f"client_ip={addr[0]} client_port={addr[1]}"
    with conn:
        try:
            (length,) = struct.unpack("!H", recv_exact(conn, 2))
            if length <= AAD_LEN + NONCE_LEN:
                log.info("%s payload=None result=invalid reason=malformed", prefix)
                return

            msg = recv_exact(conn, length)
            aad = msg[:AAD_LEN]
            nonce = msg[AAD_LEN:AAD_LEN + NONCE_LEN]
            ciphertext = msg[AAD_LEN + NONCE_LEN:]
            ts, seq = struct.unpack(AAD_FMT, aad)
            meta = f"ts={ts} seq={seq} nonce={nonce.hex()} ciphertext={ciphertext.hex()}"

            try:
                otp = aesgcm.decrypt(nonce, ciphertext, aad).decode()
            except (InvalidTag, UnicodeDecodeError):
                log.info("%s %s payload=None result=invalid reason=decrypt_failed", prefix, meta)
                return

            now = int(time.time())
            if abs(now - ts) > max_age:
                send_msg(conn, aesgcm, b"invalid", seq)
                log.info("%s %s payload=None result=invalid reason=expired(age=%ds)", prefix, meta, now - ts)
                return

            with seen_lock:
                replayed_nonce = nonce in seen_nonces
                replayed_msg = (ts, seq) in seen_messages
                seen_nonces.add(nonce)
                seen_messages.add((ts, seq))

            if replayed_nonce or replayed_msg:
                reason = "replayed_nonce" if replayed_nonce else "replayed_ts_seq"
                send_msg(conn, aesgcm, b"invalid", seq)
                log.info("%s %s payload=None result=invalid reason=%s", prefix, meta, reason)
                return

            shown = repr(otp[:200])
            if otp in VALID_OTPS:
                send_msg(conn, aesgcm, b"ok", seq)
                log.info("%s %s payload=%s result=ok", prefix, meta, shown)
            else:
                send_msg(conn, aesgcm, b"invalid", seq)
                log.info("%s %s payload=%s result=invalid reason=wrong_otp", prefix, meta, shown)
        except Exception as e:
            log.info("%s result=invalid reason=error(%s)", prefix, e)


def main():
    parser = argparse.ArgumentParser(description="Secured (AES-128-GCM + AAD) OTP server.")
    parser.add_argument("--host", default="0.0.0.0", help="address to bind (default: 0.0.0.0)")
    parser.add_argument("--port", type=port_type, default=5001, help="port to listen on (default: 5001)")
    parser.add_argument("--max-age", type=int, default=30, help="max allowed message age in seconds (default: 30)")
    parser.add_argument("--log-file", default=None, help="also write logs to this file")
    parser.add_argument("--env-file", default=".env", help="env file holding SECRET_KEY (default: .env)")
    args = parser.parse_args()

    aesgcm = AESGCM(load_key(args.env_file))
    setup_logging(args.log_file)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((args.host, args.port))
        srv.listen()
        print(f"Secured server listening on {args.host}:{args.port} (max_age={args.max_age}s)")
        try:
            while True:
                conn, addr = srv.accept()
                threading.Thread(
                    target=handle_client,
                    args=(conn, addr, aesgcm, args.max_age),
                    daemon=True,
                ).start()
        except KeyboardInterrupt:
            print("\nShutting down.")


if __name__ == "__main__":
    main()
