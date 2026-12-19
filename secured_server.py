#!/usr/bin/env python3

import argparse
import logging
import os
import socket
import struct
import sys
import threading

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dotenv import load_dotenv

VALID_OTPS = {"123456"}  
NONCE_LEN = 12

log = logging.getLogger("secured_server")

seen_nonces = set()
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


def send_msg(conn, aesgcm, plaintext: bytes):
    nonce = os.urandom(NONCE_LEN)  # fresh random nonce per message
    payload = nonce + aesgcm.encrypt(nonce, plaintext, None)
    conn.sendall(struct.pack("!H", len(payload)) + payload)


def handle_client(conn, addr, aesgcm):
    prefix = f"client_ip={addr[0]} client_port={addr[1]}"
    with conn:
        try:
            (length,) = struct.unpack("!H", recv_exact(conn, 2))
            msg = recv_exact(conn, length)
            nonce, ciphertext = msg[:NONCE_LEN], msg[NONCE_LEN:]
            enc = f"nonce={nonce.hex()} ciphertext={ciphertext.hex()}"

            if length <= NONCE_LEN:
                log.info("%s %s payload=None result=invalid reason=malformed", prefix, enc)
                return
            try:
                otp = aesgcm.decrypt(nonce, ciphertext, None).decode()
            except (InvalidTag, UnicodeDecodeError):
                log.info("%s %s payload=None result=invalid reason=decrypt_failed", prefix, enc)
                return

            with seen_lock:
                replayed = nonce in seen_nonces
                seen_nonces.add(nonce)

            shown = repr(otp[:200])  # repr() escapes newlines; cap length for safety
            if replayed:
                send_msg(conn, aesgcm, b"invalid")
                log.info("%s %s payload=%s result=invalid reason=replayed_nonce", prefix, enc, shown)
            elif otp in VALID_OTPS:
                send_msg(conn, aesgcm, b"ok")
                log.info("%s %s payload=%s result=ok", prefix, enc, shown)
            else:
                send_msg(conn, aesgcm, b"invalid")
                log.info("%s %s payload=%s result=invalid reason=wrong_otp", prefix, enc, shown)
        except Exception as e:
            log.info("%s result=invalid reason=error(%s)", prefix, e)


def main():
    parser = argparse.ArgumentParser(description="Secured (AES-GCM-128) OTP server.")
    parser.add_argument("--host", default="0.0.0.0", help="address to bind (default: 0.0.0.0)")
    parser.add_argument("--port", type=port_type, default=5001, help="port to listen on (default: 5001)")
    parser.add_argument("--log-file", default=None, help="also write logs to this file")
    parser.add_argument("--env-file", default=".env", help="env file holding SECRET_KEY (default: .env)")
    args = parser.parse_args()

    aesgcm = AESGCM(load_key(args.env_file))
    setup_logging(args.log_file)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((args.host, args.port))
        srv.listen()
        print(f"Secured server listening on {args.host}:{args.port}")
        try:
            while True:
                conn, addr = srv.accept()
                threading.Thread(target=handle_client, args=(conn, addr, aesgcm), daemon=True).start()
        except KeyboardInterrupt:
            print("\nShutting down.")


if __name__ == "__main__":
    main()
