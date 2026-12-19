#!/usr/bin/env python3

import argparse
import os
import socket
import struct
import sys
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dotenv import load_dotenv

NONCE_LEN = 12
AAD_FMT = "!QI"  # 8-byte unix timestamp + 4-byte sequence number
AAD_LEN = struct.calcsize(AAD_FMT)


def port_type(value):
    port = int(value)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be 1-65535")
    return port


def load_key(env_file):
    load_dotenv(env_file)  # real environment variables take precedence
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


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by server")
        buf += chunk
    return buf


def main():
    parser = argparse.ArgumentParser(description="Send an encrypted OTP (AES-128-GCM + AAD) to the server.")
    parser.add_argument("otp", help="OTP / code to send")
    parser.add_argument("--seq", type=int, default=1, help="message sequence number (default: 1)")
    parser.add_argument("--host", default="127.0.0.1", help="server IP (default: 127.0.0.1)")
    parser.add_argument("--port", type=port_type, default=5001, help="server port (default: 5001)")
    parser.add_argument("--env-file", default=".env", help="env file holding SECRET_KEY (default: .env)")
    args = parser.parse_args()

    aesgcm = AESGCM(load_key(args.env_file))

    ts = int(time.time())
    aad = struct.pack(AAD_FMT, ts, args.seq)
    nonce = os.urandom(NONCE_LEN)  # fresh random nonce per message
    payload = aad + nonce + aesgcm.encrypt(nonce, args.otp.encode(), aad)

    try:
        with socket.create_connection((args.host, args.port), timeout=5) as s:
            s.sendall(struct.pack("!H", len(payload)) + payload)
            (length,) = struct.unpack("!H", recv_exact(s, 2))
            if length <= AAD_LEN + NONCE_LEN:
                raise ValueError("response too short")
            msg = recv_exact(s, length)
    except (OSError, ValueError) as e:
        print(f"Connection error: {e}", file=sys.stderr)
        sys.exit(1)

    resp_aad = msg[:AAD_LEN]
    resp_nonce = msg[AAD_LEN:AAD_LEN + NONCE_LEN]
    resp_ct = msg[AAD_LEN + NONCE_LEN:]

    try:
        response = aesgcm.decrypt(resp_nonce, resp_ct, resp_aad).decode()
    except InvalidTag:
        print("Failed to decrypt server response (bad key or tampered data)", file=sys.stderr)
        sys.exit(1)

    if response in ("ok", "invalid"):
        print(response)
    else:
        print(f"Unexpected response: {response!r}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
