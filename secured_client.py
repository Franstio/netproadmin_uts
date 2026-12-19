#!/usr/bin/env python3
import argparse
import os
import socket
import struct
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SERVER_IP = "127.0.0.1"  
SERVER_PORT = 5001
SECRET_KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
NONCE_LEN = 12

aesgcm = AESGCM(SECRET_KEY)


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by server")
        buf += chunk
    return buf


def main():
    parser = argparse.ArgumentParser(description="Send an encrypted OTP to the server.")
    parser.add_argument("otp", help="OTP / code to send")
    args = parser.parse_args()

    nonce = os.urandom(NONCE_LEN)  
    payload = nonce + aesgcm.encrypt(nonce, args.otp.encode(), None)

    try:
        with socket.create_connection((SERVER_IP, SERVER_PORT), timeout=5) as s:
            s.sendall(struct.pack("!H", len(payload)) + payload)

            (length,) = struct.unpack("!H", recv_exact(s, 2))
            if length <= NONCE_LEN:
                raise ValueError("response too short")
            msg = recv_exact(s, length)
    except (OSError, ValueError) as e:
        print(f"Connection error: {e}", file=sys.stderr)
        sys.exit(1)

    try:
        response = aesgcm.decrypt(msg[:NONCE_LEN], msg[NONCE_LEN:], None).decode()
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
