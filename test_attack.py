#!/usr/bin/env python3

import argparse
import os
import socket
import struct
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dotenv import load_dotenv

NONCE_LEN = 12
AAD_FMT = "!QI"


def load_key(env_file):
    load_dotenv(env_file)
    return bytes.fromhex(os.environ["SECRET_KEY"].strip())


def build_frame(aesgcm, otp: str, ts: int, seq: int) -> bytes:
    aad = struct.pack(AAD_FMT, ts, seq)
    nonce = os.urandom(NONCE_LEN)
    payload = aad + nonce + aesgcm.encrypt(nonce, otp.encode(), aad)
    return struct.pack("!H", len(payload)) + payload


def send_raw(host: str, port: int, frame: bytes) -> str:
    with socket.create_connection((host, port), timeout=5) as s:
        s.sendall(frame)
        header = s.recv(2)
        if not header:
            return "(no response / rejected)"
        return f"(received {len(header) + struct.unpack('!H', header)[0]}B encrypted response)"


def main():
    parser = argparse.ArgumentParser(description="Run replay, tamper, and expiry tests.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5001)
    parser.add_argument("--env-file", default=".env")
    args = parser.parse_args()

    aesgcm = AESGCM(load_key(args.env_file))
    now = int(time.time())

    # 1. Valid packet
    valid_frame = build_frame(aesgcm, "123456", now, seq=1)
    print("1. Normal send:      ", send_raw(args.host, args.port, valid_frame))

    # 2. Replay exact same packet
    print("2. Replay attack:    ", send_raw(args.host, args.port, valid_frame))

    # 3. Tamper ciphertext (flip last byte)
    tampered_ct = bytearray(build_frame(aesgcm, "123456", now, seq=2))
    tampered_ct[-1] ^= 0xFF
    print("3. Tampered CT/tag:  ", send_raw(args.host, args.port, bytes(tampered_ct)))

    # 4. Tamper AAD (flip byte in seq)
    tampered_aad = bytearray(build_frame(aesgcm, "123456", now, seq=3))
    tampered_aad[13] ^= 0x01
    print("4. Tampered AAD:     ", send_raw(args.host, args.port, bytes(tampered_aad)))

    # 5. Expired timestamp (120 seconds old)
    expired_frame = build_frame(aesgcm, "123456", now - 120, seq=4)
    print("5. Expired timestamp:", send_raw(args.host, args.port, expired_frame))


if __name__ == "__main__":
    main()
