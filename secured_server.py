#!/usr/bin/env python3

import os
import socket
import struct
import threading

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HOST = "0.0.0.0"
PORT = 5001
SECRET_KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")  
VALID_OTPS = {"123456","TEST13319392"}
NONCE_LEN = 12

aesgcm = AESGCM(SECRET_KEY)


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def recv_msg(conn):
    (length,) = struct.unpack("!H", recv_exact(conn, 2))
    if length <= NONCE_LEN:
        raise ValueError("message too short")
    return recv_exact(conn, length)


def send_msg(conn, plaintext: bytes):
    nonce = os.urandom(NONCE_LEN)
    payload = nonce + aesgcm.encrypt(nonce, plaintext, None)
    conn.sendall(struct.pack("!H", len(payload)) + payload)


def handle_client(conn, addr):
    with conn:
        try:
            msg = recv_msg(conn)
            nonce, ciphertext = msg[:NONCE_LEN], msg[NONCE_LEN:]
            otp = aesgcm.decrypt(nonce, ciphertext, None).decode()
            reply = "ok" if otp in VALID_OTPS else "invalid"
            print(f"[{addr[0]}:{addr[1]}] decrypted={otp!r} -> {reply}")
            send_msg(conn, reply.encode())
        except InvalidTag:
            print(f"[{addr[0]}:{addr[1]}] decryption failed (bad key or tampered data)")
        except Exception as e:
            print(f"[{addr[0]}:{addr[1]}] error: {e}")


def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((HOST, PORT))
        srv.listen()
        print(f"Secured server listening on {HOST}:{PORT}")
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()


if __name__ == "__main__":
    main()
