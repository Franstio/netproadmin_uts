#!/usr/bin/env python3
import socket
import threading

HOST = "0.0.0.0"
PORT = 5000
VALID_OTPS = {"123456","TEST13319392"}


def handle_client(conn, addr):
    with conn:
        try:
            data = b""
            while not data.endswith(b"\n"):
                chunk = conn.recv(1024)
                if not chunk:
                    break
                data += chunk
            otp = data.decode().strip()
            reply = "ok" if otp in VALID_OTPS else "invalid"
            print(f"[{addr[0]}:{addr[1]}] received={otp!r} -> {reply}")
            conn.sendall((reply + "\n").encode())
        except Exception as e:
            print(f"[{addr[0]}:{addr[1]}] error: {e}")


def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((HOST, PORT))
        srv.listen()
        print(f"Unsecured server listening on {HOST}:{PORT}")
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()


if __name__ == "__main__":
    main()
