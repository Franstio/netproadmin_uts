#!/usr/bin/env python3

import argparse
import json
import logging
import socket
import threading

VALID_OTPS = {"123456"}

log = logging.getLogger("unsecured_server")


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


def handle_client(conn, addr):
    with conn:
        try:
            data = b""
            while not data.endswith(b"\n"):
                chunk = conn.recv(1024)
                if not chunk:
                    break
                data += chunk
            raw = data.decode().strip()
            try:
                msg = json.loads(raw)
                otp = str(msg.get("otp", ""))
                sent_at = str(msg.get("sent_at", "unknown"))
            except json.JSONDecodeError:
                otp = raw
                sent_at = "unknown"

            if otp in VALID_OTPS:
                conn.sendall(b"ok\n")
                log.info(
                    "client_ip=%s client_port=%d sent_at=%r payload=%r result=ok",
                    addr[0], addr[1], sent_at, otp,
                )
            else:
                conn.sendall(b"invalid\n")
                log.info(
                    "client_ip=%s client_port=%d sent_at=%r payload=%r result=invalid reason=wrong_otp",
                    addr[0], addr[1], sent_at, otp,
                )
        except Exception as e:
            log.info("client_ip=%s client_port=%d result=invalid reason=error(%s)", addr[0], addr[1], e)


def main():
    parser = argparse.ArgumentParser(description="Unsecured OTP server.")
    parser.add_argument("--host", default="0.0.0.0", help="address to bind (default: 0.0.0.0)")
    parser.add_argument("--port", type=port_type, default=5000, help="port to listen on (default: 5000)")
    parser.add_argument("--log-file", default=None, help="also write logs to this file")
    args = parser.parse_args()

    setup_logging(args.log_file)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((args.host, args.port))
        srv.listen()
        print(f"Unsecured server listening on {args.host}:{args.port}")
        try:
            while True:
                conn, addr = srv.accept()
                threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()
        except KeyboardInterrupt:
            print("\nShutting down.")


if __name__ == "__main__":
    main()
