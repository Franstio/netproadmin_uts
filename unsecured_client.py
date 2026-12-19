#!/usr/bin/env python3

import argparse
from datetime import datetime
import json
import socket
import sys


def port_type(value):
    port = int(value)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be 1-65535")
    return port


def main():
    parser = argparse.ArgumentParser(description="Send an OTP and timestamp to the server.")
    parser.add_argument("otp", help="OTP / code to send")
    parser.add_argument("--host", default="127.0.0.1", help="server IP (default: 127.0.0.1)")
    parser.add_argument("--port", type=port_type, default=5000, help="server port (default: 5000)")
    args = parser.parse_args()

    payload = json.dumps({
        "otp": args.otp,
        "sent_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    })

    try:
        with socket.create_connection((args.host, args.port), timeout=5) as s:
            s.sendall((payload + "\n").encode())
            data = b""
            while not data.endswith(b"\n"):
                chunk = s.recv(1024)
                if not chunk:
                    break
                data += chunk
    except OSError as e:
        print(f"Connection error: {e}", file=sys.stderr)
        sys.exit(1)

    response = data.decode().strip()
    if response in ("ok", "invalid"):
        print(response)
    else:
        print(f"Unexpected response: {response!r}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
