#!/usr/bin/env python3

import argparse
import socket
import sys

SERVER_IP = "127.0.0.1" 
SERVER_PORT = 5000


def main():
    parser = argparse.ArgumentParser(description="Send an OTP to the server.")
    parser.add_argument("otp", help="OTP / code to send")
    args = parser.parse_args()

    try:
        with socket.create_connection((SERVER_IP, SERVER_PORT), timeout=5) as s:
            s.sendall((args.otp + "\n").encode())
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
