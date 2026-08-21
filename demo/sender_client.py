import os
import socket
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import config
from framing import send_framed

from src.sender import RecordSender


def main():
    sender = RecordSender(key=config.KEY, algo=config.ALGO)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    print(f"[sender] connecting to {config.HOST}:{config.PORT} (algo={config.ALGO})...")
    sock.connect((config.HOST, config.PORT))
    print("[sender] connected. Type a message and press Enter to send it.")
    print("[sender] type 'quit' (or Ctrl-D) to end the session.\n")

    sent = 0
    try:
        while True:
            try:
                line = input("plaintext> ")
            except EOFError:
                print()
                break

            if line.strip().lower() == "quit":
                break
            if line == "":
                continue

            plaintext = line.encode("utf-8")
            record = sender.protect(plaintext, config.AAD)
            sent += 1

            print(f"    algo            : {record.algo}")
            print(f"    nonce (hex)     : {record.nonce.hex()}")
            print(f"    ciphertext_tag  : {record.ciphertext_tag.hex()}")

            wire_bytes = record.serialize()
            send_framed(sock, wire_bytes)
            print(f"    sent            : {len(wire_bytes)} bytes over the wire\n")

    except KeyboardInterrupt:
        print("\n[sender] interrupted by user.")
    finally:
        sock.close()

    print(f"[sender] session ended. {sent} record(s) sent.")


if __name__ == "__main__":
    main()
