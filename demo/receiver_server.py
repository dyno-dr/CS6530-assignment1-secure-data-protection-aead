import os
import socket
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import config
from framing import recv_framed

from src.errors import AuthenticationError, ReplayError
from src.receiver import RecordReceiver
from src.record import ProtectedRecord


def main():
    receiver = RecordReceiver(key=config.KEY, algo=config.ALGO)

    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_sock.bind((config.HOST, config.PORT))
    server_sock.listen(1)

    print(f"[receiver] listening on {config.HOST}:{config.PORT} (algo={config.ALGO})")
    print("[receiver] waiting for sender to connect...")

    conn, addr = server_sock.accept()
    print(f"[receiver] sender connected from {addr}")

    processed = 0
    rejected  = 0

    try:
        while True:
            raw = recv_framed(conn)
            if raw is None:
                print("\n[receiver] sender disconnected.")
                break

            processed += 1

            try:
                record = ProtectedRecord.deserialize(raw)
            except ValueError as exc:
                print(f"\n[receiver] record #{processed}: malformed, dropped ({exc})")
                rejected += 1
                continue

            print(f"\n[receiver] record #{processed} received")
            print(f"    algo            : {record.algo}")
            print(f"    nonce (hex)     : {record.nonce.hex()}")
            print(f"    ciphertext_tag  : {record.ciphertext_tag.hex()}")

            try:
                plaintext = receiver.recover(record, config.AAD)
            except ReplayError as exc:
                print(f"    RESULT          : REJECTED (replay) -- {exc}")
                rejected += 1
                continue
            except AuthenticationError as exc:
                print(f"    RESULT          : REJECTED (auth failure) -- {exc}")
                rejected += 1
                continue

            print(f"    RESULT          : VERIFIED")
            print(f"    plaintext       : {plaintext.decode('utf-8', errors='replace')!r}")

    except KeyboardInterrupt:
        print("\n[receiver] interrupted by user.")
    finally:
        conn.close()
        server_sock.close()

    print(
        f"\n[receiver] session summary: {processed} record(s) received, "
        f"{processed - rejected} verified, {rejected} rejected."
    )


if __name__ == "__main__":
    main()
