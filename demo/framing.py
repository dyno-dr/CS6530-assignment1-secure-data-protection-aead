import struct

LENGTH_PREFIX_SIZE = 4


def send_framed(conn, data: bytes) -> None:
    conn.sendall(struct.pack(">I", len(data)) + data)


def _recv_exact(conn, n: int):
    chunks = []
    remaining = n
    while remaining > 0:
        chunk = conn.recv(remaining)
        if not chunk:
            return None
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def recv_framed(conn):
    length_bytes = _recv_exact(conn, LENGTH_PREFIX_SIZE)
    if length_bytes is None:
        return None
    (length,) = struct.unpack(">I", length_bytes)
    return _recv_exact(conn, length)
