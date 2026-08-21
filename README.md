# CS6530 Assignment 1 — Secure Data Protection System

> **Authenticated Encryption with Associated Data (AEAD) over TCP**  
> Dual-algorithm record protection using AES-GCM and ChaCha20-Poly1305, with atomic nonce management, sliding-window replay detection, and a live TCP demo.

---

## Table of Contents

1. [Overview](#1-overview)
2. [Architecture](#2-architecture)
3. [Module Reference](#3-module-reference)
4. [Wire Format](#4-wire-format)
5. [Security Properties](#5-security-properties)
6. [Requirements & Installation](#6-requirements--installation)
7. [Running the Test Suite (TR-1 .. TR-8)](#7-running-the-test-suite-tr-1--tr-8)
8. [Running the Live TCP Demo](#8-running-the-live-tcp-demo)
9. [Configuration](#9-configuration)
10. [Project Structure](#10-project-structure)
11. [Design Assumptions](#11-design-assumptions)

---

## 1. Overview

This project implements a **per-record secure data protection subsystem** that wraps every message in an authenticated, encrypted, replay-resistant record. It satisfies the following security guarantees:

| Property | Mechanism |
|---|---|
| **Confidentiality** | AES-256-GCM or ChaCha20-Poly1305 stream encryption |
| **Integrity & Authenticity** | 16-byte GHASH / Poly1305 authentication tag (MAC-then-encrypt is NOT used — the AEAD tag covers both ciphertext and AAD simultaneously) |
| **Replay Protection** | `ReplayDetector` — O(1) sliding-window set, checked *before* decryption |
| **Nonce Uniqueness** | Atomic 64-bit counter + 4-byte random session prefix, thread-safe via `threading.Lock()` |
| **Error Opacity** | All verification failures (`AuthenticationError`) expose an identical message regardless of failure cause (tampered ciphertext, tampered tag, wrong AAD, wrong key) — prevents oracle attacks |

---

## 2. Architecture

The system is built as a clean **layered pipeline**. Each layer has exactly one responsibility and owns a narrow, well-defined interface.

```
┌────────────────────────────────────────────────────┐
│                   Application Layer                │
│           (demo/sender_client.py, tests/)          │
└───────────────┬──────────────────┬─────────────────┘
                │                  │
   ┌────────────▼────────┐  ┌──────▼──────────────┐
   │    RecordSender      │  │   RecordReceiver     │
   │    (sender.py)       │  │   (receiver.py)      │
   └────────────┬────────┘  └──────┬───────────────┘
                │                  │
   ┌────────────▼────────┐  ┌──────▼───────────────┐
   │   NonceManager       │  │   ReplayDetector      │
   │ (nonce_manager.py)   │  │ (replay_detector.py)  │
   └────────────┬────────┘  └──────┬───────────────┘
                │                  │
   ┌────────────▼──────────────────▼───────────────┐
   │               AEADProvider (ABC)               │
   │             (aead_providers.py)                │
   │   AESGCMProvider | ChaCha20Poly1305Provider    │
   └───────────────────────────────────────────────┘
                │
   ┌────────────▼───────────────────────────────────┐
   │        cryptography (PyPI) — hazmat layer       │
   │   AESGCM | ChaCha20Poly1305 primitives          │
   └─────────────────────────────────────────────────┘
```

**Data flow — encrypt path:**
```
plaintext + aad
   → NonceManager.get_next_nonce()     # atomic (prefix ‖ counter++)
   → AEADProvider.encrypt(pt, nonce, aad)  # AEAD: ciphertext ‖ 16-byte tag
   → ProtectedRecord(algo, nonce, ciphertext_tag)
   → ProtectedRecord.serialize()       # 17-byte header + payload → bytes
```

**Data flow — decrypt path:**
```
raw bytes
   → ProtectedRecord.deserialize()     # parse header → algo, nonce, ct_tag
   → extract counter from nonce[-8:]
   → ReplayDetector.is_replay(algo, counter)   # O(1) set lookup — BEFORE decrypt
   → AEADProvider.decrypt(ct_tag, nonce, aad)  # tag verification + decryption
   → ReplayDetector.mark_seen(algo, counter)   # burn slot only on success
   → plaintext
```

---

## 3. Module Reference

### `src/errors.py`
Exception hierarchy. All errors derive from `AEADError`.

| Exception | Raised when |
|---|---|
| `AuthenticationError` | AEAD tag verification fails (any cause — opaque by design) |
| `ReplayError` | A `(algo, counter)` pair has been seen before |
| `NonceExhaustedError` | The 64-bit counter would overflow (2⁶⁴ nonces used) |

---

### `src/aead_providers.py`
Abstract provider interface + two concrete implementations.

**`AEADProvider` (ABC)**
```python
provider.algo_id     # → "AES-GCM" | "CHACHA20-POLY1305"
provider.nonce_size  # → 12  (bytes)
provider.encrypt(plaintext, nonce, aad)  → bytes  # ciphertext + 16B tag
provider.decrypt(ciphertext_tag, nonce, aad) → bytes  # plaintext, or raises AuthenticationError
```

**`get_provider(algo_id, key) → AEADProvider`**  
Factory — resolves a string ID to the correct concrete class. Raises `ValueError` for unsupported algorithms. Supported IDs: `"AES-GCM"`, `"CHACHA20-POLY1305"`.

**Key requirements:**
- AES-GCM: 16, 24, or 32-byte key (128/192/256-bit). Assignment uses 256-bit.
- ChaCha20-Poly1305: exactly 32-byte key.

---

### `src/nonce_manager.py`
Thread-safe, counter-based 12-byte nonce generator.

**Nonce layout (96 bits):**
```
┌──────────────────┬──────────────────────────────────────────┐
│  Prefix (4 B)    │          Counter (8 B, big-endian)        │
│  random per sess │   uint64, starts at 0, increments by 1   │
└──────────────────┴──────────────────────────────────────────┘
   Byte 0–3                    Byte 4–11
```

- The prefix is set to `os.urandom(4)` by default, or a fixed test prefix when `nonce_prefix` is passed explicitly.
- The counter increment and read are wrapped in `threading.Lock()` — making the operation **atomic** and safe for concurrent callers.
- Raises `NonceExhaustedError` if the counter reaches `2^64 - 1`.

```python
mgr = NonceManager(prefix=os.urandom(4))
nonce, counter = mgr.get_next_nonce()   # returns (12-byte nonce, int counter)
```

---

### `src/replay_detector.py`
Sliding-window replay gate. Backed by a `set` (O(1) lookup) and a `collections.deque` (FIFO eviction). Default window: **10,000 records**.

```python
detector = ReplayDetector(window_size=10_000)
detector.is_replay(algo, counter)     # → bool — check before decrypt
detector.mark_seen(algo, counter)     # call only after successful decrypt
```

Key design decisions:
- The check happens **before** AEAD decryption — forged replays never touch the crypto engine.
- The slot is **burned only after** successful decryption — a corrupted record cannot poison a legitimate counter slot.
- The `(algo, counter)` tuple is the key, making it impossible to cross-replay a ChaCha20 record through an AES-GCM receiver even if keys were shared.

---

### `src/record.py`
Immutable `ProtectedRecord` dataclass with a binary wire format.

**Wire format:**
```
┌─────────────┬──────────────────────┬──────────────┬──────────────────────────┐
│  AlgoByte   │       Nonce          │  CT Length   │      ciphertext_tag       │
│   (1 byte)  │      (12 bytes)      │  (4 bytes)   │   (len bytes, no limit)   │
└─────────────┴──────────────────────┴──────────────┴──────────────────────────┘
                      17-byte header                        payload
```
- AlgoByte: `0x01` = AES-GCM, `0x02` = ChaCha20-Poly1305.
- Header format: big-endian struct `>B12sI` (17 bytes total).
- `ciphertext_tag` = raw AEAD output: `len(plaintext)` bytes ciphertext + 16 bytes tag, concatenated.
- Raises `ValueError` on truncated or malformed input.

---

### `src/sender.py`
`RecordSender` — the single public entry point for encryption.

```python
sender = RecordSender(key=key, algo="AES-GCM")
record: ProtectedRecord = sender.protect(plaintext, aad)
wire_bytes = record.serialize()
```

Internally: acquires the next nonce from `NonceManager`, calls `AEADProvider.encrypt`, wraps the result in a `ProtectedRecord`.

---

### `src/receiver.py`
`RecordReceiver` — the single public entry point for decryption.

```python
receiver = RecordReceiver(key=key, algo="AES-GCM")
plaintext: bytes = receiver.recover(record, aad)
```

Internally: checks algorithm match → extracts counter → checks replay → decrypts → marks seen. Raises `ReplayError` or `AuthenticationError` on any failure, never leaking partial data.

---

### `src/malicious_actor.py`
Tampering helpers used exclusively by the test harness (TR-2, TR-3, TR-4, TR-5).

| Function | What it does |
|---|---|
| `flip_ciphertext_byte(record)` | XORs byte `[0]` of the ciphertext (before the tag) with `0xFF` |
| `flip_tag_byte(record)` | XORs the last byte of the 16-byte auth tag with `0xFF` |
| `tamper_aad(aad)` | XORs the last byte of the AAD with `0xFF` |
| `replay(record)` | Returns the record unchanged (simulates a replay attack) |

All functions return a **new** `ProtectedRecord` (the dataclass is frozen); the originals are never mutated.

---

### `demo/config.py`
Shared session configuration loaded by both TCP processes.

```python
KEY   = bytes.fromhex("496e646961...")    # 32-byte pre-shared key
ALGO  = "CHACHA20-POLY1305"               # or "AES-GCM"
AAD   = build_aad(DIRECTION_SENDER_TO_RECEIVER)  # 6 bytes: version‖direction‖session_id
HOST  = "127.0.0.1"
PORT  = 5001
```

AAD layout:
```
┌──────────┬──────────┬───────────────────────┐
│ Version  │Direction │      Session ID        │
│ (1 byte) │ (1 byte) │      (4 bytes)         │
└──────────┴──────────┴───────────────────────┘
  0x01        0x01/0x02      e.g. 0x00000001
```

---

### `demo/framing.py`
Length-prefixed TCP framing layer. Wraps every `ProtectedRecord` wire buffer with a 4-byte big-endian length prefix so the receiver can reconstruct exact record boundaries over a streaming TCP socket.

```python
send_framed(conn, data)   # sends len(data) as 4B prefix, then data
recv_framed(conn)         # reads prefix → reads exact N bytes → returns bytes | None on disconnect
```

---

### `demo/sender_client.py` / `demo/receiver_server.py`
Interactive TCP demo. `receiver_server.py` binds a TCP socket and waits; `sender_client.py` connects, reads plaintext from stdin, encrypts each line with `RecordSender.protect()`, frames it, and sends it. The receiver deserializes, calls `RecordReceiver.recover()`, and prints the result. Both sides print a session summary on disconnect.

---

## 4. Wire Format

A complete serialized `ProtectedRecord` for a 64-byte plaintext (AES-GCM) looks like:

```
Offset  Len   Field
------  ---   -----
0       1     AlgoByte        0x01 (AES-GCM) | 0x02 (ChaCha20-Poly1305)
1       12    Nonce           prefix(4B) ‖ counter(8B, big-endian)
13      4     CT_Length       uint32 big-endian = len(plaintext) + 16
17      N     ciphertext_tag  N = CT_Length bytes = plaintext encrypted + 16B tag
```

Minimum record size: 17 (header) + 16 (tag-only, 0-byte plaintext) = **33 bytes**.  
For a 64-byte plaintext: 17 + 64 + 16 = **97 bytes** on the wire.

---

## 5. Security Properties

| Attack Scenario | Defence |
|---|---|
| Ciphertext tampering (TR-2) | GHASH/Poly1305 tag covers every ciphertext byte — one flipped bit invalidates the tag |
| Auth tag tampering (TR-3) | Tag is verified atomically with ciphertext by the AEAD primitive |
| AAD forgery / direction replay (TR-4) | Tag is computed over `ciphertext ‖ AAD`; wrong AAD → mismatch |
| Record replay (TR-5) | `ReplayDetector` blocks re-submission of any `(algo, counter)` pair before decryption |
| Wrong key (TR-6) | Tag verification uses a keyed MAC — wrong key → mismatch, same opaque error |
| Nonce reuse (TR-7) | Atomic counter guarantees strictly-increasing nonces; 2⁶⁴ nonce space for 256-bit security |
| Error oracle | All failures raise `AuthenticationError` with an identical generic message |

---

## 6. Requirements & Installation

**Python:** 3.10+ (uses `X | Y` union types, `dataclasses`, `struct`, `threading`, `collections`)

**External dependency** (one library):

| Library | Version | Role |
|---|---|---|
| [`cryptography`](https://pypi.org/project/cryptography/) | `>= 41.0.0` | `AESGCM` and `ChaCha20Poly1305` from `cryptography.hazmat.primitives.ciphers.aead` |

Install:
```bash
pip install -r requirements.txt
```

No compilation step. No build system. Pure Python.

---

## 7. Running the Test Suite (TR-1 .. TR-8)

From the `assignment1/` directory:

```bash
python tests/run_tests.py
```

This runs all 8 Testing Requirements against **both** AEAD configurations (AES-GCM and ChaCha20-Poly1305) in a single process, prints a forensic step-by-step trace for every test, and concludes with a clean PASS/FAIL summary table. Exits with code `0` on full pass, `1` otherwise.

**Expected output (final summary):**
```
================================================================================
 FINAL SUMMARY
================================================================================
  TR    Algorithm             Status  Detail
--------------------------------------------------------------------------------
  TR-1  AES-GCM               PASS    plaintext matches | nonce counter=0 | tag verified | mark_seen called
  TR-1  CHACHA20-POLY1305     PASS    plaintext matches | nonce counter=0 | tag verified | mark_seen called
  TR-2  AES-GCM               PASS    tampered ciphertext byte [0] | AuthenticationError raised | no plaintext
  TR-2  CHACHA20-POLY1305     PASS    tampered ciphertext byte [0] | AuthenticationError raised | no plaintext
  TR-3  AES-GCM               PASS    auth tag last byte tampered | AuthenticationError raised | no plaintext
  TR-3  CHACHA20-POLY1305     PASS    auth tag last byte tampered | AuthenticationError raised | no plaintext
  TR-4  AES-GCM               PASS    sender AAD≠receiver AAD | ciphertext unchanged | AuthenticationError raised
  TR-4  CHACHA20-POLY1305     PASS    sender AAD≠receiver AAD | ciphertext unchanged | AuthenticationError raised
  TR-5  AES-GCM               PASS    first delivery ACCEPTED | second delivery REJECTED at replay gate
  TR-5  CHACHA20-POLY1305     PASS    first delivery ACCEPTED | second delivery REJECTED at replay gate
  TR-6  AES-GCM               PASS    wrong key | AuthenticationError raised | identical error to tamper cases
  TR-6  CHACHA20-POLY1305     PASS    wrong key | AuthenticationError raised | identical error to tamper cases
  TR-7  AES-GCM               PASS    10,000/10,000 nonces unique | 0 duplicates
  TR-7  CHACHA20-POLY1305     PASS    10,000/10,000 nonces unique | 0 duplicates
  TR-8  both                  PASS    12-cell benchmark table complete
--------------------------------------------------------------------------------
  All 15 test/algo combinations PASSED.
```

---

## 8. Running the Live TCP Demo

This demonstrates the full system running across two genuinely separate OS processes communicating over a real TCP socket.

**Step 1 — Start the receiver first (Terminal 1):**
```bash
python demo/receiver_server.py
```
The receiver binds to `127.0.0.1:5001` and prints `waiting for sender to connect...`.

**Step 2 — Start the sender (Terminal 2):**
```bash
python demo/sender_client.py
```

Type any message and press Enter to encrypt and send it. The receiver terminal will print the full record (nonce, ciphertext_tag hex, verification result, and recovered plaintext) for each message received. Type `quit` or press `Ctrl-D` in the sender terminal to end the session — the receiver will detect the disconnect and print a session summary.

**Example session:**

*Sender:*
```
[sender] connecting to 127.0.0.1:5001 (algo=CHACHA20-POLY1305)...
[sender] connected. Type a message and press Enter to send it.

plaintext> Applied cryptography is an interesting subject to study.
    algo            : CHACHA20-POLY1305
    nonce (hex)     : 6b1b78810000000000000000
    ciphertext_tag  : 8a5430d788...af416c05af1fd6ac56a
    sent            : 89 bytes over the wire

plaintext> quit
[sender] session ended. 1 record(s) sent.
```

*Receiver:*
```
[receiver] listening on 127.0.0.1:5001 (algo=CHACHA20-POLY1305)
[receiver] sender connected from ('127.0.0.1', 1144)

[receiver] record #1 received
    nonce (hex)     : 6b1b78810000000000000000
    ciphertext_tag  : 8a5430d788...af416c05af1fd6ac56a
    RESULT          : VERIFIED
    plaintext       : 'Applied cryptography is an interesting subject to study.'

[receiver] sender disconnected.
[receiver] session summary: 1 record(s) received, 1 verified, 0 rejected.
```

**To switch algorithms:** edit `ALGO` in `demo/config.py`, then restart both processes.

**To run across two real machines:** set `HOST = "0.0.0.0"` in the receiver's `config.py`, and `HOST = "<receiver-ip>"` in the sender's `config.py`. No other changes are needed.

---

## 9. Configuration

All shared session parameters live in `demo/config.py`:

| Parameter | Default | Description |
|---|---|---|
| `KEY` | 32-byte hex literal | Pre-shared symmetric key. Replace with `os.urandom(32).hex()` for a fresh key. |
| `ALGO` | `"CHACHA20-POLY1305"` | Algorithm. Change to `"AES-GCM"` to switch. |
| `VERSION` | `0x01` | Protocol version byte embedded in the AAD. |
| `SESSION_ID` | `0x00000001` | 4-byte session identifier embedded in the AAD. |
| `HOST` | `"127.0.0.1"` | Bind/connect address. |
| `PORT` | `5001` | TCP port. |

---

## 10. Project Structure

```
assignment1/
│
├── src/                          # Core cryptographic library
│   ├── __init__.py
│   ├── errors.py                 # AEADError, AuthenticationError, ReplayError, NonceExhaustedError
│   ├── aead_providers.py         # AEADProvider ABC + AESGCMProvider + ChaCha20Poly1305Provider + factory
│   ├── nonce_manager.py          # Thread-safe atomic counter nonce generator (96-bit)
│   ├── replay_detector.py        # Sliding-window O(1) replay detector (set + deque)
│   ├── record.py                 # ProtectedRecord dataclass + binary wire format (serialize/deserialize)
│   ├── sender.py                 # RecordSender — protect(plaintext, aad) → ProtectedRecord
│   ├── receiver.py               # RecordReceiver — recover(record, aad) → plaintext
│   └── malicious_actor.py        # Test-only tampering helpers (flip_ciphertext_byte, flip_tag_byte, ...)
│
├── tests/
│   └── run_tests.py              # Graded test harness — TR-1 through TR-8, both AEAD algorithms
│
├── demo/                         # Live TCP client-server demonstration
│   ├── config.py                 # Pre-shared session config (key, algo, AAD, host, port)
│   ├── framing.py                # Length-prefixed TCP framing (send_framed / recv_framed)
│   ├── sender_client.py          # Interactive TCP sender — reads stdin, encrypts, sends
│   └── receiver_server.py        # TCP receiver server — decrypts, prints, summarises
│
└── requirements.txt              # cryptography>=41.0.0
```

---

## 11. Design Assumptions

- **Pre-shared keys:** Key establishment is out of scope. The 32-byte key in `demo/config.py` is assumed to have been exchanged through a secure out-of-band channel before any session begins.
- **Algorithm agreement:** Both sender and receiver must be configured with the same `ALGO` string before the session starts. There is no in-band negotiation.
- **AAD convention:** The AAD (version, direction, session ID) is a pre-agreed static parameter, never transmitted on the wire. Both parties build it independently. Mismatched AAD causes immediate authentication failure.
- **Single key per session:** No key rotation within a session. `NonceExhaustedError` is raised as a hard fail-safe if the 64-bit counter would wrap around (after 2⁶⁴ ≈ 1.8 × 10¹⁹ records — effectively unreachable in practice).
- **Untrusted transport:** The network is treated as fully adversarial — it may delay, drop, reorder, modify, or replay any packet. All such attacks are handled locally by the receiver.
