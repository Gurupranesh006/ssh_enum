#!/usr/bin/env python3
"""
ssh_enum.py — SSH banner + algorithm (KEX) grabber.

AUTHORIZED-TESTING-ONLY.
This tool performs a *read-only* SSH protocol handshake against a single
target host you explicitly name with -t/--target. It reads the server's
identification banner and the KEXINIT negotiation packet to enumerate the
key-exchange, host-key, cipher, MAC and compression algorithms the server
offers. It then flags legacy / weak algorithm choices so you can report them
during an authorized security assessment.

No authentication is attempted. No exploit, no brute force, no payload is sent
beyond the standard SSH banner + one KEXINIT proposal (which any SSH client
sends on connect). The connection is closed immediately after the server's
KEXINIT is received.

Protocol reference (so you learn it):
  RFC 4253 — SSH Transport Layer
  RFC 4250/4251 — SSH protocol architecture / data types
  SSH_MSG_KEXINIT = 20

Handshake in brief:
  1. TCP connect to host:port (default 22).
  2. Server sends a banner line:  "SSH-2.0-<software>\r\n"
     (preceding lines that don't start with "SSH-" are comments and ignored).
  3. We send our own banner.
  4. Both sides exchange a KEXINIT packet (msg type 20) containing 10
     comma-separated "name-list" fields describing the algorithms they are
     willing to negotiate. We parse the server's and report them.

Binary packet framing (RFC 4253 §6):
  uint32  packet_length      (bytes of payload+padding, NOT including this field or MAC)
  byte    padding_length
  byte[]  payload
  byte[]  random padding     (so total is a multiple of the cipher block size, min 8)
"""

import argparse
import json
import socket
import struct
import sys
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# Authorized-use guard
# ---------------------------------------------------------------------------
DISCLAIMER = (
    "=====================================================================\n"
    "  ssh_enum — AUTHORIZED SECURITY TESTING ONLY.\n"
    "  Only use this against systems you are explicitly authorized to test.\n"
    "  Unauthorized scanning/connection is illegal. Use responsibly.\n"
    "====================================================================="
)

# A benign client banner. We identify ourselves honestly.
CLIENT_BANNER = b"SSH-2.0-ssh_enum-1.0\r\n"

# The SSH message code for the key-exchange init packet.
SSH_MSG_KEXINIT = 20

# Minimum padding block size before encryption is negotiated (RFC 4253 §6).
BLOCK_SIZE = 8

# ---------------------------------------------------------------------------
# Weak / legacy algorithm classification
# ---------------------------------------------------------------------------
# Categories: "weak" (should be avoided / deprecated) and "legacy" (disabled by
# default in modern OpenSSH). Used only to *report* findings, never to attack.
WEAK_KEX = {
    "diffie-hellman-group1-sha1": "legacy",
    "diffie-hellman-group-exchange-sha1": "legacy",
    "diffie-hellman-group14-sha1": "weak",
    "diffie-hellman-group-exchange-sha256": "ok",  # sha256 variant is fine
    "diffie-hellman-group14-sha256": "ok",
    "diffie-hellman-group16-sha512": "ok",
    "diffie-hellman-group18-sha512": "ok",
    "ecdh-sha2-nistp256": "weak",   # NIST curve, acceptable but flagged for awareness
    "ecdh-sha2-nistp384": "weak",
    "ecdh-sha2-nistp521": "weak",
    "curve25519-sha256": "ok",
    "curve25519-sha256@libssh.org": "ok",
    "sntrup761x25519-sha512@openssh.com": "ok",
}

WEAK_HOSTKEY = {
    "ssh-dss": "legacy",          # DSA, 1024-bit, deprecated
    "ssh-rsa": "legacy",          # SHA-1 signature, disabled by default since OpenSSH 8.8
    "rsa-sha2-256": "ok",
    "rsa-sha2-512": "ok",
    "ecdsa-sha2-nistp256": "weak",
    "ecdsa-sha2-nistp384": "weak",
    "ecdsa-sha2-nistp521": "weak",
    "ssh-ed25519": "ok",
    "ssh-ed25519-cert-v01@openssh.com": "ok",
    "sk-ssh-ed25519@openssh.com": "ok",
}

WEAK_CIPHER = {
    "3des-cbc": "legacy",
    "blowfish-cbc": "legacy",
    "cast128-cbc": "legacy",
    "des-cbc": "legacy",
    "arcfour": "legacy",
    "arcfour128": "legacy",
    "arcfour256": "legacy",
    "aes128-cbc": "weak",         # CBC mode weaker than CTR/GCM
    "aes192-cbc": "weak",
    "aes256-cbc": "weak",
    "aes128-ctr": "ok",
    "aes192-ctr": "ok",
    "aes256-ctr": "ok",
    "aes128-gcm@openssh.com": "ok",
    "aes256-gcm@openssh.com": "ok",
    "chacha20-poly1305@openssh.com": "ok",
}

WEAK_MAC = {
    "hmac-md5": "legacy",
    "hmac-md5-96": "legacy",
    "hmac-sha1": "weak",          # SHA-1 based
    "hmac-sha1-96": "weak",
    "hmac-sha2-256": "ok",
    "hmac-sha2-512": "ok",
    "hmac-sha2-256-etm@openssh.com": "ok",
    "hmac-sha2-512-etm@openssh.com": "ok",
    "umac-64-etm@openssh.com": "weak",
    "umac-128-etm@openssh.com": "ok",
    "umac-64@openssh.com": "weak",
    "umac-128@openssh.com": "ok",
}

WEAK_COMPRESSION = {
    "none": "ok",
    "zlib": "weak",               # compresses before encryption; corner cases
    "zlib@openssh.com": "weak",
}


# ---------------------------------------------------------------------------
# SSH binary packet framing (RFC 4253 §6)
# ---------------------------------------------------------------------------
def read_ssh_string(buf, offset):
    """
    Read an SSH 'name-list' / string field (RFC 4251 §5):
      uint32 length, then 'length' bytes of data.
    Returns (value_bytes, new_offset).
    """
    (length,) = struct.unpack(">I", buf[offset:offset + 4])
    offset += 4
    data = buf[offset:offset + length]
    offset += length
    return data, offset


def parse_name_list(data):
    """Parse a comma-separated SSH name-list into a Python list of str."""
    if not data:
        return []
    return [x.decode("ascii", "replace") for x in data.split(b",")]


def build_kexinit():
    """
    Build a benign KEXINIT proposal packet (SSH_MSG_KEXINIT = 20).

    We propose a broad but modern set of algorithms so the server replies with
    its full supported list. The exact algorithms we offer do not matter for
    enumeration — we only care about what the *server* is willing to use, which
    it lists in its own KEXINIT regardless of our proposal.
    """
    # 10 name-lists: kex, hostkey, c2s cipher, s2c cipher, c2s mac, s2c mac,
    # c2s compression, s2c compression, c2s language, s2c language.
    lists = [
        b"curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group-exchange-sha256,diffie-hellman-group14-sha256",
        b"ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256,ssh-rsa",
        b"chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com,aes128-ctr,aes256-ctr",
        b"chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com,aes128-ctr,aes256-ctr",
        b"hmac-sha2-256,hmac-sha2-512,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com",
        b"hmac-sha2-256,hmac-sha2-512,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com",
        b"none",
        b"none",
        b"",  # languages c2s
        b"",  # languages s2c
    ]

    payload = struct.pack(">B", SSH_MSG_KEXINIT)
    payload += b"\x00" * 16  # 16-byte random cookie (we send zeros; harmless)
    for lst in lists:
        payload += struct.pack(">I", len(lst)) + lst
    payload += struct.pack(">B", 0)  # first_kex_packet_follows = false
    payload += struct.pack(">I", 0)  # reserved uint32

    # Wrap payload in a binary packet with padding to a multiple of BLOCK_SIZE.
    # Per RFC 4253 6 the on-wire packet after the 4-byte length field is
    #   [1-byte padding_length][payload][padding]
    # and its total length should be a multiple of the cipher block size. In
    # practice OpenSSH (the de-facto reference) pads so the WHOLE wire packet
    # INCLUDING the 4-byte length field is a multiple of 8 — i.e.
    # (4 + 1 + len(payload) + padding_len) % 8 == 0, equivalently
    # packet_length % 8 == 4. We match OpenSSH so real servers accept us.
    # padding_len is also required to be >= 4 (RFC) and < 256.
    padding_len = BLOCK_SIZE - ((len(payload) + 5) % BLOCK_SIZE)
    if padding_len < 4:
        padding_len += BLOCK_SIZE
    padding = b"\x00" * padding_len
    packet = struct.pack(">I", len(payload) + 1 + padding_len) + bytes([padding_len]) + payload + padding
    return packet


def read_binary_packet(conn):
    """
    Read one SSH binary packet and return its payload bytes.
    Handles the unencrypted framing (RFC 4253 §6): uint32 packet_length (which
    already INCLUDES the 1-byte padding_length field), then that many bytes of
    [padding_length][payload][padding].
    """
    header = conn.read_exact(4)  # only the 4-byte length field
    (packet_length,) = struct.unpack(">I", header)
    if packet_length <= 0 or packet_length > 65535:
        raise ValueError(f"Implausible SSH packet length: {packet_length}")
    rest = conn.read_exact(packet_length)  # includes the padding_length byte
    padding_length = rest[0]
    if padding_length < 4 or padding_length > packet_length - 1:
        raise ValueError(f"Implausible SSH padding_length: {padding_length}")
    payload = rest[1:packet_length - padding_length]
    return payload


def parse_kexinit(payload):
    """
    Parse a KEXINIT payload (msg type byte already stripped) into a dict of
    algorithm name-lists. Returns the 10 lists in order.
    """
    offset = 0
    offset += 16  # skip cookie
    fields = {}
    order = [
        "kex_algorithms",
        "server_host_key_algorithms",
        "encryption_algorithms_client_to_server",
        "encryption_algorithms_server_to_client",
        "mac_algorithms_client_to_server",
        "mac_algorithms_server_to_client",
        "compression_algorithms_client_to_server",
        "compression_algorithms_server_to_client",
        "languages_client_to_server",
        "languages_server_to_client",
    ]
    for name in order:
        data, offset = read_ssh_string(payload, offset)
        fields[name] = parse_name_list(data)
    return fields


# ---------------------------------------------------------------------------
# Banner handling
# ---------------------------------------------------------------------------
class Conn:
    """Tiny buffered socket reader so we never drop bytes that arrive in the
    same TCP segment as a previous message (e.g. banner + KEXINIT together)."""

    def __init__(self, sock):
        self.sock = sock
        self.buf = b""

    def fill(self, n):
        """Make sure at least n bytes are buffered."""
        while len(self.buf) < n:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("Connection closed while reading stream")
            self.buf += chunk

    def read_exact(self, n):
        self.fill(n)
        out = self.buf[:n]
        self.buf = self.buf[n:]
        return out


def read_banner(conn):
    """
    Read the server's SSH identification string. Lines not starting with 'SSH-'
    are treated as comments and skipped (RFC 4253 §4.2). Any bytes that arrive
    after the banner line (e.g. the server's KEXINIT) are preserved in
    conn.buf for the next read.
    """
    conn.sock.settimeout(10)
    while True:
        if b"SSH-" in conn.buf:
            idx = conn.buf.index(b"SSH-")
            nl = conn.buf.find(b"\n", idx)
            if nl != -1:
                banner = conn.buf[idx:nl].rstrip(b"\r").decode("utf-8", "replace")
                conn.buf = conn.buf[nl + 1:]  # keep anything after the banner
                return banner
            # SSH- seen but the line isn't complete yet — read more.
        chunk = conn.sock.recv(4096)
        if not chunk:
            raise ConnectionError("Connection closed before banner received")
        conn.buf += chunk


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------
def classify(field_name, algos):
    """Return (ok_list, weak_list, legacy_list) for a given algorithm field."""
    table = {
        "kex_algorithms": WEAK_KEX,
        "server_host_key_algorithms": WEAK_HOSTKEY,
        "encryption_algorithms_client_to_server": WEAK_CIPHER,
        "encryption_algorithms_server_to_client": WEAK_CIPHER,
        "mac_algorithms_client_to_server": WEAK_MAC,
        "mac_algorithms_server_to_client": WEAK_MAC,
        "compression_algorithms_client_to_server": WEAK_COMPRESSION,
        "compression_algorithms_server_to_client": WEAK_COMPRESSION,
    }.get(field_name, {})

    ok, weak, legacy = [], [], []
    for a in algos:
        status = table.get(a, "unknown")
        if status == "ok":
            ok.append(a)
        elif status == "weak":
            weak.append(a)
        elif status == "legacy":
            legacy.append(a)
        else:
            ok.append(a)  # unknown algos are not flagged as weak
    return ok, weak, legacy


def run(target, port, timeout):
    result = {
        "target": target,
        "port": port,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "banner": None,
        "algorithms": {},
        "findings": {"weak": [], "legacy": []},
        "error": None,
    }

    try:
        with socket.create_connection((target, port), timeout=timeout) as sock:
            conn = Conn(sock)
            # Standard client handshake order: send OUR banner first, then read
            # the server's banner. OpenSSH sends its KEXINIT immediately after
            # its banner (without waiting for ours), so the server's KEXINIT is
            # already buffered behind its banner by the time we read it.
            conn.sock.sendall(CLIENT_BANNER)
            banner = read_banner(conn)
            result["banner"] = banner

            # Send our KEXINIT proposal (the server is already waiting on it).
            conn.sock.sendall(build_kexinit())

            # Read the server's first binary packet — should be its KEXINIT,
            # which is already sitting in the socket buffer.
            payload = read_binary_packet(conn)
            if not payload or payload[0] != SSH_MSG_KEXINIT:
                raise ValueError(
                    f"Expected SSH_MSG_KEXINIT (20) from server, got msg type "
                    f"{payload[0] if payload else 'none'}"
                )
            fields = parse_kexinit(payload[1:])

            for name, algos in fields.items():
                if name.startswith("languages"):
                    continue  # not security-relevant
                result["algorithms"][name] = algos
                ok, weak, legacy = classify(name, algos)
                for a in weak:
                    result["findings"]["weak"].append(f"{name}: {a}")
                for a in legacy:
                    result["findings"]["legacy"].append(f"{name}: {a}")

    except Exception as exc:  # noqa: BLE001 — report, don't crash
        result["error"] = f"{type(exc).__name__}: {exc}"

    return result


def print_report(result):
    print(DISCLAIMER)
    print()
    print(f"Target : {result['target']}:{result['port']}")
    print(f"Time   : {result['timestamp']}")
    if result["error"]:
        print(f"\n[!] Error: {result['error']}")
        return

    print(f"Banner : {result['banner']}")
    print("\n--- Supported algorithms (from server KEXINIT) ---")
    labels = {
        "kex_algorithms": "Key Exchange (KEX)",
        "server_host_key_algorithms": "Host Key",
        "encryption_algorithms_client_to_server": "Cipher (client->server)",
        "encryption_algorithms_server_to_client": "Cipher (server->client)",
        "mac_algorithms_client_to_server": "MAC (client->server)",
        "mac_algorithms_server_to_client": "MAC (server->client)",
        "compression_algorithms_client_to_server": "Compression (c->s)",
        "compression_algorithms_server_to_client": "Compression (s->c)",
    }
    for name, label in labels.items():
        algos = result["algorithms"].get(name, [])
        print(f"\n{label}:")
        for a in algos:
            print(f"    - {a}")

    print("\n--- Findings ---")
    if not result["findings"]["weak"] and not result["findings"]["legacy"]:
        print("  No weak/legacy algorithms detected in the enumerated sets.")
    else:
        if result["findings"]["legacy"]:
            print("  [LEGACY / deprecated — disable on server]:")
            for f in result["findings"]["legacy"]:
                print(f"    * {f}")
        if result["findings"]["weak"]:
            print("  [WEAK — prefer stronger alternatives]:")
            for f in result["findings"]["weak"]:
                print(f"    * {f}")
    print("\n(Read-only diagnostic. No authentication or exploitation attempted.)")


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="ssh_enum",
        description="SSH banner + algorithm (KEX) grabber — authorized testing only.",
    )
    parser.add_argument(
        "-t", "--target", required=True,
        help="Target host (IP or hostname). REQUIRED. Only scan systems you are authorized to test.",
    )
    parser.add_argument(
        "-p", "--port", type=int, default=22,
        help="TCP port (default: 22).",
    )
    parser.add_argument(
        "--timeout", type=float, default=10.0,
        help="Connection/recv timeout in seconds (default: 10).",
    )
    parser.add_argument(
        "-j", "--json", action="store_true",
        help="Emit raw JSON instead of a human-readable report.",
    )
    args = parser.parse_args(argv)

    # Reiterate the authorized-use requirement on every invocation.
    if not args.json:
        print(DISCLAIMER, file=sys.stderr)

    result = run(args.target, args.port, args.timeout)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print_report(result)

    return 0


if __name__ == "__main__":
    sys.exit(main())
