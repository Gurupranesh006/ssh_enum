# ssh_enum

A read-only SSH **banner + algorithm (KEX) grabber** written in pure Python
standard library. It connects to a single target you explicitly name, performs
the standard SSH transport handshake, and enumerates the key-exchange, host-key,
cipher, MAC and compression algorithms the server is willing to negotiate — then
flags legacy / weak choices so you can report them during an authorized
security assessment.

> **AUTHORIZED SECURITY TESTING ONLY.** Use this only against systems you are
> explicitly authorized to test. Unauthorized scanning or connection attempts
> may be illegal. No authentication, exploitation, or brute force is performed —
> this tool only reads the server's identification banner and its KEXINIT
> negotiation packet, exactly like any ordinary SSH client would on connect.

## Why this is useful

Modern SSH servers can be configured to offer deprecated algorithms
(`ssh-rsa` with SHA-1, `3des-cbc`, `diffie-hellman-group1-sha1`, etc.). These
are frequently flagged in compliance scans (CIS, PCI-DSS) and should be
disabled. `ssh_enum` gives you a quick, dependency-free way to *see* exactly
what a server advertises — without `nmap` scripts or `ssh -Q` against a live
host.

## How it works (the protocol, so you learn it)

Reference: **RFC 4253** (SSH Transport Layer).

1. **TCP connect** to `host:port` (default 22).
2. The server sends an identification **banner**: `SSH-2.0-<software>\r\n`.
   Lines not starting with `SSH-` are comments and are skipped.
3. We send our own client banner.
4. Both sides exchange a **KEXINIT** packet (`SSH_MSG_KEXINIT = 20`). Its
   payload contains 10 comma-separated *name-list* fields describing the
   algorithms each side supports. We parse the server's and report them.
5. The connection is closed immediately — no key exchange, no auth.

Binary packet framing (RFC 4253 §6), before encryption is negotiated:

```
uint32  packet_length      (payload + padding, excludes this field and MAC)
byte    padding_length
byte[]  payload
byte[]  random padding     (total is a multiple of the cipher block size, min 8)
```

Each name-list is encoded as `uint32 length` followed by `length` bytes of
comma-separated algorithm names.

## Install

No third-party dependencies — just Python 3.8+.

```bash
git clone https://github.com/Gurupranesh006/ssh_enum.git
cd ssh_enum
python3 -m venv .venv && . .venv/bin/activate   # optional
# requirements.txt is empty; stdlib only
```

## Usage

```bash
# Human-readable report (prints the authorized-use disclaimer to stderr)
python3 ssh_enum.py -t 192.0.2.10

# Custom port
python3 ssh_enum.py -t 192.0.2.10 -p 2222

# Machine-readable JSON output
python3 ssh_enum.py -t 192.0.2.10 --json

# Adjust timeout
python3 ssh_enum.py -t 192.0.2.10 --timeout 5
```

`-t/--target` is **required** — there are no hardcoded targets. The tool refuses
to run without it.

### Example output

```
Target : 192.0.2.10:22
Banner : SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1

--- Supported algorithms (from server KEXINIT) ---
Key Exchange (KEX):
    - curve25519-sha256
    - diffie-hellman-group14-sha1
Host Key:
    - ssh-ed25519
    - ssh-rsa
...

--- Findings ---
  [LEGACY / deprecated — disable on server]:
    * server_host_key_algorithms: ssh-rsa
  [WEAK — prefer stronger alternatives]:
    * kex_algorithms: diffie-hellman-group14-sha1
```

## Algorithm risk classification

The tool labels each advertised algorithm as **ok**, **weak**, or **legacy**
(deprecated). Classification is advisory and based on current OpenSSH defaults
and common hardening guidance:

- **legacy** — disabled by default in modern OpenSSH (e.g. `ssh-rsa`/SHA-1,
  `diffie-hellman-group1-sha1`, `3des-cbc`, `arcfour`, `hmac-md5`).
- **weak** — works but has known limitations (e.g. CBC-mode ciphers, SHA-1
  MACs, NIST ECDH curves, `zlib` compression).
- **ok** — modern, recommended choices (`curve25519-sha256`, `ssh-ed25519`,
  `-ctr`/`@openssh.com` AEAD ciphers, SHA-2 MACs).

Unknown algorithms are never flagged as weak.

## Status

- [x] Banner grab
- [x] KEXINIT parse (kex / host-key / cipher / mac / compression)
- [x] Weak/legacy flagging
- [x] JSON output
- [ ] Active (live) algorithm negotiation verification (out of scope — read-only)

## License

MIT — see [LICENSE](LICENSE).
