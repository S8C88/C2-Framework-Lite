# Engineering Report: C2-Framework-Lite

## Overview

| Attribute | Value |
|-----------|-------|
| **Project** | C2-Framework-Lite |
| **Version** | 1.0.0 |
| **Author** | S8C88 |
| **License** | MIT |
| **Language** | Python 3.8+ |
| **Crypto** | AES-256 via PBKDF2-HMAC-SHA256 + Fernet |

C2-Framework-Lite is a minimal command-and-control framework designed for authorized penetration testing and security research. It implements a two-file architecture with encrypted communications, session management, and a clean interface between the server and agent components.

---

## Architecture

### Two-Component Design

The framework is split into two independent scripts:

```
┌──────────────────────┐          AES-256/TCP         ┌──────────────────────┐
│    c2_server.py      │ ◄──────────────────────────► │    c2_agent.py       │
│                      │                              │                      │
│  • Listener daemon   │   challenge-response auth    │  • Outbound connect  │
│  • Session manager   │   encrypt(cmd) → execute     │  • Shell execution   │
│  • CLI console       │   encrypt(output) ← return   │  • Reconnection      │
│  • Command dispatch  │                              │  • Auto-loop         │
└──────────────────────┘                              └──────────────────────┘
```

### Cryptographic Layer

- **Key Derivation**: PBKDF2HMAC with SHA-256, 480,000 iterations, 32-byte salt
- **Encryption**: AES-256 in CBC mode via Fernet (symmetric)
- **Encoding**: All ciphertext is base64-urlsafe encoded for transport
- **Handshake**: Mutual challenge-response (`C2_HANDSHAKE` / `C2_ACK`) before command loop

### Session Management

The `SessionManager` class provides:

| Method | Description |
|--------|-------------|
| `add(session)` | Register a new session |
| `get(session_id)` | Retrieve session by UUID |
| `remove(session_id)` | Deregister and return session |
| `list_active()` | Filter only active sessions |
| `list_all()` | Return all tracked sessions |

### Command Dispatch Flow

```
Operator → send_command(session_id, "ls")
  → encrypt_message(fernet, "ls")
    → _send(conn, ciphertext)
      → Agent decrypts → executes subprocess
        → encrypts output → _send(conn, ciphertext)
          → Server decrypts → returns output to operator
```

---

## Security Considerations

### Warnings
- **This is NOT a production C2 framework** — it is a minimal educational implementation.
- No forward secrecy — compromise of the password decrypts all traffic.
- No certificate validation — no TLS layer (plain TCP with application-level encryption).
- No authentication beyond the shared password — anyone with the password can connect.

### Safe Usage
1. Run only on isolated test networks (VLANs, lab environments).
2. Rotate passwords between tests.
3. Restrict inbound port 4443 with firewall rules.
4. Monitor logs for unexpected connections.

---

## File Structure

```
c2_server.py         # 430 lines — Server + SessionManager + CLI
c2_agent.py          # 300 lines — Agent + connection loop + CLI
tests/test_c2.py     # ~400 lines — 15 test functions, all mocked
docs/engineering-report.md  # This file
```

---

## Testing Strategy

All 15 test functions mock socket connections — no real network I/O occurs.

| Test Suite | Tests | Coverage |
|------------|-------|----------|
| `TestCrypto` | 5 | Key derivation, encrypt/decrypt round-trip, wrong-key failure |
| `TestSessionManager` | 7 | Add/get/remove/list active/all, edge cases |
| `TestSession` | 2 | repr, metadata store |
| `TestC2Server` | 4 | Start/stop, send command, broadcast, edge cases |
| `TestC2Agent` | 6 | Connect success/fail, handshake good/bad, execute command, disconnect, command loop |

---

## Key Design Decisions

1. **Fernet (AES-256) over raw AES** — Fernet provides authenticated encryption (HMAC + AES-CBC), preventing tampering. It's higher-level and reduces implementation bugs.

2. **Line-delimited socket protocol** — Each message is terminated with `\n`. This is simple and sufficient for a minimal framework. In production, length-prefixed framing would be more robust.

3. **PBKDF2 with 480K iterations** — Matches OWASP recommended minimum for password-based key derivation. Balances security with startup time.

4. **Thread-per-connection** — Each agent connection and the accept loop run in daemon threads. Simple, but not suitable for thousands of concurrent agents.

5. **Newline-delimited I/O** — Simple `recv(1)` loop reads until newline. Works for text-based command output but would need buffering for binary data.

---

## Future Improvements

- [ ] Add TLS wrapping for transport security
- [ ] Implement key rotation per-session
- [ ] Add heartbeat/ping mechanism for dead-session detection
- [ ] Support file exfiltration (base64-encode binary payloads)
- [ ] Add SOCKS proxy support for agent egress
- [ ] Implement staggered callbacks (jitter) for agent timing
- [ ] Add persistent storage for session state (SQLite)
- [ ] Support plugin-based command modules

---

*This report documents the engineering design of C2-Framework-Lite v1.0, built for educational purposes and authorized security testing only.*
