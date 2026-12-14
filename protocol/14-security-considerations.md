# 14. Security considerations

## 14.1 What RIN-SEC protects

RIN-SEC protects the client-to-relay hop with server authentication, client proof of possession, credential confidentiality, record integrity, and forward secrecy. The relay is an authorized party that terminates the secure channel and forwards traffic, so it can see IP headers and TCP or UDP destination names and ports. It cannot see application TLS contents carried inside IP packets.

End-to-end security is the application's responsibility. Use TLS, QUIC, IPsec, or another end-to-end protocol inside the tunnel when destinations and contents must stay hidden from the relay.

## 14.2 Threats and mitigations

| Threat | Mitigation |
| --- | --- |
| Passive carrier observer | AEAD after handshake, token and client key encrypted in CLIENT_HELLO |
| Active modification | AEAD, signed server transcript, no unauthenticated mode |
| Server impersonation | Pinned or HTTPS-authenticated Ed25519 identity key |
| Token theft and replay | `cnf` proof of possession, fresh ephemeral per CLIENT_HELLO, `jti` revocation |
| Handshake replay | Fresh client and server ephemerals, keys bound to transcript |
| Cross-protocol signature reuse | Distinct `rin-auth-v1`, `rin-sh-v1`, and `rin-retry-v1` labels |
| SSRF / DNS rebinding | Server-side resolution, full answer validation, single vetted dial address |
| Cross-tenant access | Exact source and destination checks, reserved addresses, no mesh |
| Fragment evasion | RIN reassembly with overlap checks, validate the complete IP packet |
| Resource exhaustion | Handshake retry cookies, size limits, flow control, bounded reassembly |
| Traffic analysis / fingerprinting | Optional PADDING and camouflage profiles (section 5), not a guarantee |

## 14.3 Cryptographic requirements

Implementations must:
- Use a cryptographically secure random number generator for ephemeral keys, nonces, and tokens.
- Never reuse a `client_eph` and `client_nonce` pair or an AEAD nonce with the same key.
- Delete old traffic secrets after rekeying and old ephemeral private keys after the handshake.
- Use constant-time comparison for tags, signatures, and token checks if the library does not already.
- Use vetted libraries for X25519, Ed25519, SHA-256, HKDF, and ChaCha20-Poly1305.
- Reject the all-zero X25519 shared secret.
- Never log tokens, private keys, shared secrets, or plaintext authentication payloads.

## 14.4 Denial of service

The handshake runs public-key operations before authentication. Servers should rate limit by address and use `RETRY` under load, with cookies bound to the client address and a short timestamp. Record sizes, token sizes, stream counts, reassembly buffers, and queues are all bounded. A server must close any session that exceeds a peer-advertised limit or its local admission budget.

## 14.5 Web and carrier security

Browser deployments must validate `Origin` for WebSocket, WebTransport, and WebRTC signaling. WSS and HTTPS are strongly recommended even though RIN-SEC protects records, since TLS protects metadata and resists some denial-of-service and downgrade attacks. Compression extensions must not be used before encryption.
