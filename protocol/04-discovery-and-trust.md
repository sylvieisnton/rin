# 4. Discovery and trust

## 4.1 Endpoint discovery

A client that is configured with only a base HTTPS URL fetches `/.well-known/rin` over HTTPS. The response is a UTF-8 JSON object with media type `application/rin-discovery+json`. The exact body bytes are signed by the server identity key.

```
Rin-Signature: ed25519=<b64url-unpadded>
```

The signed input is `"rin-discovery-v1" || body`, where `body` is the exact response body. A client with an established identity verifies the signature before using any document fields. On first contact in origin-authenticated mode, the client extracts the candidate identity from the HTTPS response and checks the signature with that identity before using the document. Redirects are followed only within the same origin and only if the final response is also signed.

```json
{
  "protocol": "rin/1",
  "name": "Relay",
  "audience": "relay.example",
  "identity_key": "base64url-unpadded(32-byte Ed25519 public key)",
  "token_key": "base64url-unpadded(32-byte X25519 public key)",
  "sequence": 1,
  "issued_at": 1798500000,
  "expires_at": 1798586400,
  "endpoints": {
    "websocket": "wss://relay.example/rin",
    "tls": "tls://relay.example:8443",
    "webtransport": "https://relay.example/rin-wt",
    "webrtc": "https://relay.example/rin-rtc"
  },
  "features": ["ip", "ip-multicast", "udp-datagram"],
  "cipher_suites": [1],
  "max_token_size": 4096
}
```

Unknown JSON members are ignored. Duplicates are rejected. Missing `protocol`, `audience`, `identity_key`, `token_key`, `endpoints`, `sequence`, `issued_at`, or `expires_at` makes the document invalid. `protocol` MUST equal `"rin/1"`, `audience` MUST be nonempty, and `Rin-Signature`, `identity_key`, and `token_key` use unpadded base64url (RFC 4648). `issued_at` and `expires_at` are unsigned Unix seconds, and `issued_at` MUST be less than `expires_at`. A document MUST NOT be used before `issued_at` or at or after `expires_at`. Optional `name`, `features`, `cipher_suites`, and `max_token_size` fields are informational advertisements; `max_token_size`, when present, MUST be between 1 and 4096.

`endpoints` MUST NOT be empty. Each member maps a carrier name (section 16.13) to a URL for an encrypted carrier:

- `websocket` uses `wss://`.
- `tls`, the direct TLS/TCP carrier (section 11.4), uses `tls://host:port`. The port is REQUIRED and nonzero, there is no path, and an IPv6 address is written in brackets.
- Every other member, including `http2`, `webtransport`, and `webrtc`, uses `https://`.

A document with a member that breaks these rules is invalid. Plaintext `tcp` and `ws` endpoints are never listed.

`sequence` is a u64 per origin. The publisher MUST increase it for each changed document. A client MUST reject a sequence below its last accepted sequence, or the same sequence with different body bytes. It MAY reuse a byte-identical document while valid. A verified expired cache entry MAY be retained as a rollback watermark but MUST NOT be used for discovery.

## 4.2 Trust modes

The client MUST have a trust anchor for the server identity.
- Pinned
    - The ed25519 identity key is configured locally. Discovery is OPTIONAL.
- Origin-authenticated
    - The key is learned from a signed discovery document fetched over HTTPS from the origin the client already trusts. The document is cached with its signature, origin, and sequence. A document naming a different identity key than the pinned or first-trusted key is rejected: identity key rotation requires pinning the new key out of band in version 1.

`token_key` is the X25519 public key used to encrypt the client's authentication payload (section 6.3.2). It is not the Ed25519 key the server uses to verify token signatures. A client using token authentication MUST obtain the token encryption key from trusted configuration or verified discovery. The server MAY accept anonymous sessions if its policy allows.

## 4.3 No downgrade

A client MUST NOT fall back from HTTPS to HTTP for discovery, from wss to ws, or from a pinned key to a discovered one. A deployment that permits plain ws permits only the carrier to be unencrypted, with RIN-SEC still protecting the records.
