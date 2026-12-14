# 4. Discovery and trust

## 4.1 Endpoint discovery

A client that is configured with only a base HTTPS URL fetches `/.well-known/rin` over HTTPS. The response is a UTF-8 JSON object with media type `application/rin-discovery+json`. The exact body bytes are signed by the server identity key.

```
Rin-Signature: ed25519=<b64url>
```

The client verifies the signature over the exact same body bytes before parsing. Redirects are followed only within the same origin and only if the final response is also signed.

```json
{
  "protocol": "rin/1",
  "name": "Relay",
  "audience": "relay.example",
  "identity_key": "base64url(32-byte Ed25519 public key)",
  "token_key": "base64url(32-byte X25519 public key)",
  "endpoints": {
    "websocket": "wss://relay.example/rin",
    "webtransport": "https://relay.example/rin-wt",
    "webrtc": "https://relay.example/rin-rtc"
  },
  "features": ["ip", "ip-multicast", "udp-datagram"],
  "cipher_suites": [1],
  "max_token_size": 4096
}
```

Unknown JSON members are ignored. Duplicates are rejected. Missing protocol, identity key, or endpoints makes the document invalid.

## 4.2 Trust modes

The client must have a trust anchor for the server identity.
- Pinned
    - The ed25519 identity key is configured locally. Discovery is optional.
- Origin-authenticated
    - The key is learned from a signed discovery document fetched over HTTPS from the origin the client already trusts. The document is cached with its signature and origin.

The token key is an x25519 public key only used to encrypt the client's authentication payload to the server. If token authentication is used and the client has only the identity key, it must fetch discovery to obtain the token key. The server may accept anonymous sessions without a token key if its policy allows.

## 4.3 No downgrade

A client must not fall back from HTTPS to HTTP for discovery, from wss to ws, or from a pinned key to a discovered one. A deployment that permits plain ws permits only the carrier to be unencrypted, with RIN-SEC still protects the records.