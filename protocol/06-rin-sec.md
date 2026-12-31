# 6. Secure channel (RIN-SEC)

## 6.1 Threat model and properties

RIN-SEC protects against a network attacker who can read, modify, drop, delay, or replay carrier data, and against a client attempting to reuse a stolen token without its private key. It provides:
- Server authentication to the client via an Ed25519 identity key
- Client authentication via a signed capability token bound to a client key (proof of possession), or anonymous access only when server policy allows
- Forward secrecy for session traffic so long-term key compromise does not reveal past session keys
- Confidentiality and integrity for all rin records after the handshake
- Replay protection for records on the ordered carrier and for datagrams via a sliding window
- Encryption of the token and client public key against passive observers

It does not protect against a compromised endpoint, a malicious relay, traffic analysis, or denial of service. See section 14.

## 6.2 Algorithms and identifiers

Cipher suite 1 is mandatory:

| Component | Algorithm |
| --- | --- |
| Key agreement | X25519 (RFC 7748) |
| Server / client identity signatures | Ed25519 (RFC 8032) |
| Token signatures | Ed25519 |
| Hash and KDF | SHA-256, HKDF (RFC 5869) |
| AEAD | ChaCha20-Poly1305 (RFC 8439), 16-byte tag |

The all-zero X25519 shared secret MUST be rejected. Ed25519 verification MUST use a vetted library and reject non-canonical encodings when the library exposes that option. Implementations MUST NOT write their own group logic.

## 6.3 Handshake messages

Handshake records use the record header from section 6.6 and are sent before any `APPLICATION` record.

| Value | Name |
| --- | --- |
| 0x01 | CLIENT_HELLO |
| 0x02 | SERVER_HELLO |
| 0x03 | FINISHED |
| 0x04 | APPLICATION |
| 0x05 | KEY_UPDATE |
| 0x06 | RETRY |
| 0x07 | HANDSHAKE_CLOSE |

`CLIENT_HELLO`, `SERVER_HELLO`, `RETRY`, and `HANDSHAKE_CLOSE` are plaintext. `FINISHED`, `APPLICATION`, and `KEY_UPDATE` are AEAD-protected.

### 6.3.1 CLIENT_HELLO

```text
version_min:u16
version_max:u16
cipher_suite:u16
client_nonce:32
client_eph:32                 X25519 public key
server_key_id:32              SHA-256 of the server Ed25519 identity key
auth_method:u8                0 none, 1 token, 2 PAKE extension
retry_nonce:32                all zero when no RETRY was received
cookie:bytes                  empty when no RETRY was received
params:bytes                  TLV sequence (section 8.1)
auth_ct:bytes                 AEAD ciphertext; empty for auth_method 0
```

`auth_ct` is the last field, and `CH_prefix` is every byte before `auth_ct`. `version_min` and `version_max` put the major version in the high byte and minor in the low byte, with `version_min` less than or equal to `version_max`.

The client MUST generate a fresh `client_eph` and `client_nonce` for every `CLIENT_HELLO`, including retries. Reusing either is a cryptographic error.

### 6.3.2 Token authentication

For `auth_method = 1`, the client builds:

```text
auth_payload:
  token:bytes
  client_pub:32               Ed25519 public key
  client_sig:64               Ed25519 signature
```

The token is the encoded capability token from section 6.4. The client computes:

```text
token_hash  = SHA-256(token)
prefix_hash = SHA-256(CH_prefix)
signed_data = "rin-auth-v1" || token_hash || client_pub || prefix_hash
client_sig  = Ed25519_sign(client_private_key, signed_data)
```

The authentication key is derived as:

```text
shared     = X25519(client_eph_private, server_token_public)
salt       = client_nonce || server_key_id
prk        = HKDF-Extract(salt, shared)
auth_key   = HKDF-Expand(prk, "rin auth v1", 32)
auth_nonce = 12 zero bytes
auth_ct    = ChaCha20-Poly1305(auth_key, auth_nonce, auth_payload, CH_prefix)
```

The zero nonce is safe because `auth_key` is unique per fresh `client_eph` and `client_nonce`. Both MUST be fresh. The server decrypts with its X25519 token private key and rejects on any failure.

The server verifies, in order:
1. `server_key_id` matches its identity key.
2. Any retry cookie requirement is satisfied (for all authentication methods): when `RETRY` is enabled, `cookie` MUST be present and valid; when `RETRY` is not enabled, `cookie` MUST be empty and `retry_nonce` MUST be all zero.
3. For `auth_method = 1`, `auth_ct` decrypts with `CH_prefix` as AAD.
4. The token signature is valid and the token has not expired.
5. `aud` matches the server's configured audience.
6. `cnf` is present and equals `base64url-unpadded(SHA-256(client_pub))`.
7. `client_sig` verifies over the reconstructed `signed_data`.

Any failure returns a `SERVER_HELLO` with status `AUTHENTICATION_FAILED` (0x11), or closes the carrier. The server MUST NOT distinguish decryption failure, unknown token, expired token, or bad signature in its response.

For `auth_method = 0`, `auth_ct` is empty and the server accepts only if its policy permits anonymous access. For `auth_method = 2`, a PAKE extension defines `auth_ct`. Version 1 does not define one.

### 6.3.3 SERVER_HELLO

```text
version:u16
cipher_suite:u16
server_nonce:32
server_eph:32                 X25519 public key
status:varint                 0 on success, otherwise an error code
params:bytes                  TLV sequence (section 8.1)
server_sig:64                 Ed25519 signature
```

The server selects the highest mutual version in `[version_min, version_max]`, or answers with `VERSION_NEGOTIATION_FAILED` (0x0a). The server signature is:

```text
signed_data = "rin-sh-v1" || SHA-256(CH) || SH_prefix
```

`SH_prefix` is every byte of `SERVER_HELLO` before `server_sig`. The client MUST verify this signature with the trusted server identity key before using any server key, and on status 0 MUST verify that `version` lies in `[version_min, version_max]` and `cipher_suite` matches its offer. On nonzero status, `server_eph` MUST be 32 zero bytes, the client MUST NOT derive keys or send further records, and the server closes the carrier after sending the record.

### 6.3.4 RETRY

A server under load MAY send record type 0x06:

```text
retry_nonce:32
cookie:bytes
server_sig:64
```

The signature input is `"rin-retry-v1" || retry_nonce || cookie`, where `cookie` is the raw cookie content bytes without its length varint, verified by the client with the server identity key. The cookie is opaque to the client and is an HMAC over the client address, retry nonce, and a short timestamp keyed by a server secret. The client retries with a fresh `CLIENT_HELLO` containing the nonce and cookie. If the client cannot verify the `RETRY` signature, it MUST close the session rather than resend.

## 6.4 Tokens

A token is:

```text
base64url-unpadded(header) "." base64url-unpadded(payload) "." base64url-unpadded(sig)
```

The signature is Ed25519 over the ASCII bytes `header_b64 "." payload_b64`. The encoded token is at most 4096 bytes. The header is a JSON object with `alg` = `EdDSA` and `typ` = `RIN`, with no other members allowed. The payload is a JSON object, rejecting duplicate keys and trailing data.

| Claim | Type | Meaning |
| --- | --- | --- |
| `ver` | integer | Token format version, MUST be 1 |
| `iss` | string | OPTIONAL issuer identifier |
| `aud` | string | REQUIRED server audience, matched exactly |
| `exp` | integer | REQUIRED Unix expiry seconds |
| `nbf` | integer | OPTIONAL not-before seconds |
| `iat` | integer | OPTIONAL issued-at seconds |
| `jti` | string | OPTIONAL unique token ID for revocation |
| `cnf` | string | REQUIRED for token auth: `base64url-unpadded(SHA-256(client public key))` |
| `allow` | array of strings | OPTIONAL socket destination rules |
| `ip` | array of strings | OPTIONAL exact IP lease names |
| `ext` | object | OPTIONAL extension name to version or version list |
| `limits` | object | OPTIONAL operator-defined limits |

Unknown claims are ignored and grant nothing. An omitted or empty `allow` adds no extra socket restriction, while a nonempty `allow` intersects with server policy. `ip` entries are exact lease names. No wildcard, empty string, or `*` grants IP access. Socket rules never grant IP access, and IP grants never grant socket access.

Socket rule grammar:

```text
rule      = protocol "/" target [ ":" port ]
protocol  = "tcp" / "udp"
target    = "*" / hostname / ipv4 [ "/" prefix ] / "[" ipv6 "]" [ "/" prefix ]
port      = number / number "-" number
```

IPv6 addresses MUST be bracketed even when there is no port. A CIDR prefix follows the address (and closing bracket, if any) and precedes the port, as in `tcp/[2001:db8::]/32:443`. Omitting a port matches every port. Rules form a union. Token scope intersects server policy and never expands it. Hostnames are matched against the requested name after lowercasing and punycode conversion, not reverse DNS.

A token is valid until `exp`. The server allows at most 30 seconds of clock skew for `nbf` and `iat`, and a session MUST NOT outlive `exp`. When `exp` passes, the server MUST end the session with `CONNECTION_CLOSE` carrying `AUTHENTICATION_FAILED`, which tells the client that it needs a new token. `cnf` is REQUIRED for token authentication to prevent bearer replay. Servers SHOULD support `jti` revocation.

## 6.5 Key schedule

After a successful `SERVER_HELLO`, both sides compute:

```text
th  = SHA-256(CH || SH)
dh  = X25519(client_eph_private, server_eph_public)
prk = HKDF-Extract(th, dh)
c2s = HKDF-Expand(prk, "rin c2s", 32)
s2c = HKDF-Expand(prk, "rin s2c", 32)
```

`CH` and `SH` are the complete record bodies without the record header, using the exact bytes sent or received.

For each direction secret `S` and generation `n` (`u32`, starting at 0):

```text
key[n]      = HKDF-Expand(S[n], "key" || be32(n), 32)
iv[n]       = HKDF-Expand(S[n], "iv"  || be32(n), 12)
S[n+1]      = HKDF-Expand(S[n], "next", 32)
finished    = HKDF-Expand(S[0], "finished", 32)
verify_data = HMAC-SHA256(finished, th)
```

`be32(n)` is the 4-byte big-endian generation. The client uses `c2s` to send and `s2c` to receive, and the server does the opposite. Each direction rekeys independently.

Datagram keys for a direction:

```text
D[0]        = HKDF-Expand(S[0], "datagram", 32)
D[n+1]      = HKDF-Expand(D[n], "next", 32)
flow_secret = HKDF-Expand(D[n], "flow" || varint(flow_id), 32)
flow_key    = HKDF-Expand(flow_secret, "key", 32)
flow_iv     = HKDF-Expand(flow_secret, "iv", 12)
```

## 6.6 Record protection

Every record has:

```text
type:u8
length:varint
body:length
```

For protected records, `length` is the ciphertext length including the 16-byte tag. The receiver's `MAX_RECORD_SIZE` (section 8.1) bounds the plaintext, so a protected body is at most `MAX_RECORD_SIZE` + 16 bytes. A plaintext handshake record body is at most 16384 bytes. The associated data is the exact received header bytes:

```text
aad = type || length_varint_bytes
```

For sequence number `seq` (`u64`, starting at 0 per direction per key), the nonce is:

```text
pad   = 00000000 || be64(seq)       (12 bytes)
nonce = iv[n] XOR pad
```

An `APPLICATION` record plaintext holds one or more complete frames. Frames MUST NOT span records, and an empty `APPLICATION` record is a protocol error.

`FINISHED`, `APPLICATION`, and `KEY_UPDATE` share one sequence number per direction. `KEY_UPDATE` consumes a sequence number, and the new key resets the sequence to 0. Because records arrive in carrier order, there are no sequence gaps on the reliable carrier.

A sender MUST rekey before 2^23 records or 2^36 bytes under one key, whichever comes first. These are limits on the sender, and a receiver MUST NOT reject a `KEY_UPDATE` for arriving earlier or later. A `KEY_UPDATE` record carries the plaintext `generation:u32` (big-endian) protected with the old key. The receiver checks that it equals the current generation plus one, derives the next key, and switches its receive key. The sender switches its send key after sending the record. Each direction rekeys independently.

A `KEY_UPDATE` also advances the datagram generation of its direction (section 6.7), and a receiver keeps only one previous generation. A sender SHOULD NOT rekey more often than these limits require.

Records MAY be sealed and opened concurrently, because each record's key and nonce follow from its position in carrier order. An implementation that does this MUST:
- Assign each record its key and sequence number in carrier order, before sealing or opening it, and never assign one pair twice.
- Send records in that order.
- Act on a record only after it and every earlier record have been authenticated.
- On the first failure, discard that record and every later one, then close as section 6.8 requires.

## 6.7 Datagram protection

A datagram record is:

```text
type:u8            0x81
flow_id:varint
generation:varint
packet_number:u32
ciphertext         AEAD output, including the 16-byte tag
```

The AAD is the header bytes (`type` through `packet_number`). The nonce is:

```text
pad   = 0000000000000000 || be32(packet_number)   (12 bytes)
nonce = flow_iv XOR pad
```

`flow_key` and `flow_iv` are derived for `(generation, flow_id)` as in section 6.5. Each flow has its own packet-number space starting at 0 in each generation. A receiver keeps a 2048-entry sliding replay window per `(flow, generation)` and drops duplicates or packets older than the window.

After a `KEY_UPDATE`, datagrams from the previous generation are accepted for at most 30 seconds, and older generations are dropped. A receiver MAY authenticate and deliver datagrams for exactly the next generation before the ordered `KEY_UPDATE` arrives. Doing so MUST NOT advance the current generation; when `KEY_UPDATE` arrives, the receiver retains the next generation's existing replay state. Datagrams failing authentication and those with unknown flow IDs are dropped silently. A sender MUST rekey before `packet_number` reaches 2^31.

A datagram `flow_id` MUST NOT be reused within a session, even after the flow closes. UDP and IP share this namespace. Reusing an ID could repeat a nonce under the same key or misroute a delayed datagram. Implementations MAY bound the number of flow IDs issued during a session.

## 6.8 FINISHED, retry, and failure handling

Right after a successful `SERVER_HELLO`, the server sends a `FINISHED` record (type 0x03, sequence 0) whose plaintext is its 32-byte `verify_data`. The client verifies it and sends its own `FINISHED`. An endpoint MUST NOT process `APPLICATION` records from the peer before verifying the peer's `FINISHED`, though either side MAY send `APPLICATION` records right after its own `FINISHED`.

If a client receives a `SERVER_HELLO` with a nonzero status, it closes the carrier. If the server cannot parse a `CLIENT_HELLO`, it MAY send a plaintext `HANDSHAKE_CLOSE` record:

```text
code:varint
reason:bytes
```

`reason` is untrusted diagnostic text and MUST NOT be shown as authenticated. Authentication failures are reported only via `AUTHENTICATION_FAILED` in a signed `SERVER_HELLO` or by closing the carrier. Failure to authenticate a protected record on the reliable carrier is fatal, and the receiver closes the carrier without sending a response.
