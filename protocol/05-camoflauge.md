# 5. Indistinguishability and camouflage

## 5.1 Scope

Rin can be made hard to identify on the wire by selecting a camouflage profile. A profile controls:
- The outer carrier and its URI shape, such as WebSocket over TLS on an ordinary path or WebTransport
- Record sizing: fixed, padded, or bounded random sizes
- Padding policy for handshake and application records
- Timing: delays, coalescing, and OPTIONAL cover traffic
- The initial cover exchange before any Rin-specific bytes
- OPTIONAL client-side request shaping, including header order and user-agent consistency

A profile only changes how Rin bytes are framed, sized, and timed inside the carrier. It does not change RIN-SEC, RIN-MUX, services, or Layer 3 semantics. Profile `none` is the default and is fully specified. Profiled layouts are defined by their observable contract so implementations agree.

This section targets censors that block by destination, protocol fingerprint, or traffic shape. It does not defeat a censor that blocks the cover protocol itself or performs active probing, and it only raises the cost of statistical classification. See section 5.10.

## 5.2 Principles

- No new security decisions
    - Camouflage never weakens authentication, encryption, or replay protection. If a profile cannot be applied safely, the client fails the session rather than sending identifiable bytes.
- Explicit selection
    - A profile is chosen by configuration or by the signed discovery document. A client MUST NOT silently switch profiles when one fails, and MUST NOT treat a profile mismatch as permission to speak unprofiled.
- Consistent cover semantics
    - If a profile imitates a protocol, the exchange MUST look plausible for that protocol: valid-looking HTTP, plausible sizes and timing, and no Rin markers before the cover phase completes.
- Server decides, client proposes
    - The client offers profiles, and the server accepts one or closes. The accepted profile is authenticated inside the Rin handshake, so a man in the middle cannot force another profile.
- Bounded cost
    - Padding and delays are bounded by negotiated parameters so a profile cannot cause unbounded bandwidth or latency.

## 5.3 Profile registry

| ID | Name | Carrier | Summary |
| --- | --- | --- | --- |
| 0 | `none` | any | Unprofiled Rin records |
| 1 | `https-ws` | WebSocket over TLS | HTTP/1.1 upgrade on a normal path, padded records |
| 2 | `h2-stream` | TLS/TCP or WebTransport | HTTP/2 CONNECT/POST stream |
| 3 | `quic-webtransport` | WebTransport | HTTP/3 CONNECT, QUIC datagrams for IP/UDP |
| 4 | `h3-websocket` | WebSocket over HTTP/3 | RFC 9220 extended CONNECT, `websocket` |
| 5 | `video-dash` | HTTP/2 or HTTP/3 | Segment-like request/response bursts |
| 6 | `doq` | TLS/TCP or QUIC stream | DNS-over-(D)TLS-like length-prefixed messages |
| 7 | `mqtt-ws` | WebSocket over TLS | MQTT-like CONNECT/PUBLISH framing |
| 8 | `rpc-json` | WebSocket over TLS | Request/response RPC with JSON envelopes |
| 9 | `stun-turn` | UDP/TCP/TLS | STUN/TURN-like messages, experimental |
| 10 | `smtp-submit` | TLS/TCP | SMTP submission-like command dialogue |
| 16-31 | reserved | | Future standard profiles |
| 32-255 | private | | Deployment-defined, not interoperable by default |

A profile ID is a `u8`. Standard profile IDs are registered here. Private IDs are deployment-specific and MUST NOT be assumed by an interoperable client.

## 5.4 Negotiation

The client includes a `PROFILE` TLV in its handshake parameters:

```text
PROFILE (0x0f):
  count:varint
  profiles: count * { id:u8, padding:u8, timing:u8 }
```

`padding` and `timing` are hints for the profile's local policy, and the server MAY ignore them. The server selects one offered profile and returns it:

```text
PROFILE_SELECTED (0x10):
  id:u8
```

Rules:
- If the server does not return `PROFILE_SELECTED`, the selected profile is `none` (0).
- A server MUST NOT select a profile the client did not offer, and MUST NOT select one it cannot enforce. A nonzero selection MUST match the completed carrier cover exchange.
- Each profile ID MUST occur at most once in a `PROFILE` list. `PROFILE` is client-only and `PROFILE_SELECTED` is server-only.
- Both `PROFILE` and `PROFILE_SELECTED` are inside the authenticated handshake transcript, so the selection is protected against tampering.
- If the client requires a profile, such as `video-dash` only, and the server selects none or a different one, the client closes the session with `UNSUPPORTED` before sending application data.
- The cover phase (section 5.5) happens before `CLIENT_HELLO` and before this negotiation. The cover shape comes from the client's configured profile list, and the server accepts or rejects it at the carrier level.

## 5.5 Cover phase

For profiles that imitate an existing protocol, the session starts with a cover exchange that MUST be indistinguishable from that protocol before any Rin record is sent.

- `https-ws`
    - The client opens a TLS connection to the server with SNI set to the configured server name and ALPN `http/1.1`.
    - The client sends a valid HTTP/1.1 request for the configured path with ordinary headers (`Host`, `User-Agent`, `Accept`, `Upgrade: websocket`, `Connection: Upgrade`, a fresh `Sec-WebSocket-Key`, and `Sec-WebSocket-Version: 13`). The subprotocol offer is a plausible generic token (section 11.1), not `rin/1`.
    - The server answers `101 Switching Protocols` with the matching accept key and the selected subprotocol.
    - Only then does the client send its first Rin record.
    - A browser client SHOULD use a browser-consistent header set and MUST NOT claim a user agent it cannot plausibly be. Header order, casing, and OPTIONAL headers are configured per profile to match the claimed stack.
- `h2-stream`
    - The carrier is a TLS connection with ALPN `h2`, a valid HTTP/2 connection preface and SETTINGS frame, and one CONNECT or POST stream. Rin records ride in the request body, and the server sends valid HTTP/2 response headers before Rin records.
- `quic-webtransport`
    - An HTTP/3 CONNECT to the configured path carries the Rin stream, and QUIC datagrams carry Rin datagrams. This is the ordinary WebTransport mapping on a normal path with no Rin-specific URL.
- `h3-websocket`
    - A WebSocket bootstrapped over HTTP/3 using RFC 9220 extended CONNECT (`:protocol = websocket`) on the configured path, with normal `Sec-WebSocket-*` headers. Records are WebSocket binary messages. Useful where HTTP/3 is common and plain WebTransport is not.
- `video-dash`
    - The client requests segment-like resources such as `/media/.../init.mp4` followed by numbered segments over HTTP/2 or HTTP/3, with Rin records in request or response bodies. Payload sizes follow the padding and timing model to resemble adaptive-bitrate video. The server serves plausible segment metadata to unauthenticated requests.
- `doq`
    - A TLS connection with ALPN `doq` (RFC 9250) or `dot`, carrying length-prefixed messages whose leading bytes resemble DNS wire format. Rin records ride as opaque payloads after the DNS-shaped envelope. On QUIC, each message is one stream following the DoQ stream ID pattern.
- `mqtt-ws`
    - An MQTT 5 CONNECT/CONNACK exchange followed by PUBLISH packets with plausible topics and QoS fields. Rin records are PUBLISH payloads. The server runs a minimal MQTT-shaped endpoint for unauthenticated clients.
- `rpc-json`
    - An HTTP/1.1 WebSocket upgrade is followed by a request and response using JSON envelopes (`{"id":...,"method":...,"params":...}`). Rin records are base64-encoded values of a configured field, sized according to the JSON padding model.
- `stun-turn` (experimental)
    - STUN binding and TURN-style allocate and create-permission exchanges over UDP, TCP, or TLS. Rin records ride in DATA indications after a shaped allocation. Marked experimental because middleboxes treat TURN differently from web traffic.
- `smtp-submit`
    - A TLS connection on port 465 with an SMTP submission dialogue (`EHLO`, `AUTH`, `MAIL FROM`, `RCPT TO`, `DATA`). Rin records are the message body after a plausible header block, and server responses are valid SMTP replies.

Every cover MUST be internally consistent. If a profile claims a protocol, server responses to unauthenticated or probing clients MUST be valid for that protocol, such as a real `404`, SMTP `5xx`, or DNS `FORMERR`, never a Rin error.

For active probing resistance, the server MUST require the exact cover exchange (valid TLS, valid HTTP, plausible path and headers) before speaking Rin. A probe that fails the cover gets a normal cover-protocol response such as a `404` or `200` page, never a Rin error. The server MAY require a per-profile pre-shared path secret or token before upgrading.

The `rin-core` cover gate consumes ordered milestones from the carrier. A milestone means that the carrier has already validated the corresponding protocol exchange, including any status, required headers, and message contents. The gate checks the configured server name, path, header sequence, and subprotocol where applicable; it is not a TLS, HTTP, or application protocol parser. Its experimental `stun-turn` gate supports the TLS variant only.

## 5.6 Record padding and sizing

Padding is applied inside the AEAD. The record plaintext is extended with `PADDING` frames (0x00), so padding is authenticated and costs an observer the same AEAD work as data.

| Mode | Name | Rule |
| --- | --- | --- |
| 0 | `exact` | Every record is padded to `max_record_size` bytes |
| 1 | `bounded` | Every record is a multiple of `quantum`, at least the data size and at most `max_record_size` |
| 2 | `adaptive` | Records are sized to the nearest value in a configured size distribution sampled per record with a CSPRNG |
| 3 | `none` | No padding beyond what the data requires |
| 4 | `shape` | A stateful size model (section 5.9) picks each record size from the recent traffic shape |

`quantum` is 64 to 4096 bytes. `adaptive` uses a configured set of size buckets whose probabilities sum to 1, with a default set imitating TLS record sizes. Padding MUST NOT exceed `max_record_size` and MUST NOT prevent progress. When data does not fit in one record, the sender still emits multiple records.

A receiver MUST accept and skip `PADDING` in any position. Padding does not consume flow-control credit.

## 5.7 Timing and cover traffic

| Mode | Name | Rule |
| --- | --- | --- |
| 0 | `none` | Send when data or credit is available |
| 1 | `coalesce` | Wait at most `max_delay_ms` to fill a record, then send |
| 2 | `jitter` | Add a uniform random delay in `[0, max_delay_ms]` per record |
| 3 | `imitate` | Sample inter-record gaps from the cover protocol's fitted distribution |
| 4 | `shape` | A stateful timing model (section 5.9) samples gaps from the recent traffic shape |

`max_delay_ms` is 0 to 250. Delays MUST NOT apply to the handshake beyond the cover phase, and MUST NOT delay `CONNECTION_CLOSE`.

OPTIONAL keepalive or cover traffic sends PADDING-only records at a configured mean interval while a session is idle. It is bounded by `max_cover_rate` bytes per second and stops when the session closes. Cover traffic is never counted as application data and is discarded on receipt.

Idle periods SHOULD be shaped rather than left at zero. A profile with a nonzero idle policy sends cover records at the cover protocol's typical idle cadence, such as HTTP keepalive or MQTT PINGREQ, rather than a Rin-specific beat.

Delays add latency and MUST be opt-in. A profile that adds delay SHOULD report the added latency to the application.

## 5.8 Carrier and URI shaping

- Paths
    - The Rin endpoint path is configured and MAY be any plausible path, including one that looks like an ordinary API or static asset. The discovery document lists the real endpoints, while clients with a pinned key or configured URL do not need discovery.
- WebSocket subprotocol
    - Configured per deployment (section 11.1). Camouflaged deployments SHOULD use a generic token like `binary`, `chat`, or an application token instead of `rin/1`.
- WebTransport and WebRTC
    - Paths are likewise ordinary.
- TLS and SNI
    - TLS is used for all camouflaged profiles. SNI is the real server name. Rin does not define domain fronting or fake SNI.

## 5.9 Statistical shaping

Padding and timing alone still leave fingerprints. A classifier can separate Rin from the cover protocol by record size distributions, inter-record gaps, burst shapes, and direction changes. A shape-capable profile runs a traffic shaper on both sides.

### 5.9.1 Deterministic shared model

- The profile's `shape` policy names a model identifier (a Markov chain, bucket distribution, or fitted template) by name and version.
- Both endpoints run the same model, seeded with:

```text
shape_seed = HMAC-SHA256(HKDF-Expand(S[0], "shape", 32), varint(flow_or_stream_id) || "c2s" | "s2c")
```

- Because the seed comes from the session secret, it is unpredictable to an observer and identical at both endpoints.
- Each direction shapes independently. The reliable session uses stream ID 0 and advances its model on each application record, including padding-only records, but not on handshake or key-update records. Both endpoints use the same configured model parameters, with the receiver's advertised limit bounding each direction.
- If a peer cannot run the selected model, it MUST reject the profile at negotiation instead of falling back to weaker padding.

### 5.9.2 Size shaping

For each outgoing record, the model samples a target size from the cover protocol's fitted distribution based on the previous size and the direction (request-like or response-like). The record is padded or split to approach that target:
- Pad when the data fits below the target.
- Split when the data exceeds the target, respecting `max_record_size`.
- Every record stays within `max_record_size` and carries at least one byte of real data unless it is deliberate cover traffic.

The default `rin-shape` version 1 is a fixed estimator, not a fitted profile. Separate size and timing samplers add `0x73` and `0x74`, respectively, to every seed byte modulo 256. Each sampler reads big-endian `u64` draws from consecutive `SHA256(seed || be64(counter))` blocks, starting at counter 0. For a size draw `x`, choose `1400 + ((x >> 2) % 101)` when `(x & 3)` is less than 3 after a plaintext of at least 1000 bytes, or less than 1 otherwise. On other draws, index `[64, 128, 256, 512]` with `(x >> 2) & 3`. The previous plaintext length starts at zero.

### 5.9.3 Timing shaping

The timing model samples the gap to the next record from a fitted distribution, such as log-normal per direction, conditioned on idle or active state:
- The sender waits until the sampled send time using the monotonic clock.
- The delay is capped by `max_delay_ms` and never applies to the handshake after the cover phase or to `CONNECTION_CLOSE`.
- If data arrives after the scheduled time, it is sent immediately and the model resamples.
- Timestamps are never placed on the wire. Only the resulting spacing is observable.

For `rin-shape` version 1, a timing draw indexes `[0, 1, 2, 4, 8, 16, 32, 64]` modulo 8 and scales the chosen value by `max_delay_ms / 64`, rounding down after multiplication. A caller driving `rin-core` retries a paced transmit when `Session::next_send_delay` reaches zero.

### 5.9.4 Cover traffic

When cover is due and the application has nothing to send, the sender may emit a PADDING-only record or cover frame so the size and timing sequence continues. Cover traffic is bounded by `max_cover_rate` bytes per second and `cover_budget` total bytes. When the budget runs out, cover traffic stops without failing the session; real records continue using the negotiated policy.

### 5.9.5 Receiver behavior

The receiver MUST accept any legal sequence of records regardless of shape. It does not need to run the model to decode, only to optionally check whether the peer's sequence matches. A mismatch is not an error because shaping is best effort.

### 5.9.6 Evaluation

Shape quality is measured, not asserted. Implementations SHOULD test against an independent classifier, such as a random forest or neural network trained on labeled cover-protocol traces, and report its accuracy on Rin traces. A profile SHOULD only be claimed as shaped when classifier accuracy is close to chance and the test corpus, features, and results are published with the profile. This document claims no such result.

## 5.10 Limits of camouflage

A censor can still detect Rin by:
- Blocking the cover protocol, origin, or IP range
- Active probing if the server's cover behavior is inconsistent
- Statistical analysis outside the shaping model, including multi-session correlation, long-window volume, or a mismatched cover protocol
- Endpoint compromise or token theft

Profiles are a mitigation, not a guarantee. Deployments SHOULD rotate paths, keep cover behavior consistent, and test against real censors and classifiers.

## 5.11 Client hardening

When configured, a client SHOULD:
- Use a browser-plausible TLS fingerprint (cipher suite order and extensions) matching its cover profile, delegated to the carrier library if needed
- Avoid Rin-specific strings in URLs, subprotocols, headers, or DNS
- Keep cover headers consistent with the declared user agent
- Clear or rotate caches that reveal a Rin endpoint
- Skip the discovery request entirely when a pinned key and endpoint suffice

The discovery document remains as specified in section 4 because pinned-key and configured clients can bypass it, and it is fetched over HTTPS like any other API document.

## 5.12 Discovery advertisement

A discovery document MAY include:

```json
"profiles": [
  {"id": 1, "path": "/api/v1/events", "subprotocol": "binary"},
  {"id": 3, "path": "/rin-wt"}
]
```

The array has at most 32 entries, IDs are unique, and each `path` is an absolute path on the same origin. A client MUST verify that the profile it selects is listed, and MUST NOT use a path from an unsigned or unverified document.
