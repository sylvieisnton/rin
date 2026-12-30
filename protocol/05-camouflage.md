# 5. Indistinguishability and camouflage

## 5.1 Scope

Rin can be made hard to identify on the wire by selecting a camouflage profile. A profile controls:
- The outer carrier and its URI shape, such as WebSocket over TLS on an ordinary path or WebTransport
- Record sizing: fixed, padded, or bounded random sizes
- Padding policy for application records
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
    - Padding and delays are bounded by local policy and the peer's advertised receive limit so a profile cannot cause unbounded bandwidth or latency.

## 5.3 Profile registry

| ID | Name | Carrier | Summary |
| --- | --- | --- | --- |
| 0 | `none` | any | Unprofiled Rin records |
| 1 | `https-ws` | WebSocket over TLS | HTTP/1.1 upgrade on a normal path, padded records |
| 2 | `h2-stream` | HTTP/2 over TLS | HTTP/2 CONNECT/POST stream |
| 3 | `quic-webtransport` | WebTransport | HTTP/3 CONNECT, QUIC datagrams for IP/UDP |
| 4-31 | reserved | | Future standard profiles |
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
- If the client requires a profile and the server selects none or a different one, the client closes the session with `UNSUPPORTED` before sending application data.
- The cover phase (section 5.5) happens before `CLIENT_HELLO` and before this negotiation. The cover shape comes from the client's configured profile list, and the server accepts or rejects it at the carrier level.
- Negotiation confirms the completed cover exchange. It cannot switch an established carrier to another profile.

## 5.5 Cover phase

For profiles that imitate an existing protocol, the session starts with a cover exchange that MUST be indistinguishable from that protocol before any Rin record is sent.

- `https-ws`
    - The client opens a TLS connection to the server with SNI set to the configured server name and ALPN `http/1.1`.
    - The client sends a valid HTTP/1.1 request for the configured path with ordinary headers (`Host`, `User-Agent`, `Upgrade: websocket`, `Connection: Upgrade`, a fresh `Sec-WebSocket-Key`, and `Sec-WebSocket-Version: 13`). Under profile 1, the subprotocol offer MUST be a plausible generic token (section 11.1) and MUST NOT be `rin/1`.
    - The server answers `101 Switching Protocols` with the matching accept key and the selected subprotocol.
    - Only then does the client send its first Rin record.
    - A browser client SHOULD use a browser-consistent header set and MUST NOT claim a user agent it cannot plausibly be. Header order, casing, and OPTIONAL headers are configured per profile to match the claimed stack.
- `h2-stream`
    - The carrier is a TLS connection with ALPN `h2`, a valid HTTP/2 connection preface and SETTINGS frame, and one CONNECT or POST stream. Rin records ride in the request body, and the server sends valid HTTP/2 response headers before Rin records.
- `quic-webtransport`
    - An HTTP/3 CONNECT to the configured path carries the Rin stream, and QUIC datagrams carry Rin datagrams. This is the ordinary WebTransport mapping on a normal path with no Rin-specific URL.

Every cover MUST be internally consistent. If a profile claims a protocol, server responses to unauthenticated or probing clients MUST be valid for that protocol, such as a real `404`, never a Rin error.

For active probing resistance, the server MUST require the exact cover exchange (valid TLS, valid HTTP, plausible path and headers) before speaking Rin. A probe that fails the cover gets a normal cover-protocol response such as a `404` or `200` page, never a Rin error. The server MAY require a per-profile pre-shared path secret or token before upgrading.

The `rin-core` cover gate consumes ordered milestones from the carrier. A milestone means that the carrier has already validated the corresponding protocol exchange, including any status, required headers, and message contents. The gate checks the configured server name, path, header sequence, and subprotocol where applicable; it is not a TLS, HTTP, or application protocol parser.

## 5.6 Record padding and sizing

Padding is applied inside the AEAD. The record plaintext is extended with `PADDING` frames (0x00), so padding is authenticated and costs an observer the same AEAD work as data.

| Mode | Name | Rule |
| --- | --- | --- |
| 0 | `exact` | Pad application record plaintext to `max_record_size` when representable |
| 1 | `bounded` | Every record is a multiple of `quantum`, at least the data size and at most `max_record_size` |
| 2 | `adaptive` | Records are sized to the nearest value in a configured size distribution sampled per record with a CSPRNG |
| 3 | `none` | No padding beyond what the data requires |
| 4 | `shape` | A stateful size model (section 5.9) picks each record size from the recent traffic shape |

`quantum` is 64 to 4096 bytes. `adaptive` uses a configured set of size buckets whose probabilities sum to 1, with a default set imitating TLS record sizes. Padding MUST NOT exceed `max_record_size` and MUST NOT prevent progress. When data does not fit in one record, the sender still emits multiple records.

A `PADDING` frame takes at least four bytes including its header. If an application record cannot fill a gap of one to three bytes without preventing progress, the sender sends it unpadded. Larger gaps can be filled with more than one padding frame when the canonical length encoding prevents a single frame from fitting. A receiver MUST accept and skip `PADDING` in any position within an `APPLICATION` record. Padding does not consume flow-control credit.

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

Idle periods SHOULD be shaped rather than left at zero. A profile with a nonzero idle policy sends cover records at the cover protocol's typical idle cadence, such as HTTP keepalive, rather than a Rin-specific beat.

Delays add latency and MUST be opt-in. A profile that adds delay SHOULD report the added latency to the application.

## 5.8 Carrier and URI shaping

- Paths
    - The Rin endpoint path is configured and MAY be any plausible path, including one that looks like an ordinary API or static asset. The discovery document lists the real endpoints, while clients with a pinned key or configured URL do not need discovery.
- WebSocket subprotocol
    - Configured per deployment (section 11.1). Profile 1 (`https-ws`) MUST use a generic token like `binary`, `chat`, or an application token instead of `rin/1`; other camouflaged deployments SHOULD do the same.
- WebTransport and WebRTC
    - Paths are likewise ordinary.
- TLS and SNI
    - TLS is used for all camouflaged profiles. SNI is the real server name. Rin does not define domain fronting or fake SNI.

## 5.9 Statistical shaping

Padding and timing alone still leave fingerprints. A classifier can separate Rin from the cover protocol by record size distributions, inter-record gaps, burst shapes, and direction changes. A shape-capable profile runs a traffic shaper on both sides.

### 5.9.1 Sender-local model

- The profile's `shape` policy names a model identifier (a Markov chain, bucket distribution, or fitted template) by name and version.
- Each sender seeds its own model with 32 fresh bytes from the host's cryptographic random source, independently of the session key schedule. The seed is not sent to the peer.
- The sender advances its model on outgoing application records, including padding-only records, but not on handshake or key-update records. The peer's advertised receive limit bounds record size.
- An endpoint that cannot implement its selected profile's local policy MUST fail negotiation rather than silently fall back.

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

When cover is due and the application has nothing to send, the sender MAY emit a PADDING-only record so the size and timing sequence continues. Cover traffic is bounded by `max_cover_rate` bytes per second and `cover_budget` total bytes. When the budget runs out, cover traffic stops without failing the session; real records continue using the negotiated policy.

### 5.9.5 Receiver behavior

The receiver MUST accept any legal sequence of records regardless of shape. It does not run or synchronize the sender's model.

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
