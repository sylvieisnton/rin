# 7. Multiplexing (RIN-MUX)

## 7.1 Frames

Every frame inside an `APPLICATION` record is:

```text
type:varint
flags:u8
stream_id:varint
length:varint
body:length
```

The encoded frame size is the header plus body and MUST fit inside the record plaintext.

Flags:

| Bit | Mask | Meaning |
| --- | --- | --- |
| 0 | 0x01 | FIN (DATA only) |
| 1 | 0x02 | ACK (PING only) |
| 7 | 0x80 | OPTIONAL: an unknown frame type MAY be skipped |

All other bits are reserved and MUST be sent as 0. Receivers ignore unknown flag bits in known frame types.

When a receiver sees an unknown frame type:
- With `OPTIONAL` set, it MUST skip `length` bytes and continue.
- Without `OPTIONAL` set, it MUST close the connection with `PROTOCOL_ERROR`.

A known frame whose body does not match its definition or has trailing bytes is `FRAME_ENCODING_ERROR`. A frame whose declared body runs past the record is `FRAME_SIZE_ERROR`.

## 7.2 Stream IDs and lifecycle

A stream ID is a `varint`. Its two least significant bits are:

| Bit | Meaning |
| --- | --- |
| 0 | Initiator: 0 client, 1 server |
| 1 | Direction: 0 bidirectional, 1 unidirectional |

IDs of each kind are allocated consecutively by 4, starting at 0 for client-initiated bidirectional streams:

```text
client bidi: 0, 4, 8, ...
server bidi: 1, 5, 9, ...
client uni:  2, 6, 10, ...
server uni:  3, 7, 11, ...
```

There is no reserved stream 0, so the first client bidirectional service stream is stream 0. A sender MUST NOT skip an ID of a kind so stream state stays deterministic. IDs are never reused within a session.

A stream opens on the first `DATA` frame for its ID and closes when both directions are closed or reset. The peer's `MAX_STREAMS` limit counts open streams of each kind and initiator.

| State | MAY send DATA | MAY receive DATA | Transition |
| --- | --- | --- | --- |
| Idle | no | no | Open on first DATA |
| Open | yes | yes | FIN or RESET_STREAM sent: Half-Closed (Local) |
| Open | yes | yes | FIN or RESET_STREAM received: Half-Closed (Remote) |
| Half-Closed (Local) | no | yes | FIN or RESET_STREAM received: Closed |
| Half-Closed (Remote) | yes | no | FIN or RESET_STREAM sent: Closed |
| Closed | no | no | Terminal |

On a unidirectional stream, the absent direction is closed from the start. `RESET_STREAM` affects only its sender's direction. Sending or receiving `DATA` on a closed or reset direction is `STREAM_STATE_ERROR`. `STOP_SENDING` asks the peer to stop sending in that direction, and the peer MUST answer with `RESET_STREAM` unless its send direction is already closed; in-flight `DATA` received after sending `STOP_SENDING` and before the peer's `RESET_STREAM` arrives still consumes flow-control credit and may be discarded locally.

An endpoint MAY discard the state of a stream once both of its directions are closed. Because stream IDs are never reused, it still recognises the ID as closed. `RESET_STREAM`, `STOP_SENDING`, `MAX_STREAM_DATA`, `STREAM_PRIORITY`, and `STREAM_DATA_BLOCKED` frames that arrive for such a stream may have crossed the close in flight and are ignored, provided the frame is valid for the stream's direction. `DATA` for such a stream is `STREAM_STATE_ERROR`.

## 7.3 Core frames

| Type | Name | Stream | Body |
| --- | --- | --- | --- |
| 0x00 | PADDING | 0 | Zero bytes, length is the padding size |
| 0x01 | PING | 0 | `nonce:u64`, ACK flag means PONG |
| 0x02 | GOAWAY | 0 | `bidi_count:varint \| uni_count:varint \| code:varint \| reason:bytes` |
| 0x03 | CONNECTION_CLOSE | 0 | `code:varint \| reason:bytes` |
| 0x04 | MAX_DATA | 0 | `increment:varint` |
| 0x05 | MAX_STREAMS | 0 | `direction:u8 \| increment:varint` |
| 0x06 | DATA | stream | Payload bytes, FIN flag closes the send direction |
| 0x07 | RESET_STREAM | stream | `code:varint \| final_size:varint` |
| 0x08 | STOP_SENDING | stream | `code:varint` |
| 0x09 | MAX_STREAM_DATA | stream | `increment:varint` |
| 0x0a | STREAM_PRIORITY | stream | `urgency:u8 \| incremental:u8` |
| 0x0b | STREAM_DATA_BLOCKED | stream | `limit:varint` |
| 0x0c | DATA_BLOCKED | 0 | `limit:varint` |

Connection-level frames MUST use `stream_id = 0`, and the value is ignored. Stream frames MUST carry the stream ID they affect. `direction` is 0 for bidirectional and 1 for unidirectional. `urgency` is 0 to 7 (lower is more urgent), and `incremental` is 0 or 1.

An endpoint receiving a `PING` without the `ACK` flag MUST reply with a `PING` carrying the `ACK` flag and the same `nonce`; it MUST NOT reply to a `PING` with `ACK` set. `DATA_BLOCKED` and `STREAM_DATA_BLOCKED` are advisory signals that the sender is blocked at `limit`; on receipt, a receiver with ungranted consumed credit SHOULD flush a `MAX_DATA` or `MAX_STREAM_DATA` update.

`PADDING` sits inside the AEAD record, so it is authenticated. It consumes carrier bandwidth, not flow-control credit.

## 7.4 Flow control

Flow control is byte-based and applies only to `DATA` payload bytes, not frame headers or padding. Each endpoint advertises:
- A connection receive window (`initial_max_data`)
- A per-stream receive window (`initial_max_stream_data`)
- Concurrent open-stream limits (`initial_max_streams_bidi`, `initial_max_streams_uni`)

A sender MUST NOT send `DATA` past either the connection or stream credit. The receiver grants more credit with additive `MAX_DATA` and `MAX_STREAM_DATA` increments, and a limit never decreases. A receiver MUST reserve buffer capacity before granting credit. Closing a stream frees a concurrent stream slot; `MAX_STREAMS` monotonically raises the concurrent open-stream limit for that direction by `increment` (at most 2^20 total; exceeding 2^20 is `FLOW_CONTROL_ERROR`).

Throughput is at most one window per round trip, so a receiver SHOULD keep both windows at least as large as the bandwidth-delay product it intends to sustain. At 20 Gbit/s that is 25 MB at 10 ms and 250 MB at 100 ms. The initial windows MAY be small, and a receiver MAY enlarge a window at any time by granting more than was consumed, within its memory budget. The connection window bounds the sum of all streams.

A receiver SHOULD batch credit updates, sending one when consumed bytes reach at least a quarter of the window or when the remaining window drops below 1024 bytes and the peer could block.

`RESET_STREAM` declares `final_size`, the total number of bytes sent in that direction. The receiver charges connection-level credit for `final_size` rather than only received bytes, then closes that receive direction. If the receiver has already seen more than `final_size`, or a different final size was already declared, it is `FINAL_SIZE_ERROR`. `FIN` declares the final size implicitly as the total bytes through that frame.

A receiver MAY refuse to grow a window under memory pressure without resetting an already admitted flow. It MAY reset a stream with `RESOURCE_LIMIT` if a peer sends excessive tiny frames or metadata despite valid byte credit. Those local admission bounds are not wire credits.

## 7.5 Scheduling and priority

`STREAM_PRIORITY` sets a stream's scheduling class. Defaults are urgency 3 and incremental 1, with lower urgency served first. A RECOMMENDED scheduler is weighted deficit round robin with these per-round quanta:

| Urgency | Quantum |
| --- | --- |
| 0 | 64 KiB |
| 1 | 32 KiB |
| 2 | 16 KiB |
| 3 | 8 KiB |
| 4 | 4 KiB |
| 5 | 2 KiB |
| 6 | 1 KiB |
| 7 | 512 B |

Within one urgency level, incremental streams run round robin. Non-incremental streams get at most one quantum per round so they cannot starve others, and a stream with credit MUST NOT be starved indefinitely. Control frames and stream openings are not delayed behind bulk `DATA`. The scheduler is an implementation choice, as long as it preserves per-stream byte order and stays within flow control.

On a reliable carrier, scheduling cannot remove carrier head-of-line blocking. Datagram delivery exists for that reason.

## 7.6 Errors

Errors have two scopes:
- Connection
    - Sent in `CONNECTION_CLOSE` or `GOAWAY`. `CONNECTION_CLOSE` aborts all streams; `GOAWAY` starts draining as specified in section 8.3.
- Stream
    - Sent in `RESET_STREAM`, `STOP_SENDING`, or a service error response. Only that stream is affected.

| Code | Name | Scope | Meaning |
| --- | --- | --- | --- |
| 0x00 | NO_ERROR | both | Normal closure |
| 0x01 | INTERNAL_ERROR | both | Unexpected local failure |
| 0x02 | PROTOCOL_ERROR | connection | Invalid state or unknown critical frame |
| 0x03 | FRAME_ENCODING_ERROR | connection | Malformed known frame |
| 0x04 | FRAME_SIZE_ERROR | connection | Declared size exceeds limits |
| 0x05 | FLOW_CONTROL_ERROR | connection | Credit exceeded or limit overflow |
| 0x06 | STREAM_LIMIT_ERROR | connection | Too many concurrent streams |
| 0x07 | STREAM_STATE_ERROR | connection | Frame for an invalid stream state |
| 0x08 | FINAL_SIZE_ERROR | connection | Final size inconsistent with bytes sent |
| 0x09 | CRYPTO_ERROR | connection | AEAD or key-schedule failure |
| 0x0a | VERSION_NEGOTIATION_FAILED | connection | No common version |
| 0x0b | IDLE_TIMEOUT | connection | No traffic within the idle timeout |
| 0x0c | SHUTTING_DOWN | connection | Graceful drain |
| 0x0d | RESOURCE_LIMIT | both | Admission or memory limit |
| 0x0e | UNSUPPORTED | both | Service, version, profile, or mode not available |
| 0x0f | INVALID_REQUEST | stream | Malformed or semantically invalid request |
| 0x10 | POLICY_BLOCKED | stream | Destination blocked by policy |
| 0x11 | AUTHENTICATION_FAILED | both | Token, signature, or handshake auth failed |
| 0x12 | AUTHORIZATION_DENIED | stream | Authenticated but not permitted |
| 0x13 | DESTINATION_UNREACHABLE | stream | No route or host unreachable |
| 0x14 | CONNECTION_REFUSED | stream | Destination refused |
| 0x15 | TIMEOUT | stream | Connect or service timeout |
| 0x16 | RESOLUTION_FAILED | stream | Destination name did not resolve |
| 0x17 | DATAGRAM_TOO_LARGE | stream | Payload exceeds the negotiated datagram size |
| 0x18 | REASSEMBLY_FAILED | stream | Fragment reassembly failed |
| 0x40 | IP_ADDRESS_NOT_AVAILABLE | stream | No assigned address or lease |
| 0x41 | IP_GROUP_NOT_ALLOWED | stream | Multicast group not permitted |
| 0x42 | IP_MTU_EXCEEDED | stream | Packet exceeds the interface MTU |
| 0x43 | IP_MALFORMED_PACKET | stream | Invalid IP packet or header |

Error code ranges are 0x00-0x1f core, 0x20-0x3f authentication, 0x40-0x5f IP, 0x60-0x7f extensions, and 0x80-0xff private use. Extension registries define their own codes. Reason strings are UTF-8, at most 1024 bytes, and diagnostic only. They MUST NOT contain credentials or other secrets.

## 7.7 Extensions

An extension is identified by a name matching:

```text
[a-z][a-z0-9]*(\.[a-z][a-z0-9_-]*)+
```

along with a `u16` version. Extension frame types and TLV types are registered by the extension. A peer MUST NOT send an extension frame unless the extension and version were negotiated in the session parameters. Unknown `OPTIONAL` frames are skipped, and unknown critical frames are a protocol error.
