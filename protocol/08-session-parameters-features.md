# Session parameters, features, and draining

## 8.1 Handshake parameter TLVs

The `params` field of the client and server hellos are TLV sequences. The client advertises its receive limits, and the server advertises its. Each side's send limit is the peer's advertised value.

| Type | Name | Value | Direction |
| --- | --- | --- | --- |
| 0x00 | REQUIRE | varint type list | both |
| 0x01 | MAX_RECORD_SIZE | u32 | both |
| 0x02 | INITIAL_MAX_DATA | u64 | both |
| 0x03 | INITIAL_MAX_STREAM_DATA | u64 | both |
| 0x04 | INITIAL_MAX_STREAMS_BIDI | u64 | both |
| 0x05 | INITIAL_MAX_STREAMS_UNI | u64 | both |
| 0x06 | MAX_DATAGRAM_SIZE | u32 | both |
| 0x07 | IDLE_TIMEOUT_MS | u32 | both |
| 0x08 | FEATURE_BITS | u64 | both |
| 0x09 | SERVER_NAME | string | server |
| 0x0b | SERVICE | service advertisement | server |
| 0x0c | EXTENSION | extension advertisement | server |
| 0x0d | AUTH_METHOD | `method:u8 \| REQUIRED:u8` | server |
| 0x0e | SERVER_TIME | u64 Unix seconds | server |
| 0x0f | PROFILE | `count:varint \| count * {id:u8, padding:u8, timing:u8}` | client |
| 0x10 | PROFILE_SELECTED | `id:u8` | server |

Defaults when absent:
| Name | Value |
| --- | --- |
| MAX_RECORD_SIZE | 16384 |
| INITIAL_MAX_DATA | 1048576 |
| INITIAL_MAX_STREAM_DATA | 262144 |
| INITIAL_MAX_STREAMS_BIDI | 100 |
| INITIAL_MAX_STREAMS_UNI | 4 |
| MAX_DATAGRAM_SIZE | 0 |
| IDLE_TIMEOUT_MS | 30000 |
| FEATURE_BITS | 0 |
| PROFILE_SELECTED | 0 |

MAX_RECORD_SIZE MUST be 1024 to 1048576. IDLE_TIMEOUT_MS MUST be 5000 to 600000. INITIAL_MAX_STREAMS values MUST be at most 2^20. A value outside its range is `PROTOCOL_ERROR`

`MAX_DATAGRAM_SIZE` limits the complete protected Rin datagram record, including its header and AEAD tag. Zero disables datagrams in that direction.

`SERVICE` value:

```text
service:varint
min_version:u16
max_version:u16
metadata:bytes
```

`EXTENSION` value:

```text
name:bytes
min_version:u16
max_version:u16
metadata:bytes
```

`AUTH_METHOD` is repeatable. `REQUIRED` is 1 if the server will not accept an anonymous session without that method. If several are REQUIRED, the client chooses one. If none are REQUIRED, anonymous access is allowed by the handshake.

The server's FEATURE_BITS is the negotiated intersection of the client's and server's features. The client MUST verify that it is a subset of what it offered. The server MUST NOT advertise a service that the session is not authorized to use.

## 8.2 Feature bits

| Bit | Name | Meaning |
| --- | --- | --- |
| 0x0001 | IP | IP service |
| 0x0002 | IP_MULTICAST | Group join and leave |
| 0x0004 | IP_DATAGRAM | IP packet datagrams |
| 0x0008 | UDP_DELIVERY_MODES | Explicit UDP delivery modes |
| 0x0010 | STREAM_PRIORITY | STREAM_PRIORITY frame |
| 0x0020 | SESSION_DRAIN | GOAWAY drain acknowledgement |
| 0x0040 | EXTENSION_SERVICES | Generic extension service |
| 0x0080 | PADDING | PADDING frame |

All other bits are reserved. A peer MUST NOT use a feature that is not set in both directions. A missing REQUIRED feature is `UNSUPPORTED`, never a silent fallback.

## 8.3 Draining

Either side MAY send GOAWAY:
```
last_stream_id:varint
code:varint
reason:bytes
```

After GOAWAY, the sender will not process new streams with ID greater than the last stream ID. Streams at or below it MAY finish. A sender MAY send a second GOAWAY with a lower last stream ID to ramp down. A receiver MUST stop opening new streams.

The client SHOULD close long-lived IP and UDP flows to drain. Existing flows MAY finish until the drain deadline. Then the sender closes the carrier. A peer that never closes its streams is disconnected at the deadline.

```
code:varint
reason:bytes
```

It aborts every stream, releases every flow and lease, and is followed by carrier closure. A receiver of CONNECTION_CLOSE MUST NOT send further application frames.
