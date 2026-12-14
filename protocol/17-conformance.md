# 17. Conformance and test vectors

A conforming implementation must:
- Parse every field with bounds checks and reject non-canonical varints.
- Implement the mandatory cipher suite and the record and key schedule exactly.
- Implement the core frames and the service request/response model.
- Support at least the WebSocket mapping or another mapping suited to its deployment.
- Implement IPv4 and IPv6 carriage including reliable delivery to claim IP support. Datagram delivery, multicast, and extension services are optional features that must be advertised and negotiated.
- Pass the negative tests for malformed frames, flow-control violations, invalid stream states, AEAD failures, oversized inputs, and unauthorized IP packets.
- For any claimed camouflage profile, never emit Rin-specific bytes before the cover phase finishes, reject any profile the peer did not offer, and fail rather than silently downgrade when a required profile is not selected.
- For any claimed shape model, derive the same seed and advance the same state from the same record sequence at both endpoints while staying within negotiated padding, delay, and cover-traffic bounds. Shaping is best effort and must not become a correctness dependency.

Implementations claiming VPN over HTTPS (section 11.6) must also verify:
- A server sends 200 before receiving any request body bytes, and a redirect ends setup without sending `CLIENT_HELLO` or contacting the redirect target.
- Splitting a record header across HTTP/2 `DATA` frames and combining two records in one frame preserve the same IPv4 and IPv6 packet sequence.
- Missing IP negotiation, a denied lease, or an OK selecting datagrams leaves host networking unchanged.
- Resetting HTTP mid-record releases the lease, removes tunnel settings, and delivers no partial packet.
- Direct and upstream leases reach their respective gateways. An unavailable upstream fails before OK, and losing it after OK resets only affected streams with `DESTINATION_UNREACHABLE` without sending packets via the direct gateway.
- With IP disabled, authorized passthrough preserves TCP bytes and half-closes and keeps consecutive UDP payloads separate. Replies from a different UDP endpoint are discarded, and missing `UDP_DELIVERY_MODES` prevents UDP setup.
- When socket policy denies the VPN destination, a valid IP lease cannot authorize passthrough, and neither a denial nor session loss triggers a direct connection.

Basic vectors:

```text
varint(0)      = 00
varint(63)     = 3f
varint(64)     = 40 40
varint(16383)  = 7f ff
varint(16384)  = 80 00 40 00
varint(2^30-1) = bf ff ff ff
varint(2^30)   = c0 00 00 00 40 00 00 00
varint(2^62-1) = ff ff ff ff ff ff ff ff
```

`DATA`, stream 4, FIN, payload `hello`:

```text
06 01 04 05 68 65 6c 6c 6f
 type flags stream length payload
```

`PING` request, nonce `0x0102030405060708`:

```text
01 00 00 08 01 02 03 04 05 06 07 08
```

IP reliable capsule containing a 20-byte IPv4 header (IHL 5, total length 20):

```text
14 45 00 00 14 00 00 00 00 40 01 00 00 c0 00 02 02 c0 00 02 01
|  |  |  |  |  |  |  |  |  |  |  |  |           |
|  |  |  |  |  |  |  |  |  |  |  |  destination 192.0.2.1
|  |  |  |  |  |  |  |  |  |  |  source 192.0.2.2
|  |  |  |  |  |  |  |  |  |  header checksum 0x0000 (example)
|  |  |  |  |  |  |  |  |  protocol 1 (ICMP)
|  |  |  |  |  |  |  |  TTL 64
|  |  |  |  |  |  |  total length 20
|  |  |  |  |  |  identification 0
|  |  |  |  |  flags/fragment offset 0
|  |  |  |  DSCP/ECN 0
|  |  |  version 4, IHL 5
capsule length=20 (varint)
```

IP control `JOIN_GROUP` for `239.1.2.3` with no source filter:

```text
09 00 01 01 ef 01 02 03 00 00
|  |  |  |  |           |  |
|  |  |  |  |           |  source_count=0
|  |  |  |  |           filter=0
|  |  |  |  group address
|  |  |  family=IPv4
|  |  control_type=JOIN_GROUP
|  escape byte
capsule length=9
```

Cryptographic test vectors (fixed client and server keys, `CH`/`SH` bytes, record ciphertexts, and datagram ciphertexts) should be maintained in a `test-vectors/` directory with a manifest describing inputs and expected outputs. They are not included here yet.

Interoperability requires at least two independent implementations and a fuzzing campaign over all parsers before a protocol version is declared stable.
