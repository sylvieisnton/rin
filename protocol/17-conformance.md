# 17. Conformance and test vectors

A conforming implementation MUST:
- Parse every field with bounds checks and reject non-canonical varints.
- Implement the mandatory cipher suite and the record and key schedule exactly.
- Implement the core frames and the service request/response model.
- Support at least the WebSocket mapping or another mapping suited to its deployment.
- Implement IPv4 and IPv6 carriage including reliable delivery to claim IP support. Datagram delivery, multicast, and extension services are OPTIONAL features that MUST be advertised and negotiated.
- Pass the negative tests for malformed frames, flow-control violations, invalid stream states, AEAD failures, oversized inputs, and unauthorized IP packets.
- For any claimed camouflage profile, never emit Rin-specific bytes before the cover phase finishes, reject any profile the peer did not offer, and fail rather than silently downgrade when a REQUIRED profile is not selected.
- For any claimed shape model, derive the same seed and advance the same state from the same record sequence at both endpoints while staying within negotiated padding, delay, and cover-traffic bounds. Shaping is best effort and MUST NOT become a correctness dependency.

Implementations claiming VPN over HTTPS (section 11.6) MUST also verify:
- A server sends 200 before receiving any request body bytes, and a redirect ends setup without sending `CLIENT_HELLO` or contacting the redirect target.
- Splitting a record header across HTTP/2 `DATA` frames and combining two records in one frame preserve the same IPv4 and IPv6 packet sequence.
- Missing IP negotiation, a denied lease, or an OK selecting datagrams leaves host networking unchanged.
- Resetting HTTP mid-record releases the lease, removes tunnel settings, and delivers no partial packet.
- Direct and upstream leases reach their respective gateways. An unavailable upstream fails before OK, and losing it after OK resets only affected streams with `DESTINATION_UNREACHABLE` without sending packets via the direct gateway.

Implementations claiming external VPN passthrough (section 11.7) MUST also verify:
- With IP disabled, authorized passthrough preserves TCP bytes and half-closes and keeps consecutive UDP payloads separate. Replies from a different UDP endpoint are discarded, and missing `UDP_DELIVERY_MODES` prevents UDP setup.
- When socket policy denies the VPN destination, a valid IP lease cannot authorize passthrough, and neither a denial nor session loss triggers a direct connection.
- A VPN server given as a DNS name reaches the relay as a name, with no local lookup of that name.
- On a datagram carrier, UDP payloads below and above the effective datagram payload both arrive intact, the former as datagrams and the latter as capsules.

Implementations claiming client host configuration (section 11.8) MUST also verify:
- Only destinations both offered by the relay and authorized locally are routed into the tunnel, and excluded destinations bypass it.
- The relay remains reachable outside the tunnel while a default route is installed.
- While any tunnel route is installed, lookups use only the local resolvers through the tunnel, and `DNS_SERVER` values from the relay are not applied.
- A failed host configuration and a lease termination leave no interface, route, or DNS change behind.
- A `CONFIG_UPDATE` replaces every value of each TLV type it carries, keeps the other types, and leaves the host matching the result.
- A locally listed group is routed into the tunnel only after `GROUP_STATUS` reports it joined.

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
14 45 00 00 14 00 00 00 00 40 01 f6 e5 c0 00 02 02 c0 00 02 01
|  |  |  |  |  |  |  |  |  |  |  |  |           |
|  |  |  |  |  |  |  |  |  |  |  |  destination 192.0.2.1
|  |  |  |  |  |  |  |  |  |  |  source 192.0.2.2
|  |  |  |  |  |  |  |  |  |  header checksum 0xf6e5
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

Machine-readable vectors are indexed in the [manifest](../core/test-vectors/manifest.toml). The [wire vectors](../core/test-vectors/wire.toml) cover canonical varints, frames, records, service messages, and reliable IP capsules. The [RIN-SEC vectors](../core/test-vectors/rin-sec.toml) cover the anonymous handshake, traffic key schedule, `FINISHED`, `APPLICATION`, `KEY_UPDATE`, and datagram protection across a key update. They use fixed public fixture keys that MUST NOT be used in deployments. The vectors do not replace negative testing or interoperability with an independent implementation.

Interoperability requires at least two independent implementations and a fuzzing campaign over all parsers before a protocol version is declared stable.

### Regenerating the vectors

The [generator](../core/test-vectors/generate.py) is a manual tool, independent of `rin-core`. Cargo builds use no Python dependency and do not regenerate fixtures. To regenerate `wire.toml` and `rin-sec.toml` from the repository root, use a Python 3.10 or newer virtual environment:

```sh
python3 -m venv /path/to/vector-venv
/path/to/vector-venv/bin/python -m pip install 'cryptography==49.0.0'
/path/to/vector-venv/bin/python core/test-vectors/generate.py
git diff HEAD -- core/test-vectors/wire.toml core/test-vectors/rin-sec.toml
```

The generator overwrites the two fixture files beside the script and leaves `manifest.toml` untouched. Review any changes before committing the regenerated files.
