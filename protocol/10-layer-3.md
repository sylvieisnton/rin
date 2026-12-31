# 10. Layer 3 networking

## 10.1 Model

The IP service is a point-to-point Layer 3 interface. It carries complete IPv4 and IPv6 packets, including any IP protocol number, ICMP/ICMPv6, and IP fragments. It does not emulate Ethernet, ARP, or generic neighbor discovery. The relay forwards packets between the lease's tunnel and an operator-configured gateway, and does not create a client-to-client mesh.

Each IP flow has:
- A server-assigned `flow_id` for datagram demux
- An interface MTU
- One or more assigned client addresses
- Remote prefixes and routes
- OPTIONAL multicast or broadcast membership
- A delivery mode
- A reliable control stream for the lifetime of the flow

## 10.2 Setup and lifetime

The IP request names an exact lease from the token's `ip` grants. The server MUST NOT reveal whether an unrequested lease exists. Unauthorized requests return `AUTHORIZATION_DENIED`, and unavailable leases return `IP_ADDRESS_NOT_AVAILABLE`.

Delivery modes:
- Reliable (1)
    - All packets travel as length-prefixed capsules on the IP stream.
- Datagram (2)
    - Packets travel as protected datagrams while the reliable stream stays open for control messages and service lifetime.
- Auto (0)
    - The server picks datagram mode if a datagram carrier exists, the flow can be registered for datagrams, and the effective payload size is at least the flow MTU, otherwise reliable mode. The choice is fixed for the flow, and packets are never split across modes.

The IP stream is bidirectional. `FIN` closes only the sender's direction while the other direction MAY continue until it also sends `FIN`. `RESET` cancels both directions and releases the lease, as does session close. The lease ends at its expiry or the token's `exp`, whichever comes first: when the lease expires before `exp`, the server sends a `DIAGNOSTIC` with `AUTHORIZATION_DENIED` and resets the IP stream with the same code; when the token's `exp` passes, the server closes the session with `CONNECTION_CLOSE` carrying `AUTHENTICATION_FAILED` (section 6.4), which releases all leases.

The request's `MTU` is 0 or a value allowed by section 10.8. The flow uses the lease's configured MTU, lowered to the requested value when that is nonzero and smaller.

Datagram delivery requires the negotiated `IP` and `IP_DATAGRAM` feature bits, a datagram carrier, and nonzero session datagram limits in both directions. The sender uses the smallest applicable limit: the carrier limit, the peer's session `MAX_DATAGRAM_SIZE`, and the flow's `MAX_DATAGRAM_SIZE` when present. The effective payload size is that limit minus the protected record header and AEAD tag. A sender MAY reserve a few more bytes, because the header grows as the key generation increases.

A request for datagram delivery fails with `UNSUPPORTED` when the session cannot carry datagrams, and with `RESOURCE_LIMIT` when the relay cannot register another datagram flow.

## 10.3 Configuration TLVs

The OK response's `config` is a TLV sequence of at most 65536 bytes:

| Type | Name | Value |
| --- | --- | --- |
| 0x00 | REQUIRE | varint type list |
| 0x02 | MTU | u16 |
| 0x03 | DELIVERY | u8 |
| 0x04 | GROUP | accepted group membership |
| 0x05 | ADDRESS | `family:u8 \| prefix_len:u8 \| flags:u8 \| addr` |
| 0x06 | ROUTE | see below |
| 0x07 | GATEWAY | `family:u8 \| addr` |
| 0x08 | MAX_DATAGRAM_SIZE | u32 |
| 0x09 | LEASE_EXPIRY | u64 Unix seconds |
| 0x0a | SERVER_NAME | string |
| 0x0b | DNS_SERVER | `family:u8 \| addr \| port:u16` |
| 0x0c | BROADCAST | `family:u8 \| addr` |
| 0x0d | LINK_LOCAL | `family:u8 \| addr` |
| 0x0e | PREFIX | `family:u8 \| prefix_len:u8 \| flags:u8 \| prefix` |
| 0x0f | CLEAR | nonempty varint type list (`CONFIG_UPDATE` only) |

`REQUIRE`, `MTU`, `DELIVERY`, `MAX_DATAGRAM_SIZE`, `LEASE_EXPIRY`, `SERVER_NAME`, and `CLEAR` are singletons. The remaining types are repeatable. A type named in `REQUIRE` MUST be understood and present in the same sequence. An initial IP OK `config` MUST contain `MTU`, `DELIVERY`, and at least one `ADDRESS`. `DELIVERY`, when present, is the selected mode (1 or 2), not `AUTO`. A configuration sequence carries at most 256 `GROUP` values, 256 `ROUTE` values, and 8 `ADDRESS` values per address family (section 2.4).

`family` is 1 for IPv4 (4-byte address) and 2 for IPv6 (16-byte address). Address flags are 0x01 preferred, 0x02 deprecated, and 0x04 temporary. Prefix flags are 0x01 on-link, 0x02 autonomous, and 0x04 no-default.

`ROUTE` value:

```text
family:u8
prefix_len:u8
flags:u8          0x01 gateway present, 0x02 blackhole, 0x04 on-link
metric:u16
destination:4 or 16 bytes
gateway:0, 4 or 16 bytes   present only with flag 0x01
```

`GROUP` value:

```text
family:u8
group:4 or 16 bytes
filter:u8         0 = any source, 1 = include, 2 = exclude
source_count:varint
sources:4 or 16 bytes each
```

The `group` address MUST be multicast for its family.

Configuration is informational for the client stack and authoritative for relay policy. A `ROUTE` TLV never grants access beyond the lease's allowed remote prefixes. Assigned addresses are exact, and a prefix does not authorize extra source addresses.

## 10.4 Reliable packet framing and control

On the IP stream, each unit is:

```text
length:varint
payload:length
```

If the first payload byte is `0x00`, it is a control message:

```text
0x00
control_type:u8
body
```

Control types:

| Value | Name | Body |
| --- | --- | --- |
| 0x01 | JOIN_GROUP | GROUP value |
| 0x02 | LEAVE_GROUP | `family:u8 \| group` |
| 0x03 | SET_MTU | `mtu:u16` |
| 0x04 | CONFIG_UPDATE | `config:bytes` (TLV sequence) |
| 0x05 | DIAGNOSTIC | `code:varint \| detail:bytes` |
| 0x06 | GROUP_STATUS | `family:u8 \| group \| status:u8 \| code:varint` |

`SET_MTU`, `CONFIG_UPDATE`, and `GROUP_STATUS` are sent only by the server. A server that receives one MUST reset the IP stream with `INVALID_REQUEST`. `JOIN_GROUP` and `LEAVE_GROUP` are sent only by the client. Either side MAY send `DIAGNOSTIC`.

Control payloads are limited to 1024 bytes, except `CONFIG_UPDATE`, whose TLV sequence is limited to 65536 bytes and whose payload is limited to 65542 bytes. These payload limits include the `0x00` marker, the type byte, and the body, but not the capsule length varint. Status values are 0 joined, 1 left, 2 denied, and 3 error.

`CONFIG_UPDATE` MAY carry a partial configuration, but MUST NOT change the selected delivery mode. Every type present in the update replaces all earlier values of that type. A single optional `CLEAR` TLV removes all values of each listed type; removing an absent type has no effect. The list MUST NOT repeat a type, name a type also present in the update, or name `MTU`, `DELIVERY`, `ADDRESS`, or `CLEAR`. Types neither replaced nor cleared keep their values. `CLEAR` is not retained in the resulting configuration. Before applying the update, the receiver MUST validate that the resulting configuration satisfies section 10.3 and still contains `MTU`, `DELIVERY`, and at least one `ADDRESS`.

In datagram mode, the reliable stream stays open only for control messages and lifetime management; an IP packet capsule is a stream error.

Any other first byte with high nibble 4 or 6 is an IP packet. Other values are malformed. Malformed packets are dropped and MAY trigger a rate-limited `DIAGNOSTIC`, and repeated violations MAY reset the flow with `IP_MALFORMED_PACKET`. A malformed control message is a stream error.

Payload length MUST match the IP packet length from the IP header. Trailing or missing bytes in a complete packet capsule are malformed. A non-canonical capsule length, a capsule cut short by `FIN`, or a malformed control message is a stream error (`INVALID_REQUEST`).

## 10.5 Datagram framing and RIN fragmentation

In datagram mode, each datagram payload is either a complete IP packet (first nibble 4 or 6) or a RIN fragment:

```text
0x00
packet_id:varint
total_length:varint
offset:varint
fragment_data
```

`packet_id` is chosen by the sender, increases monotonically per IP flow, and MUST NOT be reused within the reassembly timeout. `total_length` is the full IP packet length, and `offset` is a byte offset. All fragments of one packet share the same `packet_id` and `total_length`.

A sender fragments a packet when it does not fit in the effective datagram payload. It SHOULD use the largest fragments that fit, with all fragments except the last equal in size. A receiver MUST validate:
- `total_length` is at most the MTU and at most 65535.
- `offset + fragment_data_length` is at most `total_length`.
- No overlapping fragment bytes disagree.
- The completed packet is a valid IP packet.

Reassembly is capped at 64 concurrent packets and 1 MiB per flow, with a 5-second timeout from the first fragment. Identical duplicate fragments are ignored, while conflicting duplicates discard the entire packet. Completed packet IDs are remembered for at least 5 seconds after completion to reject late fragments. Implementations MAY bound the number of remembered IDs by rejecting new reassemblies rather than forgetting IDs early. Reassembly failure discards the packet, and a persistent stream of conflicting fragments MAY reset the flow with `REASSEMBLY_FAILED`.

Sending a complete packet larger than the negotiated maximum datagram size is a sender error. The receiver drops it and MAY send a `DIAGNOSTIC`.

## 10.6 Validation and forwarding policy

The relay validates every forwarded packet before forwarding:
- IPv4
    - Version 4, IHL at least 5, total length matching the tunnel length, valid header checksum (unless explicitly configured to pass unchecked), and well-formed options. Source routing options (LSRR/SSRR) are rejected.
- IPv6
    - Version 6, consistent payload length, well-formed extension chain bounded to at most 8 headers and 1024 bytes, no jumbogram, no IPv6 Home Address option, and no routing header with nonzero segments left.
- Address checks
    - IPv4-mapped IPv6 addresses (`::ffff:0:0/96`) are rejected as source or destination.
    - Source and destination MUST NOT be unspecified, loopback, multicast source, broadcast source, or otherwise invalid for the direction.
    - Packet length is at most the interface MTU.
    - Uplink source MUST be one of the lease's assigned addresses. Downlink destination MUST be one of the lease's assigned addresses, a joined multicast group, or an allowed broadcast address.
    - Uplink destination MUST fall within an allowed remote prefix, a joined multicast group, or an allowed broadcast address. Downlink source MUST fall within an allowed remote prefix and MUST NOT be a reserved client address.
    - No packet is forwarded between two leases or two client addresses.

By default a lease reaches only public destinations. The relay MUST apply the address classes of section 9.1.1 to every downlink source and to each unicast uplink destination, even when an allowed remote prefix covers it. An operator MAY open exceptions with address or CIDR rules held by the lease, separately from its routes. An exception does not extend the allowed remote prefixes. As uplink destinations, joined multicast groups and allowed broadcast addresses are not subject to this rule. Neither are downlink ICMP and ICMPv6 error messages, so that path MTU discovery works through routers with private addresses, although they still have to satisfy the address checks above. The relay itself MUST NOT be reachable from a tunnel unless an exception covers the address.

These checks apply to every IP fragment using the fields present in that fragment. RIN reassembly happens separately before these checks when a packet was RIN-fragmented. The relay MUST NOT reassemble IP fragments unless it forwards the reassembled packet as the same IP packet, since carrying IP fragments intact is REQUIRED for full Layer 3.

TTL and hop-limit handling belong to the gateway's forwarding path rather than the tunnel. The relay MUST NOT rewrite DSCP, ECN, transport checksums, or IP payloads in transit. If it generates an ICMP error, it acts as a router with a valid source address and rate limiting.

Policy failures drop the packet and MAY send a rate-limited `DIAGNOSTIC` on the control stream. Repeated unauthorized sources MAY close the IP flow with `AUTHORIZATION_DENIED`.

## 10.7 Multicast and broadcast

Multicast receive membership is explicit via `JOIN_GROUP` and `LEAVE_GROUP`, not via client IGMP or MLD packets. The group and any source filter MUST be allowed by lease policy. Membership is capped at 256 groups and lasts for the flow lifetime. Joining authorizes carriage only and does not automatically install upstream routes or proxy IGMP/MLD.

Downlink multicast is delivered only to joined groups and only for sources matching the filter and remote prefixes. Uplink multicast requires an assigned source and a joined destination group. IGMP and MLD packets from the client are ordinary IP packets, and the relay MUST NOT treat them as authorization.

IPv4 limited broadcast and directed broadcast are delivered only when a `BROADCAST` TLV is configured, and dropped otherwise. Multicast sources are invalid, and groups never create a direct client-to-client path.

## 10.8 MTU and path MTU

The interface MTU is 1280 to 65535. IPv6 requires at least 1280 even when the datagram carrier is smaller, with RIN fragmentation handling the difference. Packets larger than the MTU are dropped (uplink with an `IP_MTU_EXCEEDED` diagnostic, downlink silently) and never truncated.

The configured interface MTU limits inner IP packets. The outer carrier's path MTU determines how much payload fits in a rin datagram; RIN fragmentation and reassembly handle that limit without fragmenting the inner IP packet. Inner IP path MTU discovery still relies on ordinary ICMP errors from the IP path, not rin `DIAGNOSTIC` messages.

## 10.9 Isolation and tenancy

All configured client addresses across leases are reserved. One lease cannot reach, spoof, or receive traffic for another lease's address even if a route would match. Each lease allows one exclusive active attachment, and an occupied lease returns `IP_ADDRESS_NOT_AVAILABLE`. Multicast groups do not create a client mesh.

## 10.10 Errors and diagnostics

| Condition | Result |
| --- | --- |
| Unauthorized lease | AUTHORIZATION_DENIED |
| Lease busy or absent | IP_ADDRESS_NOT_AVAILABLE |
| Group not allowed | GROUP_STATUS denied / IP_GROUP_NOT_ALLOWED |
| Oversized packet | Drop, IP_MTU_EXCEEDED diagnostic |
| Malformed IP packet | Drop, IP_MALFORMED_PACKET diagnostic |
| Failed reassembly | Drop, REASSEMBLY_FAILED if persistent |
| Datagram too large | Drop, DATAGRAM_TOO_LARGE |
| Lease expired | Reset flow with AUTHORIZATION_DENIED |
| Token expired | Close session with AUTHENTICATION_FAILED (section 6.4) |

Diagnostics are rate limited and never contain packet payloads or secrets.

## 10.11 Gateway host

The operator enables IP forwarding on the relay host. The relay MUST NOT enable it, and MUST refuse to start a gateway when forwarding is disabled for an address family that a lease uses. The relay creates the gateway interface and the routes and filter rules it needs, and MUST remove them when it stops. NAT is chosen per lease by the operator.
