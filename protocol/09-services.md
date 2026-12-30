# 9. Services

## 9.1 Request and response model

A service stream is a client-initiated bidirectional stream. The client starts with:

```text
service:varint
request body
```

The server answers on the same stream:

```text
status:u8          0 = OK, 1 = ERROR
code:varint        0 on OK, otherwise an error code
detail:bytes       UTF-8 diagnostic, at most 1024 bytes
```

On OK, service-specific bytes follow. On ERROR, the service does not start, and the server sends the response and closes its send direction. The client SHOULD reset the stream after reading an error.

A request body MUST finish within the first 16384 bytes unless the service says otherwise. Anything larger or malformed is `INVALID_REQUEST`. The server MUST check authentication, policy, and admission before acting on early data.

| Value | Service |
| --- | --- |
| 0x01 | TCP |
| 0x02 | UDP |
| 0x03 | IP |
| 0x04 | Capabilities |
| 0x05 | Extension service |
| 0x80+ | Extension-defined |

The server advertises available services in the handshake. Requesting an unadvertised service returns `UNSUPPORTED`.

### 9.1.1 Destination policy

This applies to TCP and UDP. A destination port of 0 is `INVALID_REQUEST`.

A client grant (section 6.4) is matched against the target as requested: a hostname rule matches a requested name, an address or CIDR rule matches a requested address, and `*` matches either. A target outside the grant is `AUTHORIZATION_DENIED` and is refused before DNS or dialing.

The server then applies its own policy to each numeric address. By default it refuses:

- IPv4 in `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, or `240.0.0.0/4`.
- IPv6 outside `2000::/3`, or in `2001::/23`, `2001:db8::/32`, `2002::/16`, or `3fff::/20`. An address in `64:ff9b::/96` is judged by its embedded IPv4 address instead.
- Any address assigned to the server itself.

An IPv4-mapped IPv6 address is treated as its IPv4 address. An operator MAY open exceptions with address or CIDR rules; hostname and `*` rules MUST NOT open a refused address. A client grant never opens one.

A resolved name MAY yield both permitted and refused addresses. The server discards the refused ones and dials a permitted one. When none is permitted, the request fails with `POLICY_BLOCKED`. A failed lookup is `RESOLUTION_FAILED`.

## 9.2 TCP

Request:

```text
host:HOST
port:u16
```

`HOST` is:

```text
host_type:u8     0 = DNS name, 1 = IPv4, 2 = IPv6
host:bytes       name bytes, or 4/16 address bytes
```

A DNS name is lowercase ASCII or punycode, at most 255 bytes, with no trailing dot and no empty labels. The server resolves it with its own resolver, checks every returned address against policy (section 9.1.1), and dials one vetted numeric address. It MUST NOT re-resolve after validation and MUST NOT use client-supplied DNS servers.

After the request, the client MAY append early TCP data without waiting for the response. The server buffers at most 16384 bytes of early data and forwards none of it until policy and admission pass. Early data is pipelined over a fresh secure channel, not replayable 0-RTT data.

After an OK response, the stream carries raw TCP bytes in both directions. `FIN` is a TCP half-close where buffered data flushes first and the opposite direction stays open. `RESET` cancels both directions, and a destination write error resets only that stream.

## 9.3 UDP

Request:

```text
host:HOST
port:u16
delivery:u8       0 = auto, 1 = reliable, 2 = datagram-only
```

OK response:

```text
flow_id:varint
```

The destination is resolved and checked as for TCP. The client MAY append early capsules without waiting for the response. The server buffers at most 16384 bytes of early data and forwards none of it until policy and admission pass.

On the reliable stream, each UDP payload is:

```text
length:varint
payload
```

On the datagram carrier, the secure datagram header already holds `flow_id` and the payload is the UDP payload. An empty UDP payload is valid. Maximum UDP payload size is 65527 bytes (65507 for IPv4 destinations). The server MAY enforce smaller destination limits, returning `DATAGRAM_TOO_LARGE` or dropping oversized payloads in datagram mode.

Delivery modes:
- Auto (0)
    - Uses datagrams when a datagram carrier exists, the flow can be registered for them, and the payload fits, otherwise uses reliable capsules. Reordering is allowed because UDP does not guarantee order.
- Reliable (1)
    - Reliable capsules only. Incoming datagrams for the flow are ignored.
- Datagram-only (2)
    - Datagrams only. Without a datagram carrier, the request fails with `UNSUPPORTED` before DNS or dialing. If the relay cannot register another datagram flow, it fails with `RESOURCE_LIMIT`. Oversized payloads are dropped and never sent reliably, and the relay discards capsules received on the stream.

Datagram delivery requires a nonzero `MAX_DATAGRAM_SIZE` from both peers and does not depend on any IP feature bit. Delivery modes 1 and 2 require the negotiated `UDP_DELIVERY_MODES` bit (0x0008).

Explicit modes never silently downgrade. A flow ends on `FIN`, `RESET`, or session close, and datagrams for an unknown or retired flow are dropped.

## 9.4 IP

The IP service is specified in section 10. Its request is a length-prefixed TLV sequence:

```text
params:bytes      TLV sequence
```

The TLV types are:

| Type | Name | Value |
| --- | --- | --- |
| 0x00 | REQUIRE | varint type list |
| 0x01 | LEASE | string |
| 0x02 | MTU | u16 requested, 0 = default |
| 0x03 | DELIVERY | u8: 0 auto (default when omitted), 1 reliable, 2 datagram-only |
| 0x04 | GROUP | requested group with OPTIONAL source filter |

`GROUP` is repeatable, with at most 256 entries (sections 10.3 and 10.7).

When requesting `DELIVERY` = `RELIABLE` (1), the client MAY append early capsules (section 10.4) without waiting for the response. The server buffers at most 16384 bytes of early data and forwards none of it until the lease is granted.

OK response:

```text
flow_id:varint
config:bytes       TLV sequence (section 10.3)
```

## 9.5 Capabilities

The request is empty. The OK response payload is the raw TLV sequence (at most 16384 bytes, without an outer length prefix) that the server sent in `SERVER_HELLO`, filtered for the authenticated session. The server sends `FIN` right after the response.

## 9.6 Extension services

Request:

```text
name:bytes
version:u16
metadata:bytes
```

OK response:

```text
version:u16
metadata:bytes
```

Extension-defined duplex bytes follow the OK response. The server validates metadata before returning OK. Unknown names or versions return `UNSUPPORTED`, and a missing grant returns `AUTHORIZATION_DENIED`. Extensions are trusted server-side code, not uploaded code. Built-in service IDs cannot be overridden.
