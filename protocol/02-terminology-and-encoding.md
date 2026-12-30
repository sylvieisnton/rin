# 2. Terminology and encoding

## 2.1 Roles and Objects

| Term | Meaning |
| ---- | ------- |
| Client | The endpoint initiating the session |
| Server | The endpoint forwarding traffic, also known as the relay |
| Carrier | The underlying transport |
| Session | One authenticated Rin association over a carrier |
| Record | A carrier-delimited unit of the channel |
| Frame | A unit of the multiplexing layer inside an APPLICATION record |
| Stream | A unidirectional or bidirectional byte sequence |
| Flow | A UDP or IP service instance |
| Datagram | A carrier provided unreliable message |
| Lease | An operator configured IP attachment with addresses, routes, and policy |

The key words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, SHOULD NOT,
RECOMMENDED, NOT RECOMMENDED, MAY, and OPTIONAL are to be interpreted as
described in RFC 2119 and RFC 8174 only when they appear in all capitals.

## 2.2 Integers

Fixed-width integers are unsigned and big endian.

`varint` is the QUIC variable length integer from RFC 9000 section 16. The first two bits select a 1, 2, 4, or 8 byte encoding. The remaining bits carry a value between 0 and 2^62-1. Encoders and decoders MUST use shortest encoding and reject non-shortest encoding.

## 2.3 Variable length data

`bytes` means `length:varint | contents:length`. Strings are UTF-8 `bytes` unless an ASCII grammar is specified; when a TLV's entire value is a single `string`, the UTF-8 bytes fill the TLV `value` directly with no inner length varint. Lengths count encoded bytes, not characters. Adjacent fields are concatenated with no padding or alignment.

A `TLV` sequence is a concatenation of

```text
type:varint | length:varint | value:length
```

Unknown TLV types are ignored unless a `REQUIRE` TLV lists them as REQUIRED. A `REQUIRE` value is a sequence of `varint` type numbers. Duplicate singleton TLVs are a protocol error. Repeatable types are identified as such.

## 2.4 Limits

| Field or object | Maximum |
| --- | --- |
| Authentication token | 4096 bytes |
| Host name | 255 bytes |
| Reason | 1024 bytes |
| Handshake parameter block | 16384 bytes |
| Handshake record | 16384 bytes |
| Application record | Negotiated |
| Stream and flow ID | 2^62-1 |
| IP packet | 65535 bytes |
| Interface MTU | 1280 to 65535 bytes |
| Multicast groups per IP flow | 256 |
| Routes | 256 |
| Addresses per family per lease | 8 |
| RIN reassembly per flow | 64 packets or 1 MiB |
| Concurrent streams | Negotiated (default 100 bidi, 4 uni; max 2^20) |

Smaller limits still apply. A record MUST fit in one carrier message on message carriers.

## 2.5 Reserved values and unknown fields

Reserved bits MUST be sent as 0. Receivers MUST ignore unknown reserved bits in known frame types unless this doc says otherwise.