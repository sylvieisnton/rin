# 12. Performance model

## 12.1 Overhead

The design is intended to minimize per-packet cost without making claims that require measurement

| Item | Typical overhead |
| --- | --- |
| Mux frame header | 4 to 10 bytes for stream IDs below 2^30 |
| Record header + AEAD tag | 18, 19, or 21 bytes per record |
| Datagram header + AEAD tag | 23 to 25 bytes per datagram |
| Handshake | One round trip, token is in the first flight |

Multiple frames share one record and one AEAD tag. Bulk senders SHOULD fill records up to the maximum when frames are already available. They MUST NOT delay interactive data merely to batch. Flow control updates are batched as described in section 7.4.

On a reliable carrier, all streams share the carrier's order. A loss on that carrier can delay unrelated streams and IP packets. Tunnelling TCP over a TCP carrier also layers retransmission and congestion control, which can hurt throughput and latency on lossy paths. Where available and negotiated, IP datagram delivery avoids reliable-carrier head-of-line blocking for those packets.

Implementations SHOULD:
- Avoid copying
    - Retain immutable buffers until the carrier owns them
- Parse incrementally
    - Never trust a length before bounding it
- Keep the fast path free of allocations proportional to packet size.
- Batch credit updates and frame coalescing without a timer.
- Measure bytes and duplex directions.

## 12.2 High throughput

The design target is 20 Gbit/s of tunnelled payload in each direction at once. It applies to the reliable stream and WebSocket carriers (sections 11.1 and 11.4) without a camouflage profile. It is not a conformance requirement, and it is only reachable when the hosts, the path, and both endpoints can carry it.

To reach it, implementations SHOULD:
- Run the two directions independently, so that sending never waits for receiving.
- Seal and open records on several cores (section 6.6).
- Advertise a `MAX_RECORD_SIZE` of at least 65536 and fill records when data is waiting.
- Size flow-control windows to the bandwidth-delay product (section 7.4), and let each stream queue more than one write at a time.
- Build each record in one buffer and seal and open it in place.
- Batch carrier reads and writes.
- For Layer 3, use the host's segmentation and receive coalescing on the tunnel interface. Offload is local to the host: every capsule still carries one complete IP packet with valid checksums (section 10.4).
- Use hardware acceleration for the carrier's TLS, which protects every byte a second time.

The following limit throughput and are outside the target:
- WebTransport and WebRTC, whose transports set the datagram and stream rates.
- Padding, timing, and cover-traffic modes, and carriers whose flow-control windows a camouflage profile fixes.
- A session has one reliable carrier (section 1.2), so one TCP connection's congestion behaviour bounds it on long or lossy paths.

