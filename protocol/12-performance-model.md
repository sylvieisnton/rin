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

## 12.3 Relay core allocation

This section applies to the Linux relay. It changes no bytes on the wire.

Workers
- The relay runs one worker per CPU core available to its process, pinned to that core. Each worker has its own socket in an `SO_REUSEPORT` group for every TCP and QUIC listening address.
- A carrier connection (one TCP, QUIC, or WebRTC connection) is owned by one worker from acceptance to close, including its I/O and session state. Record protection MAY still use other cores (section 12.2).

Allocation
- The unit of balance is the carrier connection, not the client identity. Every accepted connection counts, whether or not it has authenticated.
- A new connection goes to the worker that owns the fewest, and ties go to the lowest worker index. Every worker therefore receives one connection before any worker receives a second.
- Live connections are never moved. After closes leave the workers uneven, new connections restore the balance.

TCP
- The relay accepts the connection, then hands the socket to the worker chosen by the rule above. The choice is made once per accepted connection, so incomplete TCP handshakes do not affect the counts.

QUIC
- An `SK_REUSEPORT` eBPF program selects the worker's socket for each datagram. A connection can change its source address, so the source address MUST NOT select the worker of an established connection.
- The program looks up the destination connection ID in a bounded map of connection ID to worker. Connection IDs are random and do not encode the worker, so they reveal nothing about the relay and do not link a migrated connection (section 15). The relay adds each ID it issues before sending it, and removes it when the ID is retired or the connection closes.
- For an Initial packet with an unknown ID, the program chooses a worker by the allocation rule and records the choice, so that every packet of the first flight reaches the same worker.
- Such a choice counts against the worker until the relay refuses the packet or the connection closes. A connection that does not finish its handshake within a fixed time is closed, and a choice the relay never acts on is released after a fixed time, so spoofed packets cannot skew the balance permanently (section 14). While many handshakes are pending, the relay validates the client's address with Retry before it creates a connection.
- A long-header packet of a nonzero unsupported QUIC version and at least 1200 bytes creates no state and is answered with version negotiation, subject to RFC 9000 section 6.1; smaller packets and version 0 packets are dropped. Any other packet with an unknown ID, unless it is an Initial, is dropped.

WebRTC
- Each worker has its own UDP socket on its own port, which is the configured port plus the worker's index. The signaling answer carries the port of the worker chosen by the allocation rule, so no steering program is needed. A firewall in front of the relay must admit one port per worker.

TUN return traffic
- The Layer 3 gateway reads its TUN interface in one place. Each downlink packet is passed over a bounded queue to the session that holds the lease for its destination address, and that session runs on the worker that owns the connection. A packet is dropped when the queue is full. Uplink packets are written to the interface by the session that received them.
- Handing a packet to a session is not validation. The session still applies sections 10.6 and 10.9 to it.
- A multicast or broadcast packet is copied to the queue of every attached lease, and each session applies its own lease's group memberships and broadcast addresses.

Failure
- Loading and attaching the steering program needs `CAP_BPF` and `CAP_NET_ADMIN`. If it cannot be loaded or attached while a QUIC listener is configured, the relay fails to start. It does not fall back to the kernel's address hash.
