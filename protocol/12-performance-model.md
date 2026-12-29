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
- The relay runs one worker per CPU core available to its process, pinned to that core. Each worker has its own socket in an `SO_REUSEPORT` group for every listening address.
- A carrier connection (one TCP or QUIC connection) is owned by one worker from acceptance to close, including its I/O and session state. Record protection MAY still use other cores (section 12.2).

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
- Such a choice counts against the worker until the connection closes. If the client's address is not validated within a fixed time, the choice and its count are released, so spoofed packets cannot skew the balance permanently (section 14).
- A packet with a short header and an unknown ID creates no state.

TUN return traffic
- The Layer 3 gateway opens its TUN interface with `IFF_MULTI_QUEUE`, one queue per worker. A worker writes uplink packets to its own queue.
- An eBPF program attached with `TUNSETSTEERINGEBPF` selects the queue for each downlink packet. It looks up the IPv4 or IPv6 destination address in a bounded longest-prefix-match map of lease address to worker, so the packet is read by the worker that owns the lease's connection.
- The relay adds a lease's addresses when its IP flow attaches, before forwarding any of its packets, and removes them when the flow ends.
- Steering is not validation. The worker still applies sections 10.6 and 10.9 to every packet, and drops a packet whose destination matches none of its leases.
- A multicast or broadcast packet can be meant for leases on several workers. The program selects one worker, which passes a copy to each other worker with a matching lease, within bounded queues.

Failure
- If a steering program cannot be loaded or attached while a QUIC listener or the Layer 3 gateway is configured, the relay fails to start. It does not fall back to the kernel's address hash or automatic TUN queue selection.

