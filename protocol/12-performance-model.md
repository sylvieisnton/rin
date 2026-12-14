# 12. Performance model

The design is intended to minimize per-packet cost without making claims that require measurement

| Item | Typical overhead |
| --- | --- |
| Mux frame header | 4 to 6 bytes |
| Record header + AEAD tag | 18 to 19 bytes per record |
| Datagram header + AEAD tag | 23 to 25 bytes per datagram |
| Handshake | One round trip, token is in the first flight |

Multiple frames share one record and one AEAD tag. Bulk senders SHOULD fill records up to the maximum when frames are already available. They MUST NOT delay interactive data merely to batch. Flow control updates are batched as described in 8.4.

On a reliable carrier, all streams share the carrier's byte order.

Implementations SHOULD:
- Avoid copying
    - Retain immutable buffers until the carrier owns them
- Parse incrementally
    - Never trust a length before bounding it
- Keep the fast path free of allocations proportional to packet size.
- Batch credit updates and frame coalescing without a timer.
- Measure bytes and duplex directions.
