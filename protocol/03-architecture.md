# 3. Architecture

## 3.1 Layers

| Layer | Role |
| --- | --- |
| Services | TCP, UDP, IP, capabilities, modules |
| Multiplexing | Streams, flow control, priority, stream errors |
| Records | AEAD, sequence numbers, key schedule |
| Camouflage | Profile, cover, padding |
| Carrier | WebSocket, WebTransport, WebRTC, TLS/TCP, HTTPS |

A session has exactly one reliable carrier, which carries the secure records in order.

## 3.2 Carrier classes

| Class | Reliable | Ordered | Message boundaries | Examples |
| --- | --- | --- | --- | --- |
| Reliable stream | yes | yes | no | TLS/TCP, one QUIC stream |
| Reliable message | yes | yes | yes | WebSocket, reliable SCTP channel |
| Unreliable message | no | no | yes | QUIC datagram, unreliable SCTP channel |

The secure channel runs on the reliable carrier. The datagram carrier is OPTIONAL and carries only `DATAGRAM` records.

## 3.3 Session lifecycle

1. Establish the carrier and any handshake at that level. A camouflage profile MAY shape this step.
2. Exchange CLIENT_HELLO and SERVER_HELLO.
3. Exchange finished records.
4. Open streams and flows.
5. Send `GOAWAY` to drain, or `CONNECTION_CLOSE` on a fatal error.
6. Close the carrier.

A session has no connection ID and no migration. The carrier identifies the session.