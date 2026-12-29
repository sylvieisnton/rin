# 1. Design goals and non-goals

# 1.1 Goals

Rin is designed to be:
- Secure by default
    - Every session is mutually authenticated, and protected by an AEAD. Credentials are never sent in clear text, and bearer-token replay is prevented by POP.
- Explicit
    - Everything is negotiated. There is no silent downgrade and no default that changes parsing or security.
- Stable
    - The wire format has one encoder, strict parsing, bound resources, explicit states, and complete error classification.
- Fast
    - The common path is a small binary header, without json or per-package-acknowledgement and no mandatory round trip. Multiple frames share one tag. The protocol must not prevent 20 Gbit/s in each direction at once on hosts and paths that can carry it (section 12.2).
- Hidden where required
    - A deployment can select a camouflage profile so that handshake and record sizes, timing, and carriers look like regular traffic such as HTTPS. This does not change session security.
- Complete with regards to Layer 3
    - Rin carries arbitrary IPv4/IPv6 packets, including ICMP, IP fragments, multicast, ECN/DSCP, both reliable and unreliable delivery, and an explicit route configuration. It is a Layer 3 tunnel, not a Layer 2 emulator.
- Implementable from the protocol
    - Every byte layout, algorithm, limit, and error condition is specified here or by an external cited standard.

# 1.2 Non-goals
- Anonymity from the server
    - The relay server hosting Rin sees the IP packets it forwards.
- E2E condidentiality through the relay
    - RSEC protects the client-to-relay hop, however applications that need e2e encryption MUST use TLS, IPsec, or another e2e mechanism.
- Layer 2 emulation
    - There is no Ethernet, ARP, or neighbor-discovery proxying.
- HTTP proxying semantics
    - Rin relays TCP, UDP, and IP. HTTP is an application concern.
- NAT
    - Address translation is operator configuration outside this protocol.
- Multipath or connection migration
    - One session per carrier.
- Custom congestion control
    - Datagram carriers are congestion controlled by their underlying transport
- A guarantee against traffic analysis or statistical fingerprinting.
    - Camouflage raises the cost of detection, however it is not proof of indistinguishability, and an observer that blocks a cover protocol will block Rin's imitation.
