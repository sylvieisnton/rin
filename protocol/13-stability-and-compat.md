# 13. Stability and compatibility

Rin is designed so that independent implementations converge:

- One canonical varint encoding
	- Non canonical input is rejected.
- Fixed field widths and explicit lengths
	- No implicit padding or alignment.
- Unknown OPTIONAL frames and TLVs are skipped by length
	- Unknown critical ones fail closed.
- No behavior changes without negotiation
	- A feature bit, service version, extension version or camouflage profile gates every OPTIONAL behavior.
- Version numbers are `u16` major.minor
	- A major change may break the wire format. A minor change is additive and MUST be ignorable by older peers.
- No silent downgrade
	- A failed requirement is an error, not a weaker mode.
- Explicit limits, timeouts and error codes.
- Deterministic stream-ID allocation with no gaps.
- State machines with one transition per event and a defined error for every invalid state.

An implementation that encounters an unknown major version fails negotiation.
An implementation that encounters a newer minor version selects the highest mutual version and ignores OPTIONAL additions it does not understand.

Compared with earlier Rin 1 drafts, discovery documents require new freshness fields and a domain-separated signature. Older discovery documents and caches must be regenerated; no unsigned or legacy-signature fallback is defined. Discovery documents may list a `tls` endpoint; older drafts reject any document that lists one, even when they use another carrier. Profiles 4–10 are no longer assigned, and feature bits 0x0020 and 0x0080 no longer gate PADDING or GOAWAY. GOAWAY now carries two stream counts instead of one stream ID. IP CONFIG_UPDATE permits larger updates and the CLEAR TLV, neither of which is supported by older drafts. `EXTENSION` (0x0c) is now bidirectional, single-string TLVs carry UTF-8 directly without a double length prefix, and UDP payload maximums are tightened to 65527 bytes (65507 for IPv4). These draft changes require updating both peers; the record envelope and handshake layouts are unchanged.
