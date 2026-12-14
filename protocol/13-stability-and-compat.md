# 13. Stability and compatibility

Rin is designed so that independent implementations converge:

- One canonical varint encoding
	- Non canonical input is rejected.
- Fixed field widths and explicit lengths
	- No implicit padding or alignment.
- Unknown optional frames and TLVs are skipped by length
	- Unknown critical ones fail closed.
- No behavior changes without negotiation
	- A feature bit, service version, extension version or camouflage profile gates every optional behavior.
- Version numbers are `u16` major.minor
	- A major change may break the wire format. A minor change is additive and must be ignorable by older peers.
- No silent downgrade
	- A failed requirement is an error, not a weaker mode.
- Explicit limits, timeouts and error codes.
- Deterministic stream-ID allocation with no gaps.
- State machines with one transition per event and a defined error for every invalid state.

An implementation that encounters an unknown major version fails negotiation.
An implementation that encounters a newer minor version selects the highest mutual version and ignores optional additions it does not understand.
