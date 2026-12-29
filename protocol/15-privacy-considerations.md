# 15. Privacy considerations

- The token, client public key, and client signature are encrypted inside `CLIENT_HELLO`.
- After the handshake, frame types, stream IDs, and payloads are inside AEAD, while record sizes and timing still reveal rough traffic volume and interactivity.
- `PADDING` and camouflage profiles (section 5) can reduce size and protocol fingerprint leakage at a bandwidth and latency cost, though they are not a guarantee against traffic analysis.
- The relay necessarily sees the IP addresses it forwards and the destination names and ports of TCP and UDP requests. End-to-end encryption inside the tunnel can protect contents but does not hide the forwarding metadata visible to the relay.
- Servers SHOULD minimize logs, redact credentials and IP payloads, and keep retention short.
