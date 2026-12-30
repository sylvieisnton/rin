# 11. Transport mappings

## 11.1 WebSocket

- Subprotocol
    - `rin/1` by default (under profile 0; note `/` is allowed here as a Rin default even though it is outside strict RFC 9110 `tchar`). The server MUST select the offered subprotocol it is configured for, with no fallback unless explicitly configured. Under profile 1 (`https-ws`), the subprotocol MUST be the profile's generic token (section 5, never `rin/1`) and the server selects that token. The Rin version is negotiated inside the secure channel, not by the subprotocol string.
- Messages
    - Binary messages only. Each binary message holds one Rin record, and text messages are invalid. The record header's `length` MUST equal the message length minus the header bytes. Maximum message size is enforced before allocation.
- Origin and compression
    - The server MUST check the `Origin` header against an allowlist for browser clients. The allowlist MUST contain the origin of the `websocket` endpoint the server advertises in discovery, written as `https://host`, with `:port` only when the port is not 443. Any other origin MUST be configured explicitly. Origins compare ASCII case-insensitively. A request with an origin outside the allowlist fails like any other cover failure (section 5). Non-browser clients MAY omit `Origin` subject to policy. `permessage-deflate` and all other compression extensions MUST NOT be negotiated, since compressing before encryption can leak secrets. Version 1 uses no WebSocket extension, so an endpoint MUST fail a handshake that negotiates one.
- Control frames
    - WebSocket ping, pong, and close are independent of Rin `PING`. After a Rin `CONNECTION_CLOSE`, the endpoint closes with code 1000, and MAY use 1002 on a framing error. Rin error semantics live inside records, not in the WebSocket close code.

## 11.2 WebTransport

- The carrier is one client-initiated bidirectional QUIC stream. The first such stream after session setup carries Rin records, and the server resets any additional bidirectional stream.
- QUIC datagrams carry Rin datagram records under QUIC's congestion control (RFC 9221; datagrams are not flow-controlled).
- Session setup (HTTP/3 CONNECT, origin validation, certificate policy) is outside Rin. Standard WebPKI trust applies unless the deployment uses WebTransport certificate hashes.
- The relay accepts a session on the path of the `webtransport` endpoint it advertises or on the profile 3 path, and answers any other request with status 404. An `Origin`, when present, MUST be in the allowlist, built as in section 11.1 from the advertised `webtransport` endpoint.
- QUIC's stream and connection limits remain in force alongside Rin's flow control.

## 11.3 WebRTC

- Both data channels are pre-negotiated out of band (`negotiated: true`) and carry binary messages only:
    - Data channel 0 (`rin-reliable`) is ordered and reliable, with one Rin record per message.
    - Data channel 1 (`rin-datagram`) is unordered with `maxRetransmits: 0`, with one Rin datagram record per message.
- SCTP message size limits apply, and messages exceeding the negotiated limit are rejected before send.
- Signaling is deployment-specific. An OPTIONAL HTTP exchange MAY be used: `POST` a complete SDP offer with `Content-Type: application/sdp` to the signaling URL, receiving `201 Created` with a complete SDP answer. The request is at most 16 KiB, has one data-channel media section, and carries at most 64 candidates. ICE-lite with an explicitly configured reachable host candidate is used. No STUN or TURN server is contacted implicitly, and client ICE servers are explicit SDK options.
- Origin allowlisting and HTTPS for signaling are REQUIRED for browser deployments. Authorization still happens inside Rin.
- The relay takes offers on the path of the `webrtc` endpoint it advertises. It answers an invalid or oversized offer with status 400, and with 503 when it has no room for another connection. An `Origin`, when present, MUST be in the allowlist, built as in section 11.1 from the advertised `webrtc` endpoint. The UDP port in the answer depends on the worker (section 12.3).

## 11.4 Direct TLS/TCP

The carrier is a byte stream with concatenated records and no extra framing. TLS 1.3 is REQUIRED on public networks. Plaintext TCP is allowed only on loopback or an explicitly trusted private link. Rin's handshake still runs inside. A server that offers this carrier together with an HTTPS-based carrier SHOULD accept it on a separate address, so that the HTTPS port never answers a Rin record.

## 11.5 Datagram carriers

Version 1 defines datagrams only over WebTransport QUIC datagrams and WebRTC's unreliable data channel, both of which are congestion controlled by their transport. A raw-UDP datagram carrier would require Rin congestion control and is not defined in version 1. Deployments without a datagram carrier use reliable IP delivery.

An endpoint MUST NOT advertise a `MAX_DATAGRAM_SIZE` larger than its carrier can receive. The reference implementation advertises 1400 over WebTransport and 1200 over WebRTC.

## 11.6 VPN over HTTPS

This OPTIONAL mapping runs over one full-duplex HTTPS POST with `h2-stream` (profile 2). The client picks a service based on the configured VPN mode:

| Mode | Rin service | Where the VPN terminates |
| --- | --- | --- |
| Direct | IP (0x03) | Rin relay |
| Upstream VPN | IP (0x03) | Rin relay, with a separate VPN from relay to upstream gateway |
| Passthrough | TCP (0x01) or UDP (0x02) | External VPN server chosen by the user (section 11.7) |

RIN-SEC protects only the client-to-relay hop. In both IP modes the relay can read the IP packets. In passthrough mode, confidentiality beyond the relay depends on the inner VPN, while the relay still sees destinations and traffic sizes. Clients MUST NOT switch modes automatically.

### 11.6.1 Establishment

1. Use the configured HTTPS endpoint or the verified profile 2 path on the discovery origin (sections 4 and 5.12). Both endpoints MUST be configured for this POST mapping. The client MUST validate the TLS server certificate for the origin and negotiate `h2` over TLS 1.3. Failure aborts setup locally before POST, and the client MUST NOT retry over another transport.
2. Send POST to the endpoint's authority and path with the request body left open. For an accepted POST, the server MUST send final status 200 with the response body open before waiting for `CLIENT_HELLO`. An endpoint MUST NOT buffer the full body before forwarding bytes. Both MUST omit `Content-Length` and `Content-Encoding`. The server MUST reject either header on the request with HTTP 400. The client MUST cancel the HTTP stream (`RST_STREAM` with `CANCEL`) if either header appears in the final response or if the final status is not 200, and MUST NOT follow redirects or replay the POST.
3. After 200, run section 6 with the token and proof of possession inside RIN-SEC. The client MUST offer only profile 2 and require its authenticated selection (section 5.4). HTTP success grants no IP access.
4. For passthrough, proceed to section 11.7. For either IP mode, require the negotiated `IP` bit (0x0001) and advertised IP service (section 8). If either is missing, fail locally with `UNSUPPORTED` without opening a service stream. Request the exact granted `LEASE` and `DELIVERY` = `RELIABLE` (1) per section 9.4. This mapping has no datagram carrier, so a datagram-only request fails on the service stream with `UNSUPPORTED` (section 9.1).

The relay accepts this POST on the profile 2 path and on the path of the `http2` endpoint it advertises, both under profile 2, and requires the configured TLS server name. It does not check `Origin` for this mapping, so admission rests on the authentication inside RIN-SEC. It accepts one tunnel per HTTP/2 connection and answers other requests on that connection as ordinary HTTPS requests.

### 11.6.2 Packet transfer and teardown

The request body carries client records and the response body carries server records, concatenated as in section 11.4. HTTP/2 `DATA` boundaries carry no Rin meaning. Receivers MUST check record lengths against section 6 limits before allocating and process complete records as they arrive. Both HTTP/2 and Rin flow control apply.

In either IP mode, the client MUST wait for IP OK before forwarding packets. The response MUST contain one `MTU`, one `DELIVERY` set to 1, and at least one `ADDRESS` (section 10.3). Missing, duplicate singleton, or invalid values require resetting the IP stream with `INVALID_REQUEST`. Apply the negotiated MTU and section 10 packet checks, carrying each packet in a reliable capsule (section 10.4).

Clients configuring a host interface MUST follow section 11.8. On normal session closure (section 8), each side ends its HTTP body with `END_STREAM`. A premature HTTP `END_STREAM`, HTTP reset, or transport loss ends the entire Rin session locally with `PROTOCOL_ERROR`, discarding incomplete records and releasing its leases and sockets. A new POST requires a fresh handshake and new service requests.

### 11.6.3 Direct and upstream VPN leases

The operator assigns each lease one gateway policy (section 10.1). Direct leases use the relay's normal gateway. Upstream leases bind to one existing network interface, such as a VPN tunnel, named by the operator. The operator establishes that tunnel and manages its credentials and peer authentication outside the relay. The relay does not create or configure it.

The client selects the gateway policy by exact `LEASE` name from trusted configuration. Different policies MUST use distinct names, and operators MUST NOT repurpose an upstream name for direct forwarding. A client cannot verify the relay's actual forwarding path from IP OK alone.

After checking the lease grant and availability, the relay MUST confirm that the upstream tunnel is up and can carry the assigned address families and MTU before sending OK, otherwise it returns a service ERROR with `DESTINATION_UNREACHABLE`. Section 10 filtering and isolation apply in both directions. The relay MUST bind forwarding to that tunnel and MUST NOT fall back to another route even during tunnel failure. On tunnel loss, discard queued packets, reset each affected IP stream with `DESTINATION_UNREACHABLE`, and release its lease while other leases continue.

## 11.7 External VPN passthrough

Passthrough is for a VPN that the local network blocks, either by destination (such as a blocked domain name or address) or by protocol. The local network sees only the Rin carrier, and the relay connects to the VPN server. It does not help when the relay or its carrier is itself blocked (section 5.10).

Passthrough MAY run over any carrier in this section; it does not require HTTPS or a camouflage profile. When it runs over the HTTPS POST mapping, sections 11.6.1 and 11.6.2 govern establishment, record transfer, and closure.

The user's VPN client passes its server host, port, and transport to a Rin client adapter. The adapter MUST send a DNS name to the relay as a name (section 9.2) and MUST NOT resolve it locally, so that local DNS blocking does not apply. The adapter MUST keep connectivity to the relay outside the inner VPN. The inner VPN handles its own authentication, addresses, MTU, DNS, and routes, and no Rin IP lease or IP feature is REQUIRED.

Passthrough requires the advertised socket service and, for UDP, the negotiated `UDP_DELIVERY_MODES` bit (0x0008). If absent, fail locally with `UNSUPPORTED` before opening a stream. The relay MUST enforce section 6 socket authorization and section 9 destination checks. An IP grant alone never authorizes a socket, and policy rejection returns `POLICY_BLOCKED` on the service stream. The adapter MUST wait for service OK before forwarding VPN traffic.

- TCP
    - Open one section 9.2 stream per VPN connection. Pass bytes unchanged in both directions and preserve half-closes.
- UDP
    - Open one section 9.3 flow per local association and fixed remote endpoint. The adapter requests delivery `AUTO` (0) when the session has a datagram carrier and `RELIABLE` (1) otherwise. Under `AUTO`, a payload travels as a datagram when it fits the effective datagram payload and as a capsule when it does not, so no payload is dropped for its size. Each datagram or capsule carries exactly one UDP payload, and order between the two paths is not preserved. The relay MUST discard replies from other endpoints, and changing destinations requires a new authorized request.

The adapter MUST report socket failure to the VPN client on service ERROR, `RESET`, or session loss, and MUST NOT retry directly or replay buffered VPN traffic on a new stream. Service OK indicates socket readiness only. The VPN client MUST authenticate its own peer before declaring VPN success.

## 11.8 Client host configuration

These rules apply to any carrier when a client configures a host interface for an IP lease.

The client MUST keep a route to the relay outside the tunnel and apply only locally authorized routes and DNS settings. A default route requires explicit local authorization for its address family.

- Routes
    - The client installs only the overlap of the `ROUTE` values offered by the relay (section 10.3) and the destinations authorized locally. Blackhole routes are not installed. If the relay offers no route, none is installed and DNS settings are unchanged.
    - More specific routes that the host already has, such as those of the local network, keep their precedence.
- Exclusions
    - A client MAY let the user list addresses, prefixes, and domain names that bypass the tunnel. An exclusion takes precedence over every tunnel route.
    - Excluded domain names are resolved after the tunnel resolvers are in place and SHOULD be resolved again periodically. Domain exclusion is best effort: it does not cover subdomains, or addresses that change between lookups.
- DNS
    - Resolvers come from local configuration only. The client MUST NOT apply `DNS_SERVER` values from the relay. A configuration that authorizes any route MUST name at least one resolver.
    - While any tunnel route is installed, the client MUST send all lookups to these resolvers through the tunnel, adding a host route for each one even if the relay did not offer it. The relay still enforces the lease's remote prefixes on that traffic (section 10.6).
    - A resolver whose address family the lease does not carry, or that an exclusion covers, is skipped. If none remains, host configuration fails.
- Multicast
    - A client MAY let the user list multicast groups in local configuration. It sends `JOIN_GROUP` for each when the tunnel starts, and routes a group into the tunnel only while it is joined (section 10.7).
- Updates
    - After a `CONFIG_UPDATE` (section 10.4), the client MUST make the interface, routes, and groups match the resulting configuration, under the same local authorization.

If host configuration fails, the client MUST roll back partial changes and reset the IP stream with `INTERNAL_ERROR`. On lease termination (section 10.2), it MUST stop forwarding and undo the interface, route, and DNS changes owned by that lease.

