# rin

Rin is a Layer 3 VPN protocol for carrying IPv4 and IPv6 packets between a
client and a relay. It encrypts each session over an explicitly selected
transport and always authenticates the relay. Clients prove possession of
their token-bound key unless the relay explicitly permits anonymous access
and the client selects it. The same session can carry individual TCP
and UDP flows alongside the IP tunnel, and deployments can opt into traffic
camouflage.

## How Rin compares to other software (ai summary)

[OpenConnect](https://www.infradead.org/openconnect/) is the closest overall
comparison. Both use a client-to-gateway VPN model and carry IP packets, with
reliable and datagram delivery options. Rin differs by defining its own
authenticated session across multiple transports and by supporting individual
TCP and UDP relay flows alongside the IP tunnel.

| Project | What it shares with Rin | Where it differs |
| --- | --- | --- |
| [WireGuard](https://www.wireguard.com/) | An encrypted Layer 3 tunnel for IPv4 and IPv6. | WireGuard runs over UDP and focuses on IP tunneling rather than offering multiple transports or separate TCP and UDP relay services. |
| [OpenVPN](https://openvpn.net/) | An IP tunnel that can run over TCP or UDP. | Rin also defines TCP and UDP relay services within the same session. |
| [MASQUE / CONNECT-IP](https://www.rfc-editor.org/rfc/rfc9484.html) | IP tunneling over web transports. | CONNECT-IP defines an HTTP tunnel; Rin runs its own authenticated session inside the selected transport. |
| [obfs4](https://github.com/Yawning/obfs4) | An effort to make traffic harder to classify. | obfs4 makes a byte stream look random; Rin's optional camouflage profiles aim to resemble ordinary traffic such as HTTPS. obfs4 is not itself a VPN. |

These comparisons describe the protocol design, not the maturity of the
implementation. Rin protects the client-to-relay hop: the relay can see the
IP packets it forwards, and camouflage does not guarantee that traffic cannot
be identified. See the [design goals and non-goals](protocol/01-design.md).

## Status

Rin is currently at `0.1.0` (preview). Both the client and the relay are
Linux-only. Per [section 17 of the specification](protocol/17-conformance.md),
protocol version 1 is not declared stable until it has been fuzzed and tested
against a second independent implementation; wire-level changes remain possible
prior to `1.0`.

## Getting started

See the [setup and usage guide](docs/setup.md) for a Linux loopback example,
credentials, relay and client configuration, and VPN deployment notes.

## Licensing

| Material | License |
| --- | --- |
| `rin-core`, `rin-client`, and other first-party repository materials not listed below | [Apache-2.0](LICENSE) |
| Relay implementation under `server/` | [AGPL-3.0-only](server/LICENSE) |
| Protocol specification under `protocol/` | [CC-BY-4.0](protocol/LICENSE) |

Third-party materials and files with separate license notices retain their own
terms. See [THIRD-PARTY.md](THIRD-PARTY.md).

For copyright and attribution, see [COPYRIGHT.md](COPYRIGHT.md) and
[NOTICE.md](NOTICE.md). For operating a relay or using the Rin name, see
[HOSTING.md](HOSTING.md) and [TRADEMARKS.md](TRADEMARKS.md).
