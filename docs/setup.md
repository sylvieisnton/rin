# Setup and usage

Both the client and the relay are Linux-only. The first example runs on
loopback; the IP tunnel example requires separate hosts or isolated network
namespaces.

## Prebuilt binaries

[GitHub releases](https://github.com/sylvieisnton/rin/releases) carry `rin` and
`rin-server` for x86_64 and aarch64. The stable channel is the latest official
release. The `canary` prerelease is rebuilt for every push to `main` that changes
the Rust code or the release build, and is untested. The binaries need glibc 2.35
or later and libstdc++.

## Build

Install Rust with Cargo, `cmake`, `clang`, libclang development files, and
libbpf development headers. On Debian or Ubuntu:

```sh
sudo apt-get install build-essential cmake clang libclang-dev libbpf-dev pkg-config
cargo build --locked --workspace
```

The executables are `target/debug/rin` and `target/debug/rin-server`.
The examples below assume they are available on PATH, together with OpenSSL.

## Credentials and local TLS

Create a private directory and restrict all generated secrets:

```sh
umask 077
mkdir rin-local && cd rin-local || exit 1
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
for key in identity token-signing token; do
    openssl rand 32 | b64url > "$key.key"
done
openssl genpkey -algorithm ed25519 -out client.pem
openssl pkey -in client.pem -outform DER | tail -c 32 | b64url > client.key
client_public=$(openssl pkey -in client.pem -pubout -outform DER | tail -c 32 | b64url)
```

The relay keys and client private key are independent 32-byte values encoded
as unpadded base64url. Keep `client.pem`, `client.key`, the relay keys and
issued tokens private; secret files must not be accessible by group or other
users. Transfer client credentials securely.

For this local example, create a short-lived CA and a certificate for
`localhost`:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout ca.key -out ca.pem -days 2 -subj /CN=rin-local-ca \
  -addext basicConstraints=critical,CA:TRUE
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout tls.key -out tls.csr -subj /CN=localhost
printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n' > tls.ext
openssl x509 -req -in tls.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -out tls.pem -days 2 -extfile tls.ext
```

For a remote deployment, use a certificate valid for the advertised host,
protect the CA private key, and distribute the correct trust anchors securely.
Origin discovery trusts the identity published over authenticated HTTPS;
trusting an attacker-controlled CA or origin defeats that identity bootstrap.

## Relay and client

Save as `server.json`:

```json
{
  "listen": "127.0.0.1:18443",
  "audience": "rin-local",
  "identity_key_file": "identity.key",
  "token_signing_key_file": "token-signing.key",
  "token_key_file": "token.key",
  "certificate_file": "tls.pem",
  "private_key_file": "tls.key",
  "server_name": "localhost",
  "websocket_path": "/rin",
  "discovery": {
    "lifetime_seconds": 3600,
    "state_file": "discovery.state",
    "endpoints": {
      "websocket": "wss://localhost:18443/rin"
    }
  }
}
```

Issue a one-hour token bound to the client's public key:

```sh
printf '{"client_key":"%s","lifetime_seconds":3600}\n' "$client_public" > grant.json
rin-server check server.json
rin-server token server.json grant.json > client.token
rin-server run server.json
```

In another terminal, in the same directory, save `client.json`:

```json
{
  "carrier": "websocket",
  "trust": { "mode": "origin", "discovery": "https://localhost:18443" },
  "auth": {
    "method": "token",
    "token_file": "client.token",
    "signing_key_file": "client.key"
  },
  "ca_file": "ca.pem",
  "interface": "lo"
}
```

```sh
rin check client.json
rin resolve client.json
rin connect client.json
```

`check` validates configuration. `resolve` verifies discovery; `connect`
establishes and closes a session. Stop the relay with Ctrl-C. For a remote
deployment, change the listen address, hostnames, certificate and interface,
and open only the necessary firewall ports. Discovery state must persist across
restarts and be writable by the relay.

`rin passthrough client.json tcp 127.0.0.1:8080 example.com:80` forwards
connections to the destination through the relay. By default the relay permits
public destinations. An omitted or empty token
`allow` list does not restrict socket access. Configure token restrictions and
relay policy for your deployment. Binding to a non-loopback address exposes
the local listener to other hosts.

## IP tunnel

IP forwarding requires a gateway and an authorized named lease, in addition
to the preceding setup. For example, add the following `gateway` object to
`server.json` (choose addresses and routes appropriate to your network):

```json
"gateway": {
  "interface": "rin0",
  "addresses": ["10.77.0.1"],
  "leases": [{
    "name": "client1",
    "addresses": ["10.77.0.2"],
    "routes": ["0.0.0.0/0"],
    "nat": true,
    "upstream": "eth0"
  }]
}
```

Replace the loopback addresses, `localhost` certificate and client `lo`
interface with values for the deployment as described above. Add
`"ip":["client1"]` to `grant.json` and issue a new token. Restart the relay
with the updated configuration. Add this object to `client.json`, replacing
the example DNS server with one reachable through your gateway:

```json
"vpn": {
  "lease": "client1",
  "delivery": "reliable",
  "default_route": ["ipv4"],
  "dns_servers": ["1.1.1.1"]
}
```

Run `rin vpn client.json` on the client. This example routes IPv4 only;
IPv6 traffic can still use the client's existing network. Both hosts need `/dev/net/tun`,
`iproute2`, and sufficient network administration privileges; the relay needs
IPv4 forwarding enabled and `nft` for this NAT example. The client uses
`resolvectl` for DNS. These operations change host networking and firewall
state: review routing, firewall policy and DNS before running, and use an
isolated network namespace for initial experiments. The relay's upstream
interface must be a real non-loopback interface. Configure return routing or
NAT and any external firewall separately as appropriate.

## Running as a service

On hosts with systemd, both programs can write and manage their own system
unit. These commands need root, except `service config` without arguments,
`service status`, and `service logs`, which follow the host's usual
permissions.

```sh
sudo rin-server service config /etc/rin/server.json
sudo rin-server service enable
sudo rin-server service start
rin-server service status

sudo rin service config vpn /etc/rin/client.json
sudo rin service start
rin service logs --follow
```

The client can instead run a forwarder with
`rin service config passthrough <config.json> <tcp|udp> <listen address> <host:port>`.
`service config` validates the configuration and replaces
`/etc/systemd/system/rin.service` or `rin-server.service`; run
`service restart` to apply it to a running service. `service config` without
arguments prints the unit. `enable` and `disable` control starting at boot,
and `remove` stops, disables, and deletes the unit.

The unit runs as root and records the absolute paths of the executable and
configuration file. Before configuring a service, install both, along with the
files the configuration names, where only root can modify them.

## Other transports and policy

The client accepts `tls`, `websocket`, `http2`, `webtransport`, and `webrtc`
carriers. The relay must advertise and configure the corresponding endpoint
and listeners; WebTransport also needs `CAP_BPF` and `CAP_NET_ADMIN`, and
WebRTC uses a range of UDP ports. Review the relay and client configuration
schemas in `server/src/config.rs`, `server/src/gateway/config.rs`, and
`client/src/config.rs`, and the protocol specifications in `protocol/` before
deploying. Restrict socket destinations and lease grants to what each client
needs. Do not enable anonymous access without understanding its policy impact.

The client fingerprint intentionally retains documented differences from
Chrome; see `client/fingerprint/known-gaps.txt`. Camouflage is not a guarantee
of indistinguishability.
