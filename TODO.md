# todo

rin is at 0.1.0`. The client and relay currently run on Linux only.
This file lists open work, it is not a schedule.

## Client platforms

### Shared groundwork

Do this before any new platform.

- [ ] Split the Linux-specific code in `client/` behind a platform interface:
  - tunnel device (`vpn/tun.rs`, including Linux segmentation offload)
  - routes and rollback (`vpn/routes.rs`, `vpn/rollback.rs`)
  - DNS (`vpn/dns.rs`)
  - default interface and socket binding (`interface.rs`, `tls.rs`)
  - secret file and discovery cache permissions (`credentials.rs`,
    `discovery.rs`)
  - shutdown signals (`main.rs`)
- [ ] Check that BoringSSL, the vendored `quiche`, `str0m`, and `aws-lc-rs`
      build for each target
- [ ] Add each target to CI
- [ ] Decide how platform bindings fit the no-`unsafe` rule in rin's crates
- [ ] Decide on a user interface for desktop and mobile

### Windows

- [ ] Tunnel device using Wintun
- [ ] Routes, DNS, and rollback after an unclean exit
- [ ] Outgoing socket binding that bypasses the tunnel
- [ ] Protected storage for keys and tokens
- [ ] Background service and installer
- [ ] Code signing

### macOS

- [ ] Choose between a `utun` command-line client and a Network Extension app
- [ ] Tunnel device
- [ ] Routes, DNS, and rollback after an unclean exit
- [ ] Outgoing socket binding that bypasses the tunnel
- [ ] Keychain storage for keys and tokens
- [ ] Signing, notarization, and packaging
- [ ] Get a mac

### iOS

- [ ] Packet Tunnel Provider extension
- [ ] Bindings between the Rust client and Swift
- [ ] Fit within the extension memory limit
- [ ] Handle network changes and suspension by reconnecting
- [ ] App for importing configuration and starting the tunnel
- [ ] Network Extension entitlement and App Store distribution

### Android

- [ ] `VpnService` integration using the system tunnel file descriptor
- [ ] Bindings between the Rust client and Kotlin
- [ ] Protect the client's own sockets from the tunnel
- [ ] Handle network changes and background restrictions
- [ ] App for importing configuration and starting the tunnel
- [ ] Signed releases and distribution

## Verification

- [ ] Load `server/bpf/steer.c` on a kernel that permits `bpf()` and run
      WebTransport with several workers
- [ ] Audit `core`, the client, and the relay against `protocol/`, including
      section 17
- [ ] Exercise the relay's handling of flow-control, stream-limit, and
      stream-state violations with a misbehaving client
- [ ] Fuzz every parser of untrusted input
- [ ] Review the whole repository for bugs and security problems

## Before protocol version 1 is stable

- [ ] Complete fuzzing
- [ ] Test against a second independent implementation

## Camouflage

- [ ] Close the differences listed in `client/fingerprint/known-gaps.txt`
- [ ] Keep the imitated browser version current

## Distribution

- [ ] Publish prebuilt Linux binaries or packages
- [ ] Provide a service unit for the relay
