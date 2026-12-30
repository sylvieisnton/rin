# Third-party software and notices

Rin uses third-party dependencies listed in its Cargo manifests and `Cargo.lock`.
Such dependencies and any separately licensed files remain under their own
licenses, not under Rin's first-party licenses merely by being included in the
project.

## Dependency license audit (locked workspace, `0.1.0`)

Audited via `cargo metadata --format-version=1 --locked` across `rin-core`
(0 dependencies with default features; 11 direct / 89 transitive with `crypto`),
`rin-client` (15 direct / 279 transitive), and `rin-server` (16 direct / 273
transitive):

- Every direct and transitive Rust crate carries an explicit SPDX license
  expression; none is copyleft-only (`r-efi` is dual/tri-licensed
  `MIT OR Apache-2.0 OR LGPL-2.1-or-later`, used under permissive terms).
- All crates are under permissive licenses (`MIT`, `Apache-2.0`,
  `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `CC0-1.0`, `0BSD`,
  `Unlicense`, `Unicode-3.0`, or combinations thereof).

### Direct Cargo dependencies

| Crate | Version | License | Used by |
| --- | --- | --- | --- |
| `aws-lc-rs` | 1.20.0 | `ISC AND (Apache-2.0 OR ISC)` | `rin-core` (`crypto`) |
| `aya` | 0.16.0 | `MIT OR Apache-2.0` | `rin-server` |
| `base64` | 0.22.1 | `MIT OR Apache-2.0` | `rin-core` (`crypto`), `rin-client`, `rin-server` |
| `brotli-decompressor` | 6.4.2 | `BSD-3-Clause/MIT` | `rin-client` |
| `btls` | 0.5.6 | `Apache-2.0` | `rin-client`, `rin-server` |
| `chacha20poly1305` | 0.10.1 | `Apache-2.0 OR MIT` | `rin-core` (`crypto`, WebAssembly) |
| `ed25519-dalek` | 2.2.0 | `BSD-3-Clause` | `rin-core` (`crypto`) |
| `flate2` | 1.2.0 | `MIT OR Apache-2.0` | `rin-client` |
| `hkdf` | 0.12.4 | `MIT OR Apache-2.0` | `rin-core` (`crypto`) |
| `hmac` | 0.12.1 | `MIT OR Apache-2.0` | `rin-core` (`crypto`) |
| `http-body-util` | 0.1.5 | `MIT` | `rin-server` |
| `http2` | 0.5.20 | `MIT` | `rin-client`, `rin-server` |
| `httparse` | 1.10.1 | `MIT OR Apache-2.0` | `rin-client` |
| `hyper` | 1.13.1 | `MIT` | `rin-client`, `rin-server` |
| `hyper-util` | 0.1.22 | `MIT` | `rin-server` |
| `nix` | 0.32.0 | `MIT` | `rin-server` |
| `ruzstd` | 0.8.3 | `MIT` | `rin-client` |
| `serde` | 1.0.230 | `MIT OR Apache-2.0` | `rin-core` (`crypto`), `rin-client`, `rin-server` |
| `serde_json` | 1.0.157 | `MIT OR Apache-2.0` | `rin-core` (`crypto`), `rin-client`, `rin-server` |
| `sha2` | 0.10.9 | `MIT OR Apache-2.0` | `rin-core` (`crypto`) |
| `socket2` | 0.6.7 | `MIT OR Apache-2.0` | `rin-server` |
| `str0m` | 0.26.0 | `MIT OR Apache-2.0` | `rin-client`, `rin-server` |
| `svipall-quic` (`quiche`) | 2.11.0 | `BSD-2-Clause AND BSD-3-Clause` | `rin-client`, `rin-server` (vendored) |
| `tokio` | 1.55.1 | `MIT` | `rin-client`, `rin-server` |
| `tokio-btls` | 0.5.6 | `MIT OR Apache-2.0` | `rin-client`, `rin-server` |
| `tun-rs` | 2.8.21 | `Apache-2.0` | `rin-client`, `rin-server` |
| `web-time` | 1.1.0 | `MIT OR Apache-2.0` | `rin-core` (`crypto`, WebAssembly) |
| `x25519-dalek` | 2.0.1 | `BSD-3-Clause` | `rin-core` (`crypto`) |

### Bundled native libraries and multi-license transitive crates

Binary distributions of `rin` and `rin-server` statically link native C/assembly
libraries via Cargo build scripts and must include their full notices alongside
Rust crate license texts (for example, generated with `cargo-about` or collected
from the locked Cargo registry sources before packaging):

- `aws-lc-sys` 0.48.0 (`ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND
  BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR
  MIT-0)`): includes AWS-LC, OpenSSL/BoringSSL, and third-party cryptographic
  notices in its crate `LICENSE` file.
- `btls-sys` 0.5.6 (crate metadata `MIT`): statically links bundled BoringSSL
  (`deps/boringssl/LICENSE`, covering ISC, OpenSSL/SSLeay, and BSD notices).
- `brotli` 8.0.4 (`BSD-3-Clause AND MIT`), `encoding_rs` 0.8.44
  (`(Apache-2.0 OR MIT) AND BSD-3-Clause`), and `unicode-ident` 1.0.27
  (`(MIT OR Apache-2.0) AND Unicode-3.0`).

## Vendored source

| Path | Origin | License |
| --- | --- | --- |
| `third_party/quiche` | `svipall-quic` 2.11.0 from crates.io (https://github.com/illien-dev/svipall), a patched copy of Cloudflare `quiche` 0.24.9 | BSD-2-Clause AND BSD-3-Clause (Cloudflare `third_party/quiche/COPYING`, Google notice in `src/minmax.rs`, Chromium `third_party/quiche/LICENSE-CHROMIUM`) |

The origin and the Rin changes are recorded in `third_party/quiche/UPSTREAM.md`
and `third_party/quiche/PATCHES.md`. Binary distributions must reproduce
`third_party/quiche/COPYING`, the Google notice in
`third_party/quiche/src/minmax.rs`, and `third_party/quiche/LICENSE-CHROMIUM`.

## Build-time headers

`server/bpf/steer.c` is compiled with `clang` against the system's libbpf
headers (`LGPL-2.1 OR BSD-2-Clause`) and Linux user-space API headers
(`GPL-2.0` with the Linux syscall note). The headers are not part of this
repository.

Do not claim that third-party dependencies are owned by the project or licensed
under Rin's terms. Re-verify this inventory whenever `Cargo.lock` changes.
