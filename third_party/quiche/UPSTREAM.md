# Upstream

| | |
|---|---|
| Base | `quiche` 0.24.9 from crates.io |
| Copied from | `svipall-quic` 2.11.0 from crates.io (https://github.com/illien-dev/svipall) |
| License | BSD-2-Clause AND BSD-3-Clause (Cloudflare `COPYING`, Google notice in `src/minmax.rs`, Chromium BSD-3-Clause headers in `src/recovery/gcongestion/`) |

The package keeps the name `svipall-quic` and the library name `quiche`. It is
not a member of the Rin workspace.

## Why it is vendored

- It links the BoringSSL provided by `btls-sys`, which the client already uses
  for TLS over TCP. A binary cannot link two copies of BoringSSL.
- It shapes the QUIC and HTTP/3 handshake after Chrome, which upstream `quiche`
  does not offer. That resemblance is the claim of the intermediate project and
  has not been verified by Rin.

## Maintenance

Security fixes released for `quiche` do not reach this copy on their own. Check
advisories for `quiche` against the base version, apply the fixes by hand, and
record them in `PATCHES.md`.

The copy was reviewed by comparing its source with `quiche` 0.24.9.
