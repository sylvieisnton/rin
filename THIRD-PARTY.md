# Third-party software and notices

Rin uses third-party dependencies listed in its Cargo manifests and lockfile.
Such dependencies and any separately licensed files remain under their own
licenses, not under Rin's additional permissions merely by being included in the
project.

Before any release, inventory direct and transitive dependencies for the
relevant features and targets; identify bundled source, generated code and other
third-party material; preserve all required notices; and check the obligations
for distribution, including any source or attribution requirements. Add verified
notices to the release package as appropriate.

## Vendored source

| Path | Origin | License |
|---|---|---|
| `third_party/quiche` | `svipall-quic` 2.11.0 from crates.io (https://github.com/illien-dev/svipall), a patched copy of Cloudflare `quiche` 0.24.9 | BSD-2-Clause, text in `third_party/quiche/COPYING` |

The origin and the Rin changes are recorded in `third_party/quiche/UPSTREAM.md`
and `third_party/quiche/PATCHES.md`. Binary distributions must reproduce the
license text in `COPYING`.

## Build-time headers

`server/bpf/steer.c` is compiled with `clang` against the system's libbpf
headers (`LGPL-2.1 OR BSD-2-Clause`) and Linux user-space API headers
(`GPL-2.0` with the Linux syscall note). The headers are not part of this
repository.

This draft is not a completed third-party audit or a list of dependency
licenses. Do not claim that all dependencies are owned by the project or
licensed under Rin's terms.
