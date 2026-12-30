# Patches

## Inherited from `svipall-quic`, relative to `quiche` 0.24.9

- The manifest builds one library target with no build script and no bundled
  BoringSSL, and depends on `btls-sys`.
- The C API, build script, bundled BoringSSL, examples and tests are removed.
- Two `extern` declarations in `src/crypto/boringssl.rs` return nothing instead
  of `c_void`.
- The client hello carries ALPS (new codepoint), ECH GREASE, permuted
  extensions, Brotli certificate compression and an empty trust anchors list.
- Transport parameters carry a GREASE value and `version_information`, are
  shuffled, and omit default acknowledgement delays.
- HTTP/3 SETTINGS follow Chrome's order, and the draft datagram codepoint 0x276
  is no longer sent.
- `Config::chrome` and `h3::Config::chrome` hold Chrome's parameter values. The
  HTTP/3 values advertise a QPACK dynamic table that the decoder does not
  implement, so a peer that uses the table cannot be decoded.

## Added by Rin

- `src/selfsigned.rs` and `src/h3/ffi.rs` are removed.
- The manifest is rewritten as a standalone package with `publish = false`.
- `brotli_decompress` in `src/tls/mod.rs` writes into a buffer of the declared
  uncompressed length. It previously grew without bound.
- `set_host_name` in `src/tls/mod.rs` verifies an IP address against the
  certificate's IP names and sends no SNI for it. It previously treated the
  address as a DNS name, which failed the handshake.
- `set_quic_transport_params` in `src/tls/mod.rs` encodes into a 256-byte
  buffer instead of 128 bytes so GREASE and Retry parameters have headroom.
- `h3::stream::Stream` in `src/h3/stream.rs` grows `state_buf` incrementally in
  16 KiB chunks as bytes arrive instead of resizing upfront to the declared
  frame length.
- `h3::qpack::Decoder::decode` in `src/h3/qpack/decoder.rs` rejects a nonzero
  Required Insert Count because the dynamic table is not implemented.
- `test_utils` in `src/lib.rs` and `h3::testing` in `src/h3/mod.rs` are gated
  behind `#[cfg(test)]`.
