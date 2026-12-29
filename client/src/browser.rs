// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under Section 7: see COPYRIGHT.md.

pub const CIPHER_LIST: &str = "ALL:!aPSK:!ECDSA+SHA1:!3DES:!SHA256:!SHA384:\
!DHE-RSA-AES128-SHA:!DHE-RSA-AES256-SHA:!DHE-RSA-AES128-GCM-SHA256:!DHE-RSA-AES256-GCM-SHA384";
pub const CURVES_LIST: &str = "X25519MLKEM768:X25519:P-256:P-384";
pub const SIGNATURE_ALGORITHMS: &str = "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:\
rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:\
rsa_pss_rsae_sha512:rsa_pkcs1_sha512";

pub const USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 \
(KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36";
pub const SEC_CH_UA: &str =
    "\"Google Chrome\";v=\"149\", \"Chromium\";v=\"149\", \"Not)A;Brand\";v=\"24\"";
pub const SEC_CH_UA_MOBILE: &str = "?0";
pub const SEC_CH_UA_PLATFORM: &str = "\"Linux\"";
pub const ACCEPT_ENCODING: &str = "gzip, deflate, br, zstd";
pub const ACCEPT_LANGUAGE: &str = "en-US,en;q=0.9";
pub const WEBSOCKET_EXTENSIONS: &str = "permessage-deflate; client_max_window_bits";
pub const FETCH_PRIORITY: &str = "u=1, i";

pub const HTTP2_HEADER_TABLE_SIZE: u32 = 65_536;
pub const HTTP2_STREAM_WINDOW: u32 = 6_291_456;
pub const HTTP2_CONNECTION_WINDOW: u32 = 15_728_640;
pub const HTTP2_MAX_HEADER_LIST_SIZE: u32 = 262_144;
pub const HTTP2_FETCH_WEIGHT: u8 = 219;
