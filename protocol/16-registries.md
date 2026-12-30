# 16. Registries

All values are assigned by this document or by future registrations.

## 16.1 Record types

| Range | Use |
| --- | --- |
| 0x00 | Reserved, critical |
| 0x01-0x07 | Defined in section 6.3 |
| 0x08-0x7f | Reserved, critical |
| 0x80, 0x82-0xff | Extension-defined |
| 0x81 | Protected datagram only (section 16.10) |

## 16.2 Frame types

| Range | Use |
| --- | --- |
| 0x00-0x0c | Core mux (section 7.3) |
| 0x0d-0x3f | Reserved, critical |
| 0x40-0x7f | Service-specific |
| 0x80-0xff | Extension-defined |
| 0x100+ | Extension-defined (varint) |

## 16.3 Service IDs

| Range | Use |
| --- | --- |
| 0x00 | Reserved |
| 0x01-0x05 | Core services (section 9.1) |
| 0x06-0x7f | Reserved |
| 0x80+ | Extension-defined |

## 16.4 Error codes

Defined in section 7.6. Ranges are 0x00-0x1f core, 0x20-0x3f authentication, 0x40-0x5f IP, 0x60-0x7f extensions, and 0x80-0xff private use.

## 16.5 Transport parameter TLV types

Defined in section 8.1. 0x00-0x09 and 0x0b-0x10 are assigned, 0x0a and 0x11-0x7f are reserved, and 0x80+ are extension-defined.

## 16.6 IP configuration TLV types

Defined in sections 9.4 and 10.3. 0x00 and 0x02-0x0f are assigned in IP configurations, 0x01 is `LEASE` (request-only, section 9.4), 0x10-0x7f are reserved, and 0x80+ are extension-defined.

## 16.7 Feature bits

Defined in section 8.2. 0x0001, 0x0002, 0x0004, 0x0008, 0x0010, and 0x0040 are assigned. All other bits are reserved.

## 16.8 Delivery modes

| Value | Name |
| --- | --- |
| 0 | AUTO |
| 1 | RELIABLE |
| 2 | DATAGRAM_ONLY |

## 16.9 Authentication methods

| Value | Name |
| --- | --- |
| 0 | NONE (anonymous, policy permitting) |
| 1 | TOKEN (Ed25519 capability token with proof of possession) |
| 2 | PAKE (extension-defined, not defined in version 1) |

## 16.10 Datagram record types

| Value | Name |
| --- | --- |
| 0x81 | Protected datagram payload |

All other values are reserved.

## 16.11 Camouflage profiles

Defined in section 5.3. 0 is `none`, 1-3 are standard profiles, 4-31 are reserved, and 32-255 are private use.

## 16.12 Padding and timing modes

Padding modes (section 5.6): 0 `exact`, 1 `bounded`, 2 `adaptive`, 3 `none`, 4 `shape`.

Timing modes (section 5.7): 0 `none`, 1 `coalesce`, 2 `jitter`, 3 `imitate`, 4 `shape`.

## 16.13 Discovery endpoint names

| Name | Carrier | URL scheme |
| --- | --- | --- |
| `websocket` | WebSocket (section 11.1) | `wss` |
| `tls` | Direct TLS/TCP (section 11.4) | `tls` |
| `http2` | VPN over HTTPS (section 11.6) | `https` |
| `webtransport` | WebTransport (section 11.2) | `https` |
| `webrtc` | WebRTC signaling (section 11.3) | `https` |

## 16.14 Cipher suites

| Value | Suite |
| --- | --- |
| 0x0001 | X25519 + Ed25519 + HKDF-SHA256 + ChaCha20-Poly1305 (section 6.2) |

All other values are reserved.

## 16.15 IP control messages and group status

Control message types (section 10.4): `0x01` `JOIN_GROUP`, `0x02` `LEAVE_GROUP`, `0x03` `SET_MTU`, `0x04` `CONFIG_UPDATE`, `0x05` `DIAGNOSTIC`, `0x06` `GROUP_STATUS`. All other values are reserved.

`GROUP_STATUS` status values (section 10.4): `0` joined, `1` left, `2` denied, `3` error. All other values are reserved.
