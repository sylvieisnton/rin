"""
do not push new generated vectors frequently or like ever
"""
import hashlib
import hmac
from collections.abc import Iterable, Mapping
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand


def varint(value: int) -> bytes:
    for bits, tag in ((6, 0), (14, 1), (30, 2), (62, 3)):
        if 0 <= value < 1 << bits:
            return (value | (tag << bits)).to_bytes((bits + 2) // 8, "big")
    raise ValueError(value)


def field(data: bytes) -> bytes:
    return varint(len(data)) + data


def expand(prk: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDFExpand(algorithm=SHA256(), length=length, info=info).derive(prk)


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def mac(key: bytes, data: bytes) -> bytes:
    return hmac.digest(key, data, "sha256")


def xor(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right, strict=True))


def traffic_keys(secret: bytes, generation: int, transcript: bytes) -> dict[str, bytes]:
    counter = generation.to_bytes(4, "big")
    values = dict(
        secret=secret,
        key=expand(secret, b"key" + counter),
        iv=expand(secret, b"iv" + counter, 12),
    )
    if generation == 0:
        values["finished_key"] = expand(secret, b"finished")
        values["verify_data"] = mac(values["finished_key"], transcript)
    return values


def record(
    kind: int, keys: dict[str, bytes], sequence: int, plaintext: bytes
) -> bytes:
    header = bytes([kind]) + varint(len(plaintext) + 16)
    nonce = xor(keys["iv"], sequence.to_bytes(12, "big"))
    return header + ChaCha20Poly1305(keys["key"]).encrypt(nonce, plaintext, header)


def datagram(
    secret: bytes, flow_id: int, generation: int, number: int, plaintext: bytes
) -> dict[str, bytes | int]:
    flow = expand(secret, b"flow" + varint(flow_id))
    key = expand(flow, b"key")
    iv = expand(flow, b"iv", 12)
    header = b"\x81" + varint(flow_id) + varint(generation) + number.to_bytes(4, "big")
    nonce = xor(iv, number.to_bytes(12, "big"))
    return dict(
        generation=generation,
        packet_number=number,
        secret=secret,
        flow_secret=flow,
        flow_key=key,
        flow_iv=iv,
        plaintext=plaintext,
        encoded=header + ChaCha20Poly1305(key).encrypt(nonce, plaintext, header),
    )


def write_vectors(
    path: Path, tables: Iterable[tuple[str, Mapping[str, bytes | str | int]]]
) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as out:
        for index, (table, values) in enumerate(tables):
            if index:
                print(file=out)
            print(f"[{table}]", file=out)
            for key, value in values.items():
                if isinstance(value, bytes):
                    value = value.hex()
                if isinstance(value, str):
                    value = f'"{value}"'
                print(f"{key} = {value}", file=out)


def main() -> None:
    directory = Path(__file__).resolve().parent
    ipv4 = bytes.fromhex("45000014000000004001f6e5c0000202c0000201")
    ipv6 = bytes.fromhex(
        "6000000000003b4020010db800000000000000000000000220010db8000000000000000000000001"
    )
    join_group = bytes.fromhex("000101ef0102030000")
    data = bytes.fromhex("0601040568656c6c6f")
    ping = bytes.fromhex("010000080102030405060708")
    second_ping = bytes.fromhex("01000008090a0b0c0d0e0f10")
    close = bytes.fromhex("0200")
    tcp_request = bytes.fromhex("010104c000020101bb")
    ip_ok = bytes.fromhex("0000000110020205000301010507011801c0000202")
    varint_values = (0, 63, 64, 16383, 16384, 2**30 - 1, 2**30, 2**62 - 1)

    write_vectors(
        directory / "wire.toml",
        [
            *[("[varint]", dict(value=n, encoded=varint(n))) for n in varint_values],
            ("frame.data_fin", dict(stream_id=4, payload=b"hello", encoded=data)),
            ("frame.ping", dict(nonce=ping[4:], encoded=ping)),
            ("record.handshake_close", dict(code=2, body=close, encoded=b"\x07" + field(close))),
            ("service.tcp_request", dict(host="192.0.2.1", port=443, encoded=tcp_request)),
            ("service.ip_ok", dict(flow_id=1, mtu=1280, address="192.0.2.2/24", encoded=ip_ok)),
            ("ip_capsule.ipv4", dict(mtu=1280, packet=ipv4, encoded=field(ipv4))),
            ("ip_capsule.ipv6", dict(mtu=1280, packet=ipv6, encoded=field(ipv6))),
            ("ip_capsule.join_group", dict(mtu=1280, group="239.1.2.3", encoded=field(join_group))),
        ],
    )

    client_private = bytes(range(32))
    server_private = bytes(range(32, 64))
    identity_seed = bytes(range(64, 96))
    client_nonce = bytes(range(96, 128))
    server_nonce = bytes(range(128, 160))
    client_key = x25519.X25519PrivateKey.from_private_bytes(client_private)
    server_key = x25519.X25519PrivateKey.from_private_bytes(server_private)
    identity = ed25519.Ed25519PrivateKey.from_private_bytes(identity_seed)
    client_public = client_key.public_key().public_bytes_raw()
    server_public = server_key.public_key().public_bytes_raw()
    identity_public = identity.public_key().public_bytes_raw()
    server_key_id = sha256(identity_public)
    params = bytes.fromhex("0604000004b008080000000000000005")
    server_params = params + bytes.fromhex("0b06030100010000")
    client_hello = (
        bytes.fromhex("010001000001") + client_nonce + client_public
        + server_key_id + bytes(34) + field(params) + b"\x00"
    )
    server_prefix = (
        bytes.fromhex("01000001") + server_nonce + server_public + b"\x00" + field(server_params)
    )
    signature = identity.sign(b"rin-sh-v1" + sha256(client_hello) + server_prefix)
    server_hello = server_prefix + signature
    shared = client_key.exchange(server_key.public_key())
    transcript = sha256(client_hello + server_hello)
    prk = mac(transcript, shared)
    c2s = expand(prk, b"rin c2s")
    s2c = expand(prk, b"rin s2c")
    c2s_initial = traffic_keys(c2s, 0, transcript)
    s2c_initial = traffic_keys(s2c, 0, transcript)
    c2s_updated = traffic_keys(expand(c2s, b"next"), 1, transcript)
    datagram_initial = expand(c2s, b"datagram")
    datagram_updated = expand(datagram_initial, b"next")
    flow_id = 64
    update = (1).to_bytes(4, "big")

    write_vectors(
        directory / "rin-sec.toml",
        [
            ("input", dict(
                version=256, cipher_suite=1, client_ephemeral_private=client_private,
                server_ephemeral_private=server_private, server_identity_seed=identity_seed,
                client_nonce=client_nonce, server_nonce=server_nonce,
                client_params=params, server_params=server_params,
            )),
            ("handshake", dict(
                client_ephemeral_public=client_public, server_ephemeral_public=server_public,
                server_identity_public=identity_public, server_key_id=server_key_id,
                client_hello_body=client_hello, client_hello_record=b"\x01" + field(client_hello),
                server_hello_body=server_hello, server_hello_record=b"\x02" + field(server_hello),
                server_signature=signature,
            )),
            ("schedule", dict(shared_secret=shared, transcript_hash=transcript, traffic_prk=prk)),
            ("schedule.c2s_0", c2s_initial),
            ("schedule.s2c_0", s2c_initial),
            ("schedule.c2s_1", c2s_updated),
            ("record.server_finished", dict(
                direction="s2c", generation=0, sequence=0, plaintext=s2c_initial["verify_data"],
                encoded=record(3, s2c_initial, 0, s2c_initial["verify_data"]),
            )),
            ("record.client_finished", dict(
                direction="c2s", generation=0, sequence=0, plaintext=c2s_initial["verify_data"],
                encoded=record(3, c2s_initial, 0, c2s_initial["verify_data"]),
            )),
            ("record.client_application", dict(
                direction="c2s", generation=0, sequence=1, plaintext=ping,
                encoded=record(4, c2s_initial, 1, ping),
            )),
            ("record.client_key_update", dict(
                direction="c2s", generation=0, sequence=2, plaintext=update,
                encoded=record(5, c2s_initial, 2, update),
            )),
            ("record.client_application_after_update", dict(
                direction="c2s", generation=1, sequence=0, plaintext=second_ping,
                encoded=record(4, c2s_updated, 0, second_ping),
            )),
            ("datagram", dict(direction="c2s", flow_id=flow_id)),
            ("datagram.before_update", datagram(datagram_initial, flow_id, 0, 0, ipv4)),
            ("datagram.before_update_next_packet", datagram(datagram_initial, flow_id, 0, 1, ipv6)),
            ("datagram.after_update", datagram(datagram_updated, flow_id, 1, 0, ipv6)),
        ],
    )


if __name__ == "__main__":
    main()
