# Copyright (c) 2026 Rin contributors
# SPDX-License-Identifier: AGPL-3.0-only
# Additional terms under Section 7: see COPYRIGHT.md.

import argparse
import io
import json
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import zipfile
from pathlib import Path

from hpack import Decoder

ROOT = Path(__file__).resolve().parents[2]
KNOWN_GAPS = Path(__file__).resolve().with_name("known-gaps.txt")
VERSIONS_URL = (
    "https://googlechromelabs.github.io/chrome-for-testing/"
    "last-known-good-versions-with-downloads.json"
)
DISCOVERY_PATH = "/.well-known/rin"
CAPTURE_TIMEOUT = 60
DATA, HEADERS, SETTINGS, WINDOW_UPDATE = 0, 1, 4, 8
ACK, END_STREAM, END_HEADERS, PADDED, PRIORITY = 0x1, 0x1, 0x4, 0x8, 0x20
TRUST_ANCHORS = 0xCA34
UNSTABLE_EXTENSIONS = {0x0015, 0x0029, TRUST_ANCHORS}


def frame(kind, flags, stream, payload=b""):
    head = len(payload).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big")
    return head + payload


def number(data):
    return int.from_bytes(data, "big")


def words(data):
    return [number(data[index : index + 2]) for index in range(0, len(data), 2)]


def is_grease(value):
    return value & 0x0F0F == 0x0A0A and value >> 8 == value & 0xFF


def listed(values):
    return ",".join(f"{value:04x}" for value in values if not is_grease(value))


class Server:
    def __init__(self, directory):
        self.certificate = directory / "cert.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
             "-nodes", "-keyout", directory / "key.pem", "-out", self.certificate, "-days", "1",
             "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
             "-addext", "basicConstraints=critical,CA:FALSE"],
            check=True,
            capture_output=True,
        )
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(self.certificate, directory / "key.pem")
        self.context.set_alpn_protocols(["h2"])
        self.captured = None
        self.arrived = threading.Event()
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(connection,), daemon=True).start()

    def handle(self, connection):
        try:
            peek = socket.MSG_PEEK | socket.MSG_WAITALL
            size = 5 + number(connection.recv(5, peek)[3:5])
            hello = connection.recv(size, peek)
            with self.context.wrap_socket(connection, server_side=True) as stream:
                self.serve(stream, hello)
        except (ssl.SSLError, OSError):
            pass

    def serve(self, stream, hello):
        reader = stream.makefile("rb")
        reader.read(24)
        stream.sendall(frame(SETTINGS, 0, 0))
        decoder = Decoder()
        preamble = {"hello": hello, "frames": []}
        while len(head := reader.read(9)) == 9:
            kind, flags, ident = head[3], head[4], number(head[5:])
            payload = reader.read(number(head[:3]))
            if kind == SETTINGS and not flags & ACK:
                preamble["frames"].append("settings")
                preamble["settings"] = ",".join(
                    f"{number(payload[index:index + 2])}:{number(payload[index + 2:index + 6])}"
                    for index in range(0, len(payload), 6)
                )
                stream.sendall(frame(SETTINGS, ACK, 0))
            elif kind == WINDOW_UPDATE and ident == 0 and "headers" not in preamble["frames"]:
                preamble["frames"].append("window_update")
                preamble["window_update"] = str(number(payload))
            elif kind == HEADERS:
                preamble["frames"].append("headers")
                self.request(stream, preamble, decoder, flags, ident, payload)

    def request(self, stream, preamble, decoder, flags, ident, payload):
        if flags & PADDED:
            payload = payload[1 : len(payload) - payload[0]]
        priority = "none"
        if flags & PRIORITY:
            dependency = number(payload[:4])
            priority = (f"exclusive={dependency >> 31} stream={dependency & 0x7FFFFFFF} "
                        f"weight={payload[4]}")
            payload = payload[5:]
        headers = decoder.decode(payload)
        path = dict(headers)[":path"]
        if path == DISCOVERY_PATH and self.captured is None:
            frames = preamble["frames"][: preamble["frames"].index("headers")]
            self.captured = dict(preamble, frames=frames, headers=headers,
                                 priority=priority, flags=flags)
            self.arrived.set()
        content_type, body = b"application/json", b"{}"
        if path == "/":
            content_type = b"text/html"
            body = f"<script>fetch('{DISCOVERY_PATH}')</script>".encode()
        block = b"\x88\x0f\x10" + bytes([len(content_type)]) + content_type
        stream.sendall(frame(HEADERS, END_HEADERS, ident, block)
                       + frame(DATA, END_STREAM, ident, body))

    def wait(self):
        if not self.arrived.wait(CAPTURE_TIMEOUT):
            raise SystemExit("no discovery request was captured")
        captured, self.captured = self.captured, None
        self.arrived.clear()
        return captured

    def close(self):
        self.listener.close()


def parse_hello(record):
    body = record[9:]
    offset = 34
    offset += 1 + body[offset]
    length = number(body[offset : offset + 2])
    ciphers = words(body[offset + 2 : offset + 2 + length])
    offset += 2 + length
    offset += 1 + body[offset]
    end = offset + 2 + number(body[offset : offset + 2])
    offset += 2
    extensions = {}
    while offset < end:
        kind = number(body[offset : offset + 2])
        size = number(body[offset + 2 : offset + 4])
        extensions[kind] = body[offset + 4 : offset + 4 + size]
        offset += 4 + size
    return number(body[:2]), ciphers, extensions


def describe_tls(record):
    version, ciphers, extensions = parse_hello(record)
    kinds = [kind for kind in extensions if not is_grease(kind)]
    result = {
        "tls.legacy_version": f"{version:04x}",
        "tls.ciphers": listed(ciphers),
        "tls.grease": str(any(map(is_grease, ciphers)) and any(map(is_grease, extensions))),
        "tls.extensions": listed(sorted(set(kinds) - UNSTABLE_EXTENSIONS)),
        "tls.trust_anchors": "present" if TRUST_ANCHORS in extensions else "absent",
    }
    for name, kind in [("status_request", 0x0005), ("ec_point_formats", 0x000B),
                       ("alpn", 0x0010), ("compression", 0x001B), ("session_ticket", 0x0023),
                       ("psk_modes", 0x002D), ("renegotiation", 0xFF01)]:
        result[f"tls.{name}"] = extensions.get(kind, b"").hex()
    for kind in (0x4469, 0x44CD):
        if kind in extensions:
            result["tls.alps"] = f"{kind:04x}:{extensions[kind].hex()}"
    result["tls.groups"] = listed(words(extensions[0x000A][2:]))
    result["tls.signature_algorithms"] = listed(words(extensions[0x000D][2:]))
    result["tls.versions"] = listed(words(extensions[0x002B][1:]))
    shares, offset = [], 2
    while offset < len(extensions[0x0033]):
        group = number(extensions[0x0033][offset : offset + 2])
        size = number(extensions[0x0033][offset + 2 : offset + 4])
        if not is_grease(group):
            shares.append(f"{group:04x}:{size}")
        offset += 4 + size
    result["tls.key_shares"] = ",".join(shares)
    return result


def normalize_header(name, value, port):
    value = value.replace(str(port), "PORT").replace("HeadlessChrome/", "Chrome/")
    if name == "user-agent":
        return re.sub(r"Chrome/\d+\.", "Chrome/N.", value)
    if name == "sec-ch-ua":
        brands = re.findall(r'"([^"]*)";v="\d+"', value)
        return ",".join(brand for brand in brands if brand == "Chromium")
    return value


def describe(captured, port):
    result = describe_tls(captured["hello"])
    result["h2.preamble"] = ",".join(captured["frames"])
    result["h2.settings"] = captured.get("settings", "")
    result["h2.window_update"] = captured.get("window_update", "")
    result["h2.priority"] = captured["priority"]
    result["h2.flags"] = hex(captured["flags"])
    result["h2.header_order"] = ",".join(name for name, _ in captured["headers"])
    for name, value in captured["headers"]:
        result[f"h2.header.{name}"] = normalize_header(name, value, port)
    return result


def claimed_major(captured):
    agent = dict(captured["headers"]).get("user-agent", "")
    match = re.search(r"Chrome/(\d+)\.", agent)
    return match.group(1) if match else "none"


def download_chrome(directory):
    with urllib.request.urlopen(VERSIONS_URL, timeout=60) as response:
        stable = json.load(response)["channels"]["Stable"]
    url = next(item["url"] for item in stable["downloads"]["chrome"]
               if item["platform"] == "linux64")
    if not url.startswith("https://storage.googleapis.com/"):
        raise SystemExit(f"unexpected download location: {url}")
    with urllib.request.urlopen(url, timeout=600) as response:
        archive = zipfile.ZipFile(io.BytesIO(response.read()))
    for entry in archive.infolist():
        extracted = Path(archive.extract(entry, directory))
        mode = (entry.external_attr >> 16) & 0o777
        if mode and not entry.is_dir():
            extracted.chmod(mode)
    return directory / "chrome-linux64" / "chrome"


def capture_chrome(chrome, server, directory):
    process = subprocess.Popen(
        [chrome, "--headless=new", f"--user-data-dir={directory / 'profile'}", "--no-sandbox",
         "--ignore-certificate-errors", "--no-first-run", "--disable-field-trial-config",
         "--disable-gpu", "--lang=en-US", f"https://localhost:{server.port}/"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        return server.wait()
    finally:
        process.kill()
        process.wait()
        time.sleep(1)


def capture_rin(rin, server, directory):
    config = directory / "config.json"
    config.write_text(json.dumps({
        "carrier": "websocket",
        "trust": {"mode": "origin", "discovery": f"https://localhost:{server.port}"},
        "auth": {"method": "anonymous"},
        "ca_file": server.certificate.name,
    }))
    subprocess.run([rin, "resolve", config], capture_output=True, timeout=CAPTURE_TIMEOUT)
    return server.wait()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--chrome", type=Path)
    parser.add_argument("--rin", type=Path, default=ROOT / "target" / "debug" / "rin")
    parser.add_argument("--update", action="store_true")
    arguments = parser.parse_args()

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temporary:
        directory = Path(temporary)
        chrome = arguments.chrome or download_chrome(directory / "download")
        version = subprocess.run([chrome, "--version"], capture_output=True, text=True,
                                 check=True).stdout.strip()
        major = re.search(r"(\d+)\.\d+\.\d+\.\d+", version).group(1)
        server = Server(directory)
        chrome_capture = capture_chrome(chrome, server, directory)
        rin_capture = capture_rin(arguments.rin.resolve(), server, directory)
        server.close()

    expected = describe(chrome_capture, server.port)
    actual = describe(rin_capture, server.port)
    expected["version"], actual["version"] = major, claimed_major(rin_capture)
    drift = [
        f"{key}: chrome={expected.get(key, '<missing>')} rin={actual.get(key, '<missing>')}"
        for key in sorted(expected.keys() | actual.keys())
        if expected.get(key) != actual.get(key)
    ]

    print(version)
    if arguments.update:
        header = KNOWN_GAPS.read_text().splitlines()[:3]
        KNOWN_GAPS.write_text("\n".join(header + drift) + "\n")
        print(f"recorded {len(drift)} gaps")
        return 0
    known = {line for line in KNOWN_GAPS.read_text().splitlines() if not line.startswith("#")}
    for line in drift:
        print(f"{'known' if line in known else 'DRIFT'}  {line}")
    for line in sorted(known - set(drift)):
        print(f"stale  {line}")
    return 1 if set(drift) - known else 0


if __name__ == "__main__":
    sys.exit(main())
