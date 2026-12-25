#!/usr/bin/env python3
"""Verify release keys and the three production Privacy Mask packages."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[2]
SPECS = ("native-linux-amd64", "external-linux-amd64", "external-linux-arm64")
KEY_ID = "microdog-privacy-mask"
PLUGIN_PATH = "github.com/Wei-Shaw/sub2api/plugins/privacy-mask/cmd/privacy-mask"
ED25519_SPKI = bytes.fromhex("302a300506032b6570032100")
LICENSES = {
    "LICENSE": ROOT / "LICENSE",
    "COPYING": ROOT / "COPYING",
    "LICENSE.magpie": ROOT / "backend/pkg/masking/LICENSE.magpie",
    "LICENSE.bip39": ROOT / "backend/pkg/masking/LICENSE.bip39",
}


class VerificationError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise VerificationError(message)


def run(command):
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    require(result.returncode == 0, "A verification tool rejected its input.")
    return result.stdout


def public_key():
    require(os.environ.get("PLUGIN_KEY_ID") == KEY_ID, "Unexpected publisher key ID.")
    with open(os.environ["PLUGIN_PUBLIC_KEY"], "rb") as source:
        encoded = source.read(1025)
    require(len(encoded) <= 1024, "Publisher public key file exceeds its size limit.")
    raw = base64.b64decode(encoded.strip(), validate=True)
    require(len(raw) == 32, "Publisher public key must contain a base64 raw 32-byte Ed25519 key.")
    return ED25519_SPKI + raw


def check_keys(public):
    with open(os.environ["PLUGIN_SIGNING_KEY"], "rb") as source:
        private = source.read((64 << 10) + 1)
    require(len(private) <= 64 << 10, "Signing key file exceeds its size limit.")
    require(
        private.splitlines()[:1] == [b"-----BEGIN PRIVATE KEY-----"]
        and private.rstrip().endswith(b"-----END PRIVATE KEY-----"),
        "Signing key must be unencrypted PKCS#8 PEM.",
    )
    derived = run([
        "openssl", "pkey", "-in", os.environ["PLUGIN_SIGNING_KEY"],
        "-passin", "pass:", "-pubout", "-outform", "DER",
    ])
    require(derived == public, "Signing key does not match the separate publisher public key.")


def check_binary(binary, variant, arch):
    info = json.loads(run(["go", "version", "-m", "-json", str(binary)]))
    require(info.get("Path") == PLUGIN_PATH, "Runtime Go command metadata does not match Privacy Mask.")
    settings = {entry["Key"]: entry["Value"] for entry in info.get("Settings", [])}
    require(
        settings.get("GOOS") == "linux" and settings.get("GOARCH") == arch
        and settings.get("CGO_ENABLED") == "0" and settings.get("-buildmode") == "exe"
        and settings.get("-trimpath") == "true",
        "Runtime Go platform or build flags do not match the release target.",
    )
    tags = set(filter(None, re.split(r"[,\s]+", settings.get("-tags", ""))))
    require(tags == ({"privacy_portable"} if variant == "external" else set()),
            "Runtime Go tags do not match the package variant.")
    with binary.open("rb") as source:
        header = source.read(64)
        require(len(header) == 64 and header[:6] == b"\x7fELF\x02\x01", "Runtime must be a little-endian ELF64 executable.")
        file_type, machine = struct.unpack_from("<HH", header, 16)
        require(file_type in (2, 3) and machine == {"amd64": 62, "arm64": 183}[arch],
                "Runtime ELF architecture does not match its target.")
        offset = struct.unpack_from("<Q", header, 32)[0]
        entry_size, count = struct.unpack_from("<HH", header, 54)
        require(entry_size == 56 and count <= 128, "Runtime ELF program headers are invalid.")
        interpreters = []
        for index in range(count):
            source.seek(offset + index * entry_size)
            program = source.read(entry_size)
            require(len(program) == entry_size, "Runtime ELF program header is truncated.")
            if struct.unpack_from("<I", program)[0] == 3:
                start = struct.unpack_from("<Q", program, 8)[0]
                size = struct.unpack_from("<Q", program, 32)[0]
                require(size <= 4096, "Runtime ELF interpreter exceeds its size limit.")
                source.seek(start)
                interpreters.append(source.read(size))
    expected = [b"/lib64/ld-linux-x86-64.so.2\x00"] if variant == "native" else []
    require(interpreters == expected, "Runtime ELF interpreter does not match its variant.")


def check_build_metadata(script, variant):
    native = "true" if variant == "native" else "false"
    prefix = f"globalThis.privacyMaskNative = {native};\nglobalThis.privacyMaskCategories = ".encode()
    require(script.startswith(prefix) and script.endswith(b";\n"),
            "Package UI build metadata does not match its variant.")
    # Only JSON may follow the second assignment, never executable code.
    catalog = script[len(prefix):-2]
    categories = json.loads(catalog.decode("utf-8"))
    require(isinstance(categories, list) and categories, "Package UI category catalog is missing.")
    kinds = set()
    for entry in categories:
        require(isinstance(entry, dict) and set(entry) == {"kind", "group", "label", "enabled", "rule", "models"},
                "Unexpected category metadata fields.")
        kind, models = entry["kind"], entry["models"]
        require(
            isinstance(kind, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,31}", kind) and kind not in kinds
            and entry["group"] in ("secrets", "personal", "infrastructure", "custom")
            and isinstance(entry["label"], str) and entry["label"].strip()
            and isinstance(entry["enabled"], bool) and isinstance(entry["rule"], bool)
            and (models is None or isinstance(models, list)
                 and all(model in ("astrlink-guard", "privacy-filter") for model in models)),
            "Invalid or duplicate category in package UI.",
        )
        kinds.add(kind)
    return catalog


def check_package(path, spec, public, work):
    variant, target = spec.split("-", 1)
    arch = target.removeprefix("linux-")
    runtime = f"runtimes/{target}/privacy-mask"
    payloads = {runtime, "ui/index.html", "ui/i18n.js", "ui/app.js", "ui/style.css", "ui/build.js", *LICENSES}
    expected_entries = payloads | {"manifest.json", "signature.json"}
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        require(len(entries) == len(expected_entries) and {entry.filename for entry in entries} == expected_entries,
                "Package must contain exactly the declared runtime, UI, licenses, manifest and signature.")
        for entry in entries:
            limit = 128 << 20 if entry.filename == runtime else 1 << 20
            require(0 < entry.file_size <= limit and not entry.flag_bits & 1,
                    "Package entry is empty, oversized or encrypted.")
            mode = entry.external_attr >> 16
            require(stat.S_ISREG(mode) and stat.S_IMODE(mode) == (0o755 if entry.filename == runtime else 0o644),
                    "Package entry has incorrect file mode.")
        manifest_raw = archive.read("manifest.json")
        manifest = json.loads(manifest_raw)
        signature = json.loads(archive.read("signature.json"))
        require(signature.get("algorithm") == "ed25519" and signature.get("key_id") == KEY_ID,
                "Package signature has an unexpected algorithm or publisher ID.")
        signature_raw = base64.b64decode(signature["signature"], validate=True)
        require(len(signature_raw) == 64, "Package signature must be a 64-byte Ed25519 signature.")
        (work / "manifest.json").write_bytes(manifest_raw)
        (work / "signature.bin").write_bytes(signature_raw)
        run([
            "openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
            "-inkey", str(public), "-sigfile", str(work / "signature.bin"),
            "-in", str(work / "manifest.json"),
        ])
        require(
            manifest.get("schema_version") == 1 and manifest.get("id") == "microdog.privacy-mask"
            and manifest.get("name") == f"Privacy Mask ({variant.title()})"
            and manifest.get("author") == "microdog" and bool(manifest.get("version"))
            and manifest.get("runtimes") == {target: {"path": runtime}}
            and manifest.get("ui") == {"entrypoint": "ui/index.html"}
            and manifest.get("requires") == {
                "sub2api": ">=0.2.32", "plugin_protocol": 1, "content_api": 1, "ui_bridge": 1,
            }
            and manifest.get("capabilities") == [{
                "id": "gateway.content_processor.v1", "platform": "*", "account_type": "*",
            }],
            "Package manifest identity, target or capability flags are incorrect.",
        )
        hashes = manifest.get("files", {})
        require(set(hashes) == payloads, "Signed file list differs from the package payloads.")
        binary = work / "privacy-mask"
        for name in sorted(payloads):
            digest = hashlib.sha256()
            with archive.open(name) as source:
                if name == runtime:
                    with binary.open("wb") as destination:
                        while chunk := source.read(1 << 20):
                            digest.update(chunk)
                            destination.write(chunk)
                else:
                    digest.update(source.read())
            require(digest.hexdigest() == hashes[name], "Package payload SHA-256 verification failed.")
        catalog = check_build_metadata(archive.read("ui/build.js"), variant)
        for name, source in LICENSES.items():
            require(archive.read(name) == source.read_bytes(), "Packaged license differs from its repository source.")
        check_binary(binary, variant, arch)
        return manifest["version"], catalog


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("keys", "packages"))
    parser.add_argument("directory", nargs="?")
    args = parser.parse_args()
    public = public_key()
    if args.mode == "keys":
        require(args.directory is None, "Key validation does not take a package directory.")
        check_keys(public)
        return
    require(args.directory is not None, "Package verification requires a directory.")
    directory = Path(args.directory)
    expected = {f"privacy-mask-{spec}.s2plugin" for spec in SPECS}
    require({entry.name for entry in directory.iterdir()} == expected,
            "Release directory must contain exactly the three production packages.")
    with tempfile.TemporaryDirectory(prefix="sub2api-plugin-verify-") as temporary:
        work = Path(temporary)
        public_file = work / "publisher.der"
        public_file.write_bytes(public)
        builds = {check_package(directory / f"privacy-mask-{spec}.s2plugin", spec, public_file, work) for spec in SPECS}
        require(len(builds) == 1, "Release packages have inconsistent plugin versions or category catalogs.")


if __name__ == "__main__":
    try:
        main()
    except VerificationError as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile, struct.error):
        print("Invalid or unreadable plugin verification input.", file=sys.stderr)
        sys.exit(1)
