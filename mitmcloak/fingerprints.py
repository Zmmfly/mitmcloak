"""Serializable fingerprints of an observed ClientHello, independent of httpcloak.

JA3: https://github.com/salesforce/ja3#how-it-works
JA3N: https://curl-cffi.readthedocs.io/en/latest/impersonate/customize.html
JA4: https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md

JA4 here means the TLS client fingerprint, not the other JA4+ methods. The
implementation follows the published algorithms; no third-party code is vendored.
"""
from __future__ import annotations

import hashlib

from .capture import ClientHelloInfo, is_grease

_VERSIONS = {
    0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10",
    0x0300: "s3", 0x0002: "s2",
}


def _decimal_list(value: str) -> list[int]:
    return [int(part) for part in value.split("-")] if value else []


def _md5(value: str) -> str:
    # MD5 is mandated by JA3. It is an identifier, not a security primitive here.
    return hashlib.md5(value.encode("ascii"), usedforsecurity=False).hexdigest()


def _sha12(value: str) -> str:
    return hashlib.sha256(value.encode("ascii")).hexdigest()[:12]


def _hex_list(values: list[int]) -> str:
    return ",".join(f"{value:04x}" for value in values)


def _alpn_token(protocol: bytes) -> str:
    if not protocol:
        return "00"

    def ascii_alphanumeric(value: int) -> bool:
        return 48 <= value <= 57 or 65 <= value <= 90 or 97 <= value <= 122

    first, last = protocol[0], protocol[-1]
    if ascii_alphanumeric(first) and ascii_alphanumeric(last):
        return chr(first) + chr(last)
    encoded = protocol.hex()
    return encoded[0] + encoded[-1]


def _transport(info: ClientHelloInfo, transport: str | None) -> str:
    if transport is None:
        return "quic" if info.is_quic else "tcp"
    if transport.lower() in ("tcp", "t"):
        return "tcp"
    if transport.lower() in ("quic", "udp", "q"):
        return "quic"
    raise ValueError(f"unsupported ClientHello transport: {transport}")


def fingerprint_client_hello(
    info: ClientHelloInfo, transport: str | None = None,
) -> dict:
    """Return JA3, JA3N, JA4 and the exact inputs needed to audit the hashes.

    ``transport`` should come from mitmproxy's client connection (``tcp`` or
    ``udp`` for QUIC). A standalone caller may omit it, in which case transport
    is inferred from the hello and marked as inferred in the exported inputs.
    The observed extension order is never replaced by a catalogue's stable ID.
    """
    parts = info.ja3.split(",")
    if len(parts) != 5:
        raise ValueError("JA3 requires five comma-separated fields")
    legacy_version = int(parts[0])
    ja3_ciphers = _decimal_list(parts[1])
    ja3_extensions = _decimal_list(parts[2])
    groups = _decimal_list(parts[3])
    point_formats = _decimal_list(parts[4])

    normalized = list(parts)
    normalized[2] = "-".join(str(value) for value in sorted(ja3_extensions))
    ja3n = ",".join(normalized)

    offered_ciphers = list(info.ciphers) if info.ciphers else ja3_ciphers
    offered_extensions = list(info.extension_types or info.extension_order)
    ciphers = [value for value in offered_ciphers if not is_grease(value)]
    extensions = [value for value in offered_extensions if not is_grease(value)]
    signatures = [value for value in info.signature_algorithms if not is_grease(value)]
    versions = [value for value in info.supported_versions if not is_grease(value)]
    # A present but empty supported_versions does not advertise the legacy version.
    version = max(versions, default=0) if 43 in extensions else legacy_version
    protocol = _transport(info, transport)

    alpn_bytes = info.alpn_bytes
    if not alpn_bytes and info.alpn:
        # Compatibility for manually constructed ClientHelloInfo objects. Parsed
        # hellos always retain the original bytes, including non-ASCII protocol IDs.
        alpn_bytes = [value.encode("ascii") for value in info.alpn]
    alpn = _alpn_token(alpn_bytes[0]) if alpn_bytes else "00"
    sni_present = 0 in extensions
    prefix = (
        ("q" if protocol == "quic" else "t")
        + _VERSIONS.get(version, "00")
        + ("d" if sni_present else "i")
        + f"{min(len(ciphers), 99):02d}{min(len(extensions), 99):02d}"
        + alpn
    )

    cipher_input = _hex_list(sorted(ciphers))
    hashed_extensions = sorted(value for value in extensions if value not in (0, 16))
    extension_input = _hex_list(hashed_extensions)
    if signatures:
        extension_input += "_" + _hex_list(signatures)
    cipher_hash = _sha12(cipher_input) if ciphers else "000000000000"
    extension_hash = _sha12(extension_input) if hashed_extensions else "000000000000"

    return {
        "ja3": info.ja3,
        "ja3_hash": _md5(info.ja3),
        "ja3n": ja3n,
        "ja3n_hash": _md5(ja3n),
        "ja4": f"{prefix}_{cipher_hash}_{extension_hash}",
        "ja4_r": f"{prefix}_{cipher_input}_{extension_input}",
        "inputs": {
            "transport": protocol,
            "transport_source": "connection" if transport is not None else "inferred",
            "legacy_version": legacy_version,
            "supported_versions": list(info.supported_versions),
            "ja4_version": version,
            "sni": info.sni,
            "sni_extension": sni_present,
            "cipher_suites": offered_ciphers,
            "extensions": offered_extensions,
            "supported_groups": groups,
            "ec_point_formats": point_formats,
            "signature_algorithms": list(info.signature_algorithms),
            "alpn": list(info.alpn),
            "alpn_hex": [value.hex() for value in alpn_bytes],
            "ja4_alpn": alpn,
            "ja4_cipher_input": cipher_input,
            "ja4_extension_input": extension_input,
        },
    }


def client_hello_record(
    info: ClientHelloInfo, transport: str | None = None,
) -> dict:
    """A JSON/mitmproxy-flow-safe record of a hello from ``tls_clienthello``.

    ``raw_client_hello`` contains one copy of the bytes. mitmproxy reconstructs
    the five-byte TLS record header and four-byte handshake header. Decoding
    Base64 and slicing at ``body_offset`` yields the captured ClientHello body;
    this is not a record of TCP packets or the original TLS record segmentation.
    """
    return {
        "raw_client_hello": info.raw_b64,
        "raw_encoding": "base64",
        "raw_format": "synthetic_tls_record",
        "raw_length": len(info.raw),
        "body_offset": 9,
        "handshake_type": 1,
        "handshake_length": int.from_bytes(info.raw[6:9], "big"),
        "fingerprints": fingerprint_client_hello(info, transport),
    }
