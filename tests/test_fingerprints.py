"""Known algorithm vectors and serialization of real ClientHello observations."""
import base64
import json
from pathlib import Path

import pytest

from mitmcloak.capture import ClientHelloInfo, is_grease, parse_client_hello
from mitmcloak.fingerprints import client_hello_record, fingerprint_client_hello


def _u16(values):
    return b"".join(value.to_bytes(2, "big") for value in values)


def _vector16(values):
    value = _u16(values)
    return len(value).to_bytes(2, "big") + value


def _alpn(values):
    value = b"".join(bytes([len(item)]) + item for item in values)
    return len(value).to_bytes(2, "big") + value


def _hello(ciphers, extensions, version=0x0303, record_version=0x0301):
    extension_bytes = b"".join(
        kind.to_bytes(2, "big") + len(value).to_bytes(2, "big") + value
        for kind, value in extensions
    )
    body = (version.to_bytes(2, "big") + b"\x00" * 32 + b"\x00"
            + _vector16(ciphers) + b"\x01\x00"
            + len(extension_bytes).to_bytes(2, "big") + extension_bytes)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return (b"\x16" + record_version.to_bytes(2, "big")
            + len(handshake).to_bytes(2, "big") + handshake)


def _foxio_vector():
    # Published complete example, not a value derived from the implementation:
    # https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md#example
    ciphers = [int(value, 16) for value in (
        "1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035"
    ).split(",")]
    extension_ids = [int(value, 16) for value in (
        "001b,0000,0033,0010,4469,0017,002d,000d,0005,0023,0012,002b,ff01,000b,000a,0015"
    ).split(",")]
    signatures = [int(value, 16) for value in
                  "0403,0804,0401,0503,0805,0501,0806,0601".split(",")]
    payloads = {
        10: _vector16([29, 23, 24]),
        11: b"\x01\x00",
        13: _vector16(signatures),
        16: _alpn([b"h2", b"http/1.1"]),
        43: b"\x04\x03\x04\x03\x03",
    }
    return ciphers, [(kind, payloads.get(kind, b"")) for kind in extension_ids]


@pytest.mark.parametrize("raw,expected", [
    ("769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0",
     "ada70206e40642a3e4461f35503241d5"),
    ("769,4-5-10-9-100-98-3-6-19-18-99,,,", "de350869b8c85de67a350c8d186f11e6"),
])
def test_salesforce_ja3_vectors(raw, expected):
    # https://github.com/salesforce/ja3#how-it-works
    parts = raw.split(",")
    info = ClientHelloInfo(
        raw=b"", ja3=raw,
        extension_order=tuple(int(value) for value in parts[2].split("-") if value),
    )
    result = fingerprint_client_hello(info, "tcp")
    assert result["ja3_hash"] == expected
    assert result["ja3n_hash"] == expected  # Both examples already sort extensions.


def test_foxio_ja4_known_vector_from_client_hello():
    ciphers, extensions = _foxio_vector()
    info = parse_client_hello(_hello(ciphers, extensions))
    result = fingerprint_client_hello(info, "tcp")
    assert result["ja4"] == "t13d1516h2_8daaf6152771_e5627efa2ab1"
    assert result["ja4_r"] == (
        "t13d1516h2_"
        "002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_"
        "0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01_"
        "0403,0804,0401,0503,0805,0501,0806,0601"
    )
    # SNI presence is an extension property, not whether the hook supplied a hostname.
    assert info.sni is None
    assert result["inputs"]["sni_extension"] is True
    assert result["inputs"]["legacy_version"] == 0x0303
    assert result["inputs"]["ja4_version"] == 0x0304


def test_extension_permutation_changes_ja3_but_not_ja3n_or_ja4():
    ciphers, extensions = _foxio_vector()
    first = fingerprint_client_hello(parse_client_hello(_hello(ciphers, extensions)))
    second = fingerprint_client_hello(parse_client_hello(_hello(ciphers, extensions[::-1])))
    assert first["ja3_hash"] != second["ja3_hash"]
    assert first["ja3n_hash"] == second["ja3n_hash"]
    assert first["ja4"] == second["ja4"]
    assert first["inputs"]["extensions"] == second["inputs"]["extensions"][::-1]


def test_signature_order_is_not_sorted():
    ciphers, extensions = _foxio_vector()
    first = fingerprint_client_hello(parse_client_hello(_hello(ciphers, extensions)))
    changed = [(kind, _vector16([0x0804, 0x0403]) if kind == 13 else value)
               for kind, value in extensions]
    reverse = [(kind, _vector16([0x0403, 0x0804]) if kind == 13 else value)
               for kind, value in extensions]
    second = fingerprint_client_hello(parse_client_hello(_hello(ciphers, changed)))
    third = fingerprint_client_hello(parse_client_hello(_hello(ciphers, reverse)))
    assert first["ja3"] == second["ja3"] == third["ja3"]
    assert second["ja4"] != third["ja4"]
    assert second["inputs"]["ja4_extension_input"].endswith("_0804,0403")


def test_foxio_extension_hash_without_signature_algorithms():
    ciphers, extensions = _foxio_vector()
    # FoxIO's no-signatures example keeps the same extension IDs but supplies no
    # signature-algorithm values. Its documented JA4_c is 6d807ffa2a79.
    extensions = [(kind, b"\x00\x00" if kind == 13 else value)
                  for kind, value in extensions]
    result = fingerprint_client_hello(parse_client_hello(_hello(ciphers, extensions)))
    assert result["ja4"] == "t13d1516h2_8daaf6152771_6d807ffa2a79"
    assert "_" not in result["inputs"]["ja4_extension_input"]


def test_ja3n_only_sorts_extensions():
    ciphers, extensions = _foxio_vector()
    first = fingerprint_client_hello(parse_client_hello(_hello(ciphers, extensions)))
    second = fingerprint_client_hello(parse_client_hello(_hello(ciphers[::-1], extensions)))
    assert first["ja3n_hash"] != second["ja3n_hash"]
    assert first["ja4"] == second["ja4"]


def test_grease_does_not_affect_fingerprints_but_is_retained_in_inputs():
    ciphers, extensions = _foxio_vector()
    original = fingerprint_client_hello(parse_client_hello(_hello(ciphers, extensions)))
    changed = []
    for kind, value in extensions:
        if kind == 13:
            value = _vector16([0x2A2A] + [int.from_bytes(value[i:i + 2], "big")
                                        for i in range(2, len(value), 2)])
        if kind == 43:
            value = b"\x06\x3a\x3a\x03\x04\x03\x03"
        changed.append((kind, value))
    info = parse_client_hello(_hello([0x0A0A] + ciphers, [(0x1A1A, b"")] + changed))
    result = fingerprint_client_hello(info)
    assert result["ja3"] == original["ja3"]
    assert result["ja4"] == original["ja4"]
    assert result["inputs"]["cipher_suites"][0] == 0x0A0A
    assert result["inputs"]["extensions"][0] == 0x1A1A
    assert result["inputs"]["signature_algorithms"][0] == 0x2A2A


@pytest.mark.parametrize("value", [0x1A2A, 0xAA1A, -1, 0x10A0A])
def test_non_grease_values_are_not_dropped(value):
    assert not is_grease(value)


def test_all_sixteen_grease_values():
    assert all(is_grease(value * 0x101) for value in range(0x0A, 0x100, 0x10))


@pytest.mark.parametrize("alpn,token", [
    (b"", "00"), (b"h2", "h2"), (b"http/1.1", "h1"), (b"a", "aa"),
    (b"\xab", "ab"), (b"\x20", "20"), (b"\xab\xcd", "ad"),
    (b"\x20\x61", "21"), (b"\x30\xab", "3b"), (b"\x61\x20", "60"),
    (b"\x30\x31\xab\xcd", "3d"), (b"\x30\xab\xcd\x31", "01"),
])
def test_foxio_alpn_byte_vectors(alpn, token):
    info = parse_client_hello(_hello([0x1301], [(16, _alpn([alpn]))]))
    assert info.alpn_bytes == [alpn]
    result = fingerprint_client_hello(info)
    assert result["ja4"].split("_")[0].endswith(token)
    assert result["inputs"]["alpn_hex"] == [alpn.hex()]


def test_explicit_transport_wins_over_alpn_inference():
    info = parse_client_hello(_hello([0x1301], [(16, _alpn([b"h3"]))]))
    assert fingerprint_client_hello(info, "tcp")["ja4"].startswith("t")
    assert fingerprint_client_hello(info, "udp")["ja4"].startswith("q")
    assert fingerprint_client_hello(info, "quic")["inputs"]["transport"] == "quic"
    assert fingerprint_client_hello(info)["inputs"]["transport_source"] == "inferred"


def test_tls_version_comes_from_client_hello_not_record():
    info = parse_client_hello(_hello([0x002F], [], version=0x0301, record_version=0x0303))
    assert fingerprint_client_hello(info)["ja4"].startswith("t10i010000_")
    unknown = parse_client_hello(_hello([], [], version=0x1234))
    assert fingerprint_client_hello(unknown)["ja4"] == "t00i000000_000000000000_000000000000"


def test_empty_hash_fields_do_not_hash_empty_strings():
    info = parse_client_hello(_hello([], [(0, b""), (16, _alpn([]))]))
    assert fingerprint_client_hello(info)["ja4"] == "t12d000200_000000000000_000000000000"


def test_counts_cap_at_99_and_scsv_is_counted():
    ciphers = list(range(100)) + [0x00FF, 0x5600]
    extensions = [(0x1000 + n, b"") for n in range(100)]
    result = fingerprint_client_hello(parse_client_hello(_hello(ciphers, extensions)))
    assert result["ja4"].startswith("t12i999900_")
    assert "00ff" in result["inputs"]["ja4_cipher_input"]
    assert "5600" in result["inputs"]["ja4_cipher_input"]


def test_hello_record_preserves_bytes_and_is_json_serializable():
    ciphers, extensions = _foxio_vector()
    raw = _hello(ciphers, extensions)
    record = client_hello_record(parse_client_hello(raw), "tcp")
    decoded = json.loads(json.dumps(record))
    assert base64.b64decode(decoded["raw_client_hello"]) == raw
    assert decoded["raw_format"] == "synthetic_tls_record"
    assert decoded["body_offset"] == 9
    assert decoded["raw_length"] == len(raw)
    assert decoded["handshake_length"] == len(raw) - 9
    assert decoded["fingerprints"]["ja4"] == "t13d1516h2_8daaf6152771_e5627efa2ab1"


def test_real_chromium_connections_keep_their_own_hello_and_ja3():
    data = json.loads((Path(__file__).parents[1] / "mitmcloak/data/client_hellos.json").read_text())
    records = [client_hello_record(parse_client_hello(base64.b64decode(
        data[name]["client_hello_b64"]
    )), "tcp") for name in (
        "chromium-150-boringssl", "chromium-150-boringssl-second-connection",
    )]
    assert records[0]["raw_client_hello"] != records[1]["raw_client_hello"]
    assert records[0]["fingerprints"]["ja3_hash"] != records[1]["fingerprints"]["ja3_hash"]
    assert records[0]["fingerprints"]["ja3n_hash"] == records[1]["fingerprints"]["ja3n_hash"]
    assert records[0]["fingerprints"]["ja4"] == records[1]["fingerprints"]["ja4"]


@pytest.mark.parametrize("cut", [0, 5, 8, 38, 42, -1])
def test_truncated_hello_is_rejected(cut):
    raw = _hello([0x1301], [(16, _alpn([b"h2"]))])
    with pytest.raises(ValueError):
        parse_client_hello(raw[:cut])


def test_truncated_extension_vector_is_rejected():
    raw = bytearray(_hello([0x1301], [(16, _alpn([b"h2"]))]))
    # Keep the outer lengths valid while making the ALPN list itself incomplete.
    raw[-5:-3] = b"\x00\x04"
    with pytest.raises(ValueError, match="ALPN"):
        parse_client_hello(bytes(raw))
