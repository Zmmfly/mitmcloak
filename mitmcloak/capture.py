"""Raw wire parsing for client fingerprints.

Deliberately free of any httpcloak import. Everything here is byte manipulation on
material mitmproxy hands us, so it unit-tests without the cgo library present and can
be reused as a standalone extractor.
"""
from __future__ import annotations

import base64
import hashlib
import struct
from dataclasses import dataclass, field
from typing import Any

H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

# RFC 8879 codepoints, for turning the compress_certificate extension into the names
# httpcloak's preset schema expects.
_CERT_COMP = {1: "zlib", 2: "brotli", 3: "zstd"}

# HPACK representation prefixes (RFC 7541 section 6).
_REPR_INDEXED = "indexed"
_REPR_INCREMENTAL = "incremental"
_REPR_WITHOUT = "without"
_REPR_NEVER = "never"


def is_grease(value: int) -> bool:
    """Only the sixteen reserved RFC 8701 values, 0x0a0a through 0xfafa."""
    return (
        0 <= value <= 0xFFFF
        and (value >> 8) == (value & 0xFF)
        and (value & 0x0F) == 0x0A
    )


def _u16_list(buf: bytes) -> list[int]:
    return [struct.unpack("!H", buf[i:i + 2])[0] for i in range(0, len(buf) - 1, 2)]


@dataclass
class ClientHelloInfo:
    """What a single observed ClientHello tells us."""

    raw: bytes
    """The captured ClientHello wrapped in a TLS record by mitmproxy.

    The record and handshake headers are reconstructed by ``raw_bytes``. This is
    enough to replay the hello, but does not preserve wire record fragmentation.
    """

    ja3: str
    """Human-readable form. Not used for replay, only for display and hashing."""

    extension_order: tuple[int, ...]
    """Extension types in wire order, GREASE stripped. Used to detect permutation."""

    ciphers: tuple[int, ...] = ()
    """Cipher suites in wire order, GREASE included, exactly as offered.

    Kept whole rather than filtered because the offer is replayed verbatim: what
    matters later is which of these the far end could actually select.
    """

    signature_algorithms: list[int] = field(default_factory=list)
    alpn: list[str] = field(default_factory=list)
    cert_compression: list[str] = field(default_factory=list)
    supported_versions: list[int] = field(default_factory=list)
    key_share_curves: int = 0
    record_size_limit: int | None = None
    has_grease: bool = False
    has_psk: bool = False
    """Extension 41. A hello carrying it is a resumption, not a fresh connection."""
    sni: str | None = None
    alpn_bytes: list[bytes] = field(default_factory=list)
    """Original protocol IDs: JA4 must also handle non-ASCII ALPN bytes."""
    extension_types: tuple[int, ...] = ()
    """All extension IDs in captured order, including GREASE, for inspection."""

    @property
    def raw_b64(self) -> str:
        return base64.b64encode(self.raw).decode("ascii")

    def _identity_parts(self, include_alpn: bool) -> list[str]:
        # Extension 0 is server_name, which a client omits when the target is a bare
        # IP and sends when it is a hostname. That is a property of the request, not
        # of the client, so including it would give one client two identities.
        identifying = sorted(e for e in self.extension_order if e != 0)
        parts = [
            self.ja3.split(",")[0],                       # version
            self.ja3.split(",")[1],                       # ciphers, in order
            "-".join(str(x) for x in identifying),
            self.ja3.split(",")[3],                       # curves
            self.ja3.split(",")[4],                       # point formats
            "-".join(str(x) for x in self.signature_algorithms),
            ",".join(self.cert_compression),
            str(self.key_share_curves),
            str(self.record_size_limit),
        ]
        if include_alpn:
            parts.append(",".join(self.alpn))
        return parts

    @property
    def is_quic(self) -> bool:
        """Whether this hello came from a QUIC connection rather than TLS over TCP.

        Extension 57 is quic_transport_parameters, which is meaningless on a TCP
        handshake, and a QUIC client offers only h3 ALPN. Replaying such a hello over
        TCP produces a request no real client could have made, which is worse than
        not mirroring at all.
        """
        if 57 in self.extension_order:
            return True
        return bool(self.alpn) and all(a.startswith("h3") for a in self.alpn)

    @property
    def family_id(self) -> str:
        """Identity of the underlying TLS stack, for matching against known presets.

        Excludes ALPN as well as SNI. Two clients on the same stack that differ only
        in whether they offer h2 still want the same base preset, because the base
        supplies the header block and the H2 defaults rather than the protocol choice.
        On iOS this is the difference between Safari and a system agent, and both are
        Apple's stack.
        """
        return hashlib.sha256("|".join(self._identity_parts(False)).encode()).hexdigest()[:12]

    @property
    def stable_id(self) -> str:
        """Content address for this fingerprint.

        Deliberately NOT a hash of `raw`: the 32-byte random, the session id and the
        key-share public keys differ on every single connection, so hashing the bytes
        would mint a new preset per request. This hashes only the parts that identify
        the client, and pointedly excludes extension ORDER, so a permuting client
        still lands on one identity.
        """
        return hashlib.sha256(
            "|".join(self._identity_parts(True)).encode()
        ).hexdigest()[:12]


def parse_client_hello(raw: bytes, sni: str | None = None) -> ClientHelloInfo:
    """Parse a full TLS record (starting 0x16) into the parts a preset needs.

    Raises ValueError on anything that is not a ClientHello record.
    """
    if len(raw) < 9 or raw[0] != 0x16:
        raise ValueError("not a TLS handshake record")

    record_length = int.from_bytes(raw[3:5], "big")
    if record_length != len(raw) - 5:
        raise ValueError("invalid or truncated TLS record")
    handshake_length = int.from_bytes(raw[6:9], "big")
    if handshake_length != record_length - 4:
        raise ValueError("invalid or truncated ClientHello")

    # Skip record header (5) + handshake header (4) + client_version (2) + random (32).
    body = raw[5:]
    if len(body) < 42 or body[0] != 0x01:
        raise ValueError("not a ClientHello")

    def require(offset: int, length: int) -> None:
        if offset + length > len(body):
            raise ValueError("truncated ClientHello vector")

    version = struct.unpack("!H", body[4:6])[0]
    pos = 6 + 32
    session_len = body[pos]
    pos += 1 + session_len
    require(pos, 2)
    cipher_len = struct.unpack("!H", body[pos:pos + 2])[0]
    pos += 2
    require(pos, cipher_len + 1)
    if cipher_len % 2:
        raise ValueError("odd ClientHello cipher list length")
    ciphers = _u16_list(body[pos:pos + cipher_len])
    pos += cipher_len
    comp_len = body[pos]
    pos += 1 + comp_len
    require(pos, 0)

    info_kwargs: dict[str, Any] = {}
    ext_order: list[int] = []
    all_ext_types: list[int] = []
    curves: list[int] = []
    point_formats: list[int] = []
    grease_seen = any(is_grease(c) for c in ciphers)

    if pos < len(body):
        require(pos, 2)
        ext_total = struct.unpack("!H", body[pos:pos + 2])[0]
        pos += 2
        end = pos + ext_total
        if end != len(body):
            raise ValueError("invalid ClientHello extension list length")
        while pos < end:
            require(pos, 4)
            etype = struct.unpack("!H", body[pos:pos + 2])[0]
            elen = struct.unpack("!H", body[pos + 2:pos + 4])[0]
            require(pos + 4, elen)
            edata = body[pos + 4:pos + 4 + elen]
            pos += 4 + elen
            all_ext_types.append(etype)
            if is_grease(etype):
                grease_seen = True
                continue
            ext_order.append(etype)
            _read_extension(etype, edata, curves, point_formats, info_kwargs)

    ja3 = "{},{},{},{},{}".format(
        version,
        "-".join(str(c) for c in ciphers if not is_grease(c)),
        "-".join(str(e) for e in ext_order),
        "-".join(str(c) for c in curves),
        "-".join(str(p) for p in point_formats),
    )
    return ClientHelloInfo(
        raw=raw,
        ja3=ja3,
        extension_order=tuple(ext_order),
        ciphers=tuple(ciphers),
        has_grease=grease_seen,
        has_psk=41 in ext_order,
        sni=sni,
        extension_types=tuple(all_ext_types),
        **info_kwargs,
    )


def _read_extension(etype, data, curves, point_formats, out) -> None:
    """Pull the fields the preset schema can carry out of one extension body."""
    if etype == 10 and len(data) >= 2:                       # supported_groups
        n = struct.unpack("!H", data[0:2])[0]
        curves.extend(g for g in _u16_list(data[2:2 + n]) if not is_grease(g))
    elif etype == 11 and len(data) >= 1:                     # ec_point_formats
        point_formats.extend(data[1:1 + data[0]])
    elif etype == 13 and len(data) >= 2:                     # signature_algorithms
        n = struct.unpack("!H", data[0:2])[0]
        out["signature_algorithms"] = _u16_list(data[2:2 + n])
    elif etype == 16 and len(data) >= 2:                     # ALPN
        n = struct.unpack("!H", data[0:2])[0]
        if n != len(data) - 2:
            raise ValueError("invalid ALPN protocol list length")
        blob, p, names, raw_names = data[2:2 + n], 0, [], []
        while p < len(blob):
            ln = blob[p]
            if p + 1 + ln > len(blob):
                raise ValueError("truncated ALPN protocol ID")
            protocol = blob[p + 1:p + 1 + ln]
            raw_names.append(protocol)
            names.append(protocol.decode("ascii", "replace"))
            p += 1 + ln
        out["alpn"] = names
        out["alpn_bytes"] = raw_names
    elif etype == 27 and len(data) >= 1:                     # compress_certificate
        out["cert_compression"] = [
            _CERT_COMP.get(a, str(a)) for a in _u16_list(data[1:1 + data[0]])
        ]
    elif etype == 28 and len(data) >= 2:                     # record_size_limit
        out["record_size_limit"] = struct.unpack("!H", data[0:2])[0]
    elif etype == 43 and len(data) >= 1:                     # supported_versions
        out["supported_versions"] = [
            v for v in _u16_list(data[1:1 + data[0]]) if not is_grease(v)
        ]
    elif etype == 51 and len(data) >= 2:                     # key_share
        n = struct.unpack("!H", data[0:2])[0]
        blob, p, groups = data[2:2 + n], 0, 0
        while p + 4 <= len(blob):
            group = struct.unpack("!H", blob[p:p + 2])[0]
            ln = struct.unpack("!H", blob[p + 2:p + 4])[0]
            if not is_grease(group):
                groups += 1
            p += 4 + ln
        out["key_share_curves"] = groups


@dataclass
class H2Preface:
    """Observed HTTP/2 initialization, through the first request header block.

    A next_layer hook may only see part of this opening. Keep the observed fields
    even then, but never advertise a complete fingerprint for an incomplete sample.
    The first four fields retain their original order for existing callers.
    """

    settings: list[tuple[int, int]] = field(default_factory=list)
    window_update: int | None = None
    pseudo_order: list[str] | None = None
    priority_frames: int = 0
    priorities: list[tuple[int, int, int, int]] = field(default_factory=list)
    connection_window_updates: list[int] = field(default_factory=list)
    headers_priority: tuple[int, int, int, int] | None = None
    first_headers_stream_id: int | None = None
    settings_observed: bool = False
    headers_complete: bool = False
    incomplete_reason: str | None = "first_headers_not_observed"
    raw: bytes = b""

    @property
    def complete(self) -> bool:
        return bool(self.settings_observed and self.headers_complete
                    and self.pseudo_order is not None and self.incomplete_reason is None)

    @property
    def akamai(self) -> str:
        """Display form; callers exporting fingerprints must check ``complete``.

        P is the ordered list of PRIORITY tuples, not a count of those frames.
        HEADERS priority is retained separately and is not part of that list.
        """
        s = ";".join(f"{k}:{v}" for k, v in self.settings)
        priorities = ",".join(":".join(str(v) for v in p) for p in self.priorities) or "0"
        names = {":method": "m", ":authority": "a", ":scheme": "s", ":path": "p"}
        pseudo = ",".join(names.get(p, p) for p in (self.pseudo_order or []))
        return f"{s}|{self.window_update or 0}|{priorities}|{pseudo}"

    def to_record(self) -> dict:
        """JSON-safe facts from this sample, without any inherited preset values."""
        value = self.akamai if self.complete else None

        def priority_record(p):
            return dict(zip(("stream_id", "exclusive", "depends_on", "weight"), p))

        return {
            "capture_complete": self.complete,
            "incomplete_reason": self.incomplete_reason,
            "settings": [{"id": k, "value": v} for k, v in self.settings],
            "settings_order": [k for k, _ in self.settings],
            "settings_observed": self.settings_observed,
            "connection_window_update": self.window_update,
            "connection_window_updates": list(self.connection_window_updates),
            "priorities": [priority_record(p) for p in self.priorities],
            "headers_priority": (priority_record(self.headers_priority)
                                 if self.headers_priority is not None else None),
            "pseudo_header_order": (list(self.pseudo_order)
                                    if self.pseudo_order is not None else None),
            "first_headers_stream_id": self.first_headers_stream_id,
            "raw_preface_base64": base64.b64encode(self.raw).decode("ascii"),
            "raw_length": len(self.raw),
            "raw_scope": "client connection preface through first HEADERS/CONTINUATION block; "
                         "may be partial, excludes later traffic",
            "akamai": value,
            "akamai_hash": (hashlib.md5(value.encode("ascii"), usedforsecurity=False).hexdigest()
                            if value is not None else None),
        }


# A capture is diagnostic metadata, not an unbounded copy of application traffic.
H2_CAPTURE_LIMIT = 256 * 1024


def _priority_tuple(stream_id: int, body: bytes) -> tuple[int, int, int, int]:
    dependency = int.from_bytes(body[:4], "big")
    return stream_id, dependency >> 31, dependency & 0x7FFFFFFF, body[4] + 1


def parse_h2_preface(buf: bytes) -> H2Preface | None:
    """Parse the observed opening, stopping at the first complete header block.

    Returns None when the buffer does not start with the connection preface, which is
    the normal case for HTTP/1.1 clients and for the pre-TLS next_layer calls.
    An incomplete buffer still returns the fields seen so far, explicitly marked
    partial. Calling this again with a larger buffer can complete the observation.
    """
    if not buf.startswith(H2_PREFACE):
        return None
    out = H2Preface()
    capped = len(buf) > H2_CAPTURE_LIMIT
    buf = buf[:H2_CAPTURE_LIMIT]
    pos = len(H2_PREFACE)
    header_block = bytearray()
    continuation_stream: int | None = None
    observed_end = len(H2_PREFACE)
    while pos < len(buf):
        if pos + 9 > len(buf):
            out.incomplete_reason = "truncated_frame_header"
            observed_end = len(buf)
            break
        length = int.from_bytes(buf[pos:pos + 3], "big")
        ftype = buf[pos + 3]
        flags = buf[pos + 4]
        stream_id = struct.unpack("!I", buf[pos + 5:pos + 9])[0] & 0x7FFFFFFF
        body = buf[pos + 9:pos + 9 + length]
        if len(body) < length:
            out.incomplete_reason = "truncated_frame_payload"
            observed_end = len(buf)
            break
        pos += 9 + length
        observed_end = pos
        if continuation_stream is not None:
            if ftype != 0x09 or stream_id != continuation_stream:
                out.incomplete_reason = "invalid_continuation_sequence"
                break
            header_block.extend(body)
            if flags & 0x04:                         # END_HEADERS
                out.headers_complete = True
                observed_end = pos
                break
            continue
        if ftype == 0x04:                            # SETTINGS
            if stream_id or length % 6 or (flags & 0x01 and length):
                out.incomplete_reason = "invalid_settings_frame"
                break
            if not flags & 0x01 and not out.settings_observed:
                out.settings = [
                    (int.from_bytes(body[i:i + 2], "big"),
                     int.from_bytes(body[i + 2:i + 6], "big"))
                    for i in range(0, length, 6)
                ]
                out.settings_observed = True
        elif ftype == 0x08:                          # WINDOW_UPDATE
            if length != 4 or not int.from_bytes(body, "big") & 0x7FFFFFFF:
                out.incomplete_reason = "invalid_window_update_frame"
                break
            if stream_id == 0:
                increment = int.from_bytes(body, "big") & 0x7FFFFFFF
                out.connection_window_updates.append(increment)
                if out.window_update is None:
                    out.window_update = increment
        elif ftype == 0x02:                          # PRIORITY
            if length != 5 or stream_id == 0:
                out.incomplete_reason = "invalid_priority_frame"
                break
            out.priorities.append(_priority_tuple(stream_id, body))
            out.priority_frames += 1
        elif ftype == 0x01:                          # first HEADERS
            if stream_id == 0:
                out.incomplete_reason = "invalid_headers_stream"
                break
            out.first_headers_stream_id = stream_id
            block = body
            if flags & 0x08:                         # PADDED
                if not block or block[0] >= len(block):
                    out.incomplete_reason = "invalid_headers_padding"
                    break
                padding = block[0]
                # Pad length is at the front; the padding itself is at the end.
                block = block[1:len(block) - padding]
            if flags & 0x20:                         # PRIORITY
                if len(block) < 5:
                    out.incomplete_reason = "truncated_headers_priority"
                    break
                out.headers_priority = _priority_tuple(stream_id, block[:5])
                block = block[5:]
            header_block.extend(block)
            if flags & 0x04:                         # END_HEADERS
                out.headers_complete = True
                observed_end = pos
                break
            continuation_stream = stream_id
            out.incomplete_reason = "continuation_not_observed"
        elif ftype == 0x09:
            out.incomplete_reason = "unexpected_continuation"
            break
        elif ftype == 0x00:
            out.incomplete_reason = "data_before_first_headers"
            # Do not preserve request body data as part of the connection opening.
            observed_end = pos - 9 - length
            break

    out.raw = buf[:observed_end]
    if out.headers_complete:
        out.pseudo_order = _pseudo_order(bytes(header_block))
        if not out.settings_observed:
            out.incomplete_reason = "initial_settings_not_observed"
        elif out.pseudo_order is None:
            out.incomplete_reason = "first_headers_decode_failed"
        elif any(p not in {":method", ":authority", ":scheme", ":path"}
                 for p in out.pseudo_order):
            out.incomplete_reason = "unsupported_pseudo_header"
        else:
            out.incomplete_reason = None
    elif capped and observed_end == len(buf) and out.incomplete_reason in {
        "first_headers_not_observed", "continuation_not_observed",
        "truncated_frame_header", "truncated_frame_payload",
    }:
        out.incomplete_reason = "capture_limit_reached"
    return out


def _pseudo_order(block: bytes) -> list[str] | None:
    """Decode just far enough to recover pseudo-header order.

    mitmproxy already depends on `hpack`, so this costs nothing. Best effort: whether
    the HEADERS frame has arrived by the time we look depends on how the client packs
    its writes, and the caller must cope with None.
    """
    try:
        import hpack

        decoded = hpack.Decoder().decode(block, raw=True)
        order = [k.decode("ascii") for k, _ in decoded if k.startswith(b":")]
    except Exception:
        return None
    return order or None


def parse_hpack_representations(block: bytes) -> list[tuple[str, str | None]]:
    """Map a raw HPACK block to (representation, header_name_if_known) pairs.

    Used to derive the per-name representation overrides a mirrored preset needs when
    the client diverges from its base policy. Returns [] if the block will not parse.
    """
    try:
        import hpack

        names = [k.decode() for k, _ in hpack.Decoder().decode(block, raw=True)]
    except Exception:
        names = []

    out: list[tuple[str, str | None]] = []
    pos = 0
    idx = 0
    try:
        while pos < len(block):
            first = block[pos]
            if first & 0x80:
                _, pos = _hpack_varint(block, pos, 7)
                kind = _REPR_INDEXED
            elif first & 0xE0 == 0x20:               # dynamic table size update
                _, pos = _hpack_varint(block, pos, 5)
                continue
            else:
                if first & 0xC0 == 0x40:
                    kind, bits = _REPR_INCREMENTAL, 6
                elif first & 0xF0 == 0x10:
                    kind, bits = _REPR_NEVER, 4
                else:
                    kind, bits = _REPR_WITHOUT, 4
                name_idx, pos = _hpack_varint(block, pos, bits)
                if name_idx == 0:
                    pos = _hpack_skip_string(block, pos)
                pos = _hpack_skip_string(block, pos)
            out.append((kind, names[idx] if idx < len(names) else None))
            idx += 1
    except (IndexError, ValueError):
        return out
    return out


def _hpack_varint(buf: bytes, pos: int, prefix_bits: int) -> tuple[int, int]:
    mask = (1 << prefix_bits) - 1
    value = buf[pos] & mask
    pos += 1
    if value < mask:
        return value, pos
    shift = 0
    while True:
        byte = buf[pos]
        pos += 1
        value += (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            return value, pos


def _hpack_skip_string(buf: bytes, pos: int) -> int:
    length, pos = _hpack_varint(buf, pos, 7)
    return pos + length
