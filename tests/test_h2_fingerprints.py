"""HTTP/2 observation tests, including the published Akamai example.

The expected Firefox string is from Akamai's 2017 white paper, section 4:
https://blackhat.com/docs/eu-17/materials/eu-17-Shuster-Passive-Fingerprinting-Of-HTTP2-Clients-wp.pdf
"""
import base64
import json

import hpack
import pytest

from mitmcloak import capture


def frame(kind, flags=0, stream=0, payload=b""):
    return (len(payload).to_bytes(3, "big") + bytes((kind, flags))
            + stream.to_bytes(4, "big") + payload)


def settings(*pairs):
    return frame(4, payload=b"".join(k.to_bytes(2, "big") + v.to_bytes(4, "big")
                                   for k, v in pairs))


def priority(stream, exclusive, dependency, weight):
    return frame(2, stream=stream,
                 payload=((exclusive << 31) | dependency).to_bytes(4, "big")
                 + bytes((weight - 1,)))


def header_block(order=(":method", ":path", ":authority", ":scheme")):
    values = {":method": "GET", ":path": "/", ":authority": "example.com", ":scheme": "https"}
    return hpack.Encoder().encode([(k, values[k]) for k in order])


def opening():
    return capture.H2_PREFACE + settings((1, 65536), (4, 131072), (5, 16384))


def test_published_firefox_fingerprint_and_json_roundtrip():
    raw = (opening()
           + frame(8, payload=(12517377).to_bytes(4, "big"))
           + priority(3, 0, 0, 201) + priority(5, 0, 0, 101)
           + priority(7, 0, 0, 1) + priority(9, 0, 7, 1) + priority(11, 0, 3, 1)
           + frame(1, 4, 13, header_block()))
    info = capture.parse_h2_preface(raw)
    expected = ("1:65536;4:131072;5:16384|12517377|"
                "3:0:0:201,5:0:0:101,7:0:0:1,9:0:7:1,11:0:3:1|m,p,a,s")
    record = json.loads(json.dumps(info.to_record()))
    assert record["capture_complete"] is True
    assert record["incomplete_reason"] is None
    assert record["akamai"] == expected
    assert record["akamai_hash"] == "b151efdd3ac38eb07621c822c1852a27"
    assert record["settings_order"] == [1, 4, 5]
    assert record["priorities"][-1] == {
        "stream_id": 11, "exclusive": 0, "depends_on": 3, "weight": 1,
    }
    assert base64.b64decode(record["raw_preface_base64"]) == raw


def test_priority_exclusive_bit_and_wire_weight_are_decoded():
    info = capture.parse_h2_preface(
        opening() + priority(3, 1, 9, 256) + frame(1, 4, 1, header_block()))
    assert info.priorities == [(3, 1, 9, 256)]
    assert info.priority_frames == 1
    assert "|3:1:9:256|" in info.to_record()["akamai"]


def test_padded_headers_priority_and_continuation():
    block = header_block()
    initial = block[:3]
    tail = block[3:]
    dependency = (0x80000000 | 5).to_bytes(4, "big") + b"\xff"
    raw = (opening()
           + frame(1, 0x08 | 0x20, 1, bytes((4,)) + dependency + initial + b"\0" * 4)
           + frame(9, 4, 1, tail))
    info = capture.parse_h2_preface(raw)
    assert info.complete
    assert info.pseudo_order == [":method", ":path", ":authority", ":scheme"]
    assert info.headers_priority == (1, 1, 5, 256)
    assert info.priorities == []  # HEADERS priority is not an initial PRIORITY frame.
    assert "|0|m,p,a,s" in info.akamai


def test_raw_opening_excludes_request_body_and_later_requests():
    initial = opening() + frame(1, 4, 1, header_block())
    later = frame(0, 1, 1, b"request body must not enter this record")
    later += frame(1, 4, 3, header_block())
    info = capture.parse_h2_preface(initial + later)
    assert info.raw == initial
    assert info.first_headers_stream_id == 1


def test_initial_settings_ack_and_later_settings_are_not_merged():
    raw = (opening() + frame(4, 1) + settings((1, 128))
           + frame(1, 4, 1, header_block()))
    info = capture.parse_h2_preface(raw)
    assert info.settings == [(1, 65536), (4, 131072), (5, 16384)]
    assert info.complete


def test_connection_window_updates_are_distinct_from_stream_updates():
    raw = (opening() + frame(8, stream=1, payload=(999).to_bytes(4, "big"))
           + frame(8, payload=(100).to_bytes(4, "big"))
           + frame(8, payload=(200).to_bytes(4, "big"))
           + frame(1, 4, 1, header_block()))
    info = capture.parse_h2_preface(raw)
    assert info.window_update == 100
    assert info.connection_window_updates == [100, 200]


def test_complete_empty_settings_without_window_update_is_not_missing_data():
    info = capture.parse_h2_preface(
        capture.H2_PREFACE + settings() + frame(1, 4, 1, header_block()))
    assert info.complete
    assert info.settings_observed and info.settings == []
    assert info.window_update is None
    assert info.akamai == "|0|0|m,p,a,s"


@pytest.mark.parametrize("raw,reason", [
    (opening(), "first_headers_not_observed"),
    (capture.H2_PREFACE + settings((1, 65536))[:-1], "truncated_frame_payload"),
    (opening() + frame(1, 4, 1, header_block())[:4], "truncated_frame_header"),
    (opening() + frame(1, 0, 1, header_block()[:2]), "continuation_not_observed"),
    (opening() + frame(1, 4, 1, b"\xff"), "first_headers_decode_failed"),
    (capture.H2_PREFACE + frame(1, 4, 1, header_block()), "initial_settings_not_observed"),
    (opening() + frame(4, 1, payload=b"\0" * 6), "invalid_settings_frame"),
    (opening() + frame(1, 0x0c, 1, b"\x05abc"), "invalid_headers_padding"),
    (opening() + frame(1, 0x24, 1, b"\0\0"), "truncated_headers_priority"),
    (opening() + frame(2, stream=3, payload=b"\0\0"), "invalid_priority_frame"),
    (opening() + frame(9, 4, 1, b""), "unexpected_continuation"),
])
def test_partial_or_invalid_observations_never_claim_a_fingerprint(raw, reason):
    info = capture.parse_h2_preface(raw)
    record = info.to_record()
    assert record["capture_complete"] is False
    assert record["incomplete_reason"] == reason
    assert record["akamai"] is None
    assert record["akamai_hash"] is None
    assert base64.b64decode(record["raw_preface_base64"]) == raw


def test_continuation_must_belong_to_same_stream_and_be_contiguous():
    block = header_block()
    initial = opening() + frame(1, 0, 1, block[:3])
    for next_frame in (frame(9, 4, 3, block[3:]), frame(4)):
        info = capture.parse_h2_preface(initial + next_frame)
        assert info.incomplete_reason == "invalid_continuation_sequence"
        assert info.to_record()["akamai"] is None


def test_malformed_pseudo_header_bytes_do_not_raise():
    block = hpack.Encoder().encode([(b":\xff", b"value")])
    info = capture.parse_h2_preface(opening() + frame(1, 4, 1, block))
    assert info.incomplete_reason == "first_headers_decode_failed"
    assert info.to_record()["akamai"] is None


def test_more_buffered_bytes_can_complete_a_partial_observation():
    raw = opening() + frame(1, 4, 1, header_block())
    first = capture.parse_h2_preface(raw[:-3])
    second = capture.parse_h2_preface(raw)
    assert not first.complete and second.complete


def test_opening_capture_is_bounded():
    raw = opening() + frame(0xfe, payload=b"x" * capture.H2_CAPTURE_LIMIT)
    info = capture.parse_h2_preface(raw)
    assert info.incomplete_reason == "capture_limit_reached"
    assert len(info.raw) == capture.H2_CAPTURE_LIMIT
    assert info.to_record()["akamai"] is None


def test_data_before_headers_is_not_stored_as_a_hello():
    initial = opening()
    info = capture.parse_h2_preface(initial + frame(0, 1, 1, b"body"))
    assert info.raw == initial
    assert info.incomplete_reason == "data_before_first_headers"
