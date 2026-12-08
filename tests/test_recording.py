"""Captured identities survive flow lifecycles and are never shared by preset ID."""
import asyncio
import base64
import copy
import io
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from mitmproxy import http, tls
from mitmproxy import io as flow_io
from mitmproxy.test import taddons, tflow

from mitmcloak import Bridge, capture
from mitmcloak.recording import FlowRecorder, METADATA_KEY


def hello(name="chromium-150-boringssl"):
    fixtures = json.loads(
        (Path(__file__).parents[1] / "mitmcloak/data/client_hellos.json").read_text()
    )
    return capture.parse_client_hello(base64.b64decode(fixtures[name]["client_hello_b64"]))


def observe(bridge, flow, name="chromium-150-boringssl"):
    info = hello(name)
    bridge.tls_clienthello(SimpleNamespace(
        client_hello=tls.ClientHello(info.raw[9:]),
        context=SimpleNamespace(client=flow.client_conn),
    ))
    return info


def fingerprint(flow, key):
    return flow.metadata[METADATA_KEY]["client_hellos"][0]["fingerprints"][key]


def test_two_connections_keep_their_own_hello_even_when_stable_id_matches():
    first, second = hello(), hello("chromium-150-boringssl-second-connection")
    assert first.stable_id == second.stable_id
    assert first.ja3 != second.ja3
    recorder = FlowRecorder()
    a, b = tflow.tflow(), tflow.tflow()
    recorder.hello(a.client_conn.id, first, "tcp")
    recorder.hello(b.client_conn.id, second, "tcp")
    recorder.attach(a)
    recorder.attach(b)
    assert fingerprint(a, "ja3") == first.ja3
    assert fingerprint(b, "ja3") == second.ja3
    assert fingerprint(a, "ja3_hash") != fingerprint(b, "ja3_hash")
    assert fingerprint(a, "ja4") == fingerprint(b, "ja4")


def test_shared_connection_gets_independent_snapshots_and_disconnect_releases_store():
    recorder = FlowRecorder()
    a = tflow.tflow()
    b = tflow.tflow(client_conn=a.client_conn)
    recorder.hello(a.client_conn.id, hello(), "tcp")
    recorder.attach(a)
    recorder.attach(b)
    expected = copy.deepcopy(b.metadata[METADATA_KEY])
    a.metadata[METADATA_KEY]["client_hellos"].clear()
    recorder.disconnect(a.client_conn.id)
    assert not recorder.connections
    assert b.metadata[METADATA_KEY] == expected


def test_saved_flow_roundtrip_keeps_original_hello_and_fingerprints_after_disconnect():
    bridge = Bridge()
    flow = tflow.tflow(resp=True)
    with taddons.context(bridge):
        observed = observe(bridge, flow)
        bridge.requestheaders(flow)
        expected = copy.deepcopy(flow.metadata[METADATA_KEY])
        bridge.client_disconnected(flow.client_conn)
        assert not bridge.recorder.connections
        stream = io.BytesIO()
        flow_io.FlowWriter(stream).add(flow)
        stream.seek(0)
        restored = next(flow_io.FlowReader(stream).stream())
    assert restored.metadata[METADATA_KEY] == expected
    saved_hello = restored.metadata[METADATA_KEY]["client_hellos"][0]
    assert base64.b64decode(saved_hello["raw_client_hello"])[9:] == observed.raw[9:]
    assert saved_hello["raw_format"] == "synthetic_tls_record"
    assert saved_hello["body_offset"] == 9
    assert saved_hello["fingerprints"]["ja3"] == observed.ja3


@pytest.mark.parametrize("route", ["already_answered", "bypass", "websocket", "oversize", "upstream_error"])
def test_recording_happens_before_every_bridge_early_return(route):
    bridge = Bridge()
    flow = tflow.tflow()
    with taddons.context(bridge) as context:
        observe(bridge, flow)
        if route == "already_answered":
            flow.response = http.Response.make(200, b"from another addon")
        elif route == "bypass":
            context.configure(bridge, mitmcloak_bypass="~all")
        elif route == "websocket":
            flow.request.headers["Sec-WebSocket-Version"] = "13"
        elif route == "oversize":
            context.configure(bridge, mitmcloak_max_body=1)
            flow.request.content = b"body"
        else:
            context.configure(bridge, mitmcloak_mode="static")

            def fail(*_):
                raise RuntimeError("upstream session unavailable")

            bridge._session_for = fail
        asyncio.run(bridge.request(flow))
        assert fingerprint(flow, "ja3_hash")
        assert fingerprint(flow, "ja4").startswith("t13")
        if route == "upstream_error":
            assert flow.response.status_code == 502


def test_successful_bridge_keeps_capture_next_to_route_metadata():
    class Session:
        async def request_async(self, *args, **kwargs):
            return SimpleNamespace(status_code=200, content=b"ok", headers={}, protocol="h2")

    bridge = Bridge()
    flow = tflow.tflow()
    with taddons.context(bridge) as context:
        observe(bridge, flow)
        context.configure(bridge, mitmcloak_mode="static")
        bridge._session_for = lambda *_: Session()
        asyncio.run(bridge.request(flow))
        bridge.response(flow)
        assert flow.response.content == b"ok"
        assert flow.metadata["mitmcloak"]["via"] == "static"
        assert fingerprint(flow, "ja4")


def test_error_after_requestheaders_does_not_remove_capture():
    bridge = Bridge()
    flow = tflow.tflow(err=True)
    with taddons.context(bridge):
        observe(bridge, flow)
        bridge.requestheaders(flow)
        expected = copy.deepcopy(flow.metadata[METADATA_KEY])
        bridge.client_disconnected(flow.client_conn)
        bridge.error(flow)
        assert flow.metadata[METADATA_KEY] == expected


def test_reloading_a_flow_never_overwrites_its_old_observation():
    recorder = FlowRecorder()
    flow = tflow.tflow(live=False)
    flow.metadata[METADATA_KEY] = {"saved": "keep this"}
    recorder.hello(flow.client_conn.id, hello(), "tcp")
    recorder.attach(flow)
    assert flow.metadata[METADATA_KEY] == {"saved": "keep this"}


def test_client_replay_keeps_old_capture_even_when_mitmproxy_marks_it_live():
    recorder = FlowRecorder()
    flow = tflow.tflow(live=True)
    flow.is_replay = "request"
    flow.metadata[METADATA_KEY] = {"saved": "original connection"}
    recorder.hello(flow.client_conn.id, hello(), "tcp")
    recorder.attach(flow)
    assert flow.metadata[METADATA_KEY] == {"saved": "original connection"}


def test_server_response_replay_still_records_the_real_inbound_client():
    recorder = FlowRecorder()
    flow = tflow.tflow(live=True)
    flow.is_replay = "response"
    recorder.hello(flow.client_conn.id, hello(), "tcp")
    recorder.attach(flow)
    assert fingerprint(flow, "ja3_hash")


def test_capture_option_can_disable_new_records_without_erasing_saved_flow():
    bridge = Bridge()
    first, second = tflow.tflow(), tflow.tflow()
    with taddons.context(bridge) as context:
        observe(bridge, first)
        bridge.requestheaders(first)
        expected = copy.deepcopy(first.metadata[METADATA_KEY])
        context.configure(bridge, mitmcloak_capture=False)
        assert not bridge.recorder.connections
        observe(bridge, second)
        bridge.requestheaders(second)
        assert METADATA_KEY not in second.metadata
        assert first.metadata[METADATA_KEY] == expected


def test_actual_transport_selects_quic_ja4_prefix():
    bridge = Bridge()
    flow = tflow.tflow()
    flow.client_conn.transport_protocol = "udp"
    with taddons.context(bridge):
        observe(bridge, flow)
        bridge.requestheaders(flow)
        assert flow.metadata[METADATA_KEY]["transport"] == "quic"
        assert fingerprint(flow, "ja4").startswith("q13")


def test_non_tls_h2_connection_still_records_observed_settings():
    bridge = Bridge()
    flow = tflow.tflow()
    buf = capture.H2_PREFACE + b"\x00\x00\x00\x04\x00\x00\x00\x00\x00"
    with taddons.context(bridge):
        bridge.next_layer(SimpleNamespace(
            context=SimpleNamespace(client=flow.client_conn),
            data_client=lambda: buf,
        ))
        bridge.requestheaders(flow)
        record = flow.metadata[METADATA_KEY]
        assert record["client_hellos"] == []
        assert record["http2"]["capture_complete"] is False
        assert record["http2"]["akamai_hash"] is None
