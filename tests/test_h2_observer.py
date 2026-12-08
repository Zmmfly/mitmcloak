"""The H2 tap must observe fragmented input without becoming a transport owner."""
import gc
import weakref

import hpack
import pytest

from mitmproxy import connection, http
from mitmproxy.addons.proxyserver import Proxyserver
from mitmproxy.proxy import commands, events, layer
from mitmproxy.proxy.context import Context
from mitmproxy.proxy.layers.http import HttpLayer, HTTPMode
from mitmproxy.test import taddons

from mitmcloak import capture
from mitmcloak.h2_observer import H2CaptureObserver, _H2CaptureLayer


def frame(kind, flags=0, stream=0, payload=b""):
    return (len(payload).to_bytes(3, "big") + bytes((kind, flags))
            + stream.to_bytes(4, "big") + payload)


def opening():
    block = hpack.Encoder().encode([
        (":method", "GET"), (":scheme", "https"),
        (":authority", "example.com"), (":path", "/"),
    ])
    # END_HEADERS | END_STREAM makes this a complete, bodyless request.
    return capture.H2_PREFACE + frame(4) + frame(1, 5, 1, block)


@pytest.fixture
def context():
    with taddons.context(Proxyserver()) as tctx:
        client = connection.Client(peername=("127.0.0.1", 1000),
                                   sockname=("127.0.0.1", 8080), alpn=b"h2", tls=True)
        ctx = Context(client, tctx.options)
        ctx.server.address = ("example.com", 443)
        yield ctx


def wrapped_http(context, callback, enabled=None):
    child = HttpLayer(context, HTTPMode.transparent)
    data = layer.NextLayer(context)
    data.layer = child
    observer = H2CaptureObserver(callback, enabled)
    observer.next_layer(data)
    assert isinstance(data.layer, _H2CaptureLayer)
    return observer, data.layer, child


def finish_hooks(handler, output, records):
    """Drive the real HTTP layer's blocking hooks to a response, without networking."""
    seen = []
    pending = list(output)
    while pending:
        command = pending.pop(0)
        if not isinstance(command, commands.StartHook):
            continue
        name = type(command).__name__
        seen.append(name)
        if name == "HttpRequestHeadersHook":
            # The current packet reached the capture callback before HttpLayer.
            assert records[-1][1].complete
        if name == "HttpRequestHook":
            command.flow.response = http.Response.make(200, b"recording does not change forwarding")
        pending.extend(handler.handle_event(events.HookCompleted(command)))
    return seen


def test_fragmented_opening_is_complete_before_real_requestheaders_hook(context):
    records = []
    observer, wrapper, child = wrapped_http(context, lambda cid, info: records.append((cid, info)))
    assert context.layers == [child]  # No new protocol-stack entry.
    list(wrapper.handle_event(events.Start()))
    raw = opening()
    seen = []
    for fragment in (raw[:3], raw[3:27], raw[27:-2], raw[-2:]):
        output = list(wrapper.handle_event(events.DataReceived(context.client, fragment)))
        seen.extend(finish_hooks(wrapper, output, records))
    assert seen == ["HttpRequestHeadersHook", "HttpRequestHook",
                    "HttpResponseHeadersHook", "HttpResponseHook"]
    assert records[-1][0] == context.client.id
    assert records[-1][1].raw == raw
    assert records[-1][1].to_record()["akamai"] == "|0|0|m,s,a,p"
    assert wrapper._finished and len(wrapper._buffer) == 0
    assert not observer._layers


def test_next_layer_replays_its_buffer_once_without_preseeding(context):
    records = []
    observer = H2CaptureObserver(lambda cid, info: records.append((cid, info)))
    nextlayer = layer.NextLayer(context)
    assert list(nextlayer.handle_event(events.Start())) == []
    raw = opening()
    pending = list(nextlayer.handle_event(events.DataReceived(context.client, raw)))
    assert len(pending) == 1 and isinstance(pending[0], layer.NextLayerHook)
    hook = pending[0]
    # This is what the default NextLayer addon selects, before the late observer.
    nextlayer.layer = HttpLayer(context, HTTPMode.transparent)
    observer.next_layer(nextlayer)
    output = list(nextlayer.handle_event(events.HookCompleted(hook)))
    finish_hooks(nextlayer, output, records)
    assert len(records) == 1
    assert records[0][1].raw == raw


class EchoLayer(layer.Layer):
    """Uses the real Layer command machinery, while avoiding an external socket."""

    def __init__(self, context, blocking=False):
        super().__init__(context)
        self.blocking = blocking
        self.received = []

    def _handle_event(self, event):
        self.received.append(event)
        if isinstance(event, events.Start) and self.blocking:
            reply = yield commands.OpenConnection(self.context.server)
            assert reply is None
        elif isinstance(event, events.DataReceived):
            yield commands.SendData(self.context.server, event.data)


def test_child_blocking_command_ownership_and_queued_event_resume(context):
    child = EchoLayer(context, blocking=True)
    observer = H2CaptureObserver(lambda cid, info: None)
    wrapper = _H2CaptureLayer(child, observer)
    pending = list(wrapper.handle_event(events.Start()))
    command = pending[0]
    assert command.blocking is child
    assert wrapper._paused is None
    incoming = events.DataReceived(context.client, capture.H2_PREFACE[:3])
    assert list(wrapper.handle_event(incoming)) == []
    completed = events.OpenConnectionCompleted(command, None)
    output = list(wrapper.handle_event(completed))
    assert len(output) == 1 and isinstance(output[0], commands.SendData)
    assert output[0].data is incoming.data
    assert child.received[-1] is incoming


@pytest.mark.parametrize("alpn,transport", [(b"http/1.1", "tcp"), (b"h3", "udp")])
def test_other_protocols_are_not_wrapped(context, alpn, transport):
    context.client.alpn = alpn
    context.client.transport_protocol = transport
    child = HttpLayer(context, HTTPMode.transparent)
    data = layer.NextLayer(context)
    data.layer = child
    observer = H2CaptureObserver(lambda cid, info: None)
    observer.next_layer(data)
    assert data.layer is child


def test_other_addons_selected_layers_are_not_overridden(context):
    child = EchoLayer(context)
    data = layer.NextLayer(context)
    data.layer = child
    observer = H2CaptureObserver(lambda cid, info: None)
    observer.next_layer(data)
    assert data.layer is child


def test_disabled_option_does_not_wrap_or_capture(context):
    enabled = [False]
    child = HttpLayer(context, HTTPMode.transparent)
    data = layer.NextLayer(context)
    data.layer = child
    observer = H2CaptureObserver(lambda cid, info: None, lambda: enabled[0])
    observer.next_layer(data)
    assert data.layer is child
    enabled[0] = True
    observer.next_layer(data)
    wrapper = data.layer
    list(wrapper.handle_event(events.Start()))
    list(wrapper.handle_event(events.DataReceived(context.client, capture.H2_PREFACE[:3])))
    assert len(wrapper._buffer) == 3
    enabled[0] = False
    list(wrapper.handle_event(events.DataReceived(context.client, capture.H2_PREFACE[3:])))
    assert wrapper._finished and not wrapper._buffer


def test_deactivate_releases_callbacks_and_all_live_buffers(context):
    class Receiver:
        def record(self, conn_id, info):
            pass

        def enabled(self):
            return True

    receiver = Receiver()
    receiver_ref = weakref.ref(receiver)
    observer, wrapper, _ = wrapped_http(context, receiver.record, receiver.enabled)
    observer_ref = weakref.ref(observer)
    list(wrapper.handle_event(events.Start()))
    list(wrapper.handle_event(events.DataReceived(context.client, capture.H2_PREFACE[:3])))
    del receiver
    observer.deactivate()
    gc.collect()
    assert receiver_ref() is None
    assert wrapper._finished and not wrapper._buffer
    assert not observer._layers
    del observer
    gc.collect()
    assert observer_ref() is None  # The live wrapper only had a weak reference.


def test_capture_exception_does_not_swallow_events_or_commands(context):
    def fail(conn_id, info):
        raise RuntimeError("recording failed")

    child = EchoLayer(context)
    observer = H2CaptureObserver(fail)
    wrapper = _H2CaptureLayer(child, observer)
    incoming = events.DataReceived(context.client, opening())
    output = list(wrapper.handle_event(incoming))
    assert child.received == [incoming]
    assert output[0].data is incoming.data
    assert wrapper._finished and not wrapper._buffer


def test_limits_stop_recording_but_leave_full_transport_data_unchanged(context):
    records = []
    child = EchoLayer(context)
    observer = H2CaptureObserver(lambda cid, info: records.append(info))
    wrapper = _H2CaptureLayer(child, observer)
    raw = capture.H2_PREFACE + frame(4) + frame(0xfe, payload=b"x" * capture.H2_CAPTURE_LIMIT)
    output = list(wrapper.handle_event(events.DataReceived(context.client, raw)))
    assert output[0].data is raw
    assert records[-1].incomplete_reason == "capture_limit_reached"
    assert records[-1].to_record()["akamai"] is None
    assert len(records[-1].raw) == capture.H2_CAPTURE_LIMIT
    assert wrapper._finished and not wrapper._buffer


def test_connection_close_finalizes_partial_capture_and_clears_buffer(context):
    records = []
    child = EchoLayer(context)
    observer = H2CaptureObserver(lambda cid, info: records.append(info))
    wrapper = _H2CaptureLayer(child, observer)
    list(wrapper.handle_event(events.DataReceived(context.client, capture.H2_PREFACE + frame(4))))
    close = events.ConnectionClosed(context.client)
    list(wrapper.handle_event(close))
    assert records[-1].incomplete_reason == "connection_closed_before_complete_headers"
    assert child.received[-1] is close
    assert wrapper._finished and not wrapper._buffer


def test_observers_have_unique_addon_names():
    a = H2CaptureObserver(lambda cid, info: None)
    b = H2CaptureObserver(lambda cid, info: None)
    assert a.name != b.name
