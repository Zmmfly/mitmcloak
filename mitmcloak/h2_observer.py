"""Observe HTTP/2 initialization without taking ownership of the HTTP transport.

Register H2CaptureObserver after mitmproxy's default NextLayer addon (for example in
Bridge.running). The selected HttpLayer still receives every original event and
produces every original command. Only the client's first header block is sampled.
"""
from __future__ import annotations

import logging
import uuid
import weakref
from collections.abc import Callable

from mitmproxy.proxy import events, layer
from mitmproxy.proxy.layers.http import HttpLayer

from . import capture

logger = logging.getLogger(__name__)

_MORE_DATA = {
    "first_headers_not_observed", "continuation_not_observed",
    "truncated_frame_header", "truncated_frame_payload",
}


class H2CaptureObserver:
    """Late next_layer observer; call deactivate() before removing the addon.

    callback(connection_id, preface) may receive partial observations followed by a
    complete one. It runs before the same bytes reach HttpLayer and therefore before
    its first requestheaders hook. Active layers hold this observer weakly, so they
    cannot keep an unloaded Bridge or its callbacks alive.
    """

    def __init__(
        self,
        callback: Callable[[str, capture.H2Preface], None],
        enabled: Callable[[], bool] | None = None,
    ) -> None:
        self.name = f"mitmcloak_h2_capture_{uuid.uuid4().hex}"
        self._callback = callback
        self._enabled = enabled
        self._active = True
        self._layers: weakref.WeakSet[_H2CaptureLayer] = weakref.WeakSet()

    def _is_enabled(self) -> bool:
        if not self._active:
            return False
        try:
            return self._enabled is None or bool(self._enabled())
        except Exception:
            logger.debug("mitmcloak: H2 capture option check failed")
            return False

    def next_layer(self, data: layer.NextLayer) -> None:
        if not self._is_enabled():
            return
        child = data.layer
        if (not isinstance(child, HttpLayer)
                or data.context.client.transport_protocol != "tcp"
                or data.context.client.alpn != b"h2"):
            return
        # Do not seed with data.data_client(): NextLayer replays all of its buffered
        # events into the chosen layer after this hook returns.
        observer = _H2CaptureLayer(child, self)
        self._layers.add(observer)
        data.layer = observer

    def deactivate(self) -> None:
        """Release callbacks and buffers, including layers on still-open connections."""
        self._active = False
        self._callback = None
        self._enabled = None
        for observer in list(self._layers):
            observer._stop()
        self._layers.clear()


class _H2CaptureLayer(layer.Layer):
    def __init__(self, child: layer.Layer, owner: H2CaptureObserver) -> None:
        super().__init__(child.context)
        # This is an observer, not another protocol in the stack. NextLayer uses the
        # same pattern; retaining ourselves would change exact stack_match checks.
        self.context.layers.remove(self)
        self.child = child
        self._owner = weakref.ref(owner)
        self._buffer = bytearray()
        self._finished = False

    def _stop(self) -> None:
        self._finished = True
        self._buffer.clear()
        if (owner := self._owner()) is not None:
            owner._layers.discard(self)

    def _observe(self, event: events.Event) -> None:
        if self._finished:
            return
        owner = self._owner()
        if owner is None or not owner._is_enabled():
            self._stop()
            return
        closed = (isinstance(event, events.ConnectionClosed)
                  and event.connection == self.context.client)
        if isinstance(event, events.DataReceived) and event.connection == self.context.client:
            remaining = capture.H2_CAPTURE_LIMIT - len(self._buffer)
            self._buffer.extend(event.data[:remaining])
        elif not closed:
            return

        # The preface itself may span several decrypted DataReceived events.
        if len(self._buffer) < len(capture.H2_PREFACE):
            if closed or not capture.H2_PREFACE.startswith(self._buffer):
                self._stop()
            return
        if not self._buffer.startswith(capture.H2_PREFACE):
            self._stop()
            return

        info = capture.parse_h2_preface(bytes(self._buffer))
        if info is None:
            self._stop()
            return
        at_limit = len(self._buffer) == capture.H2_CAPTURE_LIMIT
        if not info.complete and info.incomplete_reason in _MORE_DATA:
            if at_limit:
                info.incomplete_reason = "capture_limit_reached"
            elif closed:
                info.incomplete_reason = "connection_closed_before_complete_headers"
        if owner._callback is not None:
            owner._callback(self.context.client.id, info)
        if (info.complete or info.incomplete_reason not in _MORE_DATA
                or at_limit or closed):
            self._stop()

    def _handle_event(self, event: events.Event):
        try:
            self._observe(event)
        except Exception:
            # Recording failure must not break a live connection or swallow a hook.
            logger.debug("mitmcloak: stopped H2 observation after a capture error")
            self._stop()
        # Child Layer.handle_event has already claimed any blocking command by
        # replacing blocking=True with the owning layer. Our Layer won't pause it a
        # second time. CommandCompleted events are forwarded unchanged as well.
        yield from self.child.handle_event(event)
