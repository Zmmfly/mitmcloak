"""Keep capture metadata in mitmproxy's existing HAR exports.

Native flow files already serialize ``flow.metadata``. HAR's standard entry builder
does not, so we add one custom (underscore-prefixed) field to the existing SaveHar
instance. Its ``flow_entry(flow, servers_seen)`` API is shared by mitmproxy 11, 12,
and current main, and covers both ``save.har`` and ``hardump``.

Nothing is changed on disk or on the global SaveHar class. Multiple Bridge instances
share one wrapper, and removing our last owner makes a wrapper inert even if another
addon has subsequently wrapped it. We never overwrite that other addon's method.
"""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

CAPTURE_KEY = "mitmcloak_capture"
HAR_CAPTURE_KEY = "_mitmcloak_capture"
_WRAPPER_ATTRIBUTE = "_mitmcloak_capture_har_wrapper"
_ABSENT = object()


class _FlowEntryWrapper:
    def __init__(self, original: Callable, previous_attribute: Any) -> None:
        self.original = original
        self.previous_attribute = previous_attribute
        self.owners: set[object] = set()

    def __call__(self, flow, *args, **kwargs) -> dict:
        entry = self.original(flow, *args, **kwargs)
        if self.owners and CAPTURE_KEY in flow.metadata:
            # The exported document owns its data. Mutating it must not change the
            # live flow, and a later update to the flow must not rewrite an export.
            entry[HAR_CAPTURE_KEY] = deepcopy(flow.metadata[CAPTURE_KEY])
        return entry


class HarCaptureExport:
    """Own a reversible capture-metadata extension on one SaveHar instance.

    Call ``install(ctx.master.addons.get("savehar"))`` once addons are available.
    ``uninstall()`` is safe to call repeatedly, including after a third-party addon
    replaces the wrapped method. Reinstalling on another master first detaches from
    the old one.

    During whole-master shutdown, keep the extension installed until SaveHar's
    ``done`` hook has written ``hardump``. Script addons may receive ``done`` before
    SaveHar does. During an ordinary script unload, uninstall immediately.
    """

    def __init__(self) -> None:
        self._owner = object()
        self._target: Any = None
        self._wrapper: _FlowEntryWrapper | None = None

    def install(self, target: Any) -> bool:
        """Attach to an existing SaveHar addon; return False when unavailable.

        If another addon replaced an actively shared wrapper, do not add another
        active layer around it. The caller can report this incompatibility without
        altering that addon's behavior.
        """
        if target is self._target and self._wrapper is not None:
            return getattr(target, "flow_entry", None) is self._wrapper

        self.uninstall()
        if target is None or not hasattr(target, "__dict__"):
            return False
        original = getattr(target, "flow_entry", None)
        if not callable(original):
            return False

        existing = getattr(target, _WRAPPER_ATTRIBUTE, None)
        if existing is not None:
            if not isinstance(existing, _FlowEntryWrapper):
                return False
            if original is not existing:
                return False
            wrapper = existing
        else:
            previous_attribute = vars(target).get("flow_entry", _ABSENT)
            wrapper = _FlowEntryWrapper(original, previous_attribute)
            target.flow_entry = wrapper
            setattr(target, _WRAPPER_ATTRIBUTE, wrapper)

        wrapper.owners.add(self._owner)
        self._target = target
        self._wrapper = wrapper
        return True

    def uninstall(self) -> None:
        """Detach this owner, restoring only a method we still control."""
        target, wrapper = self._target, self._wrapper
        self._target = None
        self._wrapper = None
        if target is None or wrapper is None:
            return

        wrapper.owners.discard(self._owner)
        if wrapper.owners:
            return

        # A third-party wrapper may retain ours in a closure. Emptying owners above
        # makes that retained wrapper pass through, with no stale capture injection.
        if getattr(target, "flow_entry", None) is wrapper:
            if wrapper.previous_attribute is _ABSENT:
                delattr(target, "flow_entry")
            else:
                target.flow_entry = wrapper.previous_attribute
        if getattr(target, _WRAPPER_ATTRIBUTE, None) is wrapper:
            delattr(target, _WRAPPER_ATTRIBUTE)
