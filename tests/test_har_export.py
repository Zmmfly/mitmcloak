"""Capture data survives the real flow-file and HAR serialization paths."""
from copy import deepcopy
from io import BytesIO
import json
from types import SimpleNamespace
from urllib.parse import urlencode

from mitmproxy import ctx, io
from mitmproxy.addons.savehar import SaveHar
from mitmproxy.test import tflow
from mitmproxy.tools.web import app as webapp
from tornado.testing import AsyncHTTPTestCase
from tornado.web import Application

from mitmcloak.har import CAPTURE_KEY, HAR_CAPTURE_KEY, HarCaptureExport


def captured_flow():
    flow = tflow.tflow(resp=True)
    flow.metadata[CAPTURE_KEY] = {
        "schema_version": 1,
        "client_hello": {
            "encoding": "base64",
            "raw": "FgMDAAE=",
            "record_header_synthetic": True,
            "cipher_suites": [4865, 4866, 4867],
            "extensions": [0, 10, 11, 13, 16, 43, 51],
            "ja3": "771,4865-4866-4867,0-10-11-13-16-43-51,29-23,0",
        },
        "http2": {"settings": [{"id": 1, "value": 65536}]},
        "server_hello": None,
    }
    return flow


def test_native_flow_file_roundtrip_preserves_capture_metadata():
    flow = captured_flow()
    stream = BytesIO()
    io.FlowWriter(stream).add(flow)
    stream.seek(0)
    restored, = io.FlowReader(stream).stream()
    assert restored.id == flow.id
    assert restored.metadata[CAPTURE_KEY] == flow.metadata[CAPTURE_KEY]
    assert restored.request.content == flow.request.content
    assert restored.response.content == flow.response.content


def test_har_make_har_and_file_export_include_independent_capture_data(tmp_path):
    flow = captured_flow()
    expected = deepcopy(flow.metadata[CAPTURE_KEY])
    addon = SaveHar()
    extension = HarCaptureExport()
    assert extension.install(addon)
    try:
        har = addon.make_har([flow])
        entry, = har["log"]["entries"]
        assert entry[HAR_CAPTURE_KEY] == expected
        entry[HAR_CAPTURE_KEY]["client_hello"]["extensions"].append(9999)
        assert flow.metadata[CAPTURE_KEY] == expected

        path = tmp_path / "capture.har"
        addon.export_har([flow], str(path))
        document = json.loads(path.read_text())
        assert document["log"]["entries"][0][HAR_CAPTURE_KEY] == expected
        assert document["log"]["entries"][0]["request"]["method"] == flow.request.method
    finally:
        extension.uninstall()


def test_har_leaves_flows_without_capture_and_other_addon_instances_unchanged():
    flow = tflow.tflow(resp=True)
    flow.metadata["private_to_another_addon"] = {"token": "not-exported"}
    first, second = SaveHar(), SaveHar()
    original = first.make_har([flow])
    extension = HarCaptureExport()
    assert extension.install(first)
    try:
        assert first.make_har([flow]) == original
        assert HAR_CAPTURE_KEY not in second.flow_entry(captured_flow(), set())
    finally:
        extension.uninstall()


def test_hardump_shutdown_writes_capture_metadata(tmp_path, monkeypatch):
    flow = captured_flow()
    path = tmp_path / "shutdown.har"
    monkeypatch.setattr(ctx, "options", SimpleNamespace(hardump=str(path)), raising=False)
    addon = SaveHar()
    addon.flows = [flow]
    extension = HarCaptureExport()
    assert extension.install(addon)
    try:
        addon.done()
        entry, = json.loads(path.read_text())["log"]["entries"]
        assert entry[HAR_CAPTURE_KEY] == flow.metadata[CAPTURE_KEY]
    finally:
        extension.uninstall()


def test_install_and_uninstall_are_idempotent_and_restore_inherited_method():
    addon = SaveHar()
    original = addon.flow_entry
    extension = HarCaptureExport()
    assert extension.install(addon)
    wrapper = addon.flow_entry
    assert extension.install(addon)
    assert addon.flow_entry is wrapper
    extension.uninstall()
    extension.uninstall()
    assert addon.flow_entry == original
    assert "flow_entry" not in vars(addon)


def test_multiple_owners_share_one_wrapper_until_last_uninstall():
    addon = SaveHar()
    first, second = HarCaptureExport(), HarCaptureExport()
    assert first.install(addon)
    wrapper = addon.flow_entry
    assert second.install(addon)
    assert addon.flow_entry is wrapper
    first.uninstall()
    assert addon.flow_entry is wrapper
    assert HAR_CAPTURE_KEY in addon.flow_entry(captured_flow(), set())
    second.uninstall()
    assert HAR_CAPTURE_KEY not in addon.flow_entry(captured_flow(), set())


def test_reinstall_on_another_instance_detaches_from_previous_instance():
    first, second = SaveHar(), SaveHar()
    extension = HarCaptureExport()
    assert extension.install(first)
    assert extension.install(second)
    assert HAR_CAPTURE_KEY not in first.flow_entry(captured_flow(), set())
    assert HAR_CAPTURE_KEY in second.flow_entry(captured_flow(), set())
    extension.uninstall()
    assert HAR_CAPTURE_KEY not in second.flow_entry(captured_flow(), set())


def test_preexisting_instance_override_is_restored_exactly():
    addon = SaveHar()
    original = addon.flow_entry

    def other_addon(flow, servers_seen):
        entry = original(flow, servers_seen)
        entry["_other"] = True
        return entry

    addon.flow_entry = other_addon
    extension = HarCaptureExport()
    assert extension.install(addon)
    assert addon.flow_entry(captured_flow(), set())["_other"] is True
    extension.uninstall()
    assert addon.flow_entry is other_addon


def test_uninstall_does_not_overwrite_later_wrapper_and_reinstall_is_clean():
    addon = SaveHar()
    extension = HarCaptureExport()
    assert extension.install(addon)
    wrapped = addon.flow_entry

    def later_addon(flow, servers_seen):
        entry = wrapped(flow, servers_seen)
        entry["_later"] = True
        return entry

    addon.flow_entry = later_addon
    extension.uninstall()
    assert addon.flow_entry is later_addon
    entry = addon.flow_entry(captured_flow(), set())
    assert entry["_later"] is True
    assert HAR_CAPTURE_KEY not in entry

    assert extension.install(addon)
    entry = addon.flow_entry(captured_flow(), set())
    assert entry["_later"] is True
    assert HAR_CAPTURE_KEY in entry
    extension.uninstall()
    assert addon.flow_entry is later_addon


def test_does_not_double_wrap_when_another_addon_covers_an_active_wrapper():
    addon = SaveHar()
    first, second = HarCaptureExport(), HarCaptureExport()
    assert first.install(addon)
    wrapped = addon.flow_entry

    def later_addon(flow, servers_seen):
        return wrapped(flow, servers_seen)

    addon.flow_entry = later_addon
    assert not second.install(addon)
    assert addon.flow_entry is later_addon
    first.uninstall()
    second.uninstall()


def test_missing_or_incompatible_savehar_is_ignored():
    extension = HarCaptureExport()
    assert not extension.install(None)
    assert not extension.install(object())
    assert not extension.install(SimpleNamespace(flow_entry=None))
    extension.uninstall()


class _AuthenticatedDumpFlows(webapp.DumpFlows):
    """Exercise the real download handler after its authentication succeeds."""

    def get_current_user(self):
        return True


class TestMitmwebFlowDownload(AsyncHTTPTestCase):
    def get_app(self):
        self.captured = captured_flow()
        self.other = tflow.tflow(resp=True)
        application = Application([(r"/flows/dump", _AuthenticatedDumpFlows)])
        application.master = SimpleNamespace(view=[self.captured, self.other])
        return application

    def test_file_save_download_contains_capture_data(self):
        response = self.fetch("/flows/dump")
        assert response.code == 200
        restored = list(io.FlowReader(BytesIO(response.body)).stream())
        assert len(restored) == 2
        assert restored[0].metadata[CAPTURE_KEY] == self.captured.metadata[CAPTURE_KEY]
        assert CAPTURE_KEY not in restored[1].metadata

    def test_file_save_filtered_download_contains_capture_data(self):
        query = urlencode({"filter": f"~meta {CAPTURE_KEY}"})
        response = self.fetch(f"/flows/dump?{query}")
        assert response.code == 200
        restored, = io.FlowReader(BytesIO(response.body)).stream()
        assert restored.metadata[CAPTURE_KEY] == self.captured.metadata[CAPTURE_KEY]
