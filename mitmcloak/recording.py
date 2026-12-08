"""Per-connection observations copied into each flow for portable exports.

Unlike the preset catalogue, this store never deduplicates by TLS fingerprint: two
connections with different extension orders must keep their own ClientHellos. Only
live connections are retained here. The flow owns an independent, JSON-safe snapshot
after attachment, so closing a connection or unloading the addon cannot erase it.
"""
from __future__ import annotations

import copy
import time
from typing import Any

from .capture import ClientHelloInfo, H2Preface
from .fingerprints import client_hello_record

METADATA_KEY = "mitmcloak_capture"
SCHEMA_VERSION = 1


class FlowRecorder:
    def __init__(self) -> None:
        self.connections: dict[str, dict[str, Any]] = {}

    def _connection(self, conn_id: str, transport: str) -> dict[str, Any]:
        return self.connections.setdefault(conn_id, {
            "schema_version": SCHEMA_VERSION,
            "direction": "client_to_proxy",
            "client_connection_id": conn_id,
            "transport": transport,
            "client_hellos": [],
            "http2": None,
        })

    def hello(self, conn_id: str, info: ClientHelloInfo, transport: str) -> None:
        # Build first: a failed parser/calculator must not leave a half-populated
        # entry behind or prevent mitmcloak from serving the request.
        hello = client_hello_record(info, transport=transport)
        hello["captured_at"] = time.time()
        entry = self._connection(conn_id, transport)
        entry["client_hellos"].append(hello)

    def http2(self, conn_id: str, preface: H2Preface) -> None:
        self._connection(conn_id, "tcp")["http2"] = preface.to_record()

    def attach(self, flow: Any) -> None:
        # Loading/replaying a saved file must never relabel an old observation as
        # a new one. In particular its connection may happen to share an ID.
        if not flow.live or flow.is_replay == "request":
            return
        entry = self.connections.get(flow.client_conn.id)
        if entry is not None:
            flow.metadata[METADATA_KEY] = copy.deepcopy(entry)

    def disconnect(self, conn_id: str) -> None:
        self.connections.pop(conn_id, None)

    def clear(self) -> None:
        self.connections.clear()
