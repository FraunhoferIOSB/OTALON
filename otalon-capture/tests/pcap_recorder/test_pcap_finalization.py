"""Closed-writer custody regressions for the native acquisition lifecycle."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import List, Optional, Tuple

import pytest
from fastapi.testclient import TestClient

from pcap_recorder.api import PcapService, create_app
from pcap_recorder.index import PcapIndex
from pcap_recorder.recorder import TcpdumpRecorder
from pcap_recorder.ringbuffer import (
    IN_CLOSE_WRITE,
    IN_CREATE,
    IN_MODIFY,
    RingbufferManager,
)
from pcap_recorder.settings import ArchiveConfig, PcapConfig, RingbufferConfig


class FakeWatcher:
    def __init__(self) -> None:
        self.batches: List[Optional[List[Tuple[int, str]]]] = []
        self.closed = False

    def read_events(self) -> Optional[List[Tuple[int, str]]]:
        return self.batches.pop(0) if self.batches else []

    def close(self) -> None:
        self.closed = True


def _manager(tmp_path: Path, watcher: FakeWatcher | None = None) -> RingbufferManager:
    ring = tmp_path / "buffer"
    archive = tmp_path / "archive"
    index = PcapIndex(ring / "pcap_index.json")
    return RingbufferManager(
        RingbufferConfig(directory=str(ring), max_total_size_mb=1, max_file_count=1),
        ArchiveConfig(directory=str(archive)),
        index,
        writer_watcher_factory=lambda _path: watcher,
    )


def test_active_writer_flag_and_retention_wait_for_close_proof(tmp_path: Path) -> None:
    watcher = FakeWatcher()
    manager = _manager(tmp_path, watcher)
    manager.start_writer_monitor()
    path = tmp_path / "buffer" / "20261130_120000.pcap"
    with path.open("wb") as writer:
        writer.write(b"partial")
        watcher.batches.append([(IN_CREATE, path.name), (IN_MODIFY, path.name)])
        manager.scan_for_new_chunks()
        assert manager.flag_range(
            manager._index.get(path.name).start_ts, manager._index.get(path.name).end_ts, {"case": "unit"}
        )
        meta = manager._index.get(path.name)
        assert meta is not None
        assert meta.archive_pending and meta.pinned and meta.labels == {"case": "unit"}
        manager.enforce_limits()
        assert path.exists()
        assert not (tmp_path / "archive" / path.name).exists()
    watcher.batches.append([(IN_CLOSE_WRITE, path.name)])
    manager.retry_pending_archives()
    archived = tmp_path / "archive" / path.name
    assert archived.read_bytes() == b"partial"
    meta = manager._index.get(path.name)
    assert meta is not None and meta.finalized and not meta.archive_pending
    assert watcher.closed is False


def test_archive_collision_never_replaces_historical_bytes(tmp_path: Path) -> None:
    manager = _manager(tmp_path)
    source = tmp_path / "buffer" / "20261130_120001.pcap"
    target = tmp_path / "archive" / source.name
    source.write_bytes(b"new source")
    target.write_bytes(b"historical")
    meta = manager._index.add_chunk(source)
    manager._index.request_archive([meta.filename])
    assert manager.retry_pending_archives() == {}
    assert target.read_bytes() == b"historical"
    assert source.read_bytes() == b"new source"
    assert meta.path == source and meta.archive_pending and meta.pinned


def test_modified_finalized_file_revokes_proof_and_overflow_fails_closed(tmp_path: Path) -> None:
    watcher = FakeWatcher()
    manager = _manager(tmp_path, watcher)
    path = tmp_path / "buffer" / "20261130_120002.pcap"
    path.write_bytes(b"initial")
    manager._index.add_chunk(path)
    manager.start_writer_monitor()
    assert manager.is_chunk_finalized(path.name)
    watcher.batches.append([(IN_MODIFY, path.name)])
    assert manager.is_chunk_finalized(path.name) is False
    watcher.batches.append(None)
    assert manager.is_chunk_finalized(path.name) is False


def test_receiver_rx_finalized_file_downloads_and_native_open_file_is_leased(tmp_path: Path) -> None:
    manager = _manager(tmp_path)
    path = tmp_path / "buffer" / ("rx_" + "b" * 40 + ".pcap")
    path.write_bytes(b"retained receiver bytes")
    meta = manager._index.add_chunk(path)
    client = TestClient(create_app(PcapService(manager._index, manager)), headers={"X-API-Key": "test-pcap-key"})
    response = client.get(f"/chunks/{meta.filename}")
    assert response.status_code == 200 and response.content == b"retained receiver bytes"

    manager.start_writer_monitor()
    manager._finalized_names.discard(meta.filename)
    meta.finalized = False
    meta.writer_managed = True
    assert client.get(f"/chunks/{meta.filename}").json() == {"detail": "Chunk is still being written"}
    assert client.get(f"/chunks/{meta.filename}").status_code == 409


class FakeProcess:
    def __init__(self, returncode: int, waits: List[object]) -> None:
        self.returncode = returncode
        self.stderr = None
        self.waits = list(waits)
        self.killed = False

    def poll(self):
        return None

    def terminate(self):
        pass

    def kill(self):
        self.killed = True

    def wait(self, timeout=None):
        result = self.waits.pop(0)
        if isinstance(result, BaseException):
            raise result
        return self.returncode


def _recorder(tmp_path: Path, process: FakeProcess):
    config = PcapConfig(
        interface="lo",
        chunk_duration_sec=30,
        ringbuffer=RingbufferConfig(directory=str(tmp_path / "buffer"), max_total_size_mb=1, max_file_count=1),
        archive=ArchiveConfig(directory=str(tmp_path / "archive")),
    )
    recorder = TcpdumpRecorder(config)
    recorder._process = process  # type: ignore[assignment]
    return recorder


@pytest.mark.parametrize(
    ("process", "expected"),
    [
        (FakeProcess(0, [0]), True),
        (FakeProcess(2, [0]), False),
        (FakeProcess(-9, [subprocess.TimeoutExpired("tcpdump", 1), 0]), False),
        (FakeProcess(0, [subprocess.TimeoutExpired("tcpdump", 1), subprocess.TimeoutExpired("tcpdump", 1)]), None),
    ],
)
def test_after_stop_callback_only_runs_for_clean_reaped_exit(tmp_path: Path, process, expected) -> None:
    recorder = _recorder(tmp_path, process)
    calls = []
    recorder.set_after_stop(lambda: calls.append("closed"))
    assert recorder.stop(timeout_s=0.01) is expected
    assert calls == (["closed"] if expected else [])
