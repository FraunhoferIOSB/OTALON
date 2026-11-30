"""Ported recorder lifecycle and evidence-custody regressions."""

from __future__ import annotations

import asyncio
import subprocess
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from capture_runtime import AdapterSnapshot, CaptureIntent, SourceState
from pcap_recorder.api import PcapService, _render_open_pcap, create_app
from pcap_recorder.index import PcapIndex
from pcap_recorder.lifecycle import AcquisitionPair
from pcap_recorder.recorder import TcpdumpRecorder
from pcap_recorder.ringbuffer import (
    IN_CLOSE_WRITE,
    IN_CREATE,
    IN_MODIFY,
    InotifyCloseWatcher,
    RingbufferManager,
)
from pcap_recorder.settings import ArchiveConfig, PcapConfig, RingbufferConfig


class QueueWatcher:
    def __init__(self) -> None:
        self.events: list[tuple[int, str]] | None = []
        self.closed = False

    def read_events(self):
        events, self.events = self.events, []
        return events

    def close(self) -> None:
        self.closed = True


def _manager(tmp_path: Path, watcher_factory=None, *, max_files: int = 1) -> RingbufferManager:
    ring = tmp_path / "buffer"
    archive = tmp_path / "archive"
    return RingbufferManager(
        RingbufferConfig(directory=str(ring), max_total_size_mb=1, max_file_count=max_files),
        ArchiveConfig(directory=str(archive)),
        PcapIndex(ring / "pcap_index.json"),
        writer_watcher_factory=watcher_factory or (lambda _path: None),
    )


def _await_finalized(manager: RingbufferManager, filename: str, expected: bool) -> bool:
    deadline = time.monotonic() + 1.0
    while time.monotonic() < deadline:
        actual = manager.is_chunk_finalized(filename)
        if actual is expected:
            return actual
        time.sleep(0.005)
    return manager.is_chunk_finalized(filename)


def test_real_inotify_reopen_write_close_revokes_then_restores_proof(tmp_path: Path) -> None:
    manager = _manager(tmp_path, InotifyCloseWatcher)
    manager.start_writer_monitor()
    path = tmp_path / "buffer" / "20260213_120000.pcap"
    with path.open("wb") as writer:
        writer.write(b"first")
        writer.flush()
        manager.scan_for_new_chunks()
        assert _await_finalized(manager, path.name, False) is False
    assert _await_finalized(manager, path.name, True) is True

    with path.open("ab") as writer:
        writer.write(b"later-final-packet")
        writer.flush()
        assert _await_finalized(manager, path.name, False) is False
    assert _await_finalized(manager, path.name, True) is True
    assert manager._index.get(path.name).size_bytes == len(b"firstlater-final-packet")
    manager.finish_writer_after_stop()


def test_open_flag_retention_preserves_later_final_packet_and_full_bytes(tmp_path: Path) -> None:
    watcher = QueueWatcher()
    manager = _manager(tmp_path, lambda _path: watcher)
    manager.start_writer_monitor()
    path = tmp_path / "buffer" / "20260213_120001.pcap"
    with path.open("wb") as writer:
        writer.write(b"pcap header + first packet")
        writer.flush()
        watcher.events = [(IN_CREATE, path.name), (IN_MODIFY, path.name)]
        manager.scan_for_new_chunks()
        manager.archive_chunks([path.name])
        manager.enforce_limits()
        assert path.exists()
        assert not (tmp_path / "archive" / path.name).exists()
        writer.write(b" + final packet bytes")
        writer.flush()
    watcher.events = [(IN_CLOSE_WRITE, path.name)]
    moved = manager.retry_pending_archives()
    expected = b"pcap header + first packet + final packet bytes"
    assert moved == {path.name: tmp_path / "archive" / path.name}
    assert moved[path.name].read_bytes() == expected
    assert not path.exists()
    meta = manager._index.get(path.name)
    assert meta is not None and meta.finalized and meta.pinned and not meta.archive_pending
    assert meta.size_bytes == len(expected)


def test_deferred_archive_reloads_and_retries_after_real_close(tmp_path: Path) -> None:
    watcher = QueueWatcher()
    manager = _manager(tmp_path, lambda _path: watcher)
    manager.start_writer_monitor()
    path = tmp_path / "buffer" / "20260213_120002.pcap"
    writer = path.open("wb")
    writer.write(b"complete after restart")
    writer.flush()
    manager.scan_for_new_chunks()
    assert manager.archive_chunks([path.name]) == {}
    writer.close()

    watcher.events = [(IN_CLOSE_WRITE, path.name)]
    assert manager.is_chunk_finalized(path.name)
    reloaded_index = PcapIndex(tmp_path / "buffer" / "pcap_index.json")
    reloaded = RingbufferManager(
        manager._ringbuffer_config,
        manager._archive_config,
        reloaded_index,
        writer_watcher_factory=lambda _path: None,
    )
    reloaded.start_writer_monitor()
    target = tmp_path / "archive" / path.name
    assert target.read_bytes() == b"complete after restart"
    meta = PcapIndex(tmp_path / "buffer" / "pcap_index.json").get(path.name)
    assert meta is not None and meta.finalized and meta.pinned and not meta.archive_pending


def test_archive_copy_exception_keeps_pending_pin_and_source_for_retry(tmp_path: Path, monkeypatch) -> None:
    manager = _manager(tmp_path)
    path = tmp_path / "buffer" / "20260213_120003.pcap"
    payload = b"preserve while archive is unavailable"
    path.write_bytes(payload)
    manager.scan_for_new_chunks()
    monkeypatch.setattr(manager, "_move_complete_file", lambda *_: (_ for _ in ()).throw(OSError("copy failed")))
    assert manager.archive_chunks([path.name]) == {}
    meta = manager._index.get(path.name)
    assert path.read_bytes() == payload
    assert meta is not None and meta.pinned and meta.archive_pending
    monkeypatch.undo()
    assert manager.retry_pending_archives()[path.name].read_bytes() == payload
    assert not path.exists()


def test_simultaneous_flag_and_tick_cannot_unlink_open_chunk(tmp_path: Path) -> None:
    watcher = QueueWatcher()
    manager = _manager(tmp_path, lambda _path: watcher)
    manager.start_writer_monitor()
    path = tmp_path / "buffer" / "20260213_120004.pcap"
    writer = path.open("wb")
    writer.write(b"open evidence")
    writer.flush()
    watcher.events = [(IN_CREATE, path.name), (IN_MODIFY, path.name)]
    manager.scan_for_new_chunks()
    barrier = threading.Barrier(3)
    errors: list[BaseException] = []

    def flag() -> None:
        try:
            barrier.wait()
            manager.flag_anomalies([path.name], {"case": "port"})
        except BaseException as error:
            errors.append(error)

    def tick() -> None:
        try:
            barrier.wait()
            manager.tick()
        except BaseException as error:
            errors.append(error)

    workers = [threading.Thread(target=flag), threading.Thread(target=tick)]
    for worker in workers:
        worker.start()
    barrier.wait()
    for worker in workers:
        worker.join(timeout=5)
    writer.close()
    assert not errors
    assert path.exists()
    assert manager._index.get(path.name).pinned


def test_open_descriptor_stream_is_delivered_after_archive_move_and_unlink(tmp_path: Path) -> None:
    manager = _manager(tmp_path)
    path = tmp_path / "buffer" / "20260213_120005.pcap"
    payload = bytes(range(256)) * 64
    path.write_bytes(payload)
    meta = manager._index.add_chunk(path)
    handle = manager.open_finalized_chunk(meta.filename)
    assert handle is not None
    response = _render_open_pcap(handle)
    manager.archive_chunks([meta.filename])
    assert not path.exists()

    async def consume() -> bytes:
        return b"".join([chunk async for chunk in response.body_iterator])

    assert asyncio.run(consume()) == payload
    assert handle.closed
    assert (tmp_path / "archive" / path.name).read_bytes() == payload


def test_identical_collision_retry_reconciles_without_replacing_historical_file(tmp_path: Path) -> None:
    manager = _manager(tmp_path)
    source = tmp_path / "buffer" / "20260213_120006.pcap"
    target = tmp_path / "archive" / source.name
    source.write_bytes(b"same evidence")
    target.write_bytes(b"historical bytes")
    manager._index.add_chunk(source)
    manager._index.request_archive([source.name])
    assert manager.retry_pending_archives() == {}
    assert target.read_bytes() == b"historical bytes"
    assert source.read_bytes() == b"same evidence"
    target.write_bytes(source.read_bytes())
    assert manager.retry_pending_archives() == {source.name: target}
    assert target.read_bytes() == b"same evidence"
    assert not source.exists()
    assert not manager._index.get(source.name).archive_pending


def test_received_ring_serves_binary_and_pins_without_moving_custody(tmp_path: Path, monkeypatch) -> None:
    from desktop_ingest.main import ReceivedRing

    path = tmp_path / "buffer" / ("rx_" + "a" * 40 + ".pcap")
    path.parent.mkdir(parents=True)
    payload = b"\x00\xffreceived binary evidence\x00"
    path.write_bytes(payload)
    index = PcapIndex(tmp_path / "buffer" / "pcap_index.json")
    meta = index.add_chunk(path)
    ring = ReceivedRing(index)
    monkeypatch.setenv("ADMIN_API_KEY", "test-pcap-key")
    monkeypatch.setenv("OPERATOR_API_KEY", "test-pcap-key")
    monkeypatch.setenv("PCAP_API_KEY", "test-pcap-key")
    app = create_app(PcapService(index, ring))
    client = TestClient(app, headers={"X-API-Key": "test-pcap-key"})
    response = client.get(f"/chunks/{meta.filename}")
    assert response.status_code == 200 and response.content == payload

    index.request_archive([meta.filename], {"origin": "receiver"})
    moved = ring.archive_chunks([meta.filename])
    assert moved == {meta.filename: path}
    assert path.read_bytes() == payload
    assert meta.path == path and meta.pinned and meta.labels == {"origin": "receiver"}
    assert not (tmp_path / "archive" / path.name).exists()


def test_interrupted_writer_is_not_blessed_by_next_clean_epoch(tmp_path: Path) -> None:
    path = tmp_path / "buffer" / "20260213_120007.pcap"
    path.parent.mkdir(parents=True)
    path.write_bytes(b"interrupted writer bytes")
    index = PcapIndex(path.parent / "pcap_index.json")
    meta = index.add_chunk(path)
    meta.finalized = False
    meta.writer_managed = True
    index._persist()
    manager = RingbufferManager(
        RingbufferConfig(directory=str(path.parent), max_total_size_mb=1, max_file_count=1),
        ArchiveConfig(directory=str(tmp_path / "archive")),
        PcapIndex(path.parent / "pcap_index.json"),
        writer_watcher_factory=lambda _path: None,
    )
    manager.start_writer_monitor()
    assert manager.is_chunk_finalized(path.name) is False
    assert manager._index.get(path.name).writer_managed
    manager.close_writer_monitor()


@pytest.mark.parametrize("watcher_mode", ["overflow", "unavailable"])
def test_unobserved_chunk_is_protected_when_watcher_cannot_prove_close(tmp_path: Path, watcher_mode: str) -> None:
    watcher = QueueWatcher()
    if watcher_mode == "overflow":
        watcher.events = None

    def factory(_path):
        return watcher if watcher_mode == "overflow" else None

    manager = _manager(tmp_path, factory)
    manager.start_writer_monitor()
    path = tmp_path / "buffer" / ("20260213_120008.pcap" if watcher_mode == "overflow" else "20260213_120009.pcap")
    path.write_bytes(b"unobserved full bytes")
    manager.scan_for_new_chunks()
    assert manager.archive_chunks([path.name]) == {}
    manager.enforce_limits()
    assert path.exists()
    assert not (tmp_path / "archive" / path.name).exists()
    manager.close_writer_monitor()
    assert path.exists()


class _FakeChild:
    pid = 4242

    def __init__(self) -> None:
        self.returncode = None
        self.terminated = False

    def terminate(self) -> None:
        self.terminated = True
        self.returncode = 0

    async def wait(self) -> int:
        self.returncode = 0
        return 0


class _FakeRecorder:
    def __init__(self, events: list[str], clean_stop: bool = True) -> None:
        self._process = object()
        self.events = events
        self.callback = None
        self.clean_stop = clean_stop

    def set_after_stop(self, callback) -> None:
        self.callback = callback

    def start(self) -> None:
        self.events.append("recorder-start")

    @property
    def is_running(self) -> bool:
        return True

    def stop(self, timeout_s: float = 1) -> bool:
        self.events.append("recorder-stop")
        self._process = None
        if self.clean_stop and self.callback is not None:
            self.callback()
        return self.clean_stop


@pytest.mark.asyncio
async def test_acquisition_installs_watcher_before_spawn_and_retries_new_epoch(tmp_path: Path, monkeypatch) -> None:
    from pcap_recorder import lifecycle

    events: list[str] = []
    watcher_made = 0
    spawn_made = 0

    def watcher_factory(_path):
        nonlocal watcher_made
        watcher_made += 1
        events.append(f"watcher-{watcher_made}")
        return QueueWatcher()

    manager = _manager(tmp_path, watcher_factory)
    config = PcapConfig(
        interface="lo",
        chunk_duration_sec=30,
        ringbuffer=manager._ringbuffer_config,
        archive=manager._archive_config,
    )
    pair = AcquisitionPair(config, manager)
    monkeypatch.setattr(type(pair._budget), "delay_before", lambda _self, _attempt: 0)
    monkeypatch.setattr(lifecycle, "_interface_exists", lambda _name: True)
    child = _FakeChild()

    async def spawn(*_args):
        nonlocal spawn_made
        spawn_made += 1
        child.pid = 4242 + spawn_made
        child.returncode = None
        events.append(f"spawn-{spawn_made}")
        return child

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    monkeypatch.setattr(lifecycle, "TcpdumpRecorder", lambda _config: _FakeRecorder(events))
    snapshots = iter(
        [
            AdapterSnapshot(
                state=SourceState.WAITING,
                generation="g",
                child_pid=4242,
                updated_monotonic=time.monotonic(),
                reason_code="source_absent",
            ),
            AdapterSnapshot(
                state=SourceState.RECORDING,
                generation="g",
                child_pid=4243,
                updated_monotonic=time.monotonic(),
                reason_code=None,
            ),
        ]
    )
    monkeypatch.setattr(pair, "_read_snapshot", lambda: next(snapshots))
    monkeypatch.setattr(lifecycle.uuid, "uuid4", lambda: type("UUID", (), {"hex": "g"})())
    assert await pair.start() is True
    assert events[:3] == ["watcher-1", "spawn-1", "recorder-start"]
    assert events[3:6] == ["recorder-stop", "watcher-2", "spawn-2"]
    assert pair._attempts == 2
    await pair.stop()


@pytest.mark.asyncio
async def test_readiness_failure_reaps_and_closes_watcher_without_clean_finalize(tmp_path: Path, monkeypatch) -> None:
    from pcap_recorder import lifecycle

    watcher = QueueWatcher()
    manager = _manager(tmp_path, lambda _path: watcher)
    config = PcapConfig(
        interface="lo",
        chunk_duration_sec=30,
        ringbuffer=manager._ringbuffer_config,
        archive=manager._archive_config,
    )
    pair = AcquisitionPair(config, manager)
    monkeypatch.setattr(type(pair._budget), "delay_before", lambda _self, _attempt: 0)
    monkeypatch.setattr(lifecycle, "_interface_exists", lambda _name: True)
    child = _FakeChild()
    monkeypatch.setattr(asyncio, "create_subprocess_exec", lambda *_args: asyncio.sleep(0, result=child))
    events: list[str] = []
    recorder = _FakeRecorder(events, clean_stop=False)
    monkeypatch.setattr(lifecycle, "TcpdumpRecorder", lambda _config: recorder)
    monkeypatch.setattr(
        pair,
        "_read_snapshot",
        lambda: AdapterSnapshot(
            state=SourceState.BLOCKED,
            generation=pair.generation,
            child_pid=child.pid,
            updated_monotonic=time.monotonic(),
            reason_code="dependency_unavailable",
        ),
    )
    assert await pair.start() is False
    assert child.terminated and events == ["recorder-start", "recorder-stop"]
    assert recorder.callback is not None
    assert watcher.closed
    assert manager._watcher_started is False
    assert recorder.callback is not None  # The clean-finalize callback was registered, not invoked.


@pytest.mark.asyncio
async def test_none_intent_service_creates_no_writer_watcher_or_capture_directories(
    tmp_path: Path, monkeypatch
) -> None:
    from pcap_recorder import main
    from pcap_recorder.settings import ApiConfig

    ring_path = tmp_path / "not-created" / "buffer"
    archive_path = tmp_path / "not-created" / "archive"
    config = PcapConfig(
        interface="",
        chunk_duration_sec=30,
        ringbuffer=RingbufferConfig(directory=str(ring_path), max_total_size_mb=1, max_file_count=1),
        archive=ArchiveConfig(directory=str(archive_path)),
    )

    class Settings:
        pcap = config
        api = ApiConfig(host="127.0.0.1", port=9090)

    async def no_server(*_args) -> None:
        return None

    monkeypatch.setattr(main, "_run_uvicorn", no_server)
    await main._run_service(Settings(), CaptureIntent.NONE, main.RuntimeState(intent=CaptureIntent.NONE))
    assert not ring_path.exists()
    assert not archive_path.exists()


@pytest.mark.parametrize(
    "wait_results,expected",
    [
        ([subprocess.TimeoutExpired("tcpdump", 1), 0], False),
        ([0], False),
    ],
)
def test_unclean_recorder_stop_leaves_writer_bytes_unfinalized(tmp_path: Path, wait_results, expected) -> None:
    watcher = QueueWatcher()
    manager = _manager(tmp_path, lambda _path: watcher)
    manager.start_writer_monitor()
    path = tmp_path / "buffer" / "20260213_120010.pcap"
    path.write_bytes(b"unconfirmed process tail")
    manager._index.add_chunk(path)
    meta = manager._index.get(path.name)
    assert meta is not None
    meta.finalized = False
    meta.writer_managed = True
    manager._index._persist()

    class Process:
        returncode = -9 if len(wait_results) > 1 else 2
        stderr = None

        def poll(self):
            return None

        def terminate(self):
            pass

        def kill(self):
            pass

        def wait(self, timeout=None):
            result = wait_results.pop(0)
            if isinstance(result, BaseException):
                raise result
            return self.returncode

    recorder = TcpdumpRecorder(
        PcapConfig(
            interface="lo",
            chunk_duration_sec=30,
            ringbuffer=manager._ringbuffer_config,
            archive=manager._archive_config,
        )
    )
    recorder._process = Process()
    recorder.set_after_stop(manager.finish_writer_after_stop)
    manager.begin_writer_stop()
    assert recorder.stop(timeout_s=0.01) is expected
    manager.close_writer_monitor()
    assert path.exists()
    assert meta.finalized is False and meta.writer_managed
    assert watcher.closed


def test_retained_uncertain_handle_can_be_reaped_by_second_explicit_stop(tmp_path: Path) -> None:
    config = PcapConfig(
        interface="lo",
        chunk_duration_sec=30,
        ringbuffer=RingbufferConfig(directory=str(tmp_path / "buffer"), max_total_size_mb=1, max_file_count=1),
        archive=ArchiveConfig(directory=str(tmp_path / "archive")),
    )
    pair = AcquisitionPair(config)
    attempts: list[float] = []

    class UncertainRecorder:
        def __init__(self) -> None:
            self._process = object()

        def stop(self, timeout_s: float = 1):
            attempts.append(timeout_s)
            if len(attempts) == 1:
                return None
            self._process = None
            return False

    pair.recorder = UncertainRecorder()
    asyncio.run(pair.stop())
    asyncio.run(pair.stop())
    assert len(attempts) == 2
    assert pair.recorder is None
    assert pair.adapter is None


def test_download_does_not_include_bytes_appended_after_open(tmp_path: Path) -> None:
    path = tmp_path / "20260213_120020.pcap"
    payload = b"A" * (64 * 1024) + b"original tail"
    path.write_bytes(payload)
    handle = path.open("rb")
    response = _render_open_pcap(handle)
    assert response.headers["content-length"] == str(len(payload))

    async def consume() -> bytes:
        first = await anext(response.body_iterator)
        with path.open("ab") as writer:
            writer.write(b"unaccepted appended bytes")
        return first + b"".join([chunk async for chunk in response.body_iterator])

    assert asyncio.run(consume()) == payload
    assert handle.closed


def test_download_rejects_shortened_finalized_file(tmp_path: Path) -> None:
    path = tmp_path / "20260213_120021.pcap"
    path.write_bytes(b"A" * (128 * 1024))
    handle = path.open("rb")
    response = _render_open_pcap(handle)

    async def consume() -> None:
        await anext(response.body_iterator)
        path.write_bytes(b"shortened")
        with pytest.raises(OSError, match="Finalized PCAP changed during download"):
            _ = [chunk async for chunk in response.body_iterator]

    asyncio.run(consume())
    assert handle.closed


def test_download_descriptor_survives_same_name_replacement(tmp_path: Path) -> None:
    path = tmp_path / "20260213_120022.pcap"
    payload = b"complete original evidence" * 8192
    path.write_bytes(payload)
    handle = path.open("rb")
    response = _render_open_pcap(handle)

    async def consume() -> bytes:
        first = await anext(response.body_iterator)
        path.unlink()
        path.write_bytes(b"replacement writer")
        return first + b"".join([chunk async for chunk in response.body_iterator])

    assert asyncio.run(consume()) == payload
    assert handle.closed
    assert path.read_bytes() == b"replacement writer"
