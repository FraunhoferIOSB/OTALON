"""Ringbuffer management for PCAP chunk directories."""

from __future__ import annotations

import ctypes
import os
import select
import shutil
import struct
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from typing import IO, Any, Callable, Dict, Iterable, List, Optional, Protocol, Set, TypeVar

from loguru import logger

from .index import PcapChunkMeta, PcapIndex
from .settings import ArchiveConfig, RingbufferConfig

IN_MODIFY = 0x00000002
IN_CLOSE_WRITE = 0x00000008
IN_MOVED_TO = 0x00000080
IN_CREATE = 0x00000100
IN_Q_OVERFLOW = 0x00004000
IN_IGNORED = 0x00008000
_WATCH_MASK = IN_MODIFY | IN_CLOSE_WRITE | IN_CREATE | IN_MOVED_TO
_EVENT = struct.Struct("iIII")
_T = TypeVar("_T")


def _serialized(method: Callable[..., _T]) -> Callable[..., _T]:
    """Serialize custody mutations against downloads, flags, and retention."""

    @wraps(method)
    def wrapped(self: "RingbufferManager", *args: Any, **kwargs: Any) -> _T:
        with self._lock:
            return method(self, *args, **kwargs)

    return wrapped


class WriterCloseWatcher(Protocol):
    def read_events(self) -> Optional[List[tuple[int, str]]]:
        """Return queued events, or None when watcher state is lost."""

    def close(self) -> None:
        """Release watcher resources."""


class InotifyCloseWatcher:
    """Minimal nonblocking Linux inotify watcher backed by libc."""

    def __init__(self, directory: Path) -> None:
        libc = ctypes.CDLL(None, use_errno=True)
        self._fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        if self._fd < 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))
        watch = libc.inotify_add_watch(self._fd, os.fsencode(directory), _WATCH_MASK)
        if watch < 0:
            error = ctypes.get_errno()
            os.close(self._fd)
            raise OSError(error, os.strerror(error))

    def read_events(self) -> Optional[List[tuple[int, str]]]:
        events: List[tuple[int, str]] = []
        while True:
            ready, _, _ = select.select([self._fd], [], [], 0)
            if not ready:
                return events
            try:
                payload = os.read(self._fd, 65536)
            except BlockingIOError:
                return events
            if not payload:
                return None
            offset = 0
            while offset + _EVENT.size <= len(payload):
                _, mask, _, name_length = _EVENT.unpack_from(payload, offset)
                offset += _EVENT.size
                raw_name = payload[offset : offset + name_length].split(b"\0", 1)[0]
                offset += name_length
                if mask & (IN_Q_OVERFLOW | IN_IGNORED):
                    return None
                if mask & (IN_MODIFY | IN_CLOSE_WRITE | IN_CREATE | IN_MOVED_TO):
                    try:
                        events.append((mask, os.fsdecode(raw_name)))
                    except UnicodeError:
                        return None

    def close(self) -> None:
        os.close(self._fd)


class RingbufferManager:
    """Monitor ringbuffer directories and enforce storage limits."""

    def __init__(
        self,
        ringbuffer_config: RingbufferConfig,
        archive_config: ArchiveConfig,
        index: PcapIndex,
        *,
        auto_write: bool = True,
        writer_watcher_factory: Callable[[Path], Optional[WriterCloseWatcher]] = InotifyCloseWatcher,
    ) -> None:
        self._ringbuffer_config = ringbuffer_config
        self._archive_config = archive_config
        self._index = index
        self._writer_watcher_factory = writer_watcher_factory
        self._ringbuffer_path = Path(ringbuffer_config.directory)
        self._archive_path = Path(archive_config.directory)
        if auto_write:
            self._ringbuffer_path.mkdir(parents=True, exist_ok=True)
            self._archive_path.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._watcher: Optional[WriterCloseWatcher] = None
        self._watcher_started = False
        self._watcher_healthy = False
        self._finalized_names: Set[str] = set()
        self._writer_epoch_names: Set[str] = set()
        self._open_writers: Set[str] = set()
        # Pre-writer baseline: name -> (size, mtime_ns). Used to detect buffer
        # files touched while the watcher could not observe the writer.
        self._baseline: Dict[str, tuple[int, int]] = {}
        # Set once a recorder stop begins: termination closes prove nothing
        # until the process is known to have exited cleanly.
        self._stop_pending = False

    @staticmethod
    def _signature(path: Path) -> Optional[tuple[int, int]]:
        try:
            result = path.stat()
        except OSError:
            return None
        return (result.st_size, result.st_mtime_ns)

    @_serialized
    def start_writer_monitor(self) -> None:
        """Install close-write observation before the native writer starts."""
        if self._watcher_started:
            return
        self._ringbuffer_path.mkdir(parents=True, exist_ok=True)
        self._archive_path.mkdir(parents=True, exist_ok=True)
        self._watcher_started = True
        self._writer_epoch_names.clear()
        self._open_writers.clear()
        self._finalized_names.clear()
        self._stop_pending = False
        # Install the watcher before taking the baseline: a file created in
        # between appears in both and the queued event then revokes it.
        try:
            self._watcher = self._writer_watcher_factory(self._ringbuffer_path)
            self._watcher_healthy = self._watcher is not None
        except Exception as error:
            self._watcher = None
            self._watcher_healthy = False
            logger.error("Writer close watcher unavailable; live chunks remain unproven: {error}", error=error)
        if not self._watcher_healthy:
            logger.error("Writer close watcher unavailable; live chunks remain unproven.")
        self._baseline = {}
        for path in self._ringbuffer_path.glob("*.pcap"):
            signature = self._signature(path)
            if signature is not None:
                self._baseline[path.name] = signature
        self._finalized_names = set(self._baseline)
        pending_names = {
            meta.filename
            for meta in self._index.list_all()
            if meta.archive_pending and meta.path.parent == self._ringbuffer_path
        }
        self._finalized_names.difference_update(pending_names)
        changed = False
        for meta in self._index.list_all():
            if meta.path.parent != self._ringbuffer_path:
                continue
            # Never convert an interrupted writer's persisted state into proof.
            if meta.writer_managed and not meta.finalized:
                self._finalized_names.discard(meta.filename)
                continue
            meta.finalized = True
            meta.writer_managed = False
            self._refresh_size(meta)
            changed = True
        if changed:
            self._index._persist()  # noqa: SLF001 - establish the pre-writer baseline
        self._drain_writer_events()
        self._retry_pending_archives_locked()

    def _reconcile_unobserved(self) -> None:
        """Fail closed for buffer files a lost watcher may not have observed.

        A buffer file counts as touched by the current writer epoch when it is
        new since the baseline, or when its size/mtime differs from the last
        state that was proven. Untouched baseline files keep their historical
        evidence status.
        """
        if not self._watcher_started or self._watcher_healthy:
            return
        touched: Set[str] = set()
        try:
            paths = list(self._ringbuffer_path.glob("*.pcap"))
        except OSError:
            return
        for path in paths:
            name = path.name
            if name in self._writer_epoch_names and name not in self._finalized_names:
                continue
            signature = self._signature(path)
            if signature is not None and self._baseline.get(name) != signature:
                touched.add(name)
        if touched:
            self._writer_epoch_names.update(touched)
            self._invalidate_writer_proofs(touched)

    def begin_writer_stop(self) -> None:
        """Mark a recorder stop as in flight: termination closes prove nothing yet."""
        with self._lock:
            if not self._watcher_started:
                return
            # Closes seen before the stop began are genuine rotation proof.
            self._drain_writer_events()
            self._stop_pending = True

    def _drain_writer_events(self, *, finalize_closes: bool = True) -> None:
        if not self._watcher_started:
            return
        if not self._watcher_healthy or self._watcher is None:
            self._reconcile_unobserved()
            return
        finalize_closes = finalize_closes and not self._stop_pending
        try:
            events = self._watcher.read_events()
        except Exception as error:
            logger.error("Writer close watcher failed; close proof disabled: {error}", error=error)
            events = None
        if events is None:
            self._watcher_healthy = False
            self._invalidate_writer_proofs()
            self._reconcile_unobserved()
            logger.error("Writer close watcher lost state; live chunks remain unproven.")
            return
        for mask, filename in events:
            if not filename.endswith(".pcap"):
                continue
            if mask & (IN_CREATE | IN_MOVED_TO | IN_MODIFY):
                self._writer_epoch_names.add(filename)
                self._open_writers.add(filename)
                self._revoke_finalized(filename)
            if mask & IN_CLOSE_WRITE:
                self._open_writers.discard(filename)
                if finalize_closes:
                    self._finalized_names.add(filename)
                    signature = self._signature(self._ringbuffer_path / filename)
                    if signature is not None:
                        self._baseline[filename] = signature
                    meta = self._index.get(filename)
                    if meta is not None and meta.writer_managed and meta.path.parent == self._ringbuffer_path:
                        meta.finalized = True
                        self._refresh_size(meta)
                        self._index._persist()  # noqa: SLF001 - persist actual close-write proof
                else:
                    self._open_writers.add(filename)

    def _revoke_finalized(self, filename: str) -> None:
        self._finalized_names.discard(filename)
        meta = self._index.get(filename)
        if meta is not None and meta.path.parent == self._ringbuffer_path:
            if meta.finalized or not meta.writer_managed:
                meta.finalized = False
                meta.writer_managed = True
                self._index._persist()  # noqa: SLF001 - revoke stale close proof

    def _invalidate_writer_proofs(self, names: Optional[Set[str]] = None) -> None:
        active_names = names if names is not None else set(self._writer_epoch_names) | set(self._open_writers)
        self._finalized_names.difference_update(active_names)
        self._open_writers.update(active_names)
        changed = False
        for filename in active_names:
            meta = self._index.get(filename)
            if meta is not None and meta.path.parent == self._ringbuffer_path:
                if meta.finalized:
                    meta.finalized = False
                    changed = True
                meta.writer_managed = True
        if changed:
            self._index._persist()  # noqa: SLF001 - watcher loss invalidates proof

    def is_chunk_finalized(self, chunk_id: str) -> bool:
        with self._lock:
            self._drain_writer_events()
            meta = self._index.get(chunk_id)
            if meta is None:
                return False
            if meta.writer_managed and meta.filename in self._finalized_names:
                meta.finalized = True
                self._refresh_size(meta)
                self._index._persist()  # noqa: SLF001 - persist close-proven size
            return meta.finalized

    @_serialized
    def open_finalized_chunk(self, chunk_id: str) -> Optional[IO[bytes]]:
        """Open under custody lock so archive moves cannot race path opening."""
        self._drain_writer_events()
        meta = self._index.get(chunk_id)
        if meta is None or not meta.finalized:
            return None
        try:
            return meta.path.open("rb")
        except OSError:
            return None

    @_serialized
    def finish_writer_after_stop(self) -> Dict[str, Path]:
        """Finalize and archive only after a clean, reaped recorder exit."""
        self._drain_writer_events()
        self.scan_for_new_chunks()
        for meta in self._index.list_all():
            if meta.path.parent == self._ringbuffer_path and meta.filename in self._writer_epoch_names:
                meta.finalized = True
                meta.writer_managed = True
                self._finalized_names.add(meta.filename)
                self._refresh_size(meta)
        self._index._persist()  # noqa: SLF001 - clean process exit proves closure
        self._close_writer_monitor()
        return self._retry_pending_archives_locked()

    @_serialized
    def close_writer_monitor(self) -> None:
        """Invalidate this writer epoch, then close after an unclean reap.

        Only files this epoch touched lose proof; untouched baseline chunks
        keep their historical evidence status.
        """
        self._stop_pending = True
        self._drain_writer_events(finalize_closes=False)
        # Index files created by this epoch (still marked as writer-managed and
        # unproven) so an unclean stop cannot leave them to be discovered later
        # as ordinary finalized chunks.
        self.scan_for_new_chunks()
        self._invalidate_writer_proofs(set(self._open_writers))
        self._close_writer_monitor()

    def _close_writer_monitor(self) -> None:
        watcher = self._watcher
        self._watcher = None
        self._watcher_started = False
        self._watcher_healthy = False
        self._open_writers.clear()
        self._writer_epoch_names.clear()
        self._baseline = {}
        self._stop_pending = False
        if watcher is not None:
            try:
                watcher.close()
            except OSError as error:
                logger.warning("Failed to close writer watcher: {error}", error=error)

    @staticmethod
    def _refresh_size(meta: PcapChunkMeta) -> None:
        try:
            meta.size_bytes = meta.path.stat().st_size
        except OSError:
            pass

    @_serialized
    def scan_for_new_chunks(self) -> List[PcapChunkMeta]:
        """Discover files in the ringbuffer directory and index new ones."""

        self._drain_writer_events()

        # The known-filename set is built ONCE. Rebuilding it inside the
        # loop walked the whole index per directory entry, making a scan
        # O(n*m) — with a full ringbuffer (thousands of chunks) that is
        # millions of comparisons per scan cycle (audit CAP-04).
        known = {meta.filename for meta in self._index.list_all()}

        discovered: List[PcapChunkMeta] = []
        # One index write for the whole scan instead of one per discovered
        # chunk; each of those rewrote and fsynced the entire JSON document
        # (audit CAP-03).
        with self._index.batch():
            for path in self._ringbuffer_path.glob("*.pcap"):
                if path.name in known:
                    continue
                try:
                    meta = self._index.add_chunk(path)
                    if self._watcher_started:
                        meta.finalized = path.name in self._finalized_names
                        meta.writer_managed = (
                            path.name in self._writer_epoch_names or path.name not in self._finalized_names
                        )
                        if meta.writer_managed:
                            self._writer_epoch_names.add(path.name)
                        self._index._persist()  # noqa: SLF001 - retain observed writer state
                    discovered.append(meta)
                    # Keep the set authoritative for the rest of this scan
                    # so a duplicate directory entry cannot be indexed twice.
                    known.add(path.name)
                except Exception as error:  # noqa: BLE001 - logging visibility
                    logger.warning("Failed to index chunk {path}: {error}", path=path, error=error)
        return discovered

    def _refresh_buffer_sizes(self) -> None:
        """Re-read on-disk sizes of buffer chunks into the index (PCAP-017).

        Only buffer entries are touched; archive entries are immutable.
        Missing files keep their last known size so a transient stat error
        does not silently drop accounting.
        """

        self._drain_writer_events()
        changed = False
        for meta in self._index.list_all():
            if meta.path.parent != self._ringbuffer_path:
                continue
            if meta.writer_managed and meta.filename not in self._finalized_names:
                continue
            try:
                real = meta.path.stat().st_size
            except OSError:
                continue
            if real != meta.size_bytes:
                meta.size_bytes = real
                changed = True
        if changed:
            self._index._persist()  # noqa: SLF001 - one write for all updates

    @_serialized
    def enforce_limits(self) -> None:
        """Ensure ringbuffer limits configured by size and file count.

        PCAP-017: ``size_bytes`` is recorded once at discovery, while
        tcpdump keeps appending to the same chunk for ``-G`` seconds.
        Summing the stale index values let the buffer grow far past
        ``max_total_size_mb``. Refresh sizes from disk first.
        """

        self._refresh_buffer_sizes()
        entries = self._index.list_all()
        total_size = sum(meta.size_bytes for meta in entries if not meta.is_anomaly)
        file_count = sum(1 for meta in entries if not meta.is_anomaly)

        max_size = self._ringbuffer_config.max_total_size_mb * 1024 * 1024
        max_files = self._ringbuffer_config.max_file_count

        candidates = sorted(
            (meta for meta in entries if not meta.is_anomaly and (meta.finalized or not meta.writer_managed)),
            key=lambda meta: self._index._ensure_timezone(meta.start_ts),
        )

        removed = False
        # Evicting k chunks wrote the whole index k times; one write for the
        # eviction pass is enough (audit CAP-03). A failed removal is logged
        # and the sweep continues with the next candidate (PCAP-014): one
        # undeletable chunk must not block eviction of all the others.
        with self._index.batch():
            while (total_size > max_size and candidates) or (file_count > max_files and candidates):
                victim = candidates.pop(0)
                try:
                    victim.path.unlink(missing_ok=True)
                    self._index.remove(victim.filename)
                    total_size -= victim.size_bytes
                    file_count -= 1
                    removed = True
                    logger.info(
                        "Removed chunk {filename} to honor ringbuffer limits.",
                        filename=victim.filename,
                    )
                except Exception as error:  # noqa: BLE001 - continue attempts
                    logger.warning(
                        "Failed to remove chunk {filename}: {error}",
                        filename=victim.filename,
                        error=error,
                    )
                    continue

        if not removed:
            logger.debug(
                "Ringbuffer limits satisfied (size={size}, files={count}).",
                size=total_size,
                count=file_count,
            )

    @staticmethod
    def _same_file_bytes(first: Path, second: Path) -> bool:
        try:
            with first.open("rb") as left, second.open("rb") as right:
                while True:
                    left_chunk, right_chunk = left.read(1024 * 1024), right.read(1024 * 1024)
                    if left_chunk != right_chunk:
                        return False
                    if not left_chunk:
                        return True
        except OSError:
            return False

    def _move_complete_file(self, source: Path, target: Path) -> None:
        """Install a staged, fsynced copy without clobbering historical data."""
        fd, staging_name = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.", suffix=".tmp")
        staging = Path(staging_name)
        try:
            with os.fdopen(fd, "wb") as output_file, source.open("rb") as input_file:
                shutil.copyfileobj(input_file, output_file, length=1024 * 1024)
                output_file.flush()
                os.fsync(output_file.fileno())
            try:
                os.link(staging, target)
            except FileExistsError:
                if not self._same_file_bytes(source, target):
                    raise
            directory_fd = os.open(target.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        finally:
            staging.unlink(missing_ok=True)

    def _retry_pending_archives_locked(self) -> Dict[str, Path]:
        self._drain_writer_events()
        moved: Dict[str, Path] = {}
        changed = False
        for meta in self._index.list_all():
            if not meta.archive_pending:
                continue
            if not meta.finalized and meta.filename in self._finalized_names:
                meta.finalized = True
                changed = True
            if not meta.finalized:
                continue
            target = self._archive_path / meta.filename
            source = meta.path
            try:
                self._archive_path.mkdir(parents=True, exist_ok=True)
                if source != target:
                    if not source.exists():
                        raise FileNotFoundError(source)
                    self._refresh_size(meta)
                    self._move_complete_file(source, target)
                    meta.path = target
                    self._index._persist()  # noqa: SLF001 - install path before source unlink
                    source.unlink(missing_ok=True)
                else:
                    buffer_source = self._ringbuffer_path / meta.filename
                    if buffer_source.exists():
                        if not self._same_file_bytes(buffer_source, target):
                            raise FileExistsError(target)
                        buffer_source.unlink()
                self._refresh_size(meta)
                meta.archive_pending = False
                meta.is_anomaly = True
                meta.pinned = True
                moved[meta.filename] = target
                changed = True
            except OSError as error:
                logger.warning("Failed to archive chunk {chunk}: {error}", chunk=meta.filename, error=error)
        if changed:
            self._index._persist()  # noqa: SLF001 - persist completed custody transitions
        return moved

    @_serialized
    def retry_pending_archives(self) -> Dict[str, Path]:
        return self._retry_pending_archives_locked()

    @_serialized
    def archive_chunks(self, chunk_ids: Iterable[str]) -> Dict[str, Path]:
        self._index.request_archive(chunk_ids)
        return self._retry_pending_archives_locked()

    @_serialized
    def flag_anomalies(self, chunk_ids: Iterable[str], labels=None) -> None:
        self._index.request_archive(chunk_ids, labels)
        self._retry_pending_archives_locked()

    @_serialized
    def flag_range(self, start: datetime, end: datetime, labels=None) -> List[str]:
        self._drain_writer_events()
        chunk_ids = [meta.filename for meta in self._index.find_by_timerange(start, end)]
        self._index.request_archive(chunk_ids, labels)
        self._retry_pending_archives_locked()
        return chunk_ids

    @_serialized
    def enforce_archive_limits(self) -> None:
        """Ensure archive size and age limits, evicting oldest non-pinned first.

        Pinned (anomaly-flagged) chunks are exempt from both the size
        and the age sweep so operator-marked evidence is never lost.
        """
        entries = self._index.list_all()
        archive_entries = [meta for meta in entries if meta.path.parent == self._archive_path]
        if not archive_entries:
            return

        max_bytes = self._archive_config.max_archive_gb * 1024 * 1024 * 1024
        max_age = timedelta(days=self._archive_config.max_age_days)
        now = datetime.now(timezone.utc)

        pinned = [meta for meta in archive_entries if meta.pinned]
        evictable = sorted(
            (meta for meta in archive_entries if not meta.pinned),
            key=lambda meta: self._index._ensure_timezone(meta.start_ts),
        )

        total_size = sum(meta.size_bytes for meta in evictable)
        removed = False
        now_naive = self._index._ensure_timezone(now)

        # One index write for the whole archive sweep (audit CAP-03).
        with self._index.batch():
            while evictable:
                oldest = evictable[0]
                age = now_naive - self._index._ensure_timezone(oldest.start_ts)
                if total_size <= max_bytes and age <= max_age:
                    break
                victim = evictable.pop(0)
                try:
                    victim.path.unlink(missing_ok=True)
                    self._index.remove(victim.filename)
                    total_size -= victim.size_bytes
                    removed = True
                    logger.info(
                        "Removed archive chunk {filename} (age={age}, size={size}) " "to honor archive limits.",
                        filename=victim.filename,
                        age=age,
                        size=victim.size_bytes,
                    )
                except Exception as error:  # noqa: BLE001 - continue attempts
                    logger.warning(
                        "Failed to remove archive chunk {filename}: {error}",
                        filename=victim.filename,
                        error=error,
                    )
                    continue

        if not removed:
            logger.debug(
                "Archive limits satisfied (size={size}, files={count}, pinned={pinned}).",
                size=total_size,
                count=len(evictable),
                pinned=len(pinned),
            )

    @_serialized
    def tick(self) -> None:
        """Convenience helper to scan and then enforce limits."""

        self.scan_for_new_chunks()
        self._retry_pending_archives_locked()
        self.enforce_limits()
        self.enforce_archive_limits()
