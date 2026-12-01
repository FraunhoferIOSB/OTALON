"""Regression test for GIL starvation in native NetworkCapture.get_next.

Run inside the image/environment that provides the compiled ``_core`` module.
The LIVE capture is restricted to loopback and sends no packets.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import sys
import unittest

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "python" / "py_network_capture.cpp"
QUEUE_SOURCE = (
    HERE.parent / "include" / "network-capture" / "base" / "thread_save_queue.hpp"
)
EXPECTED_METRIC_KEYS = (
    "uci",
    "time",
    "packet_count",
    "total_volume",
    "mean_packet_size",
    "min_packet_size",
    "max_packet_size",
    "std_packet_size",
    "mean_interarrival_time",
    "min_interarrival_time",
    "max_interarrival_time",
    "std_interarrival_time",
)


_CHILD = r"""
import os
import struct
import sys
import tempfile
import threading
import time

import network_capture as _core

assert hasattr(_core, "NetworkCapture"), "_core.NetworkCapture API is missing"
assert hasattr(_core, "CaptureType"), "_core.CaptureType API is missing"
assert callable(_core.NetworkCapture.get_next), "get_next API is missing"
assert callable(_core.NetworkCapture.stop), "stop API is missing"
assert hasattr(_core.CaptureType, "LIVE"), "LIVE capture type is missing"
assert hasattr(_core.CaptureType, "PCAP"), "PCAP capture type is missing"

# Exercise the real PCAP path with owned synthetic Ethernet packets and check
# the dictionary returned by native get_next(), not just source text.
frame = bytes.fromhex("0200000000020200000000010806") + bytes(46)
fd, pcap_path = tempfile.mkstemp(suffix=".pcap")
try:
    with os.fdopen(fd, "wb") as pcap:
        pcap.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for seconds, microseconds in ((1000, 200000), (1000, 900000), (1001, 300000)):
            pcap.write(struct.pack("<IIII", seconds, microseconds, len(frame), len(frame)))
            pcap.write(frame)

    pcap_capture = _core.NetworkCapture(pcap_path, _core.CaptureType.PCAP, 1000)
    metric = pcap_capture.get_next()
finally:
    os.unlink(pcap_path)

expected_metric_keys = (
    "uci",
    "time",
    "packet_count",
    "total_volume",
    "mean_packet_size",
    "min_packet_size",
    "max_packet_size",
    "std_packet_size",
    "mean_interarrival_time",
    "min_interarrival_time",
    "max_interarrival_time",
    "std_interarrival_time",
)
assert type(metric) is dict, f"get_next() did not return a native dict: {type(metric)!r}"
assert tuple(metric) == expected_metric_keys, f"native metric schema changed: {tuple(metric)!r}"
assert metric["packet_count"] == 2, f"unexpected synthetic PCAP window: {metric!r}"
assert metric["total_volume"] == 120, f"unexpected synthetic PCAP volume: {metric!r}"

# Loopback only; do not transmit traffic. With no packets, get_next blocks in
# the native queue wait until the heartbeat thread calls stop().
capture = _core.NetworkCapture("lo", _core.CaptureType.LIVE, 1)
heartbeat_count = 0
stopped = threading.Event()


def heartbeat_and_stop():
    global heartbeat_count
    deadline = time.monotonic() + 0.30
    while time.monotonic() < deadline:
        heartbeat_count += 1
        time.sleep(0.01)
    capture.stop()
    stopped.set()


worker = threading.Thread(target=heartbeat_and_stop, daemon=True)
worker.start()
started = time.monotonic()
stopped_queue_error = False
try:
    capture.get_next()
except RuntimeError as exc:
    # The stopped, empty ThreadSaveQueue throws std::exception, which
    # pybind11 exposes as RuntimeError("std::exception"). Reject unrelated
    # RuntimeErrors rather than masking them as the expected queue wakeup.
    if not stopped.is_set() or str(exc) != "std::exception":
        raise
    stopped_queue_error = True
finally:
    elapsed = time.monotonic() - started
    worker.join(timeout=1.0)

assert elapsed >= 0.20, f"get_next() did not remain blocked as expected ({elapsed:.3f}s)"
assert stopped.is_set(), "heartbeat/stop thread did not complete"
assert stopped_queue_error, "stopped empty queue did not surface its documented exception"
assert heartbeat_count > 0, "Python heartbeat did not run during get_next()"

# Several concurrent native get_next() calls must all wake when stop() marks
# their shared queue stopped, rather than leaving any waiter blocked.
waiter_capture = _core.NetworkCapture("lo", _core.CaptureType.LIVE, 1)
waiter_count = 4
waiter_started = [threading.Event() for _ in range(waiter_count)]
waiter_results = []
waiter_results_lock = threading.Lock()


def wait_for_stopped_queue(index):
    waiter_started[index].set()
    try:
        waiter_capture.get_next()
    except RuntimeError as exc:
        result = str(exc)
    else:
        result = "returned"
    with waiter_results_lock:
        waiter_results.append(result)


waiters = [
    threading.Thread(target=wait_for_stopped_queue, args=(i,), daemon=True)
    for i in range(waiter_count)
]
for waiter in waiters:
    waiter.start()
assert all(event.wait(1.0) for event in waiter_started), "waiters did not start"
# Give each worker time to enter the real native queue wait before stopping.
time.sleep(0.20)
waiter_capture.stop()
for waiter in waiters:
    waiter.join(timeout=2.0)
assert all(not waiter.is_alive() for waiter in waiters), "a stopped waiter remained blocked"
assert waiter_results == ["std::exception"] * waiter_count, (
    f"not every native waiter observed stopped-empty queue: {waiter_results!r}"
)
print(f"STOP_WAITERS_OK count={len(waiter_results)}", flush=True)
print(f"GIL_REGRESSION_OK heartbeat_count={heartbeat_count}", flush=True)
# NetworkCapture's legacy destructor does not stop its producer lifecycle.
# All semantic checks and the success marker are complete; exit without
# invoking unrelated native teardown that can wait indefinitely.
sys.stdout.flush()
sys.stderr.flush()
os._exit(0)
"""


class NativeGetNextGilTest(unittest.TestCase):
    def test_stop_guards_state_and_notifies_after_unlock(self) -> None:
        source = QUEUE_SOURCE.read_text(encoding="utf-8")
        self.assertRegex(
            source,
            r"void stop\(\)\s*\{\s*\{\s*"
            r"std::lock_guard<std::mutex>\s+\w+\(mu\);\s*"
            r"is_stopped\s*=\s*true;\s*\}\s*cv\.notify_all\(\);",
        )

    def test_metric_dictionary_schema_is_preserved(self) -> None:
        source = SOURCE.read_text(encoding="utf-8")
        start = source.index("return py::dict(")
        end = source.index(");", start)
        dict_expression = source[start:end]
        actual_keys = tuple(re.findall(r'"([^"]+)"_a\s*=', dict_expression))
        self.assertEqual(actual_keys, EXPECTED_METRIC_KEYS)

    def test_blocking_get_next_releases_gil_for_heartbeat_and_stop(self) -> None:
        self.assertTrue(SOURCE.is_file(), f"native source copy missing: {SOURCE}")
        timeout = float(os.environ.get("NATIVE_GET_NEXT_GIL_TIMEOUT", "8"))
        try:
            result = subprocess.run(
                [sys.executable, "-c", _CHILD],
                cwd=HERE,
                text=True,
                capture_output=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            self.fail(
                "compiled _core child exceeded the bounded timeout while "
                "get_next() blocked; Python heartbeat/stop was likely starved "
                f"by the GIL (timeout={timeout}s). stdout={exc.stdout!r} "
                f"stderr={exc.stderr!r}"
            )

        self.assertEqual(
            result.returncode,
            0,
            "compiled _core regression child failed. "
            f"stdout={result.stdout!r} stderr={result.stderr!r}",
        )
        self.assertRegex(
            result.stdout, r"GIL_REGRESSION_OK heartbeat_count=[1-9][0-9]*"
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
