"""Unit tests for TimeseriesService (M-04 and M-05).

Tests downsampling and exact timestamp preservation through the query services.
"""

from __future__ import annotations

from datetime import datetime
from types import SimpleNamespace
from unittest.mock import Mock

import numpy as np
import pandas as pd
import pytest
from otalon_common.uci import parser as parser_module
from otalon_common.uci.parser import normalize_uci as common_normalize_uci
from otalon_common.uci.parser import normalize_uci_batch

from otalon_api.domain.time import time_policy
from otalon_api.domain.topology.uci import normalize_uci as api_normalize_uci
from otalon_api.services import timeseries_service as timeseries_service_module
from otalon_api.services.source_timeseries_service import SourceTimeseriesService
from otalon_api.services.timeseries_service import TimeseriesService


@pytest.mark.unit
class TestM04DecimateDataframe:
    """M-04: Tests for TimeseriesService._decimate_dataframe()."""

    def test_fewer_rows_than_target_returns_unchanged(self):
        """M-04: DataFrame with fewer rows than target_points is returned as-is."""
        df = pd.DataFrame(
            {
                "time": pd.date_range("2025-01-01", periods=5, freq="s"),
                "value": range(5),
            }
        )

        result = TimeseriesService._decimate_dataframe(df, target_points=10)

        assert len(result) == 5
        pd.testing.assert_frame_equal(result, df)

    def test_exact_target_points_returns_unchanged(self):
        """M-04: DataFrame with exactly target_points rows is returned as-is."""
        df = pd.DataFrame(
            {
                "time": pd.date_range("2025-01-01", periods=10, freq="s"),
                "value": range(10),
            }
        )

        result = TimeseriesService._decimate_dataframe(df, target_points=10)

        assert len(result) == 10
        pd.testing.assert_frame_equal(result, df)

    def test_more_rows_downsampled_to_target(self):
        """M-04: DataFrame with more rows is downsampled to exactly target_points."""
        df = pd.DataFrame(
            {
                "time": pd.date_range("2025-01-01", periods=100, freq="s"),
                "value": range(100),
            }
        )

        result = TimeseriesService._decimate_dataframe(df, target_points=20)

        assert len(result) == 20

    def test_empty_dataframe_returns_empty(self):
        """M-04: Empty DataFrame is handled gracefully."""
        df = pd.DataFrame(columns=["time", "value"])

        result = TimeseriesService._decimate_dataframe(df, target_points=10)

        assert len(result) == 0

    def test_linspace_indices_are_evenly_distributed(self):
        """M-04: Selected indices are evenly distributed across the range."""
        df = pd.DataFrame({"idx": range(100)})

        result = TimeseriesService._decimate_dataframe(df, target_points=5)

        expected_indices = np.linspace(0, 99, 5).astype(int)
        expected_values = [df.iloc[i]["idx"] for i in expected_indices]
        assert list(result["idx"]) == expected_values

    def test_first_and_last_row_preserved(self):
        """M-04: First and last row are always in the decimated result."""
        df = pd.DataFrame({"value": range(50)})

        result = TimeseriesService._decimate_dataframe(df, target_points=5)

        assert result.iloc[0]["value"] == 0
        assert result.iloc[-1]["value"] == 49

    def test_single_row_dataframe(self):
        """M-04: Single-row DataFrame returns single row."""
        df = pd.DataFrame({"time": [pd.Timestamp("2025-01-01")], "value": [42]})

        result = TimeseriesService._decimate_dataframe(df, target_points=5)

        assert len(result) == 1
        assert result.iloc[0]["value"] == 42

    def test_none_target_returns_unchanged(self):
        """M-04: target_points=None disables decimation."""
        df = pd.DataFrame({"value": range(100)})

        result = TimeseriesService._decimate_dataframe(df, target_points=None)

        assert len(result) == 100

    def test_zero_target_returns_unchanged(self):
        """M-04: target_points=0 disables decimation."""
        df = pd.DataFrame({"value": range(50)})

        result = TimeseriesService._decimate_dataframe(df, target_points=0)

        assert len(result) == 50

    def test_negative_target_returns_unchanged(self):
        """M-04: Negative target_points disables decimation."""
        df = pd.DataFrame({"value": range(50)})

        result = TimeseriesService._decimate_dataframe(df, target_points=-5)

        assert len(result) == 50

    def test_result_has_reset_index(self):
        """M-04: Decimated result has a reset integer index starting at 0."""
        df = pd.DataFrame({"value": range(20)})

        result = TimeseriesService._decimate_dataframe(df, target_points=5)

        assert list(result.index) == list(range(5))


@pytest.mark.unit
@pytest.mark.parametrize("source", ["network", "mac", "proto"])
class TestM05ExactTimeColumns:
    """Replace the old rounding contract with real service-path preservation."""

    def query(self, df, source, monkeypatch, aggregate=None):
        monkeypatch.setattr(time_policy, "_LOCAL_TZ_NAME", "UTC")
        repo = Mock()
        repo.query_timeseries.return_value = df
        settings = SimpleNamespace(
            default_sample_max_points=500, netcap_measurement="network_metrics", netcap_id_tag="uci"
        )
        if source == "network":
            service = TimeseriesService(repo, settings)
            identity = {"uci": "src/dst/0/6/192.0.2.1/192.0.2.2/32001/80/TCP"}
        else:
            service = SourceTimeseriesService(repo, settings, f"{source}_traffic", "id", ["value"])
            identity = {"series_id": "synthetic"}
        result, bucket = service.get_between(
            **identity,
            start=pd.Timestamp("2025-01-01T12:00:00.123Z"),
            stop=pd.Timestamp("2025-01-01T12:00:00.987Z"),
            features=["value"],
            aggregate=aggregate,
        )
        assert repo.query_timeseries.call_args.kwargs["start"] == "2025-01-01T12:00:00.123000Z"
        assert repo.query_timeseries.call_args.kwargs["stop"] == "2025-01-01T12:00:00.987000Z"
        assert bucket == df.attrs.get("bucket_seconds")
        return result

    def test_subsecond_timestamps_preserved(self, source, monkeypatch):
        df = pd.DataFrame(
            {
                "time": pd.to_datetime(
                    [
                        "2025-01-01T12:00:00.499Z",
                        "2025-01-01T12:00:00.500Z",
                        "2025-01-01T12:00:00.999Z",
                    ]
                ),
                "value": [1, 2, 3],
            }
        )

        result = self.query(df, source, monkeypatch)

        assert list(result["time"].dt.microsecond) == [499000, 500000, 999000]
        assert result["time"].nunique() == 3
        assert list(result["value"]) == [1, 2, 3]
        assert df["time"].dt.tz is not None

    def test_integer_columns_unchanged(self, source, monkeypatch):
        """M-05: Non-datetime columns are not modified."""
        df = pd.DataFrame(
            {
                "time": pd.to_datetime(["2025-01-01T12:00:00.500Z"]),
                "count": [42],
                "name": ["test"],
            }
        )

        result = self.query(df, source, monkeypatch)

        assert result["count"].iloc[0] == 42
        assert result["name"].iloc[0] == "test"

    def test_multiple_datetime_columns(self, source, monkeypatch):
        """No datetime column is accidentally rounded."""
        df = pd.DataFrame(
            {
                "time": pd.to_datetime(["2025-01-01T12:00:00.600Z"]),
                "created_at": pd.to_datetime(["2025-01-01T13:30:00.700Z"]),
                "value": [10],
            }
        )

        result = self.query(df, source, monkeypatch)

        assert result["time"].iloc[0] == pd.Timestamp("2025-01-01T12:00:00.600")
        assert result["created_at"].iloc[0] == pd.Timestamp("2025-01-01T13:30:00.700Z")

    def test_empty_dataframe(self, source, monkeypatch):
        """M-05: Empty DataFrame with datetime columns handles gracefully."""
        df = pd.DataFrame(
            {
                "time": pd.Series(dtype="datetime64[ns]"),
                "value": pd.Series(dtype="float64"),
            }
        )

        result = self.query(df, source, monkeypatch)

        assert len(result) == 0
        assert "time" in result.columns

    def test_date_bin_buckets_unchanged(self, source, monkeypatch):
        """M-05: Already second-precision timestamps remain unchanged."""
        ts = pd.to_datetime(["2025-01-01T12:00:00Z", "2025-01-01T12:00:01Z"])
        df = pd.DataFrame({"time": ts, "value": [1, 2]})
        df.attrs["bucket_seconds"] = 1

        result = self.query(df, source, monkeypatch, aggregate="mean")

        pd.testing.assert_series_equal(result["time"], df["time"].dt.tz_localize(None))

    def test_datetime_index_preserved(self, source, monkeypatch):
        """DatetimeIndex retains fractional distinctions too."""
        idx = pd.to_datetime(["2025-01-01T12:00:00.600Z", "2025-01-01T12:00:01.400Z"])
        df = pd.DataFrame({"value": [1, 2]}, index=idx)

        result = self.query(df, source, monkeypatch)

        assert result.index[0] == pd.Timestamp("2025-01-01T12:00:00.600")
        assert result.index[1] == pd.Timestamp("2025-01-01T12:00:01.400")

    def test_non_dataframe_returns_as_is(self, source):
        assert TimeseriesService._decimate_dataframe(None, 10) is None


class _StubInfluxRepo:
    """Minimal stub returning a fixed UCI list for ``list_ids_between``."""

    def __init__(self, ids: list[str]) -> None:
        self._ids = ids
        self.calls: list[dict[str, object]] = []

    def list_ids_between(self, **kwargs: object) -> list[str]:
        self.calls.append(kwargs)
        return self._ids


class _StubSettings:
    """Minimal settings shim exposing the netcap measurement/tag fields."""

    netcap_measurement = "network_metrics"
    netcap_id_tag = "uci"


def _uci_with_ips(src_ip: str, dst_ip: str, proto: str = "Ethernet:IPv4:TCP") -> str:
    return f"02:00:00:00:00:01/02:00:00:00:00:02/0/6/{src_ip}/{dst_ip}/1000/502/{proto}"


_BATCH_EQUIVALENCE_IDS = [
    _uci_with_ips("192.0.2.1", "192.0.2.2"),
    _uci_with_ips("192.0.2.1", "192.0.2.2"),  # exact duplicate retained in place
    _uci_with_ips("2001:0db8:0000:0000:0000:0000:0000:0001", "FE80:0:0:0:0:0:0:1"),
    _uci_with_ips("2001:db8::1", "::1"),
    _uci_with_ips("::ffff:1.2.3.4", "fe80::1%eth0"),
    _uci_with_ips("999.1.1.1", "01.2.3.4"),  # malformed stays verbatim
    _uci_with_ips("", ""),
    _uci_with_ips(" 192.0.2.1", "192.0.2.1 "),  # whitespace is not trimmed
    _uci_with_ips("192.0.2.9", "2001:DB8:0:0:0:0:0:2", "Ethernet:IPv6/TCP/HTTP"),  # protocol slashes
    "aa:bb/cc:dd/0/6/10.0.0.1/10.0.0.2/1/2/Ethernet:IPv4:TCP/extra/segments/here",
    "a/b",  # short UCI is padded exactly like parse_uci
    "",
    "////",
    "x/y/z/6/2001:0DB8::0001",
    _uci_with_ips("192.0.2.2", "192.0.2.1"),
    _uci_with_ips("192.0.2.1", "192.0.2.2"),  # non-adjacent duplicate
]


@pytest.mark.unit
class TestNormalizeUciBatch:
    """Request-local batch normalizer is exactly equivalent to per-ID normalization."""

    def test_equivalent_to_canonical_normalizer_for_every_shape(self):
        expected = [common_normalize_uci(value) for value in _BATCH_EQUIVALENCE_IDS]

        actual = normalize_uci_batch(_BATCH_EQUIVALENCE_IDS)

        assert actual == expected
        assert len(actual) == len(_BATCH_EQUIVALENCE_IDS)
        # The API-layer normalizer used by the default list_ids path agrees too.
        assert actual == [api_normalize_uci(value) for value in _BATCH_EQUIVALENCE_IDS]

    def test_accepts_any_iterable_and_empty_input(self):
        assert normalize_uci_batch([]) == []
        assert normalize_uci_batch(iter(_BATCH_EQUIVALENCE_IDS)) == [
            common_normalize_uci(value) for value in _BATCH_EQUIVALENCE_IDS
        ]

    def test_repeated_ips_are_normalized_once_per_call(self, monkeypatch):
        calls: list[str] = []
        real = parser_module._normalize_ip

        def counting(value: str) -> str:
            calls.append(value)
            return real(value)

        monkeypatch.setattr(parser_module, "_normalize_ip", counting)
        rows = [_uci_with_ips(f"10.0.0.{n % 10}", f"2001:0db8::{n % 5:x}") for n in range(1000)]

        batch = normalize_uci_batch(rows)
        batch_calls = len(calls)
        calls.clear()
        baseline = [common_normalize_uci(value) for value in rows]
        baseline_calls = len(calls)

        assert batch == baseline
        assert baseline_calls == 2 * len(rows)
        assert batch_calls == 10 + 5

    def test_cache_is_not_shared_across_calls(self, monkeypatch):
        calls: list[str] = []
        real = parser_module._normalize_ip

        def counting(value: str) -> str:
            calls.append(value)
            return real(value)

        monkeypatch.setattr(parser_module, "_normalize_ip", counting)
        rows = [_uci_with_ips("192.0.2.1", "192.0.2.2")] * 3

        normalize_uci_batch(rows)
        normalize_uci_batch(rows)

        assert calls == ["192.0.2.1", "192.0.2.2", "192.0.2.1", "192.0.2.2"]

    def test_cache_is_bounded_and_results_remain_exact(self, monkeypatch):
        calls: list[str] = []
        real = parser_module._normalize_ip

        def counting(value: str) -> str:
            calls.append(value)
            return real(value)

        distinct = parser_module._BATCH_IP_CACHE_SIZE + 904
        rows = [_uci_with_ips(f"2001:0db8::{n:x}", "192.0.2.2") for n in range(distinct)] * 2
        # Baseline is generated before the spy is installed so it is not counted.
        baseline = [common_normalize_uci(value) for value in rows]

        monkeypatch.setattr(parser_module, "_normalize_ip", counting)

        batch = normalize_uci_batch(rows)

        assert parser_module._BATCH_IP_CACHE_SIZE == 4096
        assert batch == baseline
        # A cyclic pass over more distinct keys than maxsize cannot hit an LRU cache.
        src_calls = [value for value in calls if value.startswith("2001:")]
        assert len(src_calls) == 2 * distinct
        assert calls.count("192.0.2.2") == 1


@pytest.mark.unit
class TestListIdsRequestLocalIpCache:
    """Explicit list_ids option: opt-in only, same output, default path unchanged."""

    _START = datetime(2026, 5, 5, 0, 0, 0)
    _STOP = datetime(2026, 5, 12, 0, 0, 0)

    def _service(self, ids: list[str]) -> TimeseriesService:
        return TimeseriesService(_StubInfluxRepo(ids), _StubSettings())  # type: ignore[arg-type]

    def test_default_path_does_not_use_batch_normalizer(self, monkeypatch):
        def forbidden(_ids):
            raise AssertionError("batch normalizer must be opt-in")

        monkeypatch.setattr(timeseries_service_module, "normalize_uci_batch", forbidden)

        result = self._service(list(_BATCH_EQUIVALENCE_IDS)).list_ids(self._START, self._STOP)

        assert result == [api_normalize_uci(value) for value in _BATCH_EQUIVALENCE_IDS]

    def test_option_uses_batch_normalizer_once_with_identical_result(self, monkeypatch):
        seen: list[list[str]] = []
        real = timeseries_service_module.normalize_uci_batch

        def spy(ids):
            seen.append(list(ids))
            return real(ids)

        monkeypatch.setattr(timeseries_service_module, "normalize_uci_batch", spy)
        ids = list(_BATCH_EQUIVALENCE_IDS)
        default = self._service(list(ids)).list_ids(self._START, self._STOP)

        optioned = self._service(list(ids)).list_ids(self._START, self._STOP, request_local_ip_cache=True)

        assert seen == [ids]
        assert optioned == default

    def test_option_preserves_raw_read_arguments(self):
        service = self._service(list(_BATCH_EQUIVALENCE_IDS))

        service.list_ids(self._START, self._STOP, nonzero=True, fields=["packet_count"], request_local_ip_cache=True)

        call = service._repo.calls[0]  # type: ignore[attr-defined]
        assert call["nonzero"] is True
        assert call["fields"] == ["packet_count"]


@pytest.mark.unit
class TestFindActiveSiblings:
    """UI-017b Wave D1: base-key sibling lookup for the empty-metrics hint."""

    _BASE = "aa:bb/cc:dd/100/6/192.168.0.4/192.168.0.41"
    _PROTO = "PROFINET_DCE_RPC"
    _START = datetime(2026, 5, 5, 0, 0, 0)
    _STOP = datetime(2026, 5, 12, 0, 0, 0)

    def _make_service(self, ids: list[str]) -> tuple[TimeseriesService, _StubInfluxRepo]:
        repo = _StubInfluxRepo(ids)
        service = TimeseriesService(repo, _StubSettings())  # type: ignore[arg-type]
        return service, repo

    def test_returns_sibling_with_different_dst_port(self):
        """A same-base-key UCI on a different dst port is returned as a sibling."""
        selected = f"{self._BASE}/50000/41/{self._PROTO}"
        sibling = f"{self._BASE}/50000/53092/{self._PROTO}"
        service, repo = self._make_service([selected, sibling])

        result = service.find_active_siblings(selected, self._START, self._STOP)

        assert len(result) == 1
        assert result[0]["uci"] == sibling
        assert result[0]["dst_port"] == "53092"
        assert repo.calls[0]["nonzero"] is True

    def test_excludes_self_and_other_base_keys(self):
        """The queried UCI and unrelated base keys are not returned."""
        selected = f"{self._BASE}/50000/41/{self._PROTO}"
        other_base = f"aa:bb/cc:dd/100/6/10.0.0.1/10.0.0.2/50000/99/{self._PROTO}"
        service, _ = self._make_service([selected, other_base])

        result = service.find_active_siblings(selected, self._START, self._STOP)

        assert result == []

    def test_no_siblings_returns_empty(self):
        """When only the selected UCI has data, no siblings are returned."""
        selected = f"{self._BASE}/50000/41/{self._PROTO}"
        service, _ = self._make_service([selected])

        result = service.find_active_siblings(selected, self._START, self._STOP)

        assert result == []
