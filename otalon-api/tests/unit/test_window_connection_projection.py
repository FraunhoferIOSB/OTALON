"""Off-page output-model projection oracle for ``ConnectionSelectorPopulation.page``.

The optimized page must produce exactly what the retained full-population flow
produced (``conn_item`` + Pydantic ``SelectorItem`` for EVERY grouped row, then
state / labels / filters / sort / page) while validating only the RETURNED rows.

Layers:
  * differential: an independent brute-force oracle (retained ``conn_item``,
    brute-force ``matches_port_collapse_sibling``, its own filter/sort) versus the
    real ``page`` over generated UCIs, silent profiles, selected alarm groups,
    filters, sorts, directions and offsets;
  * structural spy: ``SelectorItem`` constructions (every ``conn_item`` call ends in
    one) during ``page`` are <= returned rows, never the full population;
  * builder differential + input rejection: the private projection equals the
    unchanged public ``conn_item`` field for field and still rejects (or coerces)
    exactly what ``conn_item`` rejects (or coerces).

Deterministic in-memory fakes only; no database, Influx, network or LLM.
"""

from __future__ import annotations

import random
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import cmp_to_key
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import ValidationError

from otalon_api.api.schemas.timeseries import SelectorItem, SelectorPageRequest, SelectorPageResponse
from otalon_api.domain.time import time_policy
from otalon_api.domain.topology.uci import base_key_without_ports
from otalon_api.services import selector_service
from otalon_api.services.selector_identity import conn_item
from otalon_api.services.selector_matching import matches_port_collapse_sibling
from otalon_api.services.selector_service import (
    ConnectionSelectorPopulation,
    SelectorAlarmGroupNotFound,
)

START = datetime(2026, 1, 1, 0, 0, tzinfo=UTC)
STOP = datetime(2026, 1, 2, 0, 0, tzinfo=UTC)
SETTINGS = SimpleNamespace(netcap_measurement="netcap_test", netcap_id_tag="uci")

MACS = ("aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02", "aa:bb:cc:00:00:03")
PROTOS = ("Ethernet:IPv4:TCP", "Ethernet:IPv4:UDP:DNS", "Ethernet:IPv4:TCP:HTTPRequest", "Ethernet:ARP")
SRC_PORTS = ("1024", "1025", "40000", "443", "80")
DST_PORTS = ("443", "80", "502", "53", "4840")
NAMES = {"10.0.0.1": "Zulu PLC", "10.0.1.2": "alpha-hmi", "10.0.2.3": "Mike"}
MAC_NAMES = {"aa:bb:cc:00:00:01": "Gateway-1"}
SORTS = ("identity", "state", "source", "destination", "protocol", "port")


# ---------------------------------------------------------------- fakes


def label_fn(ip: str, mac: str) -> str:
    if ip in NAMES:
        return NAMES[ip]
    if not ip and mac in MAC_NAMES:
        return MAC_NAMES[mac]
    return ip or mac


def collapsed_counts(ids: list[str]) -> dict[str, int]:
    return {sid: 2 + sum(map(ord, sid)) % 7 for sid in ids if sum(map(ord, sid)) % 3}


class FakeLookup:
    def endpoint_label(self, ip: str, mac: str) -> str:
        return label_fn(ip, mac)


class FakeMetadata:
    def __init__(self) -> None:
        self.batches: list[tuple[list[str], list[str]]] = []

    def resolve(self, *, ips: list[str], macs: list[str]) -> FakeLookup:
        self.batches.append((list(ips), list(macs)))
        return FakeLookup()


class FakeInflux:
    def __init__(self) -> None:
        self.calls: list[tuple[Any, ...]] = []

    def query_collapsed_port_counts(
        self, *, measurement: str, id_tag: str, ids: list[str], start: str, stop: str
    ) -> dict[str, int]:
        self.calls.append((measurement, id_tag, list(ids), start, stop))
        return collapsed_counts(list(ids))


_UNSET: Any = object()


@dataclass
class World:
    raw_ids: list[str]
    profiles: list[dict[str, Any]]
    scope: list[tuple[str, list[str]]] = field(default_factory=list)
    rule_trained_override: Any = _UNSET


class FakePostgres:
    def __init__(self, world: World) -> None:
        self.world = world

    def query_selector_alarm_scope(self, start: Any, stop: Any, group_ids: list[str] | None) -> list[dict[str, Any]]:
        wanted = None if group_ids is None else {str(g) for g in group_ids}
        return [
            {"id": gid, "series_ids": list(members)}
            for gid, members in self.world.scope
            if wanted is None or gid in wanted
        ]

    def iter_selector_profile_identity_batches(self, source: str) -> Any:
        assert source == "conn"
        rows = [dict(p) for p in self.world.profiles]
        for i in range(0, len(rows), 7):
            yield rows[i : i + 7]

    def iter_selector_frequency_profiles(self, source: str) -> Any:
        assert source == "conn"
        rows = [{"series_id": p["series_id"]} for p in self.world.profiles if p["has_frequency_profile"]]
        for i in range(0, len(rows), 5):
            yield rows[i : i + 5]


class FakeAggregation:
    """Deterministic whole-list grouping: one wildcard per multi-member base key."""

    def __init__(self, world: World) -> None:
        self.world = world

    def build_wildcard_groups(self, ids: list[str]) -> dict[str, tuple[list[str], bool]]:
        buckets: dict[tuple[str, ...], list[str]] = {}
        for sid in dict.fromkeys(ids):
            p = sid.split("/")
            buckets.setdefault((*p[:6], p[8]), []).append(sid)
        groups: dict[str, tuple[list[str], bool]] = {}
        for key, members in buckets.items():
            prefix = "/".join(key[:6])
            if len(members) == 1:
                groups[members[0]] = (members, True)
                continue
            dsts = {m.split("/")[7] for m in members}
            dst = dsts.pop() if len(dsts) == 1 else "*"
            groups[f"{prefix}/*/{dst}/{key[6]}"] = (members, len(members) % 2 == 0)
        if self.world.rule_trained_override is not _UNSET and groups:
            # Malformed value on the LAST sorted group only (off page for identity-asc, offset 0).
            last = max(groups)
            groups[last] = (groups[last][0], self.world.rule_trained_override)
        return groups


class FakeTimeseriesService:
    def __init__(self, influx: Any, settings: Any, postgres: FakePostgres) -> None:
        self._world = postgres.world

    def list_ids(
        self,
        start: Any,
        stop: Any,
        *,
        nonzero: bool,
        fields: list[str],
        group_wildcards: bool,
        request_local_ip_cache: bool,
    ) -> list[str]:
        assert group_wildcards is False
        assert request_local_ip_cache is True
        return list(self._world.raw_ids)


@pytest.fixture(autouse=True)
def _fake_timeseries(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(selector_service, "TimeseriesService", FakeTimeseriesService)


@dataclass
class Env:
    influx: FakeInflux
    postgres: FakePostgres
    aggregation: FakeAggregation
    metadata: FakeMetadata
    pop: ConnectionSelectorPopulation


def make_env(world: World) -> Env:
    influx = FakeInflux()
    postgres = FakePostgres(world)
    aggregation = FakeAggregation(world)
    pop = ConnectionSelectorPopulation(influx, postgres, SETTINGS, aggregation, None)  # type: ignore[arg-type]
    metadata = FakeMetadata()
    pop._metadata = metadata  # type: ignore[assignment]
    return Env(influx, postgres, aggregation, metadata, pop)


# ---------------------------------------------------------------- world generation


def uci(base: tuple[str, ...], src_port: str, dst_port: str) -> str:
    src_mac, dst_mac, vlan, ip_proto, src_ip, dst_ip, proto = base
    return f"{src_mac}/{dst_mac}/{vlan}/{ip_proto}/{src_ip}/{dst_ip}/{src_port}/{dst_port}/{proto}"


def build_world(seed: int, *, bases: int = 10, unique: bool = False) -> World:
    rng = random.Random(seed)
    base_list: list[tuple[str, ...]] = []
    for i in range(bases):
        if unique:
            src_ip, dst_ip = f"10.{i // 250}.{i % 250}.1", f"10.9.{i % 250}.2"
        else:
            src_ip = f"10.0.{rng.randint(0, 2)}.{rng.randint(1, 3)}"
            dst_ip = f"10.0.{rng.randint(0, 2)}.{rng.randint(1, 3)}"
        base_list.append(
            (rng.choice(MACS), rng.choice(MACS), rng.choice(("0", "20")), rng.choice(("6", "17")), src_ip, dst_ip)
            + (rng.choice(PROTOS),)
        )
    raw: list[str] = []
    for base in base_list:
        for _ in range(rng.randint(1, 4)):
            raw.append(uci(base, rng.choice(SRC_PORTS), rng.choice(DST_PORTS)))
    raw += rng.sample(raw, min(3, len(raw)))  # duplicated raw IDs
    rng.shuffle(raw)

    profiles: list[dict[str, Any]] = []
    for sid in rng.sample(raw, k=len(raw) // 3):
        p = sid.split("/")
        prefix, proto = "/".join(p[:6]), p[8]
        ident = rng.choice((sid, f"{prefix}/{p[6]}/*/{proto}", f"{prefix}/*/{p[7]}/{proto}", f"{prefix}/*/*/{proto}"))
        profiles.append(
            {"series_id": ident, "has_bounds": rng.random() < 0.6, "has_frequency_profile": rng.random() < 0.6}
        )
    for i in range(rng.randint(2, 5)):  # silent-only frequency profiles
        base = (MACS[0], MACS[1], "0", "6", f"10.8.{i}.1", "10.8.9.9", PROTOS[0])
        ident = uci(base, "1000", "80") if i % 2 else uci(base, "*", "*")
        profiles.append({"series_id": ident, "has_bounds": False, "has_frequency_profile": True})
    profiles.append(dict(profiles[-1]))  # duplicate stream entry

    scope: list[tuple[str, list[str]]] = []
    for _ in range(rng.randint(0, 3)):
        members: list[str] = []
        for _ in range(rng.randint(1, 5)):
            p = rng.choice(raw).split("/")
            prefix, proto = "/".join(p[:6]), p[8]
            kind = rng.choice(("exact", "wild", "reverse", "absent", "half"))
            if kind == "exact":
                members.append("/".join(p))
            elif kind == "wild":
                members.append(f"{prefix}/*/*/{proto}")
            elif kind == "half":
                members.append(f"{prefix}/{p[6]}/*/{proto}")
            elif kind == "reverse":
                members.append(f"{p[1]}/{p[0]}/{p[2]}/{p[3]}/{p[5]}/{p[4]}/{p[7]}/{p[6]}/{proto}")
            else:
                members.append(f"{p[0]}/{p[1]}/{p[2]}/{p[3]}/10.7.7.7/{p[5]}/{rng.choice(SRC_PORTS)}/{p[7]}/{proto}")
        if rng.random() < 0.3:
            members.append("junk")
        scope.append((str(uuid.UUID(int=rng.getrandbits(128), version=4)), members))
    return World(raw_ids=raw, profiles=profiles, scope=scope)


Q_POOL = (None, None, "10.0.", "zulu", "aa:bb", "tcp", "dns", "gateway", "nomatchzzz")
SRC_Q_POOL = (None, None, "10.0.0", "zulu", "gateway", "aa:bb:cc:00:00:02")
DST_Q_POOL = (None, None, "10.0.1", "alpha", "10.9", "mike")
PROTO_Q_POOL = (None, None, "tcp", "UDP", "80", "dns", "443")


def make_request(rng: random.Random, world: World, **override: Any) -> SelectorPageRequest:
    kw: dict[str, Any] = {
        "source": "conn",
        "start": START,
        "stop": STOP,
        "q": rng.choice(Q_POOL),
        "source_q": rng.choice(SRC_Q_POOL),
        "destination_q": rng.choice(DST_Q_POOL),
        "protocol_q": rng.choice(PROTO_Q_POOL),
        "state": rng.choice((None, None, "anomaly", "normal")),
        "sort": rng.choice(SORTS),
        "direction": rng.choice(("asc", "desc")),
        "include_silent_profiled": rng.random() < 0.5,
        "limit": rng.choice((1, 3, 7, 50, 250)),
        "offset": rng.choice((0, 0, 1, 5, rng.randint(0, 80))),
    }
    if world.scope and rng.random() < 0.45:
        kw["alarm_group_id"] = uuid.UUID(rng.choice(world.scope)[0])
    if world.scope and rng.random() < 0.3:
        ids = {uuid.UUID(g) for g, _ in world.scope}
        if "alarm_group_id" in kw:
            ids.add(kw["alarm_group_id"])
        kw["alarm_group_ids"] = sorted(ids, key=str)
    kw.update(override)
    return SelectorPageRequest(**kw)


# ---------------------------------------------------------------- independent oracle


def _m(left: str, right: str) -> bool:
    return matches_port_collapse_sibling(left, right)


def oracle_passes(item: SelectorItem, request: SelectorPageRequest) -> bool:
    def has(needle: str, values: tuple[str | None, ...]) -> bool:
        return any(v is not None and needle.lower() in v.lower() for v in values)

    if request.state is not None and item.state != request.state:
        return False
    if request.q is not None and not has(
        request.q,
        (
            item.series_id,
            item.series_display,
            item.display_label,
            item.source_ip,
            item.source_mac,
            item.destination_ip,
            item.destination_mac,
            item.source_label,
            item.destination_label,
            item.name,
            item.ip,
        ),
    ):
        return False
    if request.source_q is not None and not has(request.source_q, (item.source_label, item.source_ip, item.source_mac)):
        return False
    if request.destination_q is not None and not has(
        request.destination_q, (item.destination_label, item.destination_ip, item.destination_mac)
    ):
        return False
    return request.protocol_q is None or has(request.protocol_q, (item.protocol, item.port))


def oracle_sort(rows: list[SelectorItem], sort: str, direction: str) -> list[SelectorItem]:
    keys = {
        "identity": lambda r: r.series_id,
        "state": lambda r: "0" if r.state == "anomaly" else "1",
        "source": lambda r: r.source_label,
        "destination": lambda r: r.destination_label,
        "protocol": lambda r: r.protocol,
        "port": lambda r: r.port,
    }
    key = keys[sort]
    sign = -1 if direction == "desc" else 1

    def tie(r: SelectorItem) -> tuple[int, str, str]:
        return (0 if r.presence == "live" else 1, r.module, r.series_id)

    def cmp(a: SelectorItem, b: SelectorItem) -> int:
        ka, kb = key(a), key(b)
        if (ka is None) != (kb is None):
            return 1 if ka is None else -1  # nulls last in BOTH directions
        if ka is not None and ka != kb:
            return sign * (-1 if ka < kb else 1)
        ta, tb = tie(a), tie(b)
        return -1 if ta < tb else (1 if ta > tb else 0)

    return sorted(rows, key=cmp_to_key(cmp))


def oracle_page(env: Env, request: SelectorPageRequest) -> SelectorPageResponse:
    """Retained full-population flow: conn_item for EVERY row, brute-force matching."""
    pop = env.pop
    pop._stats = {"flag_queries": 0, "metadata_resolves": 0, "collapsed_queries": 0}
    start_str, stop_str = time_policy.ui_to_influx_query_range(request.start, request.stop)
    scope = pop._load_alarm_scope(request)
    selected = pop._selected_members(request, scope)
    raw = pop._raw_ids(request)
    groups = env.aggregation.build_wildcard_groups(raw)
    profiled_bases, frequency_bases = pop._profile_bases(raw)

    rows: list[SelectorItem] = []
    for wildcard, (members, rule_trained) in sorted(groups.items()):
        bases = [base_key_without_ports(m) for m in members]
        rows.append(
            conn_item(
                wildcard,
                presence="live",
                profiled=any(b in profiled_bases for b in bases),
                has_frequency_profile=any(b in frequency_bases for b in bases),
                member_count=len(members),
                rule_trained=rule_trained,
            )
        )
    silent_ids, silent_total, _ = pop._silent_profiles(set(groups), keep=request.include_silent_profiled)
    rows += [
        conn_item(sid, presence="silent", profiled=True, has_frequency_profile=True, member_count=1, rule_trained=False)
        for sid in silent_ids
    ]

    if selected:
        base = [r for r in rows if any(_m(r.series_id, member) for member in selected)]
        accepted = [r.series_id for r in base]
        absent: list[str] = []
        for sid in selected:
            if "/" not in sid or any(_m(stored, sid) for stored in accepted):
                continue
            accepted.append(sid)
            absent.append(sid)
        if absent:
            new_p, new_f = pop._profile_bases(absent)
            profiled = new_p | profiled_bases
            frequency = new_f | frequency_bases
            for sid in absent:
                b = base_key_without_ports(sid)
                base.append(
                    conn_item(
                        sid,
                        presence="silent",
                        profiled=b in profiled,
                        has_frequency_profile=b in frequency,
                        member_count=1,
                        rule_trained=False,
                    )
                )
        rows = base

    scope_members = [m for _, members in scope for m in members]
    for r in rows:
        if any(_m(member, r.series_id) for member in scope_members):
            r.state = "anomaly"
    for r in rows:
        if r.source_ip or r.source_mac:
            r.source_label = label_fn(r.source_ip or "", r.source_mac or "")
        if r.destination_ip or r.destination_mac:
            r.destination_label = label_fn(r.destination_ip or "", r.destination_mac or "")
    rows = oracle_sort([r for r in rows if oracle_passes(r, request)], request.sort, request.direction)

    total = len(rows)
    items = rows[request.offset : request.offset + request.limit]
    wild = list(dict.fromkeys(i.series_id for i in items if i.is_wildcard and i.presence == "live"))
    if wild:
        counts = env.influx.query_collapsed_port_counts(
            measurement=SETTINGS.netcap_measurement,
            id_tag=SETTINGS.netcap_id_tag,
            ids=wild,
            start=start_str,
            stop=stop_str,
        )
        for i in items:
            if i.is_wildcard and i.presence == "live":
                i.collapsed_port_count = counts.get(i.series_id)
    return SelectorPageResponse(
        items=items,
        total=total,
        limit=request.limit,
        offset=request.offset,
        has_more=request.offset + len(items) < total,
        source="conn",
        start=request.start,
        stop=request.stop,
        silent_profiled_total=silent_total,
        work_scope="global_grouping_scan",
    )


def assert_same(world: World, request: SelectorPageRequest) -> SelectorPageResponse:
    expected_env, actual_env = make_env(world), make_env(world)
    expected = oracle_page(expected_env, request)
    actual = actual_env.pop.page(request)
    assert [i.series_id for i in actual.items] == [i.series_id for i in expected.items]
    assert actual.total == expected.total
    assert actual.silent_profiled_total == expected.silent_profiled_total
    assert actual.model_dump() == expected.model_dump()
    assert all(type(i) is SelectorItem for i in actual.items)
    assert actual_env.influx.calls == expected_env.influx.calls  # collapsed counts only for returned wildcards
    returned = {i.series_id for i in actual.items}
    for call in actual_env.influx.calls:
        assert set(call[2]) <= returned
    for ips, macs in actual_env.metadata.batches:
        assert len(ips) <= 125 and len(macs) <= 125
    return actual


# ---------------------------------------------------------------- differential


@pytest.mark.parametrize("seed", range(60))
def test_page_matches_full_population_oracle_over_generated_requests(seed: int) -> None:
    world = build_world(seed, bases=6 + seed % 9)
    rng = random.Random(10_000 + seed)
    for _ in range(6):
        assert_same(world, make_request(rng, world))


@pytest.mark.parametrize("include_silent", [False, True])
@pytest.mark.parametrize("direction", ["asc", "desc"])
@pytest.mark.parametrize("sort", SORTS)
@pytest.mark.parametrize("with_group", [False, True])
def test_every_sort_direction_with_and_without_selected_group(
    sort: str, direction: str, include_silent: bool, with_group: bool
) -> None:
    world = next(w for w in (build_world(s, bases=12) for s in range(200, 260)) if w.scope)
    extra: dict[str, Any] = {"alarm_group_id": uuid.UUID(world.scope[0][0])} if with_group else {}
    for limit, offset in ((250, 0), (4, 0), (4, 3), (3, 1000)):
        request = SelectorPageRequest(
            source="conn",
            start=START,
            stop=STOP,
            sort=sort,
            direction=direction,
            include_silent_profiled=include_silent,
            limit=limit,
            offset=offset,
            **extra,
        )
        assert_same(world, request)


@pytest.mark.parametrize(
    "filters",
    [
        {"q": "10.0."},
        {"source_q": "zulu"},
        {"destination_q": "10.9"},
        {"protocol_q": "tcp"},
        {"protocol_q": "443"},
        {"state": "anomaly"},
        {"state": "normal"},
        {"q": "nomatchzzz"},
        {"q": "ZULU", "protocol_q": "tcp", "state": "normal"},
    ],
)
@pytest.mark.parametrize("sort", ["port", "source", "state"])
def test_filters_count_before_page_slice(filters: dict[str, Any], sort: str) -> None:
    world = next(w for w in (build_world(s, bases=14) for s in range(300, 360)) if w.scope)
    for offset in (0, 2, 500):
        request = SelectorPageRequest(
            source="conn",
            start=START,
            stop=STOP,
            sort=sort,
            include_silent_profiled=True,
            limit=3,
            offset=offset,
            alarm_group_id=None,
            **filters,
        )
        assert_same(world, request)


def test_port_sort_puts_null_ports_last_in_both_directions() -> None:
    world = build_world(7, bases=20)
    for direction in ("asc", "desc"):
        request = SelectorPageRequest(
            source="conn",
            start=START,
            stop=STOP,
            sort="port",
            direction=direction,
            limit=250,
            include_silent_profiled=True,
        )
        response = assert_same(world, request)
        ports = [i.port for i in response.items]
        assert any(p is None for p in ports), "world must contain wildcard/null ports"
        first_null = ports.index(None)
        assert all(p is None for p in ports[first_null:])


def test_selected_group_absent_rows_and_silent_totals_equal() -> None:
    hits = 0
    for seed in range(400, 440):
        world = build_world(seed, bases=8)
        for gid, _members in world.scope:
            request = SelectorPageRequest(
                source="conn",
                start=START,
                stop=STOP,
                alarm_group_id=uuid.UUID(gid),
                include_silent_profiled=True,
                limit=250,
            )
            response = assert_same(world, request)
            hits += sum(1 for i in response.items if i.presence == "silent")
    assert hits > 0


def test_unknown_selected_group_raises_same_scope_error() -> None:
    world = build_world(3)
    request = SelectorPageRequest(source="conn", start=START, stop=STOP, alarm_group_id=uuid.UUID(int=12345, version=4))
    with pytest.raises(SelectorAlarmGroupNotFound):
        oracle_page(make_env(world), request)
    with pytest.raises(SelectorAlarmGroupNotFound):
        make_env(world).pop.page(request)


# ---------------------------------------------------------------- structural spy


@pytest.fixture
def item_inits(monkeypatch: pytest.MonkeyPatch) -> dict[str, int]:
    counter = {"n": 0}
    original = SelectorItem.__init__

    def spy(self: SelectorItem, /, **data: Any) -> None:
        counter["n"] += 1
        original(self, **data)

    monkeypatch.setattr(SelectorItem, "__init__", spy)
    return counter


@pytest.mark.parametrize("sort", ["identity", "source", "port"])
@pytest.mark.parametrize("limit", [1, 5, 50])
def test_only_returned_rows_are_validated(item_inits: dict[str, int], sort: str, limit: int) -> None:
    world = build_world(1, bases=320, unique=True)
    request = SelectorPageRequest(
        source="conn", start=START, stop=STOP, sort=sort, limit=limit, offset=3, include_silent_profiled=True
    )
    item_inits["n"] = 0
    response = make_env(world).pop.page(request)
    assert response.total >= 300, "population must be much larger than one page"
    assert len(response.items) == limit
    assert item_inits["n"] <= len(response.items)
    assert item_inits["n"] < response.total


def test_only_returned_rows_are_validated_with_filters_and_selected_group(item_inits: dict[str, int]) -> None:
    world = next(w for w in (build_world(s, bases=60) for s in range(500, 560)) if w.scope)
    request = SelectorPageRequest(
        source="conn",
        start=START,
        stop=STOP,
        alarm_group_id=uuid.UUID(world.scope[0][0]),
        q="10.",
        sort="destination",
        direction="desc",
        include_silent_profiled=True,
        limit=2,
    )
    item_inits["n"] = 0
    response = make_env(world).pop.page(request)
    assert item_inits["n"] <= len(response.items) <= 2


def test_conn_item_not_called_for_off_page_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = {"n": 0}

    def counting(*args: Any, **kwargs: Any) -> SelectorItem:
        calls["n"] += 1
        return conn_item(*args, **kwargs)

    monkeypatch.setattr(selector_service, "conn_item", counting)
    world = build_world(2, bases=320, unique=True)
    request = SelectorPageRequest(source="conn", start=START, stop=STOP, sort="source", limit=4)
    response = make_env(world).pop.page(request)
    assert response.total >= 300
    assert calls["n"] <= len(response.items)


def test_returned_rows_are_validated_models_not_private_rows() -> None:
    world = build_world(5, bases=15)
    response = make_env(world).pop.page(
        SelectorPageRequest(source="conn", start=START, stop=STOP, include_silent_profiled=True, limit=250)
    )
    assert response.items
    assert all(type(i) is SelectorItem for i in response.items)
    assert SelectorPageResponse.model_validate(response.model_dump()) == response


# ---------------------------------------------------------------- builder differential / input rejection


def _private(name: str) -> Any:
    obj = getattr(selector_service, name, None)
    if obj is None:
        pytest.fail(f"selector_service.{name} (private cheap row projection) is missing")
    return obj


SERIES_IDS = [
    "",
    "a",
    "a/b",
    "aa:bb/cc:dd/0/6/10.0.0.1/10.0.0.2/1024/443/Ethernet:IPv4:TCP",
    "aa:bb/cc:dd/0/6/10.0.0.1/10.0.0.2/*/443/Ethernet:IPv4:TCP",
    "aa:bb/cc:dd/0/6/10.0.0.1/10.0.0.2/1024/*/Ethernet:IPv4:TCP",
    "aa:bb/cc:dd/0/6/10.0.0.1/10.0.0.2/*/*/Ethernet:IPv4:TCP",
    "aa:bb/cc:dd/0/6//10.0.0.2/1/2/Ethernet:ARP",
    "aa:bb/cc:dd/0/6/10.0.0.1//1//",
    "aa:bb//0/6///1/2/:",
    "/ /0/6/ip/ip/1/2/::A::B::",
    "a/b/c/d/e/f/g/h/i/j/k",
    "a/b/c/d/e/f/g/h/Ethernet:IPv4:UDP:DNS",
    "x/y/0/6/é/ü/1/2/Ethernet:\u00e9",
    "q/" * 300,
]


def _project(fn: Any, series_id: Any, **kw: Any) -> Any:
    try:
        item = fn(series_id, **kw)
    except Exception as exc:  # noqa: BLE001 - the exception type is the contract
        return ("error", type(exc))
    return ("ok", item)


def _as_fields(item: Any) -> dict[str, Any]:
    return {name: getattr(item, name) for name in SelectorItem.model_fields}


@pytest.mark.parametrize("series_id", SERIES_IDS)
@pytest.mark.parametrize("presence", ["live", "silent"])
@pytest.mark.parametrize("flags", [(True, True), (False, False), (True, False), (False, True)])
@pytest.mark.parametrize("member_count", [0, 1, 7])
@pytest.mark.parametrize("rule_trained", [True, False])
def test_private_projection_equals_public_conn_item(
    series_id: str, presence: str, flags: tuple[bool, bool], member_count: int, rule_trained: bool
) -> None:
    conn_row = _private("_conn_row")
    kw = {
        "presence": presence,
        "profiled": flags[0],
        "has_frequency_profile": flags[1],
        "member_count": member_count,
        "rule_trained": rule_trained,
    }
    expected = conn_item(series_id, **kw)
    projected = conn_row(series_id, **kw)
    assert list(_private("_CONN_ROW_FIELDS")) == list(SelectorItem.model_fields)
    assert _as_fields(projected) == _as_fields(expected)
    # materialization is exact and validated
    assert _private("_materialize")(projected).model_dump() == expected.model_dump()


@pytest.mark.parametrize(
    "overrides",
    [
        {"presence": "bogus"},
        {"presence": None},
        {"member_count": -1},
        {"member_count": "3"},
        {"member_count": 2.0},
        {"member_count": 2.5},
        {"member_count": True},
        {"member_count": None},
        {"profiled": "maybe"},
        {"profiled": 1},
        {"profiled": 2},
        {"profiled": "yes"},
        {"profiled": None},
        {"has_frequency_profile": "nope"},
        {"has_frequency_profile": 0},
        {"rule_trained": "maybe"},
        {"rule_trained": 1},
        {"rule_trained": 2},
        {"rule_trained": None},
    ],
)
def test_private_projection_rejects_or_coerces_exactly_like_conn_item(overrides: dict[str, Any]) -> None:
    conn_row = _private("_conn_row")
    kw: dict[str, Any] = {
        "presence": "live",
        "profiled": True,
        "has_frequency_profile": False,
        "member_count": 1,
        "rule_trained": True,
    }
    kw.update(overrides)
    sid = "aa:bb/cc:dd/0/6/10.0.0.1/10.0.0.2/1024/443/Ethernet:IPv4:TCP"
    expected = _project(conn_item, sid, **kw)
    actual = _project(lambda s, **k: _private("_materialize")(conn_row(s, **k)), sid, **kw)
    assert actual[0] == expected[0]
    if expected[0] == "error":
        assert actual[1] is expected[1]
    else:
        assert actual[1].model_dump() == expected[1].model_dump()


@pytest.mark.parametrize("series_id", [None, 5, b"a/b", ["a"]])
def test_private_projection_rejects_non_string_identity_like_conn_item(series_id: Any) -> None:
    conn_row = _private("_conn_row")
    kw = {"presence": "live", "profiled": True, "has_frequency_profile": True, "member_count": 1, "rule_trained": True}
    expected = _project(conn_item, series_id, **kw)
    actual = _project(conn_row, series_id, **kw)
    assert expected[0] == "error"
    assert actual == expected


@pytest.mark.parametrize("bad", ["maybe", 2, None])
def test_off_page_malformed_group_input_still_errors(bad: Any) -> None:
    world = build_world(9, bases=30)
    world.rule_trained_override = bad
    # the offending rows are far off the returned page: they must not be silently dropped
    request = SelectorPageRequest(source="conn", start=START, stop=STOP, sort="identity", limit=1, offset=200)
    with pytest.raises(ValidationError):
        oracle_page(make_env(world), request)
    with pytest.raises(ValidationError):
        make_env(world).pop.page(request)


@pytest.mark.parametrize("coerced", [1, 0, "yes", "false"])
def test_lax_boolean_group_input_is_coerced_identically(coerced: Any) -> None:
    world = build_world(9, bases=12)
    world.rule_trained_override = coerced
    assert_same(world, SelectorPageRequest(source="conn", start=START, stop=STOP, limit=250))


@pytest.mark.parametrize("offset", [0, 1000])
def test_overlong_raw_identity_is_rejected_before_any_page_drop(offset: int) -> None:
    world = build_world(4, bases=5)
    world.raw_ids.append("aa:bb:cc:00:00:01/aa:bb:cc:00:00:02/0/6/10.0.0.1/10.0.0.2/1/2/Ethernet:" + "X" * 520)
    request = SelectorPageRequest(source="conn", start=START, stop=STOP, limit=1, offset=offset)
    with pytest.raises(ValueError, match="512"):
        oracle_page(make_env(world), request)
    with pytest.raises(ValueError, match="512"):
        make_env(world).pop.page(request)


# ---------------------------------------------------------------- helpers keep accepting SelectorItem


def _items_and_rows() -> tuple[list[SelectorItem], list[Any]]:
    world = build_world(11, bases=12)
    ids = list(dict.fromkeys(world.raw_ids))[:12]
    kw = {"profiled": True, "has_frequency_profile": False, "member_count": 1, "rule_trained": True}
    items = [conn_item(sid, presence="live", **kw) for sid in ids]
    rows = [_private("_conn_row")(sid, presence="live", **kw) for sid in ids]
    return items, rows


@pytest.mark.parametrize("sort", SORTS)
@pytest.mark.parametrize("direction", ["asc", "desc"])
def test_sort_and_filters_accept_both_selector_items_and_private_rows(sort: str, direction: str) -> None:
    items, rows = _items_and_rows()
    request = SelectorPageRequest(source="conn", start=START, stop=STOP, q="10.", protocol_q="t", state="normal")
    assert [r.series_id for r in ConnectionSelectorPopulation._sort(items, sort, direction)] == [
        r.series_id for r in ConnectionSelectorPopulation._sort(rows, sort, direction)
    ]
    assert [ConnectionSelectorPopulation._passes(i, request) for i in items] == [
        ConnectionSelectorPopulation._passes(r, request) for r in rows
    ]


def test_mark_state_and_labels_accept_both_selector_items_and_private_rows() -> None:
    items, rows = _items_and_rows()
    members = [items[0].series_id, items[3].series_id]
    ConnectionSelectorPopulation._mark_state(items, members)
    ConnectionSelectorPopulation._mark_state(rows, members)
    assert [i.state for i in items] == [r.state for r in rows]
    assert "anomaly" in {i.state for i in items}
    env = make_env(World(raw_ids=[], profiles=[]))
    env.pop._stats = {"flag_queries": 0, "metadata_resolves": 0, "collapsed_queries": 0}
    env.pop._apply_labels(items)
    env.pop._apply_labels(rows)
    assert [(i.source_label, i.destination_label) for i in items] == [
        (r.source_label, r.destination_label) for r in rows
    ]


def test_apply_selected_group_still_accepts_selector_items() -> None:
    items, _rows = _items_and_rows()
    env = make_env(build_world(11, bases=12))
    env.pop._stats = {"flag_queries": 0, "metadata_resolves": 0, "collapsed_queries": 0}
    out = env.pop._apply_selected_group(list(items), [items[0].series_id], set(), set())
    assert items[0].series_id in {r.series_id for r in out}
    assert [r.series_id for r in out][0] == items[0].series_id
