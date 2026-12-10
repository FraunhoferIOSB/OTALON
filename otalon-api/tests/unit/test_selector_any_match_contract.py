"""Work contract for ``_UciMatchIndex.any_match``.

Exact and direct-base hits must be answered without invoking the (more
expensive) port-collapse sibling predicate. Remaining behaviour must stay
semantically identical to the original predicate. No timing thresholds.
"""

import pytest

from otalon_api.services import selector_service
from otalon_api.services.selector_matching import matches_port_collapse_sibling

DIRECT = "02:00:00:00:00:01/02:00:00:00:00:02/0/6/192.0.2.1/192.0.2.2/111/443/TCP"
REVERSE = "02:00:00:00:00:02/02:00:00:00:00:01/0/6/192.0.2.2/192.0.2.1/443/111/TCP"
# Same direct base (segments 0-5 and 8), different ports 6/7.
DIRECT_OTHER_PORTS = "02:00:00:00:00:01/02:00:00:00:00:02/0/6/192.0.2.1/192.0.2.2/9/10/TCP"


def _index(*values):
    index = selector_service._UciMatchIndex()
    for value in values:
        index.add(value)
    return index


def _oracle(query, stored, *, query_is_left):
    if query_is_left:
        return matches_port_collapse_sibling(query, stored)
    return matches_port_collapse_sibling(stored, query)


@pytest.fixture
def predicate_calls(monkeypatch):
    calls = []

    def spy(left, right):
        calls.append((left, right))
        return matches_port_collapse_sibling(left, right)

    monkeypatch.setattr(selector_service, "matches_port_collapse_sibling", spy)
    return calls


# --- Red work contract: exact / direct-base hits bypass the predicate -------


@pytest.mark.parametrize("query_is_left", [True, False])
def test_exact_hit_bypasses_sibling_predicate(predicate_calls, query_is_left):
    index = _index(DIRECT)

    assert index.any_match(DIRECT, query_is_left=query_is_left) is True
    assert predicate_calls == []


@pytest.mark.parametrize("query_is_left", [True, False])
def test_direct_base_hit_bypasses_sibling_predicate(predicate_calls, query_is_left):
    index = _index(DIRECT)

    assert index.any_match(DIRECT_OTHER_PORTS, query_is_left=query_is_left) is True
    assert predicate_calls == []


def test_direct_hit_among_many_entries_bypasses_sibling_predicate(predicate_calls):
    filler = [
        f"02:00:00:00:10:{i:02x}/02:00:00:00:20:{i:02x}/0/6/198.51.100.{i}/198.51.100.{i + 1}/1/2/TCP"
        for i in range(1, 20)
    ]
    index = _index(*filler, DIRECT)

    assert index.any_match(DIRECT_OTHER_PORTS, query_is_left=True) is True
    assert predicate_calls == []


# --- Semantic tests against the original predicate --------------------------


@pytest.mark.parametrize("query_is_left", [True, False])
def test_reverse_match_uses_predicate_orientation(predicate_calls, query_is_left):
    index = _index(DIRECT)

    result = index.any_match(REVERSE, query_is_left=query_is_left)

    assert result is _oracle(REVERSE, DIRECT, query_is_left=query_is_left)
    expected = (REVERSE, DIRECT) if query_is_left else (DIRECT, REVERSE)
    assert expected in predicate_calls


def test_reverse_match_is_found_when_query_is_left():
    assert _index(DIRECT).any_match(REVERSE, query_is_left=True) is True


def test_direct_match_ignores_ports():
    index = _index(DIRECT)

    assert index.any_match(DIRECT, query_is_left=True) is True
    assert index.any_match(DIRECT_OTHER_PORTS, query_is_left=True) is True


@pytest.mark.parametrize("wildcard", ["*", "", "0", "any"])
@pytest.mark.parametrize("query_is_left", [True, False])
def test_wildcard_port_matches_original_predicate(wildcard, query_is_left):
    query = f"02:00:00:00:00:02/02:00:00:00:00:01/0/6/192.0.2.2/192.0.2.1/{wildcard}/111/TCP"
    index = _index(DIRECT)

    assert index.any_match(query, query_is_left=query_is_left) is _oracle(
        query, DIRECT, query_is_left=query_is_left
    )


@pytest.mark.parametrize(
    "query",
    [
        "",
        "02:00:00:00:00:02",
        "02:00:00:00:00:02/02:00:00:00:00:01",
        "02:00:00:00:00:02/02:00:00:00:00:01/0/6/192.0.2.2/192.0.2.1",
        "02:00:00:00:00:02/02:00:00:00:00:01/0/6/192.0.2.2/192.0.2.1/443/111",
    ],
)
@pytest.mark.parametrize("query_is_left", [True, False])
def test_missing_or_short_query_matches_original_predicate(query, query_is_left):
    index = _index(DIRECT)

    assert index.any_match(query, query_is_left=query_is_left) is _oracle(
        query, DIRECT, query_is_left=query_is_left
    )


def test_missing_or_short_stored_value_matches_original_predicate():
    short = "02:00:00:00:00:01/02:00:00:00:00:02/0/6"
    index = _index(short)

    for query_is_left in (True, False):
        assert index.any_match(REVERSE, query_is_left=query_is_left) is _oracle(
            REVERSE, short, query_is_left=query_is_left
        )


def test_empty_index_never_matches():
    index = _index()

    assert index.any_match(DIRECT, query_is_left=True) is False
    assert index.any_match(REVERSE, query_is_left=False) is False


@pytest.mark.parametrize("query_is_left", [True, False])
def test_case_variants_match_original_predicate(query_is_left):
    upper_reverse = REVERSE.upper()
    upper_stored = DIRECT.upper()

    assert _index(DIRECT).any_match(upper_reverse, query_is_left=query_is_left) is _oracle(
        upper_reverse, DIRECT, query_is_left=query_is_left
    )
    assert _index(upper_stored).any_match(REVERSE, query_is_left=query_is_left) is _oracle(
        REVERSE, upper_stored, query_is_left=query_is_left
    )


@pytest.mark.parametrize(
    "query",
    [
        # VLAN mismatch
        "02:00:00:00:00:02/02:00:00:00:00:01/5/6/192.0.2.2/192.0.2.1/443/111/TCP",
        # proto mismatch
        "02:00:00:00:00:02/02:00:00:00:00:01/0/6/192.0.2.2/192.0.2.1/443/111/UDP",
        # IPs not swapped
        "02:00:00:00:00:02/02:00:00:00:00:01/0/6/192.0.2.1/192.0.2.2/443/111/TCP",
        # unrelated IPs
        "02:00:00:00:00:02/02:00:00:00:00:01/0/6/192.0.2.8/192.0.2.9/443/111/TCP",
        # no MAC equality in either swapped position
        "02:00:00:00:00:03/02:00:00:00:00:04/0/6/192.0.2.2/192.0.2.1/443/111/TCP",
        # swapped ports differ and are not wildcards
        "02:00:00:00:00:02/02:00:00:00:00:01/0/6/192.0.2.2/192.0.2.1/80/111/TCP",
        "02:00:00:00:00:02/02:00:00:00:00:01/0/6/192.0.2.2/192.0.2.1/443/80/TCP",
    ],
)
def test_reverse_near_misses_do_not_match(query):
    index = _index(DIRECT)

    assert index.any_match(query, query_is_left=True) is False
    assert index.any_match(query, query_is_left=False) is False


def test_multicast_mac_never_reverse_matches():
    multicast = "01:00:5e:00:00:01/02:00:00:00:00:02/0/6/192.0.2.1/192.0.2.2/111/443/TCP"
    multicast_reverse = "02:00:00:00:00:02/01:00:5e:00:00:01/0/6/192.0.2.2/192.0.2.1/443/111/TCP"
    index = _index(multicast)

    assert index.any_match(multicast_reverse, query_is_left=True) is False
    assert index.any_match(multicast_reverse, query_is_left=False) is False
    assert index.any_match(multicast_reverse, query_is_left=True) is _oracle(
        multicast_reverse, multicast, query_is_left=True
    )
