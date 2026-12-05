"""Exact baseline 928a1c0 graph oracle; parent extracted, not new semantics."""

from datetime import datetime
from typing import Any

from otalon_api.services.topology_service import (
    DEVICE_TYPE_OTHER,
    TopologyGraph,
    TopologyGraphMeta,
    TopologyService,
    _node_label,
    _normalize_mac,
    classify_device_type,
    logger,
)


class LegacyTopologyService(TopologyService):
    def _load_stations(
        self,
    ) -> tuple[dict[str, dict[str, Any]], dict[str, int], dict[str, int]]:
        """Load devices from PostgreSQL and build lookup indices.

        Reads the canonical ``devices`` table together with the joined
        ``network_interfaces`` rows so the resolver can map MAC and IPv4
        addresses observed on the wire back to their owning device. The
        node label prefers a device-vendor / family combination over the
        raw MAC so the topology graph carries human-readable labels.

        Returns:
            A tuple of ``(node_map, ip_index, mac_index)`` where
            *node_map* maps station-ID strings to node dicts,
            *ip_index* maps IPs to station IDs, and
            *mac_index* maps MACs to station IDs.
        """
        node_map: dict[str, dict[str, Any]] = {}
        ip_index: dict[str, int] = {}
        mac_index: dict[str, int] = {}

        try:
            rows = self._pg.query_devices()
        except Exception as exc:
            logger.error("_load_stations failed: {}", exc)
            return node_map, ip_index, mac_index

        device_ids: list[int] = []
        for row in rows:
            sid_raw = row.get("id")
            if sid_raw is None:
                continue
            try:
                device_ids.append(int(sid_raw))
            except (ValueError, TypeError):
                continue

        try:
            interfaces_by_id = self._pg.query_network_interfaces_for_devices(device_ids)
        except Exception as exc:
            logger.warning("_load_stations: interface lookup failed (continuing): {}", exc)
            interfaces_by_id = {}

        for row in rows:
            sid_raw = row.get("id")
            if sid_raw is None:
                continue
            try:
                sid = int(sid_raw)
            except (ValueError, TypeError):
                continue

            vendor = str(row.get("vendor", "") or "").strip()
            family = str(row.get("device_family", "") or "").strip()
            dtype_name = str(row.get("device_type", "") or "").strip()
            role = str(row.get("device_role", "") or "").strip()
            description = str(row.get("description", "") or "").strip()

            ips: list[str] = []
            mac = ""
            for iface in interfaces_by_id.get(sid, []):
                ip4 = iface.get("ipv4_address")
                if ip4:
                    ips.append(str(ip4))
                if not mac and iface.get("mac_address"):
                    mac = _normalize_mac(str(iface["mac_address"]))

            display_name = family or dtype_name or vendor
            alias = vendor if family else ""

            ip_first = ips[0] if ips else ""
            dtype = classify_device_type(dtype_name or role)
            label = _node_label(display_name, alias, dtype_name, ip_first, mac)

            node_map[str(sid)] = {
                "id": str(sid),
                "label": label,
                "type": dtype,
                "isAnomaly": False,
                "meta": {
                    "name": display_name,
                    "alias": alias,
                    "device_type_name": dtype_name,
                    "device_role": role,
                    "description": description,
                    "vendor": vendor,
                    "mac": mac,
                    "ip4": ips,
                },
            }

            for ip in ips:
                if ip:
                    ip_index[str(ip)] = sid
            if mac:
                mac_index[str(mac)] = sid

        return node_map, ip_index, mac_index

    def build_graph(
        self,
        start: datetime,
        stop: datetime,
        node_limit: int = 100,
        include_anomalies: bool = True,
        show_unresolved: bool = True,
    ) -> dict[str, Any]:
        """Build the full topology graph for a time range.

        Steps:
        1. Load stations from PostgreSQL
        2. List UCIs from InfluxDB for the time range
        3. Map UCIs to edges and unresolved nodes
        4. Optionally load and mark anomaly data
        5. Deterministically sort and truncate to *node_limit*
        6. Build and return the topology graph dict

        Args:
            start: Range start in local time.
            stop: Range end in local time.
            node_limit: Maximum number of nodes to include.
            include_anomalies: Whether to load and flag anomalies.
            show_unresolved: Whether to include unresolved nodes.

        Returns:
            Dict matching the GD-10 topology structure with ``nodes``,
            ``edges``, and ``meta`` keys.
        """
        try:
            node_map, ip_index, mac_index = self._load_stations()
            ucis = self._list_ucis_between(start, stop)
            unresolved_nodes, edges = self._map_ucis_to_edges(ucis, ip_index, mac_index)

            if include_anomalies:
                node_anoms, edge_patterns = self._load_anomaly_sets(start, stop)
                self._mark_anomalies(node_map, unresolved_nodes, edges, node_anoms, edge_patterns)
        except Exception as exc:
            logger.error("build_graph failed primary data retrieval: {}", exc)
            return TopologyGraph(
                nodes=[],
                edges=[],
                meta=TopologyGraphMeta(node_count=0, edge_count=0),
            ).model_dump()

        used_ids: set[str] = set()
        for src_id, dst_id in edges:
            if str(src_id).isdigit():
                used_ids.add(str(src_id))
            if str(dst_id).isdigit():
                used_ids.add(str(dst_id))
        keep_ids = used_ids if used_ids else set(node_map.keys())

        nodes: list[dict[str, Any]] = []
        for _sid, payload in node_map.items():
            if payload["id"] not in keep_ids:
                continue
            nodes.append(
                {
                    "id": payload["id"],
                    "label": payload["label"],
                    "type": payload.get("type", DEVICE_TYPE_OTHER),
                    "isAnomaly": bool(payload.get("isAnomaly", False)),
                    "meta": dict(payload.get("meta", {})),
                }
            )

        if show_unresolved:
            for _key, payload in unresolved_nodes.items():
                nodes.append(
                    {
                        "id": payload["id"],
                        "label": payload["label"],
                        "type": payload.get("type", DEVICE_TYPE_OTHER),
                        "isAnomaly": bool(payload.get("isAnomaly", False)),
                        "meta": dict(payload.get("meta", {})),
                    }
                )

        nodes = self._sort_nodes_deterministic(nodes)
        truncated = len(nodes) > node_limit
        if truncated:
            nodes = nodes[:node_limit]
            visible_ids = {n["id"] for n in nodes}
            edges = {
                k: v for k, v in edges.items() if v.get("source") in visible_ids and v.get("target") in visible_ids
            }

        edges_out: list[dict[str, Any]] = []
        node_id_set = {n["id"] for n in nodes}
        for (src_id, dst_id), entry in edges.items():
            if str(src_id) not in node_id_set or str(dst_id) not in node_id_set:
                continue
            eid = f"{src_id}-{dst_id}"
            is_anom = bool(entry.get("is_anomaly", False))
            ucis_list = sorted(entry.get("ucis", []))
            wildcard = self._build_wildcard_for_edge(ucis_list)
            edges_out.append(
                {
                    "id": eid,
                    "source": src_id,
                    "target": dst_id,
                    "label": "",
                    "isAnomaly": is_anom,
                    "meta": {
                        "ucis": ucis_list,
                        "protocols": sorted(entry.get("protocols", set())),
                        "src_ports": sorted(entry.get("src_ports", set())),
                        "dst_ports": sorted(entry.get("dst_ports", set())),
                        "wildcard": wildcard,
                    },
                }
            )

        return {
            "nodes": nodes,
            "edges": edges_out,
            "meta": {
                "node_count": len(nodes),
                "edge_count": len(edges_out),
                "truncated": truncated,
            },
        }
