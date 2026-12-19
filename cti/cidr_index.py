"""
Dual-Stack IPv4 / IPv6 Bitwise Radix Trie for Sub-Millisecond CIDR Containment
==============================================================================
Provides `O(W)` (`W = 32` for IPv4, `W = 128` for IPv6) longest-prefix and
all-matching-prefix lookups across tens of thousands of tracked malicious
netblocks (Spamhaus DROP, DROPv6, FireHOL, bulletproof ASNs) with zero row truncation.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class _TrieNode:
    zero: Optional["_TrieNode"] = None
    one: Optional["_TrieNode"] = None
    entries: List[Tuple[int, str, Dict[str, Any]]] = field(default_factory=list)


class CIDRRadixIndex:
    """In-memory bitwise Radix trie indexing IPv4 and IPv6 CIDR indicator entities."""

    def __init__(self) -> None:
        self._v4_root = _TrieNode()
        self._v6_root = _TrieNode()
        self._count_v4 = 0
        self._count_v6 = 0

    @property
    def total_networks(self) -> int:
        return self._count_v4 + self._count_v6

    def insert(self, cidr_str: str, payload: Optional[Dict[str, Any]] = None) -> bool:
        """Insert an IPv4 or IPv6 CIDR string with associated entity metadata."""
        try:
            net = ipaddress.ip_network(str(cidr_str or "").strip(), strict=False)
        except ValueError:
            return False

        prefix_len = net.prefixlen
        addr_int = int(net.network_address)
        meta = payload if payload is not None else {}

        if net.version == 4:
            node = self._v4_root
            width = 32
            self._count_v4 += 1
        else:
            node = self._v6_root
            width = 128
            self._count_v6 += 1

        for shift in range(width - 1, width - 1 - prefix_len, -1):
            bit = (addr_int >> shift) & 1
            if bit == 0:
                if node.zero is None:
                    node.zero = _TrieNode()
                node = node.zero
            else:
                if node.one is None:
                    node.one = node.one or _TrieNode()
                node = node.one

        node.entries.append((prefix_len, str(net), meta))
        return True

    def lookup_all(self, ip_or_cidr: str) -> List[Dict[str, Any]]:
        """
        Return all tracked CIDR blocks containing `ip_or_cidr`, ordered from
        most-specific (longest prefix) and highest confidence to broadest.
        """
        raw = str(ip_or_cidr or "").strip()
        if not raw:
            return []
        query_prefix = 128
        try:
            if "/" in raw:
                qnet = ipaddress.ip_network(raw, strict=False)
                ip_obj = qnet.network_address
                query_prefix = qnet.prefixlen
            else:
                ip_obj = ipaddress.ip_address(raw)
                query_prefix = 32 if ip_obj.version == 4 else 128
        except ValueError:
            return []

        addr_int = int(ip_obj)
        if ip_obj.version == 4:
            node: Optional[_TrieNode] = self._v4_root
            width = 32
        else:
            node = self._v6_root
            width = 128

        matches: List[Tuple[int, float, str, Dict[str, Any]]] = []
        depth = 0
        while node is not None and depth <= query_prefix:
            for plen, canon_cidr, meta in node.entries:
                if plen <= query_prefix:
                    conf = float(meta.get("confidence_score") or 50.0)
                    matches.append((plen, conf, canon_cidr, meta))
            if depth == width or depth == query_prefix:
                break
            bit = (addr_int >> (width - 1 - depth)) & 1
            node = node.one if bit else node.zero
            depth += 1

        matches.sort(key=lambda item: (item[0], item[1]), reverse=True)
        return [
            {"cidr": cidr_val, "prefix_len": plen, "entity": meta}
            for plen, _, cidr_val, meta in matches
        ]

    def lookup_best(self, ip_or_cidr: str) -> Optional[Dict[str, Any]]:
        """Return the single most-specific (longest-prefix) CIDR match, or `None`."""
        hits = self.lookup_all(ip_or_cidr)
        return hits[0] if hits else None


def build_cidr_index_from_db(db: Any) -> CIDRRadixIndex:
    """Load 100% of IPv4 and IPv6 CIDR indicator entities from SQLite into a `CIDRRadixIndex`."""
    idx = CIDRRadixIndex()
    cols = {r[1] for r in db.conn.execute("PRAGMA table_info(entities)").fetchall()}
    subtype_clause = (
        "sub_type IN ('ipv4-cidr', 'ipv6-cidr') OR entity_subtype IN ('ipv4-cidr', 'ipv6-cidr')"
        if "entity_subtype" in cols
        else "sub_type IN ('ipv4-cidr', 'ipv6-cidr')"
    )
    rows = db.conn.execute(
        f"""
        SELECT *
        FROM entities
        WHERE entity_type = 'indicator'
          AND ({subtype_clause} OR canonical_name LIKE '%/%')
        """
    ).fetchall()
    for row in rows:
        ent = dict(row)
        cname = str(ent.get("canonical_name") or "").strip()
        if "://" in cname or "/" not in cname:
            continue
        idx.insert(cname, ent)
    return idx


def build_benign_cidr_index_from_db(db: Any) -> CIDRRadixIndex:
    """Load official cloud/CDN warninglist CIDR ranges (`infrastructure`) into a `CIDRRadixIndex`."""
    idx = CIDRRadixIndex()
    cols = {r[1] for r in db.conn.execute("PRAGMA table_info(entities)").fetchall()}
    subtype_clause = (
        "sub_type IN ('benign-provider-cidr', 'warninglist-cidr') "
        "OR entity_subtype IN ('benign-provider-cidr', 'warninglist-cidr')"
        if "entity_subtype" in cols
        else "sub_type IN ('benign-provider-cidr', 'warninglist-cidr')"
    )
    rows = db.conn.execute(
        f"""
        SELECT *
        FROM entities
        WHERE entity_type = 'infrastructure'
          AND ({subtype_clause})
        """
    ).fetchall()
    for row in rows:
        ent = dict(row)
        cname = str(ent.get("canonical_name") or "").strip()
        if "://" in cname or "/" not in cname:
            continue
        idx.insert(cname, ent)
    return idx
