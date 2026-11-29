# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Helper Python 3.14+ untuk membaca blok [serp_filter] & daftar merek dari IndexerConfig."""

from typing import Any


def get_serp_filter_config(cfg: Any, category: str) -> dict[str, Any]:
    """Ambil konfigurasi filter SERP untuk kategori tertentu."""
    rule = getattr(cfg, "categories", {}).get(category)
    if not rule or not getattr(rule, "enabled", True):
        return {}
    return dict(getattr(rule, "raw", {}).get("serp_filter", {}))


def get_all_brands(cfg: Any) -> list[dict[str, Any]]:
    """Ambil daftar brand unik dari seluruh kategori aktif."""
    brands: list[dict[str, Any]] = []
    seen: set[str] = set()

    for rule in getattr(cfg, "categories", {}).values():
        if not getattr(rule, "enabled", True):
            continue
        qcfg = getattr(rule, "queries_cfg", None) or getattr(rule, "raw", {}).get(
            "queries", {}
        )
        for b in qcfg.get("brands", []):
            clean = str(b).strip()
            low = clean.lower()
            if clean and low not in seen:
                seen.add(low)
                brands.append(
                    {"key": clean, "names": [clean], "domains": [], "ambiguous": False}
                )
    return brands
