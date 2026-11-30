# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Manajemen state ephemeral per-sesi, peek sementara kandidat upstream Vault, & persistensi cache query."""

import json
import os
import shutil
from pathlib import Path

from ..config_loader import ROOT, IndexerConfig
from ..models import GateVerdict
from ..text_utils import is_subdomain_of

CACHE_DIR = ROOT / ".cache" / "webindex"
PEEK_DIR = ROOT / ".tmp_vault_peek" / "Candidates"
CAND_DIR = ROOT / "Candidates"

# File domain/crawl lama yang tidak boleh disimpan permanen di .cache/webindex
_EPHEMERAL_CACHE_FILES = (
    "frontier.jsonl",
    "seen.jsonl",
    "trash_seen.jsonl",
    "trash_archive.jsonl.gz",
    "vetoed_benign.jsonl",
)


def _dumps(obj: dict) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def write_jsonl_atomic(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        for r in rows:
            f.write(_dumps(r) + "\n")
    os.replace(tmp, path)


def append_jsonl(path: Path, rows: list[dict]) -> None:
    if not rows:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        for r in rows:
            f.write(_dumps(r) + "\n")


def read_jsonl(path: Path) -> list[dict]:
    """Baca JSONL baris-per-baris; baris korup/bukan-dict di-skip tanpa membuang seluruh file."""
    if not path.exists():
        return []
    out: list[dict] = []
    corrupt = 0
    try:
        with path.open("r", encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if not s:
                    continue
                try:
                    obj = json.loads(s)
                except ValueError:
                    corrupt += 1
                    continue
                if not isinstance(obj, dict):
                    corrupt += 1
                    continue
                out.append(obj)
    except OSError:
        pass
    if corrupt:
        print(f"[STATE] {path.name}: skip {corrupt} baris korup", flush=True)
    return out


def _line_count(path: Path) -> int:
    if not path.exists():
        return 0
    try:
        with path.open("r", encoding="utf-8") as f:
            return sum(1 for _ in f)
    except OSError:
        return 0


def purge_ephemeral_files() -> None:
    """Buang seluruh file sementara peek upstream, hasil lokal, & sisa cache non-query."""
    for stray in _EPHEMERAL_CACHE_FILES:
        p = CACHE_DIR / stray
        if p.exists():
            try:
                p.unlink()
            except OSError:
                pass

    peek_root = ROOT / ".tmp_vault_peek"
    if peek_root.exists():
        shutil.rmtree(peek_root, ignore_errors=True)

    if CAND_DIR.exists():
        shutil.rmtree(CAND_DIR, ignore_errors=True)


class IndexerState:
    def __init__(self, cfg: IndexerConfig):
        self.cfg = cfg
        # Ephemeral di memori selama sesi berjalan (tidak disimpan tetap ke .cache/)
        self.frontier: dict[str, dict] = {}
        self.seen: dict[str, dict] = {}
        self.vetoed: dict[str, dict] = {}
        self.candidates: dict[str, dict] = {}
        self.review: dict[str, dict] = {}

        # Satu-satunya state yang disimpan tetap di .cache/webindex
        self.qdone: dict[str, int] = {}

        self._dirty_seen: set[str] = set()
        self._dirty_vetoed: set[str] = set()
        self._dirty_qdone: set[str] = set()

    def load(self) -> None:
        # 1. Muat riwayat query yang sudah pernah dieksekusi (.cache/webindex/queries.jsonl)
        for r in read_jsonl(CACHE_DIR / "queries.jsonl"):
            q = r.get("q")
            if q:
                self.qdone[q] = int(r.get("t", 0))

        # 2. Peek sementara kandidat upstream dari Vault agar domain lama tidak di-hit ulang
        if PEEK_DIR.exists():
            for r in read_jsonl(PEEK_DIR / "index.jsonl"):
                d = r.pop("d", None)
                if d:
                    self.candidates[d] = r
                    self.seen[d] = {"k": "ok", "t": int(r.get("last", 0))}

            for r in read_jsonl(PEEK_DIR / "review.jsonl"):
                d = r.pop("d", None)
                if d and d not in self.candidates:
                    self.review[d] = r
                    self.seen[d] = {"k": "review", "t": int(r.get("last", 0))}

            # Cadangan: baca juga file kategori {cat}.jsonl bila ada domain yang belum tercatat di index.jsonl
            for cat_file in sorted(PEEK_DIR.glob("*.jsonl")):
                if cat_file.stem in ("index", "review"):
                    continue
                cat_name = cat_file.stem
                for r in read_jsonl(cat_file):
                    d = r.pop("d", None)
                    if not d:
                        continue
                    self.seen.setdefault(d, {"k": "ok", "t": int(r.get("last", 0))})
                    if d not in self.candidates:
                        r.setdefault("cat", cat_name)
                        self.candidates[d] = r

    def record_verdict(self, verdict: GateVerdict, via: str, ts: int) -> None:
        dom = verdict.domain
        self._dirty_seen.add(dom)

        if verdict.decision == "VETO_LEGAL":
            self.seen[dom] = {"k": "veto", "t": ts, "l": verdict.legal_score}
            self.vetoed[dom] = {
                "t": ts,
                "l": verdict.legal_score,
                "reasons": verdict.legal_reasons[:5],
            }
            self._dirty_vetoed.add(dom)
            self.candidates.pop(dom, None)
            self.review.pop(dom, None)
            return

        if verdict.decision == "ACCEPT":
            self.seen[dom] = {
                "k": "ok",
                "t": ts,
                "cat": verdict.category,
                "s": verdict.illegal_score,
                "l": verdict.legal_score,
            }
            old = self.candidates.get(dom)
            vias = (old.get("via", []) if old else []) + [via]
            self.candidates[dom] = {
                "cat": verdict.category,
                "s": verdict.illegal_score,
                "legal_s": verdict.legal_score,
                "pillars": verdict.pillars,
                "reasons": verdict.reasons[:8],
                "landing": verdict.landing_url,
                "probed": verdict.probed_subpage,
                "outbound": verdict.outbound_domains[:15],
                "title": verdict.title[:120],
                "via": list(dict.fromkeys(vias))[-5:],
                "n": (int(old.get("n", 0)) + 1) if old else 1,
                "last": ts,
            }
            self.review.pop(dom, None)
            return

        if verdict.decision == "REVIEW":
            self.seen[dom] = {
                "k": "review",
                "t": ts,
                "cat": verdict.category,
                "s": verdict.illegal_score,
                "l": verdict.legal_score,
            }
            if dom not in self.candidates:
                self.review[dom] = {
                    "cat": verdict.category,
                    "s": verdict.illegal_score,
                    "legal_s": verdict.legal_score,
                    "pillars": verdict.pillars,
                    "reasons": verdict.reasons[:6],
                    "landing": verdict.landing_url,
                    "title": verdict.title[:120],
                    "via": [via],
                    "last": ts,
                }
            return

        self.seen[dom] = {
            "k": "reject",
            "t": ts,
            "s": verdict.illegal_score,
            "l": verdict.legal_score,
        }
        self.candidates.pop(dom, None)
        self.review.pop(dom, None)

    def record_fetch_failure(self, dom: str, kind: str, ts: int) -> None:
        self._dirty_seen.add(dom)
        mapped = "dead" if kind == "gone" else kind
        self.seen[dom] = {"k": mapped, "t": ts}

    def save(self, dry: bool = False) -> dict:
        R = self.cfg.run
        if dry:
            return {
                "candidates": len(self.candidates),
                "review": len(self.review),
                "vetoed": len(self.vetoed),
            }

        # 1. Simpan HANYA queries.jsonl di .cache/webindex (domain/frontier/seen tidak disimpan tetap)
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        q_path = CACHE_DIR / "queries.jsonl"
        if _line_count(q_path) > len(self.qdone) + 5_000:
            write_jsonl_atomic(
                q_path, [{"q": q, "t": t} for q, t in sorted(self.qdone.items())]
            )
        elif self._dirty_qdone:
            append_jsonl(
                q_path,
                [
                    {"q": q, "t": self.qdone[q]}
                    for q in sorted(self._dirty_qdone)
                    if q in self.qdone
                ],
            )

        # Hapus sisa file cache non-query bila ada
        for stray in _EPHEMERAL_CACHE_FILES:
            p = CACHE_DIR / stray
            if p.exists():
                try:
                    p.unlink()
                except OSError:
                    pass

        self._dirty_seen.clear()
        self._dirty_vetoed.clear()
        self._dirty_qdone.clear()

        # 2. Tulis output sementara Candidates/ untuk langsung di-push ke Vault lalu dibuang
        CAND_DIR.mkdir(parents=True, exist_ok=True)
        export_max = int(R.get("export_max", 40000))

        clean_cands = {
            d: r
            for d, r in self.candidates.items()
            if not is_subdomain_of(d, self.cfg.allowlist) and d not in self.vetoed
        }
        sorted_cands = dict(
            sorted(
                clean_cands.items(),
                key=lambda kv: (-kv[1].get("s", 0), -kv[1].get("last", 0)),
            )[:export_max]
        )

        by_cat: dict[str, list[tuple[str, dict]]] = {}
        for d, r in sorted_cands.items():
            by_cat.setdefault(r["cat"], []).append((d, r))

        for cat, items in by_cat.items():
            write_jsonl_atomic(
                CAND_DIR / f"{cat}.jsonl",
                [
                    {
                        "d": d,
                        "s": r["s"],
                        "legal_s": r.get("legal_s", 0),
                        "pillars": r.get("pillars", []),
                        "landing": r.get("landing", ""),
                        "outbound": r.get("outbound", []),
                        "title": r.get("title", ""),
                        "last": r.get("last", 0),
                    }
                    for d, r in items
                ],
            )

        for p in CAND_DIR.glob("*.jsonl"):
            if p.stem not in ("index", "review") and p.stem not in by_cat:
                p.unlink()

        write_jsonl_atomic(
            CAND_DIR / "index.jsonl",
            [{"d": d, **sorted_cands[d]} for d in sorted(sorted_cands)],
        )

        clean_rev = {
            d: r
            for d, r in self.review.items()
            if d not in sorted_cands
            and d not in self.vetoed
            and not is_subdomain_of(d, self.cfg.allowlist)
        }
        sorted_rev = dict(
            sorted(
                clean_rev.items(),
                key=lambda kv: (-kv[1].get("s", 0), -kv[1].get("last", 0)),
            )[:10000]
        )
        write_jsonl_atomic(
            CAND_DIR / "review.jsonl",
            [{"d": d, **sorted_rev[d]} for d in sorted(sorted_rev)],
        )

        return {
            "candidates": len(sorted_cands),
            "review": len(sorted_rev),
            "vetoed": len(self.vetoed),
        }
