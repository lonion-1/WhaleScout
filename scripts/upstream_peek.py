# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""
Upstream Intersection & Domain-Hint Learner (Mode Peek / Read-Only).
"""

from __future__ import annotations

import os
import re
import tomllib
import urllib.request
from collections import Counter
from collections.abc import Iterable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOML_NAME = "upstream.toml"

STOPWORDS = frozenset(
    {
        "www",
        "com",
        "net",
        "org",
        "xyz",
        "info",
        "site",
        "online",
        "top",
        "vip",
        "pro",
        "club",
        "shop",
        "store",
        "web",
        "app",
        "link",
        "live",
        "id",
        "co",
        "go",
        "ac",
        "or",
        "sch",
        "mil",
        "my",
        "sg",
        "uk",
        "us",
        "jp",
        "kr",
        "cn",
        "asia",
        "click",
        "login",
        "daftar",
        "resmi",
        "baru",
        "terbaru",
        "alternatif",
        "slot",
        "gacor",
    }
)


def _resolve_toml_path(config_path: str | Path | None = None) -> Path | None:
    """Cari lokasi upstream.toml secara dinamis tanpa hardcode direktori tertentu."""
    if config_path is not None:
        p = Path(config_path)
        return p if p.is_file() else None

    env_path = os.getenv("UPSTREAM_CONFIG")
    if env_path:
        p = Path(env_path)
        return p if p.is_file() else None

    for base in (Path.cwd(), ROOT):
        direct = base / TOML_NAME
        if direct.is_file():
            return direct
        found = next(base.rglob(TOML_NAME), None)
        if found and found.is_file():
            return found

    return None


def _load_upstream_config(
    config_path: str | Path | None = None,
) -> tuple[list[tuple[str, str]], list[Path]]:
    """Baca daftar feed dan file allowlist opsional dari upstream.toml."""
    toml_file = _resolve_toml_path(config_path)
    if toml_file is None:
        print(f"[UPSTREAM-PEEK] File {TOML_NAME} tidak ditemukan.")
        return [], []

    try:
        with toml_file.open("rb") as f:
            data = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        print(f"[UPSTREAM-PEEK] Gagal memuat {toml_file}: {e}")
        return [], []

    raw_feeds = data.get("feeds", [])
    feeds: list[tuple[str, str]] = []
    if isinstance(raw_feeds, dict):
        for name, url in raw_feeds.items():
            if isinstance(url, str) and url.strip():
                feeds.append((str(name).strip(), url.strip()))
    elif isinstance(raw_feeds, list):
        for item in raw_feeds:
            if isinstance(item, dict):
                name = str(item.get("name", "")).strip()
                url = str(item.get("url", "")).strip()
                if name and url:
                    feeds.append((name, url))

    raw_safe = data.get("safe_files", [])
    safe_files: list[Path] = []
    if isinstance(raw_safe, list):
        for item in raw_safe:
            if isinstance(item, str) and item.strip():
                p = Path(item.strip())
                if not p.is_absolute():
                    p = (toml_file.parent / p).resolve()
                safe_files.append(p)

    return feeds, safe_files


def _load_safe_tokens(safe_files: Iterable[Path]) -> tuple[set[str], set[str]]:
    """Kumpulkan domain dan token aman dari daftar file yang diberikan."""
    safe_domains: set[str] = set()
    safe_tokens: set[str] = set(STOPWORDS)
    for p in safe_files:
        if not p.is_file():
            continue
        for ln in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = (
                ln.split("#", 1)[0]
                .strip()
                .lower()
                .removeprefix("@@||")
                .removeprefix("||")
                .removesuffix("^")
            )
            if not s or s.startswith("!"):
                continue
            safe_domains.add(s)
            for lab in s.split(".")[:-1]:
                for tok in re.split(r"[-0-9_]+", lab):
                    if len(tok) >= 4:
                        safe_tokens.add(tok)
    return safe_domains, safe_tokens


def _extract_tokens(domain: str) -> list[str]:
    """Ekstrak kandidat token alfabetis dari label subdomain/domain utama."""
    tokens: list[str] = []
    for lab in domain.split(".")[:-1]:
        for tok in re.split(r"[-0-9_]+", lab):
            if 4 <= len(tok) <= 18 and tok.isalpha() and tok not in STOPWORDS:
                tokens.append(tok)
    return list(dict.fromkeys(tokens))


def _fetch_upstream_matches(url: str, our_domains: set[str]) -> set[str]:
    """Streaming baris demi baris agar hemat RAM; hanya mengembalikan irisan dengan our_domains."""
    matched: set[str] = set()
    req = urllib.request.Request(
        url, headers={"User-Agent": "EazyWeb-IntersectionLearner/1.0"}
    )
    try:
        with urllib.request.urlopen(req, timeout=45) as resp:
            for raw_line in resp:
                s = raw_line.decode("utf-8", errors="ignore").strip().lower()
                if not s or s[0] in ("!", "#", "[", "@"):
                    continue
                if s.startswith("||") and "^" in s:
                    dom = s[2:].split("^", 1)[0]
                else:
                    dom = s.split()[0]
                if dom in our_domains:
                    matched.add(dom)
    except Exception as e:
        print(f"[UPSTREAM-PEEK] Gagal baca {url}: {e}")
    return matched


def peek_and_learn(
    records: list[dict],
    feeds: list[tuple[str, str]] | None = None,
    config_path: str | Path | None = None,
    safe_files: Iterable[Path] | None = None,
) -> list[dict]:
    """Perkaya record di memori dengan irisan list upstream tanpa menulis file apa pun."""
    if not records:
        return records

    cfg_feeds, cfg_safe_files = _load_upstream_config(config_path)
    active_feeds = feeds if feeds is not None else cfg_feeds
    if not active_feeds:
        print("[UPSTREAM-PEEK] Tidak ada target feed di upstream.toml; dilewati.")
        return records

    active_safe_files = list(safe_files) if safe_files is not None else cfg_safe_files
    safe_domains, safe_tokens = _load_safe_tokens(active_safe_files)
    our_domains = {r["d"].lower() for r in records if r.get("d")}

    # 1. Cari irisan (hanya domain kita yang tertangkap juga di list upstream)
    hits_by_domain: dict[str, list[str]] = {}
    for feed_name, feed_url in active_feeds:
        matched = _fetch_upstream_matches(feed_url, our_domains)
        print(
            f"[UPSTREAM-PEEK] {feed_name}: {len(matched)} temuan kita ikut tertangkap di upstream"
        )
        for dom in matched:
            hits_by_domain.setdefault(dom, []).append(feed_name)

    # 2. Tambah skor & catatan kaki (trail) di memori, lalu panen token hint
    token_counter_by_cat: dict[str, Counter[str]] = {}
    for rec in records:
        dom = rec["d"].lower()
        cat = rec.get("cat", "judol")
        up_hits = hits_by_domain.get(dom, [])
        if up_hits:
            rec["s"] = int(rec.get("s", 0)) + (2 * len(up_hits))
            rec["upstream_hit"] = sorted(
                set(rec.get("upstream_hit", [])) | set(up_hits)
            )
            rec.setdefault("trail", []).append(
                {
                    "step": "upstream-peek",
                    "note": f"beririsan dengan {', '.join(up_hits)} (+{2 * len(up_hits)} skor)",
                }
            )
            toks = [t for t in _extract_tokens(dom) if t not in safe_tokens]
            if toks:
                rec["hints"] = toks
                token_counter_by_cat.setdefault(cat, Counter()).update(toks)

    # 3. Evaluasi kandidat hint di memori saja (tanpa menyimpan/menulis file ke disk)
    learned_count = 0
    for _, cnt in sorted(token_counter_by_cat.items()):
        for tok, freq in cnt.most_common(40):
            if freq < 2:
                continue
            rx = re.compile(rf"(?<!\w){re.escape(tok)}(?!\w)", re.IGNORECASE)
            if any(rx.search(sd) for sd in safe_domains):
                continue
            learned_count += 1

    if learned_count:
        print(
            f"[UPSTREAM-PEEK] Terdeteksi {learned_count} kandidat domain_hints baru (mode peek-only, tidak disimpan ke file)."
        )

    return records
