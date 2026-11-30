# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Config Loader Python 3.14+ yang menyatukan seluruh TOML EazyVault ke 4-Pillar Gatekeeper."""

import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .text_utils import DEFAULT_MULTI_TLDS


def _detect_project_root() -> Path:
    """Deteksi root proyek secara dinamis tanpa bergantung pada kedalaman folder."""
    cwd = Path.cwd().resolve()
    if (cwd / "config").exists() or (cwd / "scripts").exists():
        return cwd
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "config").exists() or (parent / "scripts").exists():
            return parent
    return cwd


ROOT = _detect_project_root()

_FALLBACK_CONFIG_DIRS: tuple[Path, ...] = (
    Path("config"),
    Path("_vault/config"),
    Path("_vault/_config"),
    Path("EazyVault/config"),
)

# File yang memiliki loader khusus / terpisah agar tidak menimpa tabel global [HTTP]
_STANDALONE_TOMLS: frozenset[str] = frozenset({"auto_suggest.toml"})


class ConfigError(Exception):
    """Kesalahan fatal saat memuat atau memvalidasi berkas konfigurasi TOML."""


def _compile_union(
    patterns: list[str], word_boundary: bool = False
) -> re.Pattern[str] | None:
    cleaned = [p.strip() for p in patterns if p and p.strip()]
    if not cleaned:
        return None
    joined = "|".join(f"(?:{p})" for p in cleaned)
    if word_boundary:
        joined = rf"\b(?:{joined})\b"
    try:
        return re.compile(joined, re.IGNORECASE)
    except re.error as e:
        raise ConfigError(f"Pola regex tidak valid ({e}): {joined[:120]}") from e


def _escape_keywords(words: list[str]) -> list[str]:
    return [re.escape(w.strip()) for w in words if w and w.strip()]


def _dedup_str_list(items: list[Any]) -> list[str]:
    return list(dict.fromkeys(str(x).strip() for x in items if str(x).strip()))


def _resolve_config_path(config_path: str | Path | None = None) -> Path:
    if config_path is not None:
        return Path(config_path)

    env_path = os.environ.get("EAZY_INDEXER_CFG", "").strip()
    if env_path:
        return Path(env_path).expanduser()

    for base in (Path.cwd(), ROOT):
        for rel in _FALLBACK_CONFIG_DIRS:
            candidate = base / rel
            if candidate.exists():
                return candidate

    return Path("config")


@dataclass(slots=True)
class LegalProfile:
    name: str
    official_domains: list[str] = field(default_factory=list)
    nav_paths: list[str] = field(default_factory=list)
    re_body_markers: re.Pattern[str] | None = None
    weight: int = 4


@dataclass(slots=True)
class LegalConfig:
    institutional_tlds: tuple[str, ...] = ()
    jsonld_benign_types: set[str] = field(default_factory=set)
    re_news_reporting: re.Pattern[str] | None = None
    re_action_path: re.Pattern[str] | None = None
    identity_paths: list[str] = field(default_factory=list)
    re_benign_markers: re.Pattern[str] | None = None
    profiles: dict[str, LegalProfile] = field(default_factory=dict)


@dataclass(slots=True)
class QuerySpec:
    category: str
    templates: list[str] = field(default_factory=list)
    fillers: list[str] = field(default_factory=list)
    plain: list[str] = field(default_factory=list)
    brands: list[str] = field(default_factory=list)


@dataclass(slots=True)
class CategoryRule:
    name: str
    label: str = ""
    enabled: bool = True
    min_hits: int = 3
    min_pillars: int = 2
    min_illegal_score: int = 7
    curate_score: int = 9
    veto_legal_threshold: int = 6
    outbound_ratio_threshold: float = 0.45
    accept_language: list[str] = field(default_factory=list)
    high_risk_tlds: tuple[str, ...] = ()
    re_domain_hints: re.Pattern[str] | None = None
    re_mirror_patterns: re.Pattern[str] | None = None
    re_active_intent: re.Pattern[str] | None = None
    re_passive_context: re.Pattern[str] | None = None
    re_url_paths: re.Pattern[str] | None = None
    re_dom_signatures: re.Pattern[str] | None = None
    re_suspect_outbound: re.Pattern[str] | None = None
    re_ad_markers: re.Pattern[str] | None = None
    queries_cfg: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class IndexerConfig:
    run: dict[str, Any] = field(default_factory=dict)
    allowlist: set[str] = field(default_factory=set)
    multi_tlds: frozenset[str] = DEFAULT_MULTI_TLDS
    legal: LegalConfig = field(default_factory=LegalConfig)
    categories: dict[str, CategoryRule] = field(default_factory=dict)
    queries: dict[str, QuerySpec] = field(default_factory=dict)
    mirror_templates: list[str] = field(default_factory=list)
    parked_hints: list[str] = field(default_factory=list)
    brands_cfg: dict[str, Any] = field(default_factory=dict)
    targets: dict[str, str] = field(default_factory=dict)
    engines: dict[str, Any] = field(default_factory=dict)
    ua_profiles: dict[str, Any] = field(default_factory=dict)
    crawler_user_agents: list[str] = field(default_factory=list)
    engine_user_agents: dict[str, list[str]] = field(default_factory=dict)
    autosuggest_user_agents: list[str] = field(default_factory=list)
    re_any_illegal_domain: re.Pattern[str] | None = None


def _smart_merge(base: dict[str, Any], extra: dict[str, Any]) -> dict[str, Any]:
    """Gabungkan dict TOML secara rekursif; list digabung unik agar tidak saling hapus."""
    for k, v in extra.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _smart_merge(base[k], v)
        elif isinstance(v, list) and isinstance(base.get(k), list):
            merged = list(base[k])
            for item in v:
                if item not in merged:
                    merged.append(item)
            base[k] = merged
        else:
            base[k] = v
    return base


def _load_toml_file(path: Path) -> dict[str, Any]:
    try:
        with path.open("rb") as f:
            return tomllib.load(f)
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"Format TOML rusak di {path.name}: {e}") from e
    except OSError as e:
        raise ConfigError(f"Gagal membaca berkas {path}: {e}") from e


def load_indexer_config(config_path: str | Path | None = None) -> IndexerConfig:
    """Muat seluruh berkas .toml di direktori konfigurasi ke objek IndexerConfig."""
    p = _resolve_config_path(config_path)
    raw: dict[str, Any] = {}
    ua_raw: dict[str, Any] = {}
    cat_metas: dict[str, dict[str, Any]] = {}

    if p.is_file():
        files = [p]
    elif p.is_dir():
        files = sorted(p.rglob("*.toml"), key=lambda x: x.name.lower())
    else:
        raise ConfigError(f"Direktori atau berkas konfigurasi tidak ditemukan: {p}")

    for toml_file in files:
        if toml_file.name in _STANDALONE_TOMLS:
            continue
        fdata = _load_toml_file(toml_file)

        if toml_file.name == "ua_profiles.toml":
            ua_raw = fdata
            continue

        # Simpan blok [meta] per file kategori sebelum di-merge agar tidak saling menimpa
        file_meta = fdata.get("meta")
        file_cats = fdata.get("categories")
        if isinstance(file_meta, dict) and isinstance(file_cats, dict):
            for cname in file_cats:
                cat_metas[cname] = dict(file_meta)

        _smart_merge(raw, fdata)

    cfg = IndexerConfig()
    cfg.run = dict(raw.get("run", {}))
    cfg.run.setdefault("adaptive_probe", True)
    cfg.ua_profiles = ua_raw

    # Default pola global dari [defaults] di indexer.toml
    defaults_raw = raw.get("defaults", {})
    default_high_risk_tlds = tuple(
        _dedup_str_list(defaults_raw.get("high_risk_tlds", []))
    )
    default_mirror_re = _compile_union(
        _dedup_str_list(defaults_raw.get("mirror_patterns", []))
    )
    default_ad_re = _compile_union(_dedup_str_list(defaults_raw.get("ad_markers", [])))

    # Allowlist: gabungkan [protect].domains + [official] dari brands.toml
    protect = raw.get("protect", {})
    allowlist: set[str] = {
        d.strip().lower() for d in protect.get("domains", []) if str(d).strip()
    }

    official_brands = raw.get("official", {})
    if isinstance(official_brands, dict):
        for bname, bdomains in official_brands.items():
            if not isinstance(bdomains, list):
                continue
            clean_doms = [d.strip().lower() for d in bdomains if str(d).strip()]
            allowlist.update(clean_doms)
            if clean_doms:
                cfg.legal.profiles[f"brand_{bname}"] = LegalProfile(
                    name=f"brand_{bname}",
                    official_domains=clean_doms,
                    weight=6,
                )

    cfg.allowlist = allowlist
    cfg.parked_hints = [h.lower() for h in _dedup_str_list(raw.get("parked_hints", []))]
    cfg.brands_cfg = {
        "tlds": _dedup_str_list(raw.get("tlds", [])),
        "dict_tlds": _dedup_str_list(raw.get("dict_tlds", [])),
        "keywords": _dedup_str_list(raw.get("keywords", [])),
        "official": official_brands if isinstance(official_brands, dict) else {},
    }

    # Bukti Legal dari [legal] (indexer.toml) & [legal_overlay] (auto_learned.toml)
    legal_raw = raw.get("legal", {})
    if isinstance(legal_raw, dict):
        cfg.legal.institutional_tlds = tuple(
            _dedup_str_list(legal_raw.get("institutional_tlds", []))
        )
        cfg.legal.jsonld_benign_types = set(
            _dedup_str_list(legal_raw.get("jsonld_benign", []))
        )
        cfg.legal.re_news_reporting = _compile_union(
            _dedup_str_list(legal_raw.get("news_reporting", []))
        )
        cfg.legal.re_action_path = _compile_union(
            _dedup_str_list(legal_raw.get("action_paths", []))
        )
        cfg.legal.identity_paths = _dedup_str_list(legal_raw.get("identity_paths", []))
        for pname, pdata in legal_raw.get("profiles", {}).items():
            if not isinstance(pdata, dict):
                continue
            cfg.legal.profiles[pname] = LegalProfile(
                name=pname,
                official_domains=[
                    d.strip().lower()
                    for d in pdata.get("official_domains", [])
                    if str(d).strip()
                ],
                nav_paths=[
                    np.strip().lower()
                    for np in pdata.get("nav_paths", [])
                    if str(np).strip()
                ],
                re_body_markers=_compile_union(
                    _dedup_str_list(pdata.get("body_markers", []))
                ),
                weight=int(pdata.get("weight", 4)),
            )

    overlay_raw = raw.get("legal_overlay", {})
    if isinstance(overlay_raw, dict):
        benign_words = _escape_keywords(
            _dedup_str_list(overlay_raw.get("benign_markers", []))
        )
        cfg.legal.re_benign_markers = _compile_union(benign_words, word_boundary=True)

    # Targets & Engines
    cfg.targets = dict(raw.get("targets", {}))
    eng_block = dict(raw.get("engines") or raw.get("ENGINE") or {})
    if ua_raw:
        eng_block["_ua_profiles"] = ua_raw
    cfg.engines = eng_block

    # Pool User-Agent dari ua_profiles.toml
    ua_sec = ua_raw.get("user_agents", {}) if isinstance(ua_raw, dict) else {}
    desktop_uas = _dedup_str_list(ua_sec.get("desktop", []))
    mobile_uas = _dedup_str_list(ua_sec.get("mobile", []))
    legacy_pool = _dedup_str_list(
        raw.get("HTTP", {}).get("UserAgents", {}).get("pool", [])
    )

    cfg.crawler_user_agents = desktop_uas + mobile_uas or legacy_pool
    cfg.engine_user_agents = {
        "desktop": desktop_uas,
        "mobile": mobile_uas,
    }
    cfg.autosuggest_user_agents = list(desktop_uas)

    # Queries per kategori + mirror templates
    raw_queries = raw.get("queries", {})
    if isinstance(raw_queries, dict):
        mirror_blk = raw_queries.get("mirror", {})
        if isinstance(mirror_blk, dict):
            cfg.mirror_templates = _dedup_str_list(mirror_blk.get("templates", []))

        for qname, qdata in raw_queries.items():
            if qname == "mirror" or not isinstance(qdata, dict):
                continue
            cfg.queries[qname] = QuerySpec(
                category=qname,
                templates=_dedup_str_list(qdata.get("templates", [])),
                fillers=_dedup_str_list(qdata.get("fillers", [])),
                plain=_dedup_str_list(qdata.get("plain", [])),
                brands=_dedup_str_list(qdata.get("brands", [])),
            )

    # Categories: satukan data kategori, [meta], auto_learned.toml, dan queries_cfg
    all_domain_hints: list[str] = []
    for cname, cdata in raw.get("categories", {}).items():
        if not isinstance(cdata, dict):
            continue

        meta = cat_metas.get(cname, {})
        enabled = bool(cdata.get("enabled", meta.get("enabled", True)))

        # Gabungkan domain_hints (auto_learned.toml) + domain_hint (file kategori)
        hints_raw = _dedup_str_list(
            list(cdata.get("domain_hints", [])) + list(cdata.get("domain_hint", []))
        )
        hints = _escape_keywords(hints_raw)

        strong = _dedup_str_list(cdata.get("strong", []))
        weak = _dedup_str_list(cdata.get("weak", []))
        negative = _dedup_str_list(cdata.get("negative", []))

        # Gabungkan active_intent (auto_learned.toml) + strong (file kategori)
        learned_intent = _escape_keywords(
            _dedup_str_list(cdata.get("active_intent", []))
        )
        active_intent = _dedup_str_list(learned_intent + strong)

        passive_context = _dedup_str_list(
            list(cdata.get("passive_context", [])) + negative
        )
        url_paths = _dedup_str_list(
            list(cdata.get("url_paths", [])) + hints + strong[:10]
        )
        dom_signatures = _dedup_str_list(
            list(cdata.get("dom_signatures", [])) + strong + weak
        )
        suspect_outbound = _dedup_str_list(
            list(cdata.get("suspect_outbound", [])) + hints + strong[:8]
        )
        ad_markers = _dedup_str_list(cdata.get("ad_markers", []))
        mirror_patterns = _dedup_str_list(cdata.get("mirror_patterns", []))

        accept_lang_raw = (
            cdata.get("Accept-Language")
            or cdata.get("accept_language")
            or meta.get("Accept-Language")
            or []
        )
        accept_language = _dedup_str_list(
            [accept_lang_raw] if isinstance(accept_lang_raw, str) else accept_lang_raw
        )

        if enabled:
            all_domain_hints.extend(hints)

        min_hits = max(3, int(cdata.get("min_hits", meta.get("min_hits", 3))))
        default_pillars = 2 if min_hits <= 3 else 3
        min_pillars = int(
            cdata.get("min_pillars", meta.get("min_pillars", default_pillars))
        )
        min_illegal_score = int(
            cdata.get(
                "min_illegal_score",
                cdata.get("min_score", meta.get("min_illegal_score", 7)),
            )
        )
        veto_legal_threshold = int(
            cdata.get("veto_legal_threshold", meta.get("veto_legal_threshold", 6))
        )

        qspec = cfg.queries.get(cname)
        queries_dict: dict[str, Any] = (
            {
                "templates": list(qspec.templates),
                "fillers": list(qspec.fillers),
                "plain": list(qspec.plain),
                "brands": list(qspec.brands),
            }
            if qspec
            else {}
        )

        raw_cat_copy = dict(cdata)
        raw_cat_copy["meta"] = meta
        raw_cat_copy["queries"] = queries_dict

        cat_high_risk_tlds = (
            tuple(_dedup_str_list(cdata["high_risk_tlds"]))
            if "high_risk_tlds" in cdata
            else default_high_risk_tlds
        )

        rule = CategoryRule(
            name=cname,
            label=str(cdata.get("label") or meta.get("label") or cname),
            enabled=enabled,
            min_hits=min_hits,
            min_pillars=min_pillars,
            min_illegal_score=min_illegal_score,
            curate_score=int(cdata.get("curate_score", 9)),
            veto_legal_threshold=veto_legal_threshold,
            outbound_ratio_threshold=float(cdata.get("outbound_ratio_threshold", 0.45)),
            accept_language=accept_language,
            high_risk_tlds=cat_high_risk_tlds,
            re_domain_hints=_compile_union(hints),
            re_mirror_patterns=_compile_union(mirror_patterns)
            if mirror_patterns
            else default_mirror_re,
            re_active_intent=_compile_union(active_intent),
            re_passive_context=_compile_union(passive_context),
            re_url_paths=_compile_union(url_paths),
            re_dom_signatures=_compile_union(dom_signatures),
            re_suspect_outbound=_compile_union(suspect_outbound),
            re_ad_markers=_compile_union(ad_markers) if ad_markers else default_ad_re,
            queries_cfg=queries_dict,
            raw=raw_cat_copy,
        )
        cfg.categories[cname] = rule

    if all_domain_hints:
        cfg.re_any_illegal_domain = _compile_union(sorted(set(all_domain_hints)))

    return cfg


# Alias kompatibilitas mundur
load_config = load_indexer_config
