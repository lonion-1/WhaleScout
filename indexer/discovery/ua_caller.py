# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Pengelola rotasi User-Agent (desktop/mobile) & auto-switch bahasa ISO dari ua_profiles.toml."""

import fnmatch
import os
import random
import tomllib
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

type HeaderMap = dict[str, str]

ROOT = Path(__file__).resolve().parents[3]

_FALLBACK_UA_PATHS: tuple[Path, ...] = (
    Path("config/ua_profiles.toml"),
    Path("_vault/config/ua_profiles.toml"),
    Path("_vault/_config/ua_profiles.toml"),
    Path("EazyVault/config/ua_profiles.toml"),
)

# Fallback minimal RFC jika ua_profiles.toml belum tersedia (tanpa hardcode daftar UA browser)
_MINIMAL_FALLBACK_UA: tuple[str, ...] = ("Mozilla/5.0 (compatible; WhaleScout/1.0)",)


class DeviceKind(StrEnum):
    DESKTOP = "desktop"
    MOBILE = "mobile"


@dataclass(slots=True, frozen=True)
class EngineClientProfile:
    device: DeviceKind = DeviceKind.DESKTOP
    lang: str = "en"
    accept_lang: str = "en-US,en;q=0.9"


@dataclass(slots=True, frozen=True)
class LocaleRule:
    match_names: tuple[str, ...] = ()
    match_domains: tuple[str, ...] = ()
    lang: str = "en"
    accept_lang: str = "en-US,en;q=0.9"
    device: DeviceKind | None = None


def _clean_str_tuple(raw: Any, fallback: tuple[str, ...] = ()) -> tuple[str, ...]:
    if isinstance(raw, (list, tuple)):
        cleaned = tuple(
            dict.fromkeys(str(item).strip() for item in raw if str(item).strip())
        )
        if cleaned:
            return cleaned
    return fallback


def resolve_ua_profiles_path(path: str | Path | None = None) -> Path | None:
    if path is not None:
        p = Path(path)
        return p if p.is_file() else None

    env_path = os.environ.get("EAZY_UA_PROFILES_CFG", "").strip()
    if env_path:
        p = Path(env_path).expanduser()
        return p if p.is_file() else None

    for base in (Path.cwd(), ROOT):
        for rel in _FALLBACK_UA_PATHS:
            candidate = base / rel
            if candidate.is_file():
                return candidate
    return None


def load_ua_profiles_raw(path: str | Path | None = None) -> dict[str, Any]:
    p = resolve_ua_profiles_path(path)
    if p is None:
        return {}
    try:
        with p.open("rb") as f:
            return tomllib.load(f)
    except Exception:
        return {}


@dataclass(slots=True, frozen=True)
class UACaller:
    """Pemilih User-Agent dan auto-locale (ISO 639-1) per search engine."""

    desktop_uas: tuple[str, ...] = _MINIMAL_FALLBACK_UA
    mobile_uas: tuple[str, ...] = _MINIMAL_FALLBACK_UA
    default_profile: EngineClientProfile = field(default_factory=EngineClientProfile)
    locale_rules: tuple[LocaleRule, ...] = ()
    overrides: dict[str, EngineClientProfile] = field(default_factory=dict)
    share_desktop_with_autosuggest: bool = True

    @classmethod
    def from_toml(cls, path: str | Path | None = None) -> UACaller:
        """Muat UACaller langsung dari berkas independen ua_profiles.toml."""
        raw = load_ua_profiles_raw(path)
        return cls._from_ua_dict(raw)

    @classmethod
    def from_config(cls, ec: Mapping[str, Any] | None) -> UACaller:
        """Bangun UACaller dari cfg.engines, cfg.ua_profiles, atau otomatis dari ua_profiles.toml."""
        cfg = ec if isinstance(ec, Mapping) else {}

        # 1. Jika membawa blok _ua_profiles (disuntikkan oleh config_loader)
        embedded = cfg.get("_ua_profiles")
        if isinstance(embedded, Mapping) and embedded:
            return cls._from_ua_dict(embedded)

        # 2. Jika dict yang dikirim langsung merupakan struktur ua_profiles.toml
        if "user_agents" in cfg and (
            "locale_rules" in cfg or "locale_defaults" in cfg
        ):
            return cls._from_ua_dict(cfg)

        # 3. Coba muat langsung dari berkas independen ua_profiles.toml
        disk_raw = load_ua_profiles_raw()
        if disk_raw:
            return cls._from_ua_dict(disk_raw)

        # 4. Fallback kompatibilitas struktur lama di engines.toml
        ua_sec = cfg.get("user_agents")
        ua_map = ua_sec if isinstance(ua_sec, Mapping) else {}
        desktop = _clean_str_tuple(
            ua_map.get("desktop") or ua_map.get("pool"), _MINIMAL_FALLBACK_UA
        )
        mobile = _clean_str_tuple(ua_map.get("mobile"), desktop)
        return cls(desktop_uas=desktop, mobile_uas=mobile)

    @classmethod
    def _from_ua_dict(cls, raw: Mapping[str, Any]) -> UACaller:
        settings = raw.get("settings")
        share_suggest = (
            bool(settings.get("share_desktop_with_autosuggest", True))
            if isinstance(settings, Mapping)
            else True
        )

        ua_sec = raw.get("user_agents")
        ua_map = ua_sec if isinstance(ua_sec, Mapping) else {}
        desktop = _clean_str_tuple(ua_map.get("desktop"), _MINIMAL_FALLBACK_UA)
        mobile = _clean_str_tuple(ua_map.get("mobile"), desktop)

        def_sec = raw.get("locale_defaults")
        def_map = def_sec if isinstance(def_sec, Mapping) else {}
        def_dev_raw = str(def_map.get("device", "desktop")).strip().lower()
        def_dev = (
            DeviceKind.MOBILE
            if def_dev_raw == DeviceKind.MOBILE
            else DeviceKind.DESKTOP
        )
        default_prof = EngineClientProfile(
            device=def_dev,
            lang=str(def_map.get("lang", "en")).strip() or "en",
            accept_lang=str(def_map.get("accept_lang", "en-US,en;q=0.9")).strip(),
        )

        rules_list: list[LocaleRule] = []
        raw_rules = raw.get("locale_rules")
        if isinstance(raw_rules, list):
            for r in raw_rules:
                if not isinstance(r, Mapping):
                    continue
                r_dev_raw = str(r.get("device", "")).strip().lower()
                r_dev: DeviceKind | None = None
                if r_dev_raw == DeviceKind.MOBILE:
                    r_dev = DeviceKind.MOBILE
                elif r_dev_raw == DeviceKind.DESKTOP:
                    r_dev = DeviceKind.DESKTOP

                rules_list.append(
                    LocaleRule(
                        match_names=tuple(
                            s.lower() for s in _clean_str_tuple(r.get("match_names"))
                        ),
                        match_domains=tuple(
                            s.lower() for s in _clean_str_tuple(r.get("match_domains"))
                        ),
                        lang=str(r.get("lang", default_prof.lang)).strip()
                        or default_prof.lang,
                        accept_lang=str(
                            r.get("accept_lang", default_prof.accept_lang)
                        ).strip(),
                        device=r_dev,
                    )
                )

        overrides: dict[str, EngineClientProfile] = {}
        raw_ov = raw.get("engine_overrides")
        if isinstance(raw_ov, Mapping):
            for ename, oval in raw_ov.items():
                if not isinstance(oval, Mapping):
                    continue
                key = str(ename).strip().lower()
                if not key:
                    continue
                odev_raw = str(oval.get("device", def_dev)).strip().lower()
                odev = (
                    DeviceKind.MOBILE
                    if odev_raw == DeviceKind.MOBILE
                    else DeviceKind.DESKTOP
                )
                overrides[key] = EngineClientProfile(
                    device=odev,
                    lang=str(oval.get("lang", default_prof.lang)).strip()
                    or default_prof.lang,
                    accept_lang=str(
                        oval.get("accept_lang", default_prof.accept_lang)
                    ).strip(),
                )

        return cls(
            desktop_uas=desktop,
            mobile_uas=mobile,
            default_profile=default_prof,
            locale_rules=tuple(rules_list),
            overrides=overrides,
            share_desktop_with_autosuggest=share_suggest,
        )

    def profile_for(
        self, engine_name: str, template_url: str = ""
    ) -> EngineClientProfile:
        """Tentukan profil klien & bahasa ISO secara otomatis berdasarkan nama/domain engine."""
        if not engine_name and not template_url:
            return self.default_profile

        base_name = engine_name.split("@", 1)[0].strip().lower()

        # 1. Cek override eksplisit per engine
        if base_name in self.overrides:
            return self.overrides[base_name]

        host = ""
        if template_url:
            try:
                host = (urllib.parse.urlparse(template_url).hostname or "").lower()
            except ValueError:
                host = ""

        # 2. Cocokkan pola nama (mis. *_jp, *_id, coccoc) atau domain template (.co.jp, .vn)
        for rule in self.locale_rules:
            name_hit = any(
                fnmatch.fnmatchcase(base_name, pat) for pat in rule.match_names
            )
            dom_hit = bool(host) and any(
                host == d.lstrip(".") or host.endswith(d if d.startswith(".") else f".{d}")
                for d in rule.match_domains
            )
            if name_hit or dom_hit:
                return EngineClientProfile(
                    device=rule.device or self.default_profile.device,
                    lang=rule.lang,
                    accept_lang=rule.accept_lang,
                )

        return self.default_profile

    def lang_for(self, engine_name: str, template_url: str = "") -> str:
        """Ambil kode bahasa ISO otomatis untuk engine yang bersangkutan."""
        return self.profile_for(engine_name, template_url).lang

    def pick_desktop_ua(self) -> str:
        """Pilih satu User-Agent desktop secara acak."""
        return random.choice(self.desktop_uas)

    def pick_mobile_ua(self) -> str:
        """Pilih satu User-Agent mobile secara acak."""
        return random.choice(self.mobile_uas)

    def pick_ua(self, engine_name: str = "", template_url: str = "") -> str:
        """Pilih User-Agent sesuai device profil engine (desktop atau mobile)."""
        if self.profile_for(engine_name, template_url).device is DeviceKind.MOBILE:
            return self.pick_mobile_ua()
        return self.pick_desktop_ua()

    def build_headers(
        self,
        engine_name: str = "",
        template_url: str = "",
        *,
        extra: Mapping[str, str] | None = None,
    ) -> HeaderMap:
        """Susun header HTTP dengan User-Agent & Accept-Language ISO sesuai search engine."""
        prof = self.profile_for(engine_name, template_url)
        headers: HeaderMap = {"User-Agent": self.pick_ua(engine_name, template_url)}
        if prof.accept_lang:
            headers["Accept-Language"] = prof.accept_lang
        if extra:
            headers.update(extra)
        return headers
