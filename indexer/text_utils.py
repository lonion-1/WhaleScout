# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Utilitas normalisasi teks, deobfuscation (homoglyph/leet/zero-width), dan ekstraksi domain (Python 3.14+)."""

import html
import re
import unicodedata
import urllib.parse
from collections.abc import Collection

DEFAULT_MULTI_TLDS: frozenset[str] = frozenset(
    {
        # Indonesia
        "co.id",
        "or.id",
        "ac.id",
        "sch.id",
        "go.id",
        "mil.id",
        "web.id",
        "my.id",
        "biz.id",
        "net.id",
        "ponpes.id",
        "desa.id",
        # Malaysia, Singapura, Filipina, Thailand, Vietnam
        "com.my",
        "net.my",
        "org.my",
        "gov.my",
        "edu.my",
        "mil.my",
        "com.sg",
        "net.sg",
        "org.sg",
        "gov.sg",
        "edu.sg",
        "per.sg",
        "com.ph",
        "net.ph",
        "org.ph",
        "gov.ph",
        "edu.ph",
        "co.th",
        "in.th",
        "or.th",
        "go.th",
        "ac.th",
        "mi.th",
        "net.th",
        "com.vn",
        "net.vn",
        "org.vn",
        "gov.vn",
        "edu.vn",
        "info.vn",
        "pro.vn",
        # Asia Timur & Asia Selatan
        "co.jp",
        "ne.jp",
        "or.jp",
        "ac.jp",
        "go.jp",
        "gr.jp",
        "ed.jp",
        "lg.jp",
        "co.kr",
        "ne.kr",
        "or.kr",
        "go.kr",
        "re.kr",
        "pe.kr",
        "ac.kr",
        "com.tw",
        "org.tw",
        "net.tw",
        "gov.tw",
        "edu.tw",
        "com.hk",
        "org.hk",
        "net.hk",
        "gov.hk",
        "edu.hk",
        "com.cn",
        "net.cn",
        "org.cn",
        "gov.cn",
        "edu.cn",
        "ac.cn",
        "co.in",
        "net.in",
        "org.in",
        "gov.in",
        "ac.in",
        "res.in",
        # Eropa, Persemakmuran & Lainnya
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "me.uk",
        "net.uk",
        "com.au",
        "net.au",
        "org.au",
        "gov.au",
        "edu.au",
        "co.nz",
        "org.nz",
        "govt.nz",
        "ac.nz",
        "com.ua",
        "org.ua",
        "net.ua",
        "gov.ua",
        "com.br",
        "net.br",
        "org.br",
        "gov.br",
        "com.tr",
        "org.tr",
        "gov.tr",
        "edu.tr",
        "co.za",
        "org.za",
        "gov.za",
        "ac.za",
    }
)

RE_ZERO_WIDTH = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
RE_TAG = re.compile(r"<[^>]+>")
RE_WS = re.compile(r"\s+")
RE_COLLAPSE_SEP = re.compile(r"(?<=[a-z0-9])[._*-]+(?=[a-z0-9])")
RE_DOMAIN_VALID = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$"
)

# Pemetaan homoglyph Cyrillic/Yunani umum yang sering dipakai untuk kamuflase domain/teks
HOMOGLYPH_TRANS = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic small a
        "\u0435": "e",  # Cyrillic small ie
        "\u0456": "i",  # Cyrillic small byelorussian-ukrainian i
        "\u0458": "j",  # Cyrillic small je
        "\u043e": "o",  # Cyrillic small o
        "\u0440": "p",  # Cyrillic small er
        "\u0441": "c",  # Cyrillic small es
        "\u0443": "y",  # Cyrillic small u
        "\u0445": "x",  # Cyrillic small ha
        "\u0455": "s",  # Cyrillic small dze
        "\u04bb": "h",  # Cyrillic small shha
        "\u03b1": "a",  # Greek small alpha
        "\u03b5": "e",  # Greek small epsilon
        "\u03b9": "i",  # Greek small iota
        "\u03bf": "o",  # Greek small omicron
        "\u03c1": "p",  # Greek small rho
        "\u03c5": "u",  # Greek small upsilon
    }
)

LEET_TRANS = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
        "@": "a",
        "$": "s",
    }
)


def norm_space(text: str) -> str:
    if not text:
        return ""
    s = html.unescape(text)
    s = RE_ZERO_WIDTH.sub("", s)
    s = unicodedata.normalize("NFKC", s)
    return RE_WS.sub(" ", s).strip()


def strip_tags(raw_html: str) -> str:
    if not raw_html:
        return ""
    return norm_space(RE_TAG.sub(" ", raw_html))


def deobfuscate(text: str, max_len: int = 4000) -> list[str]:
    """Hasilkan varian teks bersih (NFKC + homoglyph + de-leet + tanpa pemisah aneh) untuk mendeteksi kamuflase."""
    base = norm_space(text)[:max_len].lower()
    if not base:
        return []

    variants = [base]

    dehomoglyph = base.translate(HOMOGLYPH_TRANS)
    if dehomoglyph != base:
        variants.append(dehomoglyph)

    deleet = dehomoglyph.translate(LEET_TRANS)
    if deleet != dehomoglyph:
        variants.append(deleet)

    collapsed = RE_COLLAPSE_SEP.sub("", deleet)
    if collapsed != deleet and len(collapsed) >= 4:
        variants.append(collapsed)

    return list(dict.fromkeys(variants))


def registrable_domain(
    host: str, multi_tlds: frozenset[str] = DEFAULT_MULTI_TLDS
) -> str:
    h = (host or "").strip().lower().rstrip(".")
    if ":" in h:
        h = h.split(":", 1)[0]
    h = h.removeprefix("www.")
    if not h or "." not in h or not RE_DOMAIN_VALID.match(h):
        return ""
    parts = h.split(".")
    if len(parts) <= 2:
        return h
    tail2 = ".".join(parts[-2:])
    if tail2 in multi_tlds and len(parts) >= 3:
        return ".".join(parts[-3:])
    return tail2


def is_subdomain_of(domain: str, parents: Collection[str]) -> bool:
    if not domain or not parents:
        return False
    if domain in parents:
        return True
    parts = domain.split(".")
    for i in range(1, len(parts) - 1):
        if ".".join(parts[i:]) in parents:
            return True
    return False


def extract_safe_domain(
    host_or_url: str,
    multi_tlds: frozenset[str],
    allowlist: Collection[str],
    institutional_tlds: tuple[str, ...] = (),
) -> str:
    """Ekstrak registrable domain yang valid dan bukan milik allowlist/TLD institusi resmi."""
    raw = (host_or_url or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        host = urllib.parse.urlparse(raw).hostname or ""
    else:
        host = raw.split("/", 1)[0].split("?", 1)[0]
    dom = registrable_domain(host, multi_tlds)
    if not dom:
        return ""
    if is_subdomain_of(dom, allowlist):
        return ""
    for tld in institutional_tlds:
        norm_tld = tld if tld.startswith(".") else f".{tld}"
        if dom.endswith(norm_tld):
            return ""
    return dom
