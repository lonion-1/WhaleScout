# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Whole-Page 5-Zone DOM Parser (Python 3.14+):
- Menggunakan selectolax.lexbor (LexborHTMLParser) sebagai mesin DOM utama agar kebal terhadap
  atribut tanpa kutip, urutan atribut dibalik, maupun tag HTML rusak.
- Menggunakan beautifulsoup4 sebagai fallback otomatis bila markup terlalu rusak.
"""

import json
import os
import re
import urllib.parse

from bs4 import BeautifulSoup
from selectolax.lexbor import LexborHTMLParser

from ..models import PageZones
from ..text_utils import norm_space, strip_tags

_META_KEYS = frozenset(
    {
        "description",
        "keywords",
        "og:title",
        "og:description",
        "og:site_name",
        "author",
        "publisher",
    }
)


def _collect_jsonld_types(obj: object, out: set[str]) -> None:
    if isinstance(obj, dict):
        t = obj.get("@type")
        if isinstance(t, str) and t.strip():
            out.add(t.strip())
        elif isinstance(t, list):
            for item in t:
                if isinstance(item, str) and item.strip():
                    out.add(item.strip())
        for v in obj.values():
            _collect_jsonld_types(v, out)
    elif isinstance(obj, list):
        for item in obj:
            _collect_jsonld_types(item, out)


def _parse_jsonld_blob(blob: str, out: set[str]) -> None:
    txt = blob.strip()
    if not txt:
        return
    try:
        parsed = json.loads(txt)
        _collect_jsonld_types(parsed, out)
    except Exception:
        for tm in re.finditer(r'"@type"\s*:\s*"([A-Za-z]+)"', txt):
            out.add(tm.group(1))


def _extract_img_tokens(src: str) -> str:
    if not src:
        return ""
    base = os.path.basename(urllib.parse.urlparse(src).path)
    return re.sub(r"[-_./]+", " ", base).strip()


def _parse_with_selectolax(raw: str, final_url: str, base_host: str) -> PageZones:
    tree = LexborHTMLParser(raw)

    # 1. Ekstrak JSON-LD & jejak skrip inline sebelum node <script> dibuang
    jsonld_types: set[str] = set()
    script_chunks: list[str] = []
    for snode in tree.css("script"):
        stype = (snode.attributes.get("type") or "").strip().lower()
        body = snode.text(strip=False) or ""
        if stype == "application/ld+json":
            _parse_jsonld_blob(body, jsonld_types)
        elif body and len(body) < 8000:
            script_chunks.append(body)

    script_markers = norm_space(" ".join(script_chunks))[:6000].lower()

    # 2. Deteksi input password & form sebelum membersihkan node tidak relevan
    has_password = False
    for inp in tree.css("input"):
        itype = (inp.attributes.get("type") or "").strip().lower()
        if itype == "password":
            has_password = True
            break

    # 3. Buang <script>, <style>, <noscript> agar teks bersih dari kode JS/CSS
    for bad in tree.css("script, style, noscript"):
        bad.decompose()

    # 4. Zona Head (Title, Meta, H1/H2)
    t_node = tree.css_first("title")
    title = norm_space(t_node.text(separator=" "))[:220] if t_node else ""

    metas: list[str] = []
    for mnode in tree.css("meta"):
        attrs = mnode.attributes
        mname = (attrs.get("name") or attrs.get("property") or "").strip().lower()
        if mname in _META_KEYS:
            content = (attrs.get("content") or "").strip()
            if content:
                metas.append(content)
    meta_txt = norm_space(" ".join(metas))[:600]

    h12_parts = [norm_space(h.text(separator=" ")) for h in tree.css("h1, h2")[:8]]
    h12_txt = norm_space(" ".join(p for p in h12_parts if p))[:400]
    head_text = norm_space(f"{title} {meta_txt} {h12_txt}")

    # 5. Zona Navigasi (<nav> / <header>)
    nav_nodes = tree.css("nav, header")
    nav_text = norm_space(" ".join(n.text(separator=" ") for n in nav_nodes))[:2500]
    nav_links: list[str] = []
    for nnode in nav_nodes:
        for anode in nnode.css("a[href]"):
            if len(nav_links) >= 150:
                break
            href = (anode.attributes.get("href") or "").strip()
            if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
                continue
            absu = urllib.parse.urljoin(final_url, href)
            p = urllib.parse.urlparse(absu)
            if p.path and p.path != "/":
                nav_links.append(p.path.lower())

    # 6. Zona Footer (<footer> atau 20% bagian bawah dokumen)
    footer_nodes = tree.css("footer")
    if footer_nodes:
        footer_text = norm_space(" ".join(f.text(separator=" ") for f in footer_nodes))[
            :3000
        ]
    else:
        tail_slice = raw[int(len(raw) * 0.80) :]
        footer_text = strip_tags(tail_slice)[:2500]

    # 7. Form & Iframes
    form_text = norm_space(" ".join(f.text(separator=" ") for f in tree.css("form")))[
        :3000
    ]
    iframes: list[str] = []
    for ifnode in tree.css("iframe")[:30]:
        src = (
            ifnode.attributes.get("src") or ifnode.attributes.get("data-src") or ""
        ).strip()
        if src:
            iframes.append(urllib.parse.urljoin(final_url, src))

    # 8. Ekstraksi seluruh tautan internal & eksternal (termasuk banner gambar & data-href)
    internal_links: list[str] = []
    outbound_links: list[tuple[str, str, bool]] = []
    seen_int: set[str] = set()

    for anode in tree.css("a")[:1500]:
        attrs = anode.attributes
        href = (attrs.get("href") or "").strip()
        if not href or href.startswith(("#", "javascript:")):
            href = (attrs.get("data-href") or attrs.get("data-url") or "").strip()
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
            continue

        absu = urllib.parse.urljoin(final_url, href)
        p = urllib.parse.urlparse(absu)
        if p.scheme not in ("http", "https") or not p.hostname:
            continue

        lhost = p.hostname.lower().removeprefix("www.")
        if lhost == base_host or (base_host and lhost.endswith("." + base_host)):
            if absu not in seen_int:
                seen_int.add(absu)
                internal_links.append(absu)
        else:
            anchor_txt = norm_space(anode.text(separator=" "))
            attr_parts: list[str] = []
            for k in ("alt", "title", "aria-label"):
                v = (attrs.get(k) or "").strip()
                if v:
                    attr_parts.append(v)
            imgs = anode.css("img")
            img_tokens: list[str] = []
            for img in imgs:
                iattrs = img.attributes
                for k in ("alt", "title", "aria-label"):
                    v = (iattrs.get(k) or "").strip()
                    if v:
                        attr_parts.append(v)
                isrc = (iattrs.get("src") or iattrs.get("data-src") or "").strip()
                tok = _extract_img_tokens(isrc)
                if tok:
                    img_tokens.append(tok)
            ctx = norm_space(
                f"{anchor_txt} {' '.join(attr_parts)} {' '.join(img_tokens)}"
            )[:250]
            outbound_links.append((absu, ctx, bool(imgs)))

    # 9. Full text & Main text (<main>/<article> atau body tanpa nav/header/footer)
    root_node = tree.body or tree.root
    full_text = norm_space(root_node.text(separator=" "))[:22000] if root_node else ""

    main_nodes = tree.css("main, article")
    if main_nodes:
        main_text = norm_space(" ".join(m.text(separator=" ") for m in main_nodes))[
            :16000
        ]
    else:
        for chrome in tree.css("nav, header, footer"):
            chrome.decompose()
        body_clean = tree.body or tree.root
        main_text = (
            norm_space(body_clean.text(separator=" "))[:16000]
            if body_clean
            else full_text[:16000]
        )

    return PageZones(
        final_url=final_url,
        title=title,
        meta=meta_txt,
        head_text=head_text,
        nav_text=nav_text,
        main_text=main_text,
        footer_text=footer_text,
        full_text=full_text,
        raw_html=raw,
        jsonld_types=jsonld_types,
        nav_links=list(dict.fromkeys(nav_links)),
        internal_links=internal_links,
        outbound_links=outbound_links,
        iframes=iframes,
        has_password_input=has_password,
        form_text=form_text,
        script_markers=script_markers,
    )


def _parse_with_bs4(raw: str, final_url: str, base_host: str) -> PageZones:
    """Fallback parser menggunakan beautifulsoup4 untuk dokumen HTML ekstrem/rusak."""
    soup = BeautifulSoup(raw, "html.parser")

    jsonld_types: set[str] = set()
    script_chunks: list[str] = []
    for s in soup.find_all("script"):
        stype = str(s.get("type") or "").strip().lower()
        body = s.get_text() or ""
        if stype == "application/ld+json":
            _parse_jsonld_blob(body, jsonld_types)
        elif body and len(body) < 8000:
            script_chunks.append(body)
    script_markers = norm_space(" ".join(script_chunks))[:6000].lower()

    has_password = any(
        str(inp.get("type") or "").strip().lower() == "password"
        for inp in soup.find_all("input")
    )

    for bad in soup.find_all(["script", "style", "noscript"]):
        bad.decompose()

    title = norm_space(soup.title.get_text(" "))[:220] if soup.title else ""
    metas: list[str] = []
    for m in soup.find_all("meta"):
        mname = str(m.get("name") or m.get("property") or "").strip().lower()
        if mname in _META_KEYS:
            c = str(m.get("content") or "").strip()
            if c:
                metas.append(c)
    meta_txt = norm_space(" ".join(metas))[:600]
    h12_txt = norm_space(
        " ".join(h.get_text(" ") for h in soup.find_all(["h1", "h2"])[:8])
    )[:400]
    head_text = norm_space(f"{title} {meta_txt} {h12_txt}")

    nav_nodes = soup.find_all(["nav", "header"])
    nav_text = norm_space(" ".join(n.get_text(" ") for n in nav_nodes))[:2500]
    nav_links: list[str] = []
    for n in nav_nodes:
        for a in n.find_all("a", href=True):
            if len(nav_links) >= 150:
                break
            href = str(a.get("href") or "").strip()
            if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
                continue
            p = urllib.parse.urlparse(urllib.parse.urljoin(final_url, href))
            if p.path and p.path != "/":
                nav_links.append(p.path.lower())

    footer_nodes = soup.find_all("footer")
    if footer_nodes:
        footer_text = norm_space(" ".join(f.get_text(" ") for f in footer_nodes))[:3000]
    else:
        footer_text = strip_tags(raw[int(len(raw) * 0.80) :])[:2500]

    form_text = norm_space(" ".join(f.get_text(" ") for f in soup.find_all("form")))[
        :3000
    ]
    iframes = [
        urllib.parse.urljoin(
            final_url, str(ifr.get("src") or ifr.get("data-src") or "").strip()
        )
        for ifr in soup.find_all("iframe")[:30]
        if (ifr.get("src") or ifr.get("data-src"))
    ]

    internal_links: list[str] = []
    outbound_links: list[tuple[str, str, bool]] = []
    seen_int: set[str] = set()

    for a in soup.find_all("a")[:1500]:
        href = str(a.get("href") or "").strip()
        if not href or href.startswith(("#", "javascript:")):
            href = str(a.get("data-href") or a.get("data-url") or "").strip()
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
            continue
        absu = urllib.parse.urljoin(final_url, href)
        p = urllib.parse.urlparse(absu)
        if p.scheme not in ("http", "https") or not p.hostname:
            continue
        lhost = p.hostname.lower().removeprefix("www.")
        if lhost == base_host or (base_host and lhost.endswith("." + base_host)):
            if absu not in seen_int:
                seen_int.add(absu)
                internal_links.append(absu)
        else:
            anchor_txt = norm_space(a.get_text(" "))
            attr_parts = [
                str(a.get(k) or "").strip()
                for k in ("alt", "title", "aria-label")
                if a.get(k)
            ]
            imgs = a.find_all("img")
            img_tokens: list[str] = []
            for img in imgs:
                for k in ("alt", "title", "aria-label"):
                    v = str(img.get(k) or "").strip()
                    if v:
                        attr_parts.append(v)
                tok = _extract_img_tokens(
                    str(img.get("src") or img.get("data-src") or "").strip()
                )
                if tok:
                    img_tokens.append(tok)
            ctx = norm_space(
                f"{anchor_txt} {' '.join(attr_parts)} {' '.join(img_tokens)}"
            )[:250]
            outbound_links.append((absu, ctx, bool(imgs)))

    full_text = norm_space(soup.get_text(" "))[:22000]
    main_nodes = soup.find_all(["main", "article"])
    if main_nodes:
        main_text = norm_space(" ".join(m.get_text(" ") for m in main_nodes))[:16000]
    else:
        for chrome in soup.find_all(["nav", "header", "footer"]):
            chrome.decompose()
        main_text = norm_space(soup.get_text(" "))[:16000]

    return PageZones(
        final_url=final_url,
        title=title,
        meta=meta_txt,
        head_text=head_text,
        nav_text=nav_text,
        main_text=main_text,
        footer_text=footer_text,
        full_text=full_text,
        raw_html=raw,
        jsonld_types=jsonld_types,
        nav_links=list(dict.fromkeys(nav_links)),
        internal_links=internal_links,
        outbound_links=outbound_links,
        iframes=iframes,
        has_password_input=has_password,
        form_text=form_text,
        script_markers=script_markers,
    )


def parse_html_zones(raw_html: str, final_url: str) -> PageZones:
    """Bedah HTML utuh menjadi 5 zona dengan LexborHTMLParser (fallback beautifulsoup4)."""
    raw = (raw_html or "")[:400_000]
    base_host = (
        (urllib.parse.urlparse(final_url).hostname or "").lower().removeprefix("www.")
    )
    if not raw.strip():
        return PageZones(final_url=final_url)

    try:
        zones = _parse_with_selectolax(raw, final_url, base_host)
        if (
            not zones.full_text
            and not zones.internal_links
            and not zones.outbound_links
        ):
            return _parse_with_bs4(raw, final_url, base_host)
        return zones
    except Exception:
        return _parse_with_bs4(raw, final_url, base_host)
