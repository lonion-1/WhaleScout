# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Hybrid Tiered HTTP Fetcher (Python 3.14+):
- Tier 1 (fast): httpx (sinkron & AsyncClient per-loop) untuk API ringan & SERP polos.
- Tier 2 (stealth): curl_cffi (TLS/HTTP2 impersonate) untuk WAF/Cloudflare & inspeksi target.
- Auto-eskalasi otomatis dari httpx -> curl_cffi saat terkena blokir (401/403/429/451) atau TLS error.
- SSRF guard per-hop, DNS pinning (CURLOPT_RESOLVE & httpx sni_hostname), dan memory spike guard.
"""

import asyncio
import ipaddress
import socket
import threading
import time
import urllib.parse
import weakref
from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import dataclass

import httpx
from curl_cffi import CurlOpt
from curl_cffi.requests import AsyncSession, Session
from curl_cffi.requests.exceptions import RequestsError

# Kode libcurl (stabil lintas versi)
_CURLE_COULDNT_RESOLVE_HOST = 6
_CURLE_COULDNT_CONNECT = 7  # sengaja TIDAK dipetakan ke "gone"
_CURLE_OPERATION_TIMEDOUT = 28
_CURLE_SSL_CONNECT_ERROR = 35
_CURLE_TOO_MANY_REDIRECTS = 47
_CURLE_PEER_FAILED_VERIFICATION = 51

_NON_SSL_CURLE = frozenset(
    {
        _CURLE_COULDNT_RESOLVE_HOST,
        _CURLE_COULDNT_CONNECT,
        _CURLE_OPERATION_TIMEDOUT,
        _CURLE_TOO_MANY_REDIRECTS,
    }
)

_BINARY_MIME_PREFIXES = ("image/", "video/", "audio/", "font/")
_BINARY_MIME_EXACT = frozenset(
    {
        "application/pdf",
        "application/zip",
        "application/gzip",
        "application/x-gzip",
    }
)

_BINARY_MAGIC_BYTES = (
    b"\x89PNG",
    b"%PDF",
    b"PK\x03\x04",
    b"\xff\xd8\xff",
    b"GIF87a",
    b"GIF89a",
    b"\x1f\x8b",
    b"Rar!",
    b"\x00\x00\x01\x00",
)

_DNS_CACHE_MAX = 2000
_DNS_CACHE_TTL = 60.0
_FAILS_RESET_THRESHOLD = 500


@dataclass(slots=True)
class FetchResponse:
    ok: bool
    kind: str  # "ok" | "gone" | "blocked" | "transient" | "ssrf" | "skipped"
    status: int = 0
    url: str = ""
    text: str = ""


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_private_or_reserved_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _fmt_ip_for_resolve(ip: str) -> str:
    """Bungkus IPv6 dengan kurung siku agar libcurl/URL tidak salah parse titik dua."""
    return f"[{ip}]" if ":" in ip else ip


def _extract_charset(ct_raw: str) -> str:
    """Ambil charset dari Content-Type tanpa memicu full-body decoding."""
    for part in ct_raw.split(";")[1:]:
        k, sep, v = part.partition("=")
        if sep and k.strip().lower() == "charset":
            val = v.strip().strip("\"'").strip()
            if val:
                return val
    return "utf-8"


def _is_ssl_error(exc: BaseException) -> bool:
    code = getattr(exc, "code", None)
    if code in _NON_SSL_CURLE:
        return False
    if code in (_CURLE_SSL_CONNECT_ERROR, _CURLE_PEER_FAILED_VERIFICATION):
        return True
    msg = str(exc).lower()
    return any(tok in msg for tok in ("ssl", "tls", "certificate", "handshake"))


def _build_pinned_httpx_target(
    parsed: urllib.parse.ParseResult,
    host: str,
    port: int,
    pinned_ip: str,
    headers: Mapping[str, str] | None,
) -> tuple[str, dict[str, str], dict[str, str]]:
    """Susun URL berbasis IP terverifikasi + header Host + SNI hostname untuk httpx."""
    ip_host = _fmt_ip_for_resolve(pinned_ip)
    default_port = 443 if parsed.scheme == "https" else 80
    netloc = f"{ip_host}:{port}" if port != default_port else ip_host
    pinned_url = urllib.parse.urlunparse(
        (parsed.scheme, netloc, parsed.path or "/", parsed.params, parsed.query, "")
    )
    req_headers: dict[str, str] = {
        "Host": f"{host}:{port}" if port != default_port else host
    }
    if headers:
        req_headers.update(headers)
    extensions = {"sni_hostname": host} if parsed.scheme == "https" else {}
    return pinned_url, req_headers, extensions


class _DnsCache:
    """LRU + TTL cache DNS, dipakai bersama validasi IP dan pinning (cegah TOCTOU)."""

    def __init__(self, max_size: int = _DNS_CACHE_MAX, ttl: float = _DNS_CACHE_TTL):
        self._max = max_size
        self._ttl = ttl
        self._lock = threading.Lock()
        self._data: OrderedDict[str, tuple[float, list[str]]] = OrderedDict()

    def resolve(self, host: str) -> list[str]:
        now = time.monotonic()
        with self._lock:
            entry = self._data.get(host)
            if entry and (now - entry[0]) < self._ttl:
                self._data.move_to_end(host)
                return entry[1]

        ips: list[str] = []
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
            for info in infos[:6]:
                addr = info[4][0]
                if addr not in ips:
                    ips.append(addr)
        except OSError:
            ips = []

        # Prioritaskan IPv4 di urutan awal agar lebih stabil di runner tanpa rute IPv6
        ips.sort(key=lambda x: ":" in x)

        with self._lock:
            self._data[host] = (now, ips)
            self._data.move_to_end(host)
            while len(self._data) > self._max:
                self._data.popitem(last=False)
        return ips


class SimpleHttpClient:
    """Klien HTTP hybrid (httpx + curl_cffi) dengan SSRF guard & DNS pinning per-hop."""

    def __init__(self, dry: bool = False, impersonate: str = "chrome"):
        self.dry = dry
        self._impersonate = impersonate
        self._lock = threading.Lock()
        self._dns = _DnsCache()
        self._host_fails: dict[str, int] = {}
        self._tripped: set[str] = set()
        self._async_clients: weakref.WeakKeyDictionary[
            asyncio.AbstractEventLoop, httpx.AsyncClient
        ] = weakref.WeakKeyDictionary()
        self.stats: dict[str, int] = {
            "ssrf_initial": 0,
            "ssrf_redirect": 0,
            "tls_fallback": 0,
            "size_guard": 0,
            "content_skip": 0,
            "redirect_loop": 0,
            "timeout_empty": 0,
            "httpx_ok": 0,
            "curl_escalated": 0,
        }

    def is_tripped(self, host: str) -> bool:
        with self._lock:
            return host.lower() in self._tripped

    def _record_host(self, host: str, ok: bool) -> None:
        h = host.lower()
        with self._lock:
            if ok:
                self._host_fails[h] = 0
                return
            self._host_fails[h] = self._host_fails.get(h, 0) + 1
            if self._host_fails[h] >= 3:
                self._tripped.add(h)
            if len(self._tripped) > _FAILS_RESET_THRESHOLD:
                self._tripped.clear()
            if len(self._host_fails) > _FAILS_RESET_THRESHOLD:
                self._host_fails = {k: v for k, v in self._host_fails.items() if v > 0}

    def _bump(self, key: str, n: int = 1) -> None:
        with self._lock:
            self.stats[key] = self.stats.get(key, 0) + n

    def _get_loop_httpx_client(self) -> httpx.AsyncClient:
        """Ambil atau buat httpx.AsyncClient terikat event loop aktif (aman No-GIL)."""
        loop = asyncio.get_running_loop()
        with self._lock:
            client = self._async_clients.get(loop)
            if client is None or client.is_closed:
                client = httpx.AsyncClient(
                    http2=True,
                    follow_redirects=False,
                    trust_env=False,
                    limits=httpx.Limits(
                        max_connections=120,
                        max_keepalive_connections=40,
                        keepalive_expiry=20.0,
                    ),
                )
                self._async_clients[loop] = client
            return client

    async def aclose(self) -> None:
        """Tutup seluruh pool httpx.AsyncClient yang masih terbuka."""
        with self._lock:
            clients = list(self._async_clients.values())
            self._async_clients.clear()
        for c in clients:
            if not c.is_closed:
                try:
                    await c.aclose()
                except Exception:
                    pass

    @staticmethod
    def _map_curl_error(e: BaseException, url: str) -> FetchResponse:
        code = getattr(e, "code", None)
        if code == _CURLE_COULDNT_RESOLVE_HOST:
            return FetchResponse(False, "gone", 0, url, "")
        return FetchResponse(False, "transient", 0, url, "")

    def _resolve_and_validate_hop(
        self, current_url: str, hop: int
    ) -> tuple[
        FetchResponse | None, urllib.parse.ParseResult | None, str, int, list[str]
    ]:
        parsed = urllib.parse.urlparse(current_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            self._bump("ssrf_redirect" if hop > 0 else "ssrf_initial")
            return FetchResponse(False, "ssrf", 0, current_url, ""), None, "", 0, []

        host = parsed.hostname.rstrip(".").lower()
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        if self.is_tripped(host):
            return (
                FetchResponse(False, "skipped", 0, current_url, ""),
                None,
                host,
                port,
                [],
            )

        if _is_ip_literal(host):
            if _is_private_or_reserved_ip(host):
                self._bump("ssrf_redirect" if hop > 0 else "ssrf_initial")
                return (
                    FetchResponse(False, "ssrf", 0, current_url, ""),
                    None,
                    host,
                    port,
                    [],
                )
            return None, parsed, host, port, [host]

        ips = self._dns.resolve(host)
        if not ips:
            self._record_host(host, False)
            return (
                FetchResponse(False, "gone", 0, current_url, ""),
                None,
                host,
                port,
                [],
            )
        if any(_is_private_or_reserved_ip(ip) for ip in ips):
            self._bump("ssrf_redirect" if hop > 0 else "ssrf_initial")
            return (
                FetchResponse(False, "ssrf", 0, current_url, ""),
                None,
                host,
                port,
                [],
            )

        return None, parsed, host, port, ips

    def _validate_content_headers(
        self,
        status_code: int,
        final_url: str,
        ct_raw: str,
        content_encoding: str | None,
        content_length: str | None,
        max_bytes: int,
    ) -> FetchResponse | None:
        if not content_encoding:
            try:
                cl = int(content_length) if content_length is not None else 0
            except (ValueError, TypeError):
                cl = 0
            if cl > max_bytes * 15:
                self._bump("size_guard")
                return FetchResponse(False, "skipped", status_code, final_url, "")

        ct = ct_raw.lower().split(";", 1)[0].strip()
        if ct and (
            any(ct.startswith(p) for p in _BINARY_MIME_PREFIXES)
            or ct in _BINARY_MIME_EXACT
        ):
            self._bump("content_skip")
            return FetchResponse(False, "skipped", status_code, final_url, "")
        return None

    def _finalize_chunks(
        self,
        chunks: list[bytes],
        final_encoding: str,
        final_status: int,
        final_url: str,
        binary_sniff: bool,
        timed_out_empty: bool,
    ) -> FetchResponse:
        if binary_sniff:
            self._bump("content_skip")
            return FetchResponse(False, "skipped", final_status, final_url, "")
        if timed_out_empty:
            self._bump("timeout_empty")
            return FetchResponse(False, "transient", final_status, final_url, "")

        raw = b"".join(chunks)
        try:
            text = raw.decode(final_encoding, errors="ignore")
        except LookupError:
            text = raw.decode("utf-8", errors="ignore")
        return FetchResponse(True, "ok", final_status, final_url, text)

    def _choose_effective_tier(
        self, tier: str, headers: Mapping[str, str] | None
    ) -> str:
        if tier in ("fast", "stealth"):
            return tier
        # Mode "auto": pakai httpx cepat bila membawa header UA kustom (SERP),
        # atau curl_cffi TLS impersonate bila tanpa header kustom (inspeksi target).
        return "fast" if headers else "stealth"

    def _get_curl_sync(
        self,
        url: str,
        timeout: float,
        max_bytes: int,
        deadline_ts: float,
        headers: Mapping[str, str] | None,
    ) -> FetchResponse:
        visited_urls: set[str] = {urllib.parse.urldefrag(url)[0].lower()}
        current_url = url
        final_status = 0
        connect_t = min(5.0, timeout)
        req_headers = dict(headers) if headers else None

        for hop in range(5):
            rem = deadline_ts - time.monotonic()
            if rem <= 0.2:
                return FetchResponse(False, "transient", final_status, current_url, "")
            hop_connect = max(0.3, min(connect_t, rem))
            hop_total = max(0.5, min(timeout, rem))

            err_resp, parsed, host, port, ips = self._resolve_and_validate_hop(
                current_url, hop
            )
            if err_resp is not None or parsed is None:
                return err_resp or FetchResponse(False, "ssrf", 0, current_url, "")

            if _is_ip_literal(host):
                resolve_opt: dict = {}
            else:
                pinned_ips = ",".join(_fmt_ip_for_resolve(ip) for ip in ips)
                resolve_opt = {CurlOpt.RESOLVE: [f"{host}:{port}:{pinned_ips}"]}

            with Session(
                impersonate=self._impersonate,
                verify=True,
                trust_env=False,
                curl_options=resolve_opt,
            ) as s:
                try:
                    resp = s.get(
                        current_url,
                        headers=req_headers,
                        allow_redirects=False,
                        stream=True,
                        timeout=(hop_connect, hop_total),
                    )
                except RequestsError as e:
                    if not _is_ssl_error(e):
                        self._record_host(host, False)
                        return self._map_curl_error(e, current_url)
                    self._bump("tls_fallback")
                    try:
                        resp = s.get(
                            current_url,
                            headers=req_headers,
                            allow_redirects=False,
                            stream=True,
                            timeout=(hop_connect, hop_total),
                            verify=False,
                        )
                    except RequestsError as e2:
                        self._record_host(host, False)
                        return self._map_curl_error(e2, current_url)

                final_status = resp.status_code
                ct_raw = resp.headers.get("Content-Type") or ""
                final_encoding = _extract_charset(ct_raw)

                try:
                    if final_status in (404, 410):
                        self._record_host(host, False)
                        return FetchResponse(
                            False, "gone", final_status, current_url, ""
                        )
                    if final_status in (401, 403, 429, 451):
                        self._record_host(host, False)
                        return FetchResponse(
                            False, "blocked", final_status, current_url, ""
                        )
                    if final_status >= 500:
                        self._record_host(host, False)
                        return FetchResponse(
                            False, "transient", final_status, current_url, ""
                        )

                    if 300 <= final_status < 400:
                        loc = (resp.headers.get("Location") or "").strip()
                        if not loc:
                            return FetchResponse(
                                False, "transient", final_status, current_url, ""
                            )
                        next_url = urllib.parse.urldefrag(
                            urllib.parse.urljoin(current_url, loc)
                        )[0]
                        key = next_url.lower()
                        if key in visited_urls:
                            self._bump("redirect_loop")
                            return FetchResponse(
                                False, "transient", final_status, current_url, ""
                            )
                        visited_urls.add(key)
                        current_url = next_url
                        continue

                    if 200 <= final_status < 300:
                        final_url = current_url
                        self._record_host(host, True)
                        skip_resp = self._validate_content_headers(
                            final_status,
                            final_url,
                            ct_raw,
                            resp.headers.get("Content-Encoding"),
                            resp.headers.get("Content-Length"),
                            max_bytes,
                        )
                        if skip_resp is not None:
                            return skip_resp

                        ct = ct_raw.lower().split(";", 1)[0].strip()
                        chunks: list[bytes] = []
                        total = 0
                        timed_out_empty = False
                        binary_sniff = False

                        try:
                            for chunk in resp.iter_content(chunk_size=65536):
                                if not chunk:
                                    continue
                                if time.monotonic() > deadline_ts:
                                    if total == 0:
                                        timed_out_empty = True
                                    break
                                if (
                                    ct in ("", "application/octet-stream")
                                    and total == 0
                                ):
                                    head = chunk[:512]
                                    if b"\x00" in head or any(
                                        head.startswith(m) for m in _BINARY_MAGIC_BYTES
                                    ):
                                        binary_sniff = True
                                        break
                                allowed = max_bytes - total
                                if allowed <= 0:
                                    break
                                chunks.append(chunk[:allowed])
                                total += len(chunks[-1])
                                if total >= max_bytes:
                                    break
                        except RequestsError as e:
                            self._record_host(host, False)
                            return self._map_curl_error(e, final_url)

                        return self._finalize_chunks(
                            chunks,
                            final_encoding,
                            final_status,
                            final_url,
                            binary_sniff,
                            timed_out_empty,
                        )

                    return FetchResponse(
                        False, "transient", final_status, current_url, ""
                    )
                finally:
                    try:
                        resp.close()
                    except Exception:
                        pass

        return FetchResponse(False, "transient", final_status, current_url, "")

    def _get_httpx_sync(
        self,
        url: str,
        timeout: float,
        max_bytes: int,
        deadline_ts: float,
        headers: Mapping[str, str] | None,
    ) -> FetchResponse:
        visited_urls: set[str] = {urllib.parse.urldefrag(url)[0].lower()}
        current_url = url
        final_status = 0
        connect_t = min(5.0, timeout)

        with httpx.Client(
            http2=True, follow_redirects=False, trust_env=False
        ) as client:
            for hop in range(5):
                rem = deadline_ts - time.monotonic()
                if rem <= 0.2:
                    return FetchResponse(
                        False, "transient", final_status, current_url, ""
                    )
                ht = httpx.Timeout(
                    max(0.5, min(timeout, rem)),
                    connect=max(0.3, min(connect_t, rem)),
                )

                err_resp, parsed, host, port, ips = self._resolve_and_validate_hop(
                    current_url, hop
                )
                if err_resp is not None or parsed is None:
                    return err_resp or FetchResponse(False, "ssrf", 0, current_url, "")

                pinned_url, req_headers, extensions = _build_pinned_httpx_target(
                    parsed, host, port, ips[0], headers
                )
                req = client.build_request(
                    "GET", pinned_url, headers=req_headers, extensions=extensions
                )

                try:
                    resp = client.send(req, stream=True, timeout=ht)
                except httpx.HTTPError:
                    self._record_host(host, False)
                    return FetchResponse(False, "transient", 0, current_url, "")

                final_status = resp.status_code
                ct_raw = resp.headers.get("Content-Type") or ""
                final_encoding = _extract_charset(ct_raw)

                try:
                    if final_status in (404, 410):
                        self._record_host(host, False)
                        return FetchResponse(
                            False, "gone", final_status, current_url, ""
                        )
                    if final_status in (401, 403, 429, 451):
                        self._record_host(host, False)
                        return FetchResponse(
                            False, "blocked", final_status, current_url, ""
                        )
                    if final_status >= 500:
                        self._record_host(host, False)
                        return FetchResponse(
                            False, "transient", final_status, current_url, ""
                        )

                    if 300 <= final_status < 400:
                        loc = (resp.headers.get("Location") or "").strip()
                        if not loc:
                            return FetchResponse(
                                False, "transient", final_status, current_url, ""
                            )
                        next_url = urllib.parse.urldefrag(
                            urllib.parse.urljoin(current_url, loc)
                        )[0]
                        key = next_url.lower()
                        if key in visited_urls:
                            self._bump("redirect_loop")
                            return FetchResponse(
                                False, "transient", final_status, current_url, ""
                            )
                        visited_urls.add(key)
                        current_url = next_url
                        continue

                    if 200 <= final_status < 300:
                        final_url = current_url
                        self._record_host(host, True)
                        skip_resp = self._validate_content_headers(
                            final_status,
                            final_url,
                            ct_raw,
                            resp.headers.get("Content-Encoding"),
                            resp.headers.get("Content-Length"),
                            max_bytes,
                        )
                        if skip_resp is not None:
                            return skip_resp

                        ct = ct_raw.lower().split(";", 1)[0].strip()
                        chunks: list[bytes] = []
                        total = 0
                        timed_out_empty = False
                        binary_sniff = False

                        try:
                            for chunk in resp.iter_bytes(chunk_size=65536):
                                if not chunk:
                                    continue
                                if time.monotonic() > deadline_ts:
                                    if total == 0:
                                        timed_out_empty = True
                                    break
                                if (
                                    ct in ("", "application/octet-stream")
                                    and total == 0
                                ):
                                    head = chunk[:512]
                                    if b"\x00" in head or any(
                                        head.startswith(m) for m in _BINARY_MAGIC_BYTES
                                    ):
                                        binary_sniff = True
                                        break
                                allowed = max_bytes - total
                                if allowed <= 0:
                                    break
                                chunks.append(chunk[:allowed])
                                total += len(chunks[-1])
                                if total >= max_bytes:
                                    break
                        except httpx.HTTPError:
                            self._record_host(host, False)
                            return FetchResponse(
                                False, "transient", final_status, final_url, ""
                            )

                        self._bump("httpx_ok")
                        return self._finalize_chunks(
                            chunks,
                            final_encoding,
                            final_status,
                            final_url,
                            binary_sniff,
                            timed_out_empty,
                        )

                    return FetchResponse(
                        False, "transient", final_status, current_url, ""
                    )
                finally:
                    resp.close()

        return FetchResponse(False, "transient", final_status, current_url, "")

    def get(
        self,
        url: str,
        timeout: float = 10.0,
        max_bytes: int = 350_000,
        deadline_ts: float | None = None,
        *,
        headers: Mapping[str, str] | None = None,
        tier: str = "auto",
    ) -> FetchResponse:
        if deadline_ts is None:
            deadline_ts = time.monotonic() + timeout + 5.0
        if time.monotonic() >= deadline_ts - 0.5:
            return FetchResponse(False, "skipped", 0, url, "")

        eff_tier = self._choose_effective_tier(tier, headers)
        if eff_tier == "fast":
            res = self._get_httpx_sync(url, timeout, max_bytes, deadline_ts, headers)
            if (
                tier == "auto"
                and not res.ok
                and res.kind in ("blocked", "transient")
                and time.monotonic() < deadline_ts - 1.0
            ):
                self._bump("curl_escalated")
                return self._get_curl_sync(
                    url, timeout, max_bytes, deadline_ts, headers
                )
            return res

        return self._get_curl_sync(url, timeout, max_bytes, deadline_ts, headers)

    async def _aget_httpx(
        self,
        url: str,
        timeout: float,
        max_bytes: int,
        deadline_ts: float,
        headers: Mapping[str, str] | None,
    ) -> FetchResponse:
        visited_urls: set[str] = {urllib.parse.urldefrag(url)[0].lower()}
        current_url = url
        final_status = 0
        connect_t = min(5.0, timeout)
        client = self._get_loop_httpx_client()

        for hop in range(5):
            rem = deadline_ts - time.monotonic()
            if rem <= 0.2:
                return FetchResponse(False, "transient", final_status, current_url, "")
            ht = httpx.Timeout(
                max(0.5, min(timeout, rem)),
                connect=max(0.3, min(connect_t, rem)),
            )

            err_resp, parsed, host, port, ips = self._resolve_and_validate_hop(
                current_url, hop
            )
            if err_resp is not None or parsed is None:
                return err_resp or FetchResponse(False, "ssrf", 0, current_url, "")

            pinned_url, req_headers, extensions = _build_pinned_httpx_target(
                parsed, host, port, ips[0], headers
            )
            req = client.build_request(
                "GET", pinned_url, headers=req_headers, extensions=extensions
            )

            try:
                resp = await client.send(req, stream=True, timeout=ht)
            except httpx.HTTPError:
                self._record_host(host, False)
                return FetchResponse(False, "transient", 0, current_url, "")

            final_status = resp.status_code
            ct_raw = resp.headers.get("Content-Type") or ""
            final_encoding = _extract_charset(ct_raw)

            try:
                if final_status in (404, 410):
                    self._record_host(host, False)
                    return FetchResponse(False, "gone", final_status, current_url, "")
                if final_status in (401, 403, 429, 451):
                    self._record_host(host, False)
                    return FetchResponse(
                        False, "blocked", final_status, current_url, ""
                    )
                if final_status >= 500:
                    self._record_host(host, False)
                    return FetchResponse(
                        False, "transient", final_status, current_url, ""
                    )

                if 300 <= final_status < 400:
                    loc = (resp.headers.get("Location") or "").strip()
                    if not loc:
                        return FetchResponse(
                            False, "transient", final_status, current_url, ""
                        )
                    next_url = urllib.parse.urldefrag(
                        urllib.parse.urljoin(current_url, loc)
                    )[0]
                    key = next_url.lower()
                    if key in visited_urls:
                        self._bump("redirect_loop")
                        return FetchResponse(
                            False, "transient", final_status, current_url, ""
                        )
                    visited_urls.add(key)
                    current_url = next_url
                    continue

                if 200 <= final_status < 300:
                    final_url = current_url
                    self._record_host(host, True)
                    skip_resp = self._validate_content_headers(
                        final_status,
                        final_url,
                        ct_raw,
                        resp.headers.get("Content-Encoding"),
                        resp.headers.get("Content-Length"),
                        max_bytes,
                    )
                    if skip_resp is not None:
                        return skip_resp

                    ct = ct_raw.lower().split(";", 1)[0].strip()
                    chunks: list[bytes] = []
                    total = 0
                    timed_out_empty = False
                    binary_sniff = False

                    try:
                        async for chunk in resp.aiter_bytes(chunk_size=65536):
                            if not chunk:
                                continue
                            if time.monotonic() > deadline_ts:
                                if total == 0:
                                    timed_out_empty = True
                                break
                            if ct in ("", "application/octet-stream") and total == 0:
                                head = chunk[:512]
                                if b"\x00" in head or any(
                                    head.startswith(m) for m in _BINARY_MAGIC_BYTES
                                ):
                                    binary_sniff = True
                                    break
                            allowed = max_bytes - total
                            if allowed <= 0:
                                break
                            chunks.append(chunk[:allowed])
                            total += len(chunks[-1])
                            if total >= max_bytes:
                                break
                    except httpx.HTTPError:
                        self._record_host(host, False)
                        return FetchResponse(
                            False, "transient", final_status, final_url, ""
                        )

                    self._bump("httpx_ok")
                    return self._finalize_chunks(
                        chunks,
                        final_encoding,
                        final_status,
                        final_url,
                        binary_sniff,
                        timed_out_empty,
                    )

                return FetchResponse(False, "transient", final_status, current_url, "")
            finally:
                await resp.aclose()

        return FetchResponse(False, "transient", final_status, current_url, "")

    async def _aget_curl(
        self,
        url: str,
        timeout: float,
        max_bytes: int,
        deadline_ts: float,
        headers: Mapping[str, str] | None,
    ) -> FetchResponse:
        visited_urls: set[str] = {urllib.parse.urldefrag(url)[0].lower()}
        current_url = url
        final_status = 0
        connect_t = min(5.0, timeout)
        req_headers = dict(headers) if headers else None

        for hop in range(5):
            rem = deadline_ts - time.monotonic()
            if rem <= 0.2:
                return FetchResponse(False, "transient", final_status, current_url, "")
            hop_connect = max(0.3, min(connect_t, rem))
            hop_total = max(0.5, min(timeout, rem))

            err_resp, parsed, host, port, ips = self._resolve_and_validate_hop(
                current_url, hop
            )
            if err_resp is not None or parsed is None:
                return err_resp or FetchResponse(False, "ssrf", 0, current_url, "")

            if _is_ip_literal(host):
                resolve_opt: dict = {}
            else:
                pinned_ips = ",".join(_fmt_ip_for_resolve(ip) for ip in ips)
                resolve_opt = {CurlOpt.RESOLVE: [f"{host}:{port}:{pinned_ips}"]}

            async with AsyncSession(
                impersonate=self._impersonate,
                verify=True,
                trust_env=False,
                curl_options=resolve_opt,
            ) as s:
                try:
                    resp = await s.get(
                        current_url,
                        headers=req_headers,
                        allow_redirects=False,
                        stream=True,
                        timeout=(hop_connect, hop_total),
                    )
                except RequestsError as e:
                    if not _is_ssl_error(e):
                        self._record_host(host, False)
                        return self._map_curl_error(e, current_url)
                    self._bump("tls_fallback")
                    try:
                        resp = await s.get(
                            current_url,
                            headers=req_headers,
                            allow_redirects=False,
                            stream=True,
                            timeout=(hop_connect, hop_total),
                            verify=False,
                        )
                    except RequestsError as e2:
                        self._record_host(host, False)
                        return self._map_curl_error(e2, current_url)

                final_status = resp.status_code
                ct_raw = resp.headers.get("Content-Type") or ""
                final_encoding = _extract_charset(ct_raw)

                try:
                    if final_status in (404, 410):
                        self._record_host(host, False)
                        return FetchResponse(
                            False, "gone", final_status, current_url, ""
                        )
                    if final_status in (401, 403, 429, 451):
                        self._record_host(host, False)
                        return FetchResponse(
                            False, "blocked", final_status, current_url, ""
                        )
                    if final_status >= 500:
                        self._record_host(host, False)
                        return FetchResponse(
                            False, "transient", final_status, current_url, ""
                        )

                    if 300 <= final_status < 400:
                        loc = (resp.headers.get("Location") or "").strip()
                        if not loc:
                            return FetchResponse(
                                False, "transient", final_status, current_url, ""
                            )
                        next_url = urllib.parse.urldefrag(
                            urllib.parse.urljoin(current_url, loc)
                        )[0]
                        key = next_url.lower()
                        if key in visited_urls:
                            self._bump("redirect_loop")
                            return FetchResponse(
                                False, "transient", final_status, current_url, ""
                            )
                        visited_urls.add(key)
                        current_url = next_url
                        continue

                    if 200 <= final_status < 300:
                        final_url = current_url
                        self._record_host(host, True)
                        skip_resp = self._validate_content_headers(
                            final_status,
                            final_url,
                            ct_raw,
                            resp.headers.get("Content-Encoding"),
                            resp.headers.get("Content-Length"),
                            max_bytes,
                        )
                        if skip_resp is not None:
                            return skip_resp

                        ct = ct_raw.lower().split(";", 1)[0].strip()
                        chunks: list[bytes] = []
                        total = 0
                        timed_out_empty = False
                        binary_sniff = False

                        try:
                            async for chunk in resp.aiter_content(chunk_size=65536):
                                if not chunk:
                                    continue
                                if time.monotonic() > deadline_ts:
                                    if total == 0:
                                        timed_out_empty = True
                                    break
                                if (
                                    ct in ("", "application/octet-stream")
                                    and total == 0
                                ):
                                    head = chunk[:512]
                                    if b"\x00" in head or any(
                                        head.startswith(m) for m in _BINARY_MAGIC_BYTES
                                    ):
                                        binary_sniff = True
                                        break
                                allowed = max_bytes - total
                                if allowed <= 0:
                                    break
                                chunks.append(chunk[:allowed])
                                total += len(chunks[-1])
                                if total >= max_bytes:
                                    break
                        except RequestsError as e:
                            self._record_host(host, False)
                            return self._map_curl_error(e, final_url)

                        return self._finalize_chunks(
                            chunks,
                            final_encoding,
                            final_status,
                            final_url,
                            binary_sniff,
                            timed_out_empty,
                        )

                    return FetchResponse(
                        False, "transient", final_status, current_url, ""
                    )
                finally:
                    try:
                        await resp.aclose()
                    except Exception:
                        pass

        return FetchResponse(False, "transient", final_status, current_url, "")

    async def aget(
        self,
        url: str,
        timeout: float = 10.0,
        max_bytes: int = 350_000,
        deadline_ts: float | None = None,
        *,
        headers: Mapping[str, str] | None = None,
        tier: str = "auto",
    ) -> FetchResponse:
        """Versi asinkron (asyncio + httpx + curl_cffi) dengan auto-eskalasi saat diblokir."""
        if deadline_ts is None:
            deadline_ts = time.monotonic() + timeout + 5.0
        if time.monotonic() >= deadline_ts - 0.5:
            return FetchResponse(False, "skipped", 0, url, "")

        eff_tier = self._choose_effective_tier(tier, headers)
        if eff_tier == "fast":
            res = await self._aget_httpx(url, timeout, max_bytes, deadline_ts, headers)
            if (
                tier == "auto"
                and not res.ok
                and res.kind in ("blocked", "transient")
                and time.monotonic() < deadline_ts - 1.0
            ):
                self._bump("curl_escalated")
                return await self._aget_curl(
                    url, timeout, max_bytes, deadline_ts, headers
                )
            return res

        return await self._aget_curl(url, timeout, max_bytes, deadline_ts, headers)
