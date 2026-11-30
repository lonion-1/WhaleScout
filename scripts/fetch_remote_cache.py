#!/usr/bin/env python3
"""
Skrip independen untuk mengunduh file cache dari Raw URL yang didefinisikan
di dalam konfigurasi TOML (dari EazyVault) sebelum mesin utama berjalan.
File hasil unduhan dicatat ke dalam manifest agar bisa langsung dibuang
setelah pekerjaan selesai.
"""

from __future__ import annotations

import argparse
import os
import sys
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


def ambil_token_github() -> str | None:
    """Mengambil token akses GitHub dari environment variable jika tersedia."""
    for nama_env in ("VAULT_TOKEN", "BINGO_TOKEN", "GITHUB_TOKEN"):
        nilai = os.environ.get(nama_env, "").strip()
        if nilai:
            return nilai
    return None


def muat_konfigurasi_cache(config_dir: Path) -> list[dict[str, object]]:
    """Memindai semua file .toml di folder config dan mengekstrak blok [CACHE]."""
    daftar_blok: list[dict[str, object]] = []
    if not config_dir.is_dir():
        return daftar_blok

    for file_toml in sorted(config_dir.glob("*.toml")):
        try:
            with file_toml.open("rb") as f:
                data = tomllib.load(f)
        except tomllib.TOMLDecodeError as err:
            print(
                f"[ERROR] Gagal membaca format TOML pada {file_toml}: {err}",
                file=sys.stderr,
            )
            sys.exit(1)

        blok = data.get("CACHE") or data.get("cache")
        if isinstance(blok, dict):
            daftar_blok.append(
                {
                    "sumber_toml": str(file_toml),
                    "isi": blok,
                }
            )

    return daftar_blok


def tentukan_nama_file(url: str) -> str:
    """Mengambil nama file dari bagian akhir path URL."""
    parsed = urllib.parse.urlparse(url)
    nama = Path(urllib.parse.unquote(parsed.path)).name
    if not nama:
        raise ValueError(f"Tidak dapat menentukan nama file dari URL: {url}")
    return nama


def ekstrak_target_unduhan(
    blok: dict[str, object],
    default_out_dir: Path,
) -> tuple[Path, list[tuple[str, str]]]:
    """
    Mengekstrak direktori tujuan dan pasangan (nama_file, url) dari blok [CACHE]
    tanpa hardcode nama key maupun URL.
    """
    raw_out_dir = blok.get("out_dir") or blok.get("target_dir") or blok.get("dir")
    target_dir = Path(str(raw_out_dir)) if raw_out_dir else default_out_dir

    daftar_url: list[tuple[str, str]] = []

    for kunci, nilai in blok.items():
        if kunci in {"out_dir", "target_dir", "dir", "timeout"}:
            continue

        # Pola 1: Key berisi list/array URL (misal: urls = ["https://..."])
        if isinstance(nilai, list):
            for item in nilai:
                url_str = str(item).strip()
                if not url_str:
                    continue
                nama_file = tentukan_nama_file(url_str)
                daftar_url.append((nama_file, url_str))

        # Pola 2: Key adalah nama file lokal tujuan, value adalah Raw URL
        # (misal: "seen.jsonl" = "https://raw.githubusercontent.com/...")
        elif isinstance(nilai, str) and nilai.strip().startswith(
            ("http://", "https://")
        ):
            url_str = nilai.strip()
            nama_file = kunci.strip() or tentukan_nama_file(url_str)
            daftar_url.append((nama_file, url_str))

    return target_dir, daftar_url


def unduh_file_raw(
    url: str,
    tujuan: Path,
    token: str | None,
    timeout: int,
) -> None:
    """Mengunduh satu file dari Raw URL dan menyimpannya ke disk."""
    headers = {
        "User-Agent": "WhaleScout-CacheFetcher/1.0",
        "Accept": "application/octet-stream, text/plain, */*",
    }

    parsed = urllib.parse.urlparse(url)
    if token and parsed.hostname in {
        "raw.githubusercontent.com",
        "github.com",
        "api.github.com",
    }:
        headers["Authorization"] = f"token {token}"

    req = urllib.request.Request(url, headers=headers, method="GET")

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            if status >= 400:
                raise RuntimeError(f"HTTP status tidak valid ({status}) untuk {url}")
            konten = resp.read()
    except urllib.error.HTTPError as err:
        print(
            f"[ERROR] Gagal mengunduh {url} (HTTP {err.code}: {err.reason})",
            file=sys.stderr,
        )
        sys.exit(1)
    except urllib.error.URLError as err:
        print(
            f"[ERROR] Kesalahan jaringan saat mengakses {url}: {err.reason}",
            file=sys.stderr,
        )
        sys.exit(1)
    except Exception as err:
        print(
            f"[ERROR] Kesalahan tak terduga saat mengunduh {url}: {err}",
            file=sys.stderr,
        )
        sys.exit(1)

    tujuan.parent.mkdir(parents=True, exist_ok=True)
    tujuan.write_bytes(konten)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Pengunduh cache sementara dari Raw URL pada konfigurasi TOML."
    )
    parser.add_argument(
        "--config-dir",
        type=Path,
        required=True,
        help="Direktori tempat file .toml berada (hasil salinan EazyVault).",
    )
    parser.add_argument(
        "--default-out-dir",
        type=Path,
        required=True,
        help="Direktori penyimpanan default jika out_dir tidak diatur di TOML.",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="Path file manifest untuk mencatat file sementara yang harus dibuang setelah selesai.",
    )
    args = parser.parse_args()

    daftar_blok = muat_konfigurasi_cache(args.config_dir)
    if not daftar_blok:
        print(
            "[INFO] Tidak ditemukan blok [CACHE] pada file .toml mana pun. Melewati unduhan cache."
        )
        return

    token = ambil_token_github()
    file_terunduh: list[str] = []

    for entri in daftar_blok:
        sumber_toml = str(entri["sumber_toml"])
        blok = entri["isi"]
        assert isinstance(blok, dict)

        timeout_raw = blok.get("timeout", 30)
        timeout = int(timeout_raw) if isinstance(timeout_raw, (int, float, str)) else 30

        try:
            target_dir, daftar_url = ekstrak_target_unduhan(blok, args.default_out_dir)
        except ValueError as err:
            print(
                f"[ERROR] Konfigurasi [CACHE] tidak valid di {sumber_toml}: {err}",
                file=sys.stderr,
            )
            sys.exit(1)

        if not daftar_url:
            print(f"[INFO] Blok [CACHE] di {sumber_toml} tidak memiliki daftar URL.")
            continue

        print(f"[INFO] Memproses [CACHE] dari {sumber_toml} -> tujuan: {target_dir}")
        for nama_file, url in daftar_url:
            path_tujuan = target_dir / nama_file
            print(f"[FETCH] Mengunduh {nama_file} ...")
            unduh_file_raw(url=url, tujuan=path_tujuan, token=token, timeout=timeout)
            file_terunduh.append(str(path_tujuan))
            print(
                f"[OK] Tersimpan sementara di {path_tujuan} ({path_tujuan.stat().st_size} bytes)"
            )

    if file_terunduh:
        args.manifest.parent.mkdir(parents=True, exist_ok=True)
        args.manifest.write_text("\n".join(file_terunduh) + "\n", encoding="utf-8")
        print(f"[INFO] Total {len(file_terunduh)} file cache sementara siap dipakai.")


if __name__ == "__main__":
    main()
