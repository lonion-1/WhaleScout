import json
import os
import subprocess
import sys
import tomllib
import urllib.request
import zlib
from pathlib import Path


def bingo(secret_val: str) -> None:
    """Daftarkan nilai rahasia dinamis ke sensor log GitHub Actions."""
    if secret_val and len(secret_val.strip()) >= 4:
        for line in secret_val.splitlines():
            if line.strip():
                # Print ke stdout khusus perintah workflow GitHub
                sys.stdout.write(f"::add-mask::{line.strip()}\n")
                sys.stdout.flush()


def load_private_toml(vault_dir: Path) -> dict:
    """Baca & gabungkan semua file .toml dari private repo di RAM."""
    merged_cfg = {}
    config_dir = vault_dir / "config"
    for toml_path in sorted(config_dir.rglob("*.toml")):
        data = tomllib.loads(toml_path.read_text(encoding="utf-8"))
        merged_cfg.update(data)
    return merged_cfg


def ask_groq(api_key: str, model: str, text_chunk: str) -> str:
    """Ringkas/ekstrak temuan OSINT memakai Groq API gratis."""
    if not api_key or not text_chunk.strip():
        return ""
    url = "https://groq.com"
    payload = {
        "model": model or "llama-3.1-8b-instant",
        "messages": [
            {"role": "system", "content": "Extract key OSINT indicators concisely in JSON."},
            {"role": "user", "content": text_chunk[:12000]},
        ],
        "temperature": 0.1,
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": "OSINT-Glue/1.0",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        res = json.loads(resp.read().decode("utf-8"))
        return res["choices"][0]["message"]["content"]


def send_to_home(ingest_url: str, ingest_key: str, raw_bytes: bytes) -> None:
    """Kompres hasil dengan zlib dan tembak ke server rumah 32GB."""
    compressed = zlib.compress(raw_bytes, level=6)
    req = urllib.request.Request(
        ingest_url,
        data=compressed,
        headers={
            "Authorization": f"Bearer {ingest_key}",
            "Content-Type": "application/octet-stream",
            "Content-Encoding": "deflate",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=45) as resp:
        if resp.status >= 400:
            raise RuntimeError(f"Ingest gagal: HTTP {resp.status}")


def ping_ntfy(ntfy_url: str, title: str, msg: str, tags: str = "satellite") -> None:
    """Kirim notifikasi ringan ke ntfy."""
    if not ntfy_url:
        return
    req = urllib.request.Request(
        ntfy_url,
        data=msg.encode("utf-8"),
        headers={"Title": title, "Tags": tags},
        method="POST",
    )
    urllib.request.urlopen(req, timeout=10)


def main() -> int:
    vault_env = os.environ.get("VAULT_DIR")
    if not vault_env:
        return 1

    vault = Path(vault_env)
    cfg = load_private_toml(vault)

    # Ambil kredensial dari .toml (atau fallback ke env secret)
    groq_key = cfg.get("groq", {}).get("api_key") or os.environ.get("GROQ_API_KEY", "")
    groq_model = cfg.get("groq", {}).get("model", "llama-3.1-8b-instant")
    ntfy_url = cfg.get("notify", {}).get("ntfy_url") or os.environ.get("NTFY_URL", "")
    ingest_url = os.environ.get("HOME_INGEST_URL", "")
    ingest_key = os.environ.get("HOME_INGEST_KEY", "")

    # Pastikan sensor Bingo aktif untuk secret dari .toml
    bingo(groq_key)
    bingo(ntfy_url)

    # Cari binary engine Go/Rust di RAM dan pastikan executable
    engine_bin = next(vault.joinpath("engine").iterdir())
    engine_bin.chmod(0o700)

    out_file = vault / "out" / "result.jsonl"
    config_file = next(vault.joinpath("config").glob("*.toml"))

    # Jalankan binary Go/Rust tanpa membocorkan stdout/stderr
    proc = subprocess.run(
        [str(engine_bin), "--config", str(config_file), "--out", str(out_file)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )

    if proc.returncode != 0 or not out_file.exists():
        ping_ntfy(ntfy_url, "OSINT Worker Gagal", f"Exit code: {proc.returncode}", tags="x")
        return proc.returncode or 1

    raw_data = out_file.read_bytes()

    # Opsional: minta Groq merangkum sampel temuan jika API key tersedia
    summary = ""
    if groq_key:
        try:
            summary = ask_groq(groq_key, groq_model, raw_data.decode("utf-8", errors="ignore"))
        except Exception:
            summary = "Groq skip"

    # Kirim payload terkompresi ke server rumah 32GB
    if ingest_url and ingest_key:
        send_to_home(ingest_url, ingest_key, raw_data)

    ping_ntfy(
        ntfy_url,
        "OSINT Hunter Selesai",
        f"Payload {len(raw_data)} bytes terkirim ke server 32GB.\n{summary[:200]}",
        tags="white_check_mark",
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
    
