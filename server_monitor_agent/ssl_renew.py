from __future__ import annotations

import glob
import os
import re
import shutil
import subprocess
from pathlib import Path

DOMAIN_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$",
    re.IGNORECASE,
)

LIVE_DIR = Path("/etc/letsencrypt/live")
CUSTOM_SSL_ROOT = Path("/etc/ssl/pantao")
ACME_SH_CANDIDATES = (
    Path.home() / ".acme.sh" / "acme.sh",
    Path("/root/.acme.sh/acme.sh"),
    Path("/usr/local/bin/acme.sh"),
)


def _validate_hostname(hostname: str) -> str:
    value = hostname.strip().lower().rstrip(".")
    if value.startswith("*."):
        value = value[2:]
    if not value or not DOMAIN_RE.match(value):
        raise ValueError(f"hostname tidak valid: {hostname}")
    return value


def _run(cmd: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _which(binary: str) -> str | None:
    return shutil.which(binary)


def _find_certbot_cert_name(hostname: str) -> str | None:
    if LIVE_DIR.is_dir():
        direct = LIVE_DIR / hostname
        if (direct / "fullchain.pem").is_file():
            return hostname

        for entry in sorted(LIVE_DIR.iterdir()):
            if not entry.is_dir():
                continue
            fullchain = entry / "fullchain.pem"
            if not fullchain.is_file():
                continue
            try:
                result = _run(
                    ["openssl", "x509", "-in", str(fullchain), "-noout", "-text"],
                    timeout=15,
                )
            except (OSError, subprocess.TimeoutExpired):
                continue
            text = (result.stdout or "").lower()
            if f"dns:{hostname}" in text or f"cn={hostname}" in text:
                return entry.name

    certbot = _which("certbot")
    if not certbot:
        return None

    try:
        result = _run([certbot, "certificates"], timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None

    current_name: str | None = None
    for line in (result.stdout or "").splitlines():
        stripped = line.strip()
        lower = stripped.lower()
        if lower.startswith("certificate name:"):
            current_name = stripped.split(":", 1)[1].strip()
            continue
        if current_name and hostname.lower() in lower:
            return current_name
    return None


def _reload_web_servers() -> list[str]:
    reloaded: list[str] = []
    for unit in ("nginx", "apache2", "httpd", "caddy"):
        if not _which("systemctl"):
            break
        active = _run(["systemctl", "is-active", unit], timeout=10)
        if active.returncode != 0 or active.stdout.strip() != "active":
            continue
        reload_result = _run(["systemctl", "reload", unit], timeout=30)
        if reload_result.returncode == 0:
            reloaded.append(unit)
            continue
        restart_result = _run(["systemctl", "restart", unit], timeout=60)
        if restart_result.returncode == 0:
            reloaded.append(f"{unit} (restart)")
    return reloaded


def _renew_with_certbot(hostname: str) -> str:
    certbot = _which("certbot")
    if not certbot:
        raise RuntimeError("certbot tidak ditemukan di PATH")

    cert_name = _find_certbot_cert_name(hostname)
    if not cert_name:
        raise RuntimeError(
            f"sertifikat Let's Encrypt untuk {hostname} tidak ditemukan di server"
        )

    result = _run(
        [
            certbot,
            "renew",
            "--cert-name",
            cert_name,
            "--force-renewal",
            "--non-interactive",
            "--no-random-sleep-on-renew",
        ],
        timeout=300,
    )
    output = (result.stderr or result.stdout or "").strip()
    if result.returncode != 0:
        raise RuntimeError(output or f"certbot renew {cert_name} gagal")

    reloaded = _reload_web_servers()
    suffix = f"; reload {', '.join(reloaded)}" if reloaded else ""
    return f"certbot renewed {cert_name}{suffix}"


def _find_acme_sh() -> Path | None:
    for candidate in ACME_SH_CANDIDATES:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    which = _which("acme.sh")
    return Path(which) if which else None


def _renew_with_acme_sh(hostname: str) -> str:
    acme = _find_acme_sh()
    if not acme:
        raise RuntimeError("acme.sh tidak ditemukan")

    result = _run(
        [str(acme), "--renew", "-d", hostname, "--force"],
        timeout=300,
    )
    output = (result.stderr or result.stdout or "").strip()
    if result.returncode != 0:
        raise RuntimeError(output or f"acme.sh renew {hostname} gagal")

    reloaded = _reload_web_servers()
    suffix = f"; reload {', '.join(reloaded)}" if reloaded else ""
    return f"acme.sh renewed {hostname}{suffix}"


def renew_ssl_certificate(hostname: str) -> str:
    domain = _validate_hostname(hostname)
    errors: list[str] = []

    if _which("certbot") or LIVE_DIR.is_dir():
        try:
            return _renew_with_certbot(domain)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"certbot: {exc}")

    if _find_acme_sh():
        try:
            return _renew_with_acme_sh(domain)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"acme.sh: {exc}")

    if errors:
        raise RuntimeError(" | ".join(errors))

    raise RuntimeError(
        "Tidak ada certbot maupun acme.sh di server. "
        "Pasang Let's Encrypt dulu sebelum memperpanjang SSL."
    )


def _write_secret_file(path: Path, content: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if content.endswith("\n") else content + "\n", encoding="utf-8")
    os.chmod(path, mode)


def _nginx_config_paths() -> list[Path]:
    paths: list[Path] = []
    for directory in ("/etc/nginx/sites-enabled", "/etc/nginx/conf.d"):
        if os.path.isdir(directory):
            for entry in sorted(glob.glob(os.path.join(directory, "*"))):
                path = Path(entry)
                if path.is_file() or path.is_symlink():
                    paths.append(path)
    return paths


def _apache_config_paths() -> list[Path]:
    paths: list[Path] = []
    for directory in ("/etc/apache2/sites-enabled", "/etc/httpd/conf.d"):
        if os.path.isdir(directory):
            for entry in sorted(glob.glob(os.path.join(directory, "*"))):
                path = Path(entry)
                if path.is_file() or path.is_symlink():
                    paths.append(path)
    return paths


def _patch_nginx_ssl_paths(hostname: str, cert_path: Path, key_path: Path) -> int:
    updated = 0
    host_re = re.compile(rf"\b{re.escape(hostname)}\b", re.IGNORECASE)
    for path in _nginx_config_paths():
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if not host_re.search(text):
            continue
        if "ssl_certificate" not in text and "listen 443" not in text:
            continue

        new_text = re.sub(
            r"(^\s*ssl_certificate\s+)[^;]+;",
            rf"\1{cert_path};",
            text,
            flags=re.MULTILINE | re.IGNORECASE,
        )
        new_text = re.sub(
            r"(^\s*ssl_certificate_key\s+)[^;]+;",
            rf"\1{key_path};",
            new_text,
            flags=re.MULTILINE | re.IGNORECASE,
        )
        if new_text == text:
            continue
        path.write_text(new_text, encoding="utf-8")
        updated += 1
    return updated


def _patch_apache_ssl_paths(
    hostname: str, cert_path: Path, key_path: Path, chain_path: Path | None
) -> int:
    updated = 0
    host_re = re.compile(rf"\b{re.escape(hostname)}\b", re.IGNORECASE)
    for path in _apache_config_paths():
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if not host_re.search(text):
            continue
        if "SSLCertificateFile" not in text and "443" not in text:
            continue

        new_text = re.sub(
            r"(^\s*SSLCertificateFile\s+)\S+",
            rf"\1{cert_path}",
            text,
            flags=re.MULTILINE,
        )
        new_text = re.sub(
            r"(^\s*SSLCertificateKeyFile\s+)\S+",
            rf"\1{key_path}",
            new_text,
            flags=re.MULTILINE,
        )
        if chain_path is not None:
            if re.search(r"^\s*SSLCertificateChainFile\s+\S+", new_text, flags=re.MULTILINE):
                new_text = re.sub(
                    r"(^\s*SSLCertificateChainFile\s+)\S+",
                    rf"\1{chain_path}",
                    new_text,
                    flags=re.MULTILINE,
                )
            else:
                new_text = re.sub(
                    r"(^\s*SSLCertificateKeyFile\s+\S+)",
                    rf"\1\n    SSLCertificateChainFile {chain_path}",
                    new_text,
                    count=1,
                    flags=re.MULTILINE,
                )
        if new_text == text:
            continue
        path.write_text(new_text, encoding="utf-8")
        updated += 1
    return updated


def _validate_custom_pair(cert_path: Path, key_path: Path) -> None:
    if not _which("openssl"):
        return
    cert_mod = _run(
        ["openssl", "x509", "-noout", "-modulus", "-in", str(cert_path)],
        timeout=15,
    )
    key_mod = _run(
        ["openssl", "rsa", "-noout", "-modulus", "-in", str(key_path)],
        timeout=15,
    )
    if key_mod.returncode != 0:
        key_mod = _run(
            ["openssl", "pkey", "-noout", "-modulus", "-in", str(key_path)],
            timeout=15,
        )
    if cert_mod.returncode != 0 or key_mod.returncode != 0:
        raise RuntimeError("openssl gagal memvalidasi pasangan sertifikat/key")
    if (cert_mod.stdout or "").strip() != (key_mod.stdout or "").strip():
        raise RuntimeError("private key tidak cocok dengan sertifikat")


def install_custom_ssl_certificate(
    hostname: str,
    certificate_pem: str,
    private_key_pem: str,
    chain_pem: str | None = None,
    fullchain_pem: str | None = None,
) -> str:
    domain = _validate_hostname(hostname)
    cert_body = (certificate_pem or "").strip()
    key_body = (private_key_pem or "").strip()
    if not cert_body or "BEGIN CERTIFICATE" not in cert_body:
        raise ValueError("certificate PEM kosong/tidak valid")
    if not key_body or "PRIVATE KEY" not in key_body:
        raise ValueError("private key PEM kosong/tidak valid")

    target_dir = CUSTOM_SSL_ROOT / domain
    fullchain_path = target_dir / "fullchain.pem"
    key_path = target_dir / "privkey.pem"
    cert_path = target_dir / "cert.pem"
    chain_path = target_dir / "chain.pem"

    chain_body = (chain_pem or "").strip() or None
    fullchain_body = (fullchain_pem or "").strip()
    if not fullchain_body:
        fullchain_body = f"{cert_body}\n{chain_body}" if chain_body else cert_body

    _write_secret_file(cert_path, cert_body, 0o644)
    _write_secret_file(fullchain_path, fullchain_body, 0o644)
    _write_secret_file(key_path, key_body, 0o600)
    if chain_body:
        _write_secret_file(chain_path, chain_body, 0o644)
    else:
        if chain_path.exists():
            chain_path.unlink()

    _validate_custom_pair(cert_path, key_path)

    patched = 0
    patched += _patch_nginx_ssl_paths(domain, fullchain_path, key_path)
    patched += _patch_apache_ssl_paths(
        domain,
        cert_path,
        key_path,
        chain_path if chain_body else None,
    )

    reloaded = _reload_web_servers()
    parts = [f"custom SSL installed to {target_dir}"]
    if patched:
        parts.append(f"updated {patched} vhost config")
    if reloaded:
        parts.append(f"reload {', '.join(reloaded)}")
    elif patched == 0:
        parts.append(
            "peringatan: tidak ada vhost nginx/apache yang otomatis diubah; "
            f"arahkan ssl_certificate ke {fullchain_path}"
        )
    return "; ".join(parts)
