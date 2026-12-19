"""Calcula hashes de archivos y consulta reputación en VirusTotal y AbuseIPDB."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import sys
from pathlib import Path

import requests
from dotenv import load_dotenv

CHUNK_SIZE = 64 * 1024
TIMEOUT = 10
VT_URL = "https://www.virustotal.com/api/v3/files/"
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
ABUSE_SCORE_ALERT = 50
HTTP_STATUS = {401: "unauthorized", 404: "not_found", 429: "rate_limited"}


def hash_file(path: Path) -> dict[str, str]:
    """Calcula SHA-256 y MD5 leyendo por bloques, sin cargar el archivo en memoria."""
    sha256 = hashlib.sha256()
    md5 = hashlib.md5(usedforsecurity=False)  # solo como identificador de IOC
    with path.open("rb") as handle:
        while chunk := handle.read(CHUNK_SIZE):
            sha256.update(chunk)
            md5.update(chunk)
    return {"sha256": sha256.hexdigest(), "md5": md5.hexdigest()}


def _get(url: str, headers: dict, params: dict | None = None) -> tuple[str, dict]:
    """Devuelve (estado, datos) sin propagar errores de red ni exponer la clave."""
    try:
        # Sin redirecciones: requests reenviaría la clave de la cabecera al nuevo destino.
        response = requests.get(
            url, headers=headers, params=params, timeout=TIMEOUT, allow_redirects=False
        )
        if response.status_code != 200:
            return HTTP_STATUS.get(response.status_code, f"http_{response.status_code}"), {}
        return "ok", response.json()["data"]
    except requests.exceptions.JSONDecodeError:
        return "invalid_response", {}
    except requests.RequestException:
        return "network_error", {}
    except (ValueError, KeyError, TypeError):
        return "invalid_response", {}


def check_virustotal(sha256: str, api_key: str) -> dict:
    """Consulta el hash. El archivo nunca se envía."""
    status, data = _get(VT_URL + sha256, {"x-apikey": api_key})
    if status != "ok":
        return {"status": status}
    try:
        stats = data["attributes"]["last_analysis_stats"]
        return {
            "status": "ok",
            "malicious": int(stats["malicious"]),
            "suspicious": int(stats["suspicious"]),
        }
    except (KeyError, TypeError, ValueError):
        return {"status": "invalid_response"}


def check_abuseipdb(ip: str, api_key: str) -> dict:
    status, data = _get(
        ABUSEIPDB_URL,
        {"Key": api_key, "Accept": "application/json"},
        {"ipAddress": ip, "maxAgeInDays": "90"},
    )
    if status != "ok":
        return {"status": status}
    try:
        return {
            "status": "ok",
            "score": int(data["abuseConfidenceScore"]),
            "reports": int(data["totalReports"]),
        }
    except (KeyError, TypeError, ValueError):
        return {"status": "invalid_response"}


def inspect_file(path: Path, api_key: str | None, offline: bool) -> dict:
    result: dict = {"file": str(path), **hash_file(path)}
    if offline:
        result["virustotal"] = {"status": "offline"}
    elif not api_key:
        result["virustotal"] = {"status": "no_api_key"}
    else:
        result["virustotal"] = check_virustotal(result["sha256"], api_key)
    return result


def inspect_ip(value: str, api_key: str | None, offline: bool) -> dict:
    ip = ipaddress.ip_address(value)
    if offline:
        reputation = {"status": "offline"}
    elif not ip.is_global:  # no revelar direcciones internas a un tercero
        reputation = {"status": "not_public"}
    elif not api_key:
        reputation = {"status": "no_api_key"}
    else:
        reputation = check_abuseipdb(str(ip), api_key)
    return {"ip": str(ip), "abuseipdb": reputation}


def exit_code(results: list[dict]) -> int:
    """1 si hay algo malicioso, 2 si falló una consulta, 0 en el resto."""
    checks = [r.get("virustotal") or r.get("abuseipdb") for r in results]
    if any(c.get("malicious", 0) > 0 or c.get("score", 0) >= ABUSE_SCORE_ALERT for c in checks):
        return 1
    expected = {"ok", "offline", "no_api_key", "not_public", "not_found"}
    return 0 if all(c["status"] in expected for c in checks) else 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Hashes e inteligencia de amenazas")
    parser.add_argument("files", nargs="*", type=Path, help="archivos a comprobar")
    parser.add_argument("--ip", action="append", default=[], help="IP a comprobar (repetible)")
    parser.add_argument("--offline", action="store_true", help="no hace ninguna petición de red")
    parser.add_argument("--env-file", type=Path, default=Path(".env"))
    args = parser.parse_args(argv)
    if not args.files and not args.ip:
        parser.error("indica al menos un archivo o --ip")
    if not args.offline:
        load_dotenv(args.env_file)

    try:
        results = [inspect_file(p, os.getenv("VT_API_KEY"), args.offline) for p in args.files]
        results += [inspect_ip(i, os.getenv("ABUSEIPDB_API_KEY"), args.offline) for i in args.ip]
    except OSError as exc:
        print(f"Error: {exc.filename}: {exc.strerror}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(results, indent=2, ensure_ascii=False))
    return exit_code(results)


if __name__ == "__main__":
    sys.exit(main())
