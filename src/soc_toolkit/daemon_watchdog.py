"""Comprueba el estado de demonios systemd sin invocar una shell."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess  # nosec B404
import sys

DEFAULT_SERVICES = ("ssh", "cron", "docker")
# Debe empezar por alfanumérico, así un nombre nunca se interpreta como opción.
SERVICE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}")
TIMEOUT = 5


def validate_service(name: str) -> str:
    if not SERVICE_RE.fullmatch(name):
        raise ValueError(f"nombre de servicio no válido: {name!r}")
    return name


def check_service(name: str) -> dict[str, str]:
    """Devuelve el estado: active, inactive, failed, not-found, timeout o error."""
    validate_service(name)
    systemctl = shutil.which("systemctl")
    if systemctl is None:
        return {"service": name, "state": "error", "detail": "systemctl no disponible"}
    try:
        # Seguro: nombre validado y sin shell.
        result = subprocess.run(  # noqa: S603  # nosec B603
            [systemctl, "show", name, "--property=LoadState,ActiveState,SubState"],
            shell=False,
            timeout=TIMEOUT,
            capture_output=True,
            text=True,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"service": name, "state": "timeout", "detail": f"sin respuesta en {TIMEOUT} s"}
    except OSError as exc:
        return {"service": name, "state": "error", "detail": exc.strerror or "error del sistema"}
    values = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    if result.returncode != 0 or "ActiveState" not in values:
        return {"service": name, "state": "error", "detail": result.stderr.strip()}
    if values.get("LoadState") == "not-found":
        return {"service": name, "state": "not-found", "detail": "no instalado"}
    return {"service": name, "state": values["ActiveState"], "detail": values.get("SubState", "")}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Comprueba demonios systemd")
    parser.add_argument("services", nargs="*", help="por defecto: ssh cron docker")
    parser.add_argument("--json", action="store_true", help="salida en JSON")
    args = parser.parse_args(argv)
    try:
        # Se validan todos antes de ejecutar nada.
        services = [validate_service(s) for s in args.services or DEFAULT_SERVICES]
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    results = [check_service(s) for s in services]
    if args.json:
        print(json.dumps(results, indent=2, ensure_ascii=False))
    else:
        for r in results:
            print(f"{r['service']:<20} {r['state']:<10} {r['detail']}")
    return 0 if all(r["state"] == "active" for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
