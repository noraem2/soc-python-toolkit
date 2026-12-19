"""Lista agentes mediante la API del servidor Wazuh 5.0, con modo simulado."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import requests
from dotenv import load_dotenv

TIMEOUT = 10
PAGE_SIZE = 500
STATUSES = ("active", "pending", "never_connected", "disconnected")
HTTP_ERRORS = {
    401: "credenciales o token no válidos",
    403: "permisos insuficientes",
    429: "demasiadas peticiones",
}
MOCK_AGENTS = [
    {"id": "001", "name": "web-01", "ip": "192.0.2.11", "status": "active"},
    {"id": "002", "name": "db-01", "ip": "192.0.2.12", "status": "active"},
    {"id": "003", "name": "backup-01", "ip": "192.0.2.13", "status": "disconnected"},
    {"id": "004", "name": "laptop-07", "ip": "192.0.2.14", "status": "never_connected"},
]


class WazuhError(Exception):
    """Error de configuración, red o respuesta de la API."""


class WazuhClient:
    def __init__(self, url: str, user: str, password: str, ca_cert: str | None = None):
        if not url.lower().startswith("https://"):
            raise WazuhError("WAZUH_API_URL debe empezar por https://")
        self.url = url.rstrip("/")
        self._auth = (user, password)
        self._verify: str | bool = ca_cert or True
        self._token: str | None = None

    def _request(self, method: str, path: str, **kwargs) -> dict:
        try:
            response = requests.request(
                method,
                self.url + path,
                timeout=TIMEOUT,
                verify=self._verify,
                allow_redirects=False,
                **kwargs,
            )
            if response.status_code != 200:
                detail = HTTP_ERRORS.get(response.status_code, "respuesta inesperada")
                raise WazuhError(f"HTTP {response.status_code}: {detail}")
            data = response.json()["data"]
        except requests.exceptions.JSONDecodeError as exc:
            raise WazuhError("la API no devolvió un JSON válido") from exc
        except requests.exceptions.SSLError as exc:
            raise WazuhError("certificado TLS no válido; revisa WAZUH_CA_CERT") from exc
        except requests.RequestException as exc:
            raise WazuhError(f"error de red ({type(exc).__name__})") from exc
        except OSError as exc:  # requests lo lanza si no existe el archivo de la CA
            raise WazuhError("no se puede leer WAZUH_CA_CERT") from exc
        except (ValueError, KeyError, TypeError) as exc:
            raise WazuhError("respuesta de la API con formato inesperado") from exc
        if not isinstance(data, dict):
            raise WazuhError("respuesta de la API con formato inesperado")
        return data

    def authenticate(self) -> None:
        """Obtiene el JWT, que caduca a los 900 s por defecto."""
        token = self._request("POST", "/security/user/authenticate", auth=self._auth).get("token")
        if not isinstance(token, str) or not token:
            raise WazuhError("la API no devolvió un token")
        self._token = token

    def agents(self, statuses: list[str] | None = None) -> list[dict]:
        """Devuelve todos los agentes, recorriendo la paginación."""
        if self._token is None:
            self.authenticate()
        found: list[dict] = []
        while True:
            params: dict[str, str | int] = {"limit": PAGE_SIZE, "offset": len(found)}
            if statuses:
                params["status"] = ",".join(statuses)
            data = self._request(
                "GET",
                "/agents",
                params=params,
                headers={"Authorization": f"Bearer {self._token}"},
            )
            page = data.get("affected_items", [])
            found += page
            if not page or len(found) >= data.get("total_affected_items", 0):
                return found


class MockWazuhClient:
    """Sustituto sin red ni credenciales para demostraciones."""

    def agents(self, statuses: list[str] | None = None) -> list[dict]:
        return [a for a in MOCK_AGENTS if not statuses or a["status"] in statuses]


def client_from_env() -> WazuhClient:
    names = ("WAZUH_API_URL", "WAZUH_API_USER", "WAZUH_API_PASSWORD")
    if missing := [n for n in names if not os.getenv(n)]:
        raise WazuhError("faltan variables: " + ", ".join(missing))
    return WazuhClient(*(os.environ[n] for n in names), os.getenv("WAZUH_CA_CERT"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Lista agentes de Wazuh")
    parser.add_argument("--status", action="append", choices=STATUSES, help="filtro (repetible)")
    parser.add_argument("--mock", action="store_true", help="datos simulados, sin servidor")
    parser.add_argument("--json", action="store_true", help="salida en JSON")
    parser.add_argument("--env-file", type=Path, default=Path(".env"))
    args = parser.parse_args(argv)
    try:
        if args.mock:
            client: WazuhClient | MockWazuhClient = MockWazuhClient()
        else:
            load_dotenv(args.env_file)
            client = client_from_env()
        agents = client.agents(args.status)
    except WazuhError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(agents, indent=2, ensure_ascii=False))
        return 0
    if args.mock:
        print("[SIMULADO] datos de ejemplo, no proceden de un servidor")
    for a in agents:
        print(
            f"{a.get('id', '-'):<5} {a.get('name', '-'):<20} {a.get('ip', '-'):<16} "
            f"{a.get('status', '-')}"
        )
    print(f"{len(agents)} agentes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
