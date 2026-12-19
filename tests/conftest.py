import pytest
import requests


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Ninguna prueba puede salir a la red ni heredar credenciales reales."""

    def blocked(*args, **kwargs):
        raise AssertionError("las pruebas no deben usar la red")

    monkeypatch.setattr(requests.sessions.Session, "request", blocked)
    for name in (
        "VT_API_KEY",
        "ABUSEIPDB_API_KEY",
        "WAZUH_API_URL",
        "WAZUH_API_USER",
        "WAZUH_API_PASSWORD",
        "WAZUH_CA_CERT",
    ):
        # setenv y delenv: así monkeypatch también deshace lo que cargue load_dotenv.
        monkeypatch.setenv(name, "")
        monkeypatch.delenv(name)


@pytest.fixture
def make_response():
    def build(status: int, body: bytes = b"{}") -> requests.Response:
        response = requests.Response()
        response.status_code = status
        response._content = body
        return response

    return build
