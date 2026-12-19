import json

import pytest
import requests

from soc_toolkit import wazuh_api_check as wazuh

JWT = "cabecera.contenido.firma"
URL = "https://wazuh.example:55000"


@pytest.fixture
def api(monkeypatch, make_response):
    """Simula la API: devuelve las respuestas en orden y registra las llamadas."""
    calls = []

    def install(*responses):
        queue = list(responses)

        def request(method, url, **kwargs):
            calls.append((method, url, kwargs))
            item = queue.pop(0)
            if isinstance(item, Exception):
                raise item
            status, body = item
            return make_response(status, json.dumps(body).encode())

        monkeypatch.setattr(requests, "request", request)
        return calls

    return install


def page(items, total):
    return 200, {"data": {"affected_items": items, "total_affected_items": total}, "error": 0}


TOKEN = (200, {"data": {"token": JWT}})


def client(**kwargs):
    return wazuh.WazuhClient(URL, "usuario", "secreta", **kwargs)


def test_jwt_flow_and_status_filter(api):
    calls = api(TOKEN, page([{"id": "001"}], 1))
    assert client().agents(["active", "pending"]) == [{"id": "001"}]
    (method, url, auth_call), (method2, url2, agents_call) = calls
    assert (method, url) == ("POST", URL + "/security/user/authenticate")
    assert auth_call["auth"] == ("usuario", "secreta")
    assert (method2, url2) == ("GET", URL + "/agents")
    assert agents_call["headers"] == {"Authorization": f"Bearer {JWT}"}
    assert agents_call["params"]["status"] == "active,pending"
    assert "auth" not in agents_call
    assert agents_call["timeout"] == 10 and agents_call["verify"] is True


def test_pagination(api):
    calls = api(TOKEN, page([{"id": "001"}], 2), page([{"id": "002"}], 2))
    assert len(client().agents()) == 2
    assert calls[2][2]["params"]["offset"] == 1


def test_custom_ca_is_used(api):
    calls = api(TOKEN)
    client(ca_cert="/ruta/ca.pem").authenticate()
    assert calls[0][2]["verify"] == "/ruta/ca.pem"


@pytest.mark.parametrize("status", [401, 403, 429, 500])
def test_http_errors(api, status):
    api((status, {}))
    with pytest.raises(wazuh.WazuhError, match=str(status)):
        client().authenticate()


@pytest.mark.parametrize("body", [{}, [], {"data": None}, {"data": {}}, {"data": {"token": ""}}])
def test_malformed_token_response(api, body):
    api((200, body))
    with pytest.raises(wazuh.WazuhError):
        client().authenticate()


@pytest.mark.parametrize(
    "error", [requests.ConnectionError("x"), requests.Timeout("x"), requests.exceptions.SSLError()]
)
def test_network_errors_do_not_leak_password(api, error):
    api(error)
    with pytest.raises(wazuh.WazuhError) as info:
        client().authenticate()
    assert "secreta" not in str(info.value)


def test_http_url_is_rejected():
    with pytest.raises(wazuh.WazuhError, match="https"):
        wazuh.WazuhClient("http://wazuh.example", "u", "p")


def test_cli_reads_env_file(api, tmp_path, capsys):
    env = tmp_path / ".env"
    env.write_text(f"WAZUH_API_URL={URL}\nWAZUH_API_USER=u\nWAZUH_API_PASSWORD=secreta\n")
    api(TOKEN, page([{"id": "001", "name": "web", "status": "active"}], 1))
    assert wazuh.main(["--env-file", str(env)]) == 0
    output = capsys.readouterr().out
    assert "web" in output and JWT not in output and "secreta" not in output


def test_cli_missing_variables(tmp_path, capsys):
    assert wazuh.main(["--env-file", str(tmp_path / "nada")]) == 2
    assert "WAZUH_API_URL" in capsys.readouterr().err


def test_cli_mock_needs_no_network(capsys):
    assert wazuh.main(["--mock", "--status", "active", "--json"]) == 0
    agents = json.loads(capsys.readouterr().out)
    assert {a["status"] for a in agents} == {"active"}


def test_cli_rejects_unknown_status():
    with pytest.raises(SystemExit):
        wazuh.main(["--mock", "--status", "roto"])
