import hashlib
import json
from pathlib import Path

import pytest
import requests

from soc_toolkit import ioc_hash_checker as ioc

VT_OK = b'{"data":{"attributes":{"last_analysis_stats":{"malicious":3,"suspicious":1}}}}'
ABUSE_OK = b'{"data":{"abuseConfidenceScore":90,"totalReports":12}}'


@pytest.mark.parametrize("size", [0, 1, ioc.CHUNK_SIZE, ioc.CHUNK_SIZE + 1, ioc.CHUNK_SIZE * 3])
def test_hash_matches_at_chunk_boundaries(tmp_path, size):
    data = b"a" * size
    path = tmp_path / "f"
    path.write_bytes(data)
    assert ioc.hash_file(path) == {
        "sha256": hashlib.sha256(data).hexdigest(),
        "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
    }


def test_file_is_read_in_64_kb_chunks(tmp_path, monkeypatch):
    path = tmp_path / "f"
    path.write_bytes(b"a" * (ioc.CHUNK_SIZE + 1))
    sizes = []
    real_open = Path.open

    def spy_open(self, *args, **kwargs):
        handle = real_open(self, *args, **kwargs)
        real_read = handle.read

        class Spy:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                handle.close()

            def read(self, size=-1):
                sizes.append(size)
                return real_read(size)

        return Spy()

    monkeypatch.setattr(Path, "open", spy_open)
    ioc.hash_file(path)
    assert sizes == [65536] * 3


def test_virustotal_ok_uses_timeout_and_header(monkeypatch, make_response):
    calls = {}

    def fake_get(url, **kwargs):
        calls.update(url=url, **kwargs)
        return make_response(200, VT_OK)

    monkeypatch.setattr(requests, "get", fake_get)
    assert ioc.check_virustotal("abc", "clave") == {
        "status": "ok",
        "malicious": 3,
        "suspicious": 1,
    }
    assert calls["timeout"] == 10
    assert calls["headers"] == {"x-apikey": "clave"}
    assert calls["allow_redirects"] is False
    assert "clave" not in calls["url"]


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (401, "unauthorized"),
        (404, "not_found"),
        (429, "rate_limited"),
        (500, "http_500"),
    ],
)
def test_http_errors(monkeypatch, make_response, status, expected):
    monkeypatch.setattr(requests, "get", lambda *a, **k: make_response(status))
    assert ioc.check_virustotal("abc", "k") == {"status": expected}
    assert ioc.check_abuseipdb("8.8.8.8", "k") == {"status": expected}


@pytest.mark.parametrize("error", [requests.ConnectionError, requests.Timeout])
def test_network_errors(monkeypatch, error):
    def fail(*args, **kwargs):
        raise error("sin red")

    monkeypatch.setattr(requests, "get", fail)
    assert ioc.check_virustotal("abc", "k") == {"status": "network_error"}


@pytest.mark.parametrize("body", [b"<html>", b"[]", b'{"data":{}}', b'{"data":null}'])
def test_malformed_responses(monkeypatch, make_response, body):
    monkeypatch.setattr(requests, "get", lambda *a, **k: make_response(200, body))
    assert ioc.check_virustotal("abc", "k") == {"status": "invalid_response"}


def test_abuseipdb_ok(monkeypatch, make_response):
    monkeypatch.setattr(requests, "get", lambda *a, **k: make_response(200, ABUSE_OK))
    result = ioc.inspect_ip("8.8.8.8", "k", offline=False)
    assert result["abuseipdb"] == {"status": "ok", "score": 90, "reports": 12}
    assert ioc.exit_code([result]) == 1


@pytest.mark.parametrize("ip", ["192.168.1.1", "203.0.113.45", "127.0.0.1"])
def test_non_public_ips_are_never_sent(ip):
    assert ioc.inspect_ip(ip, "k", offline=False)["abuseipdb"] == {"status": "not_public"}


def test_offline_cli_ignores_env_file_and_network(tmp_path, capsys):
    path = tmp_path / "f"
    path.write_bytes(b"hola")
    env = tmp_path / ".env"
    env.write_text("VT_API_KEY=no-usar\n")
    assert ioc.main([str(path), "--ip", "8.8.8.8", "--offline", "--env-file", str(env)]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output[0]["virustotal"] == output[1]["abuseipdb"] == {"status": "offline"}
    assert ioc.os.getenv("VT_API_KEY") is None


def test_cli_errors(tmp_path):
    assert ioc.main([str(tmp_path / "nada"), "--offline"]) == 2
    assert ioc.main(["--ip", "999.1.1.1", "--offline"]) == 2


def test_failed_lookup_is_not_reported_as_clean():
    assert ioc.exit_code([{"virustotal": {"status": "rate_limited"}}]) == 2
