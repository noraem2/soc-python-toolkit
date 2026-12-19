import ipaddress
import re
from datetime import datetime

from soc_toolkit.log_analyzer import analyze
from soc_toolkit.log_generator import generate, main

START = datetime(2026, 12, 18, 8)
RESERVED = [ipaddress.ip_network(n) for n in ("203.0.113.0/24", "198.51.100.0/24", "192.0.2.0/24")]


def test_same_seed_gives_same_log():
    assert generate(START, 1) == generate(START, 1) != generate(START, 2)


def test_only_documentation_ips():
    ips = {re.search(r"from (\S+) port", text)[1] for text in generate(START)}
    assert all(any(ipaddress.ip_address(ip) in net for net in RESERVED) for ip in ips)


def test_generated_log_triggers_each_severity_once():
    report = analyze(generate(START), year=2026)
    assert report["summary"]["severities"] == {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 1}
    assert report["summary"]["invalid_lines"] == 0


def test_benign_log_has_no_alerts():
    assert analyze(generate(START, benign_only=True), year=2026)["alerts"] == []


def test_does_not_overwrite_without_force(tmp_path):
    target = tmp_path / "auth.log"
    target.write_text("original")
    assert main(["-o", str(target)]) == 2
    assert target.read_text() == "original"
    assert main(["-o", str(target), "--force"]) == 0
