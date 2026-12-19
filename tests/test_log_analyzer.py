import json
from datetime import datetime

import pytest

from soc_toolkit.log_analyzer import (
    analyze,
    main,
    normalize_ip,
    parse_line,
    parse_timestamp,
    to_markdown,
)

IP = "203.0.113.45"


def line(second: int, message: str, minute: int = 0) -> str:
    return f"Dec 18 08:{minute:02}:{second:02} lab sshd[10]: {message}"


def failed(second: int, minute: int = 0, user: str = "root", ip: str = IP) -> str:
    return line(second, f"Failed password for {user} from {ip} port 4000 ssh2", minute)


def accepted(second: int, minute: int = 0) -> str:
    return line(second, f"Accepted password for root from {IP} port 4000 ssh2", minute)


def severities(lines: list[str], **kwargs) -> list[str]:
    return [a["severity"] for a in analyze(lines, year=2026, **kwargs)["alerts"]]


def test_parse_failed_invalid_user():
    event = parse_line(
        line(1, f"Failed password for invalid user admin from {IP} port 4000 ssh2"), 2026
    )
    assert (event.user, event.ip, event.success) == ("admin", IP, False)
    assert event.timestamp == datetime(2026, 12, 18, 8, 0, 1)


def test_parse_accepted_publickey_with_iso_date_and_sshd_session():
    event = parse_line(
        f"2026-12-18T09:00:00.123456+01:00 lab sshd-session[9]: "
        f"Accepted publickey for ana from {IP} port 4000 ssh2: ED25519 SHA256:abc"
    )
    assert event.success and event.user == "ana"
    assert event.timestamp.hour == 8  # convertido a UTC


@pytest.mark.parametrize(
    "text",
    ["", "basura", IP, "Dec 18 08:00:00 lab CRON[1]: session opened", line(1, "Server listening")],
)
def test_unrelated_lines_are_ignored(text):
    assert parse_line(text) is None


def test_username_cannot_spoof_source_ip():
    event = parse_line(failed(1, user="x from 192.0.2.1 port 1 ssh2"), 2026)
    assert event.ip == IP


def test_control_characters_are_removed_from_user():
    assert parse_line(failed(1, user="a\x1b[31m"), 2026).user == "a?[31m"


def test_repeated_message_counts_every_attempt():
    text = line(1, f"message repeated 5 times: [ Failed password for root from {IP} port 1 ssh2]")
    assert parse_line(text, 2026).count == 5
    assert severities([text]) == ["HIGH"]


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (IP, IP),
        ("2001:DB8::1", "2001:db8::1"),
        ("::ffff:192.0.2.1", "192.0.2.1"),
        ("999.1.1.1", None),
        ("host.example", None),
    ],
)
def test_normalize_ip(value, expected):
    assert normalize_ip(value) == expected


def test_invalid_ip_and_date_are_counted_not_fatal():
    lines = [failed(1, ip="999.1.1.1"), failed(1).replace("Dec 18", "Feb 31")]
    assert analyze(lines, year=2026)["summary"]["invalid_lines"] == 2


def test_year_is_inferred_for_past_december():
    parsed = parse_timestamp("Dec 31 23:00:00", now=datetime(2027, 1, 2))
    assert parsed.year == 2026


def test_critical_when_success_follows_brute_force():
    report = analyze([failed(s) for s in range(5)] + [accepted(10)], year=2026)
    alert = report["alerts"][0]
    assert alert["severity"] == "CRITICAL"
    assert alert["compromised_user"] == "root"
    assert alert["mitre"]["id"] == "T1110"


def test_success_before_brute_force_is_not_critical():
    assert severities([accepted(0)] + [failed(s) for s in range(1, 6)]) == ["HIGH"]


def test_high_at_exact_threshold_and_medium_below():
    assert severities([failed(s) for s in range(5)]) == ["HIGH"]
    assert severities([failed(s) for s in range(4)]) == ["MEDIUM"]


def test_slow_attempts_outside_window_are_medium():
    assert severities([failed(0, minute=m) for m in range(0, 60, 11)]) == ["MEDIUM"]


def test_typo_then_login_raises_no_alert():
    assert severities([failed(1), accepted(5)]) == []


def test_alerts_are_sorted_by_severity():
    lines = [failed(s, ip="198.51.100.1") for s in range(9)]
    lines += [failed(s) for s in range(5)] + [accepted(10)]
    assert severities(lines) == ["CRITICAL", "HIGH"]


def test_markdown_escapes_attacker_text():
    report = analyze([failed(s) for s in range(5)] + [accepted(10)], year=2026)
    report["alerts"][0]["reason"] = "a|b <script>"
    text = to_markdown(report)
    assert "a\\|b &lt;script&gt;" in text


def test_cli_exports_json_and_markdown(tmp_path, capsys):
    log = tmp_path / "auth.log"
    log.write_text("\n".join(failed(s) for s in range(5)))
    out_json, out_md = tmp_path / "r.json", tmp_path / "r.md"
    assert main([str(log), "--json", str(out_json), "--markdown", str(out_md)]) == 0
    assert json.loads(out_json.read_text())["source"] == "auth.log"
    assert "T1110" in out_md.read_text()
    assert "HIGH" in capsys.readouterr().out


def test_cli_missing_file(tmp_path, capsys):
    assert main([str(tmp_path / "nada.log")]) == 2
    assert "Error" in capsys.readouterr().err


def test_cli_rejects_zero_threshold():
    with pytest.raises(SystemExit):
        main(["x.log", "--threshold", "0"])
