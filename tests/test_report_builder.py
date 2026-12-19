import json
from datetime import datetime

import pytest

from soc_toolkit.log_analyzer import analyze
from soc_toolkit.log_generator import generate
from soc_toolkit.report_builder import build_html, main


@pytest.fixture
def report():
    return analyze(generate(datetime(2026, 12, 18, 8)), source="auth.log", year=2026)


def test_html_is_self_contained_and_responsive(report):
    html = build_html(report)
    assert 'name="viewport"' in html
    assert "<script" not in html and "<link" not in html and "src=" not in html
    for severity in ("CRITICAL", "HIGH", "MEDIUM"):
        assert severity in html


def test_html_escapes_log_content(report):
    report["alerts"][0]["targeted_users"] = ["<script>alert(1)</script>"]
    html = build_html(report)
    assert "<script>" not in html
    assert "&lt;script&gt;" in html


def test_html_without_alerts(report):
    report["alerts"] = []
    assert "Sin alertas." in build_html(report)


def test_cli_writes_file(tmp_path, report):
    source, target = tmp_path / "r.json", tmp_path / "r.html"
    source.write_text(json.dumps(report))
    assert main([str(source), "-o", str(target)]) == 0
    assert target.read_text().startswith("<!DOCTYPE html>")


@pytest.mark.parametrize("content", ["no es json", "{}", "[]"])
def test_cli_rejects_invalid_report(tmp_path, content):
    source = tmp_path / "r.json"
    source.write_text(content)
    assert main([str(source), "-o", str(tmp_path / "r.html")]) == 2
