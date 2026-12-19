"""Convierte el JSON de log_analyzer en un informe HTML estático y autónomo."""

from __future__ import annotations

import argparse
import json
import sys
from html import escape
from pathlib import Path

ACTIONS = {
    "CRITICAL": "Aislar el equipo, bloquear la IP, revocar sesiones y rotar credenciales.",
    "HIGH": "Bloquear la IP y comprobar que no hubo accesos desde otros orígenes.",
    "MEDIUM": "Vigilar la IP y confirmar con el usuario si fue un error.",
}

CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#1b2330;--muted:#5a6575;--line:#dde2e9;
--critical:#b3202c;--high:#a84a00;--medium:#7a5c00}
@media(prefers-color-scheme:dark){:root{--bg:#12161d;--card:#1b212b;--ink:#e8ecf2;
--muted:#a3aebd;--line:#313a48;--critical:#ff8a8f;--high:#ffae70;--medium:#eccb5c}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,sans-serif}
main{max-width:60rem;margin:auto;padding:1.5rem 1rem 3rem}
h1{font-size:1.6rem;margin:0}h2{font-size:1.15rem;margin:2rem 0 .75rem}
.muted{color:var(--muted)}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(8rem,1fr));gap:.75rem;margin:0}
.stats div,article{background:var(--card);border:1px solid var(--line);border-radius:.5rem}
.stats div{padding:.75rem 1rem}
dt{color:var(--muted);font-size:.875rem}dd{margin:0;overflow-wrap:anywhere}
.stats dd{font-size:1.5rem;font-weight:600}
article{padding:1rem;margin-bottom:.75rem}
article h3{margin:0 0 .25rem;font-size:1.05rem;overflow-wrap:anywhere}
article p{margin:.25rem 0;overflow-wrap:anywhere}
.details{display:grid;grid-template-columns:repeat(auto-fit,minmax(11rem,1fr));gap:.5rem 1rem;
margin:.75rem 0}
.sev{font-weight:700}.critical{color:var(--critical)}.high{color:var(--high)}
.medium{color:var(--medium)}a{color:inherit}
@media print{article{break-inside:avoid}}
"""


def _alert(alert: dict) -> str:
    severity = alert["severity"]
    if severity not in ACTIONS:
        raise ValueError(f"severidad desconocida: {severity!r}")
    details = {
        "Intentos fallidos": alert["failed_attempts"],
        "Usuarios atacados": ", ".join(alert["targeted_users"]),
        "Primer evento": alert["first_seen"],
        "Último evento": alert["last_seen"],
    }
    if alert["compromised_user"] is not None:
        details["Cuenta comprometida"] = alert["compromised_user"]
    rows = "".join(
        f"<div><dt>{escape(k)}</dt><dd>{escape(str(v))}</dd></div>" for k, v in details.items()
    )
    technique = f"{alert['mitre']['id']} {alert['mitre']['name']}"
    return (
        f'<article><h3><span class="sev {severity.lower()}">{severity}</span> '
        f"{escape(str(alert['ip']))}</h3>"
        f'<p>{escape(alert["reason"])}</p><dl class="details">{rows}</dl>'
        f"<p><strong>Acción:</strong> {escape(ACTIONS[severity])}</p>"
        f'<p class="muted">MITRE ATT&amp;CK: {escape(technique)}</p></article>'
    )


def build_html(report: dict) -> str:
    """Genera el HTML. Todo texto del log se escapa, porque lo controla el atacante."""
    summary = report["summary"]
    stats = {
        "Críticas": summary["severities"]["CRITICAL"],
        "Altas": summary["severities"]["HIGH"],
        "Medias": summary["severities"]["MEDIUM"],
        "Logins fallidos": summary["failed_logins"],
        "Logins correctos": summary["accepted_logins"],
        "IPs distintas": summary["unique_ips"],
    }
    cards = "".join(
        f"<div><dt>{escape(k)}</dt><dd>{escape(str(v))}</dd></div>" for k, v in stats.items()
    )
    alerts = "".join(_alert(a) for a in report["alerts"]) or "<p>Sin alertas.</p>"
    return f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Informe de triaje SSH</title>
<style>{CSS}</style>
</head>
<body>
<main>
<h1>Informe de triaje SSH</h1>
<p class="muted">Origen: {escape(str(report["source"]))} · Generado:
{escape(str(report["generated_at"]))}</p>
<dl class="stats">{cards}</dl>
<h2>Alertas</h2>
{alerts}
</main>
</body>
</html>
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Genera un informe HTML desde el JSON de análisis")
    parser.add_argument("json", type=Path, help="JSON creado con soc-analyze --json")
    parser.add_argument("-o", "--output", type=Path, required=True, help="HTML de salida")
    args = parser.parse_args(argv)
    try:
        html = build_html(json.loads(args.json.read_text(encoding="utf-8")))
        args.output.write_text(html, encoding="utf-8")
    except OSError as exc:
        print(f"Error: {exc.filename}: {exc.strerror}", file=sys.stderr)
        return 2
    except (ValueError, KeyError, TypeError, AttributeError):
        print(f"Error: {args.json} no es un informe válido de soc-analyze", file=sys.stderr)
        return 2
    print(f"Informe guardado en {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
