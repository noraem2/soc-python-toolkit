"""Analiza auth.log y detecta fuerza bruta SSH (MITRE ATT&CK T1110)."""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from collections import Counter, defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

MITRE = {
    "id": "T1110",
    "name": "Brute Force",
    "url": "https://attack.mitre.org/techniques/T1110/",
}
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM")

# Acepta la fecha clásica de syslog y la ISO 8601 de distribuciones recientes.
LINE_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)"
    r" \S+ sshd(?:-session)?\[\d+\]: (?P<msg>.*)$"
)
REPEATED_RE = re.compile(r"^message repeated (?P<count>\d{1,6}) times: \[ (?P<msg>.*)\]$")
# El usuario lo elige el atacante y puede contener " from 1.2.3.4": al ser
# codicioso, `.*` deja como IP la última, que es la que escribe sshd.
FAILED_RE = re.compile(
    r"^Failed \S+ for (?:invalid user )?(?P<user>.*) from (?P<ip>\S+) port \d+(?: ssh2.*)?$"
)
ACCEPTED_RE = re.compile(r"^Accepted \S+ for (?P<user>.*) from (?P<ip>\S+) port \d+(?: ssh2.*)?$")


@dataclass(frozen=True)
class SSHEvent:
    timestamp: datetime
    ip: str
    user: str
    success: bool
    count: int = 1


def normalize_ip(value: str) -> str | None:
    """Devuelve la IP en forma canónica, o None si no es válida."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    mapped = getattr(ip, "ipv4_mapped", None)
    return str(mapped or ip)


def parse_timestamp(value: str, year: int | None = None, now: datetime | None = None) -> datetime:
    """Convierte la fecha del log. Las fechas con zona horaria se pasan a UTC."""
    if value[0].isdigit():
        parsed = datetime.fromisoformat(value)
        return parsed.astimezone(UTC).replace(tzinfo=None) if parsed.tzinfo else parsed
    now = now or datetime.now()
    parsed = datetime.strptime(f"{year or now.year} {value}", "%Y %b %d %H:%M:%S")
    # Syslog no guarda el año: una fecha futura pertenece al año anterior.
    if year is None and parsed > now + timedelta(days=1):
        parsed = parsed.replace(year=parsed.year - 1)
    return parsed


def parse_line(line: str, year: int | None = None) -> SSHEvent | None:
    """Extrae un intento de acceso SSH. Lanza ValueError si la IP o la fecha son inválidas."""
    match = LINE_RE.match(line.rstrip("\r\n"))
    if not match:
        return None
    message, count = match["msg"], 1
    if repeated := REPEATED_RE.match(message):
        message, count = repeated["msg"], int(repeated["count"])
    failed = FAILED_RE.match(message)
    result = failed or ACCEPTED_RE.match(message)
    if not result:
        return None
    ip = normalize_ip(result["ip"])
    if ip is None:
        raise ValueError("IP no válida")
    # Evita que un nombre de usuario inyecte secuencias de control en la terminal.
    user = "".join(c if c.isprintable() else "?" for c in result["user"])
    return SSHEvent(parse_timestamp(match["ts"], year), ip, user, failed is None, count)


def classify_ip(
    events: list[SSHEvent], threshold: int, window: timedelta, medium_threshold: int
) -> dict | None:
    """Clasifica la actividad de una sola IP. Los eventos deben venir ordenados."""
    recent: deque[SSHEvent] = deque()
    in_window = peak = failures = 0
    compromised: SSHEvent | None = None
    for event in events:
        if event.success:
            if peak >= threshold and compromised is None:
                compromised = event
            continue
        failures += event.count
        recent.append(event)
        in_window += event.count
        while event.timestamp - recent[0].timestamp > window:
            in_window -= recent.popleft().count
        peak = max(peak, in_window)

    minutes = window.total_seconds() / 60
    if compromised:
        severity = "CRITICAL"
        reason = f"Login correcto de '{compromised.user}' tras fuerza bruta"
    elif peak >= threshold:
        severity = "HIGH"
        reason = f"Fuerza bruta: {peak} fallos en {minutes:g} min"
    elif failures >= medium_threshold:
        severity = "MEDIUM"
        reason = f"{failures} fallos sin llegar al umbral de fuerza bruta"
    else:
        return None

    users = Counter()
    for event in events:
        if not event.success:
            users[event.user] += event.count
    return {
        "severity": severity,
        "ip": events[0].ip,
        "reason": reason,
        "mitre": MITRE,
        "failed_attempts": failures,
        "peak_in_window": peak,
        "targeted_users": [user for user, _ in users.most_common(10)],
        "compromised_user": compromised.user if compromised else None,
        "compromised_at": compromised.timestamp.isoformat() if compromised else None,
        "first_seen": events[0].timestamp.isoformat(),
        "last_seen": events[-1].timestamp.isoformat(),
    }


def analyze(
    lines: Iterable[str],
    *,
    source: str = "",
    threshold: int = 5,
    window_minutes: int = 10,
    medium_threshold: int = 3,
    year: int | None = None,
) -> dict:
    """Analiza las líneas y devuelve un informe serializable a JSON."""
    by_ip: defaultdict[str, list[SSHEvent]] = defaultdict(list)
    failed_ips: Counter[str] = Counter()
    failed_users: Counter[str] = Counter()
    total = failed = accepted = invalid = 0
    for line in lines:
        total += 1
        try:
            event = parse_line(line, year)
        except ValueError:
            invalid += 1
            continue
        if event is None:
            continue
        by_ip[event.ip].append(event)
        if event.success:
            accepted += event.count
        else:
            failed += event.count
            failed_ips[event.ip] += event.count
            failed_users[event.user] += event.count

    window = timedelta(minutes=window_minutes)
    alerts = []
    for events in by_ip.values():
        events.sort(key=lambda e: e.timestamp)
        if alert := classify_ip(events, threshold, window, medium_threshold):
            alerts.append(alert)
    alerts.sort(key=lambda a: (SEVERITIES.index(a["severity"]), -a["failed_attempts"], a["ip"]))
    severities = Counter(a["severity"] for a in alerts)
    return {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "source": source,
        "parameters": {
            "threshold": threshold,
            "window_minutes": window_minutes,
            "medium_threshold": medium_threshold,
        },
        "summary": {
            "lines": total,
            "failed_logins": failed,
            "accepted_logins": accepted,
            "invalid_lines": invalid,
            "unique_ips": len(by_ip),
            "severities": {s: severities[s] for s in SEVERITIES},
            "top_failed_ips": failed_ips.most_common(5),
            "top_failed_users": failed_users.most_common(5),
        },
        "alerts": alerts,
    }


def _md(value: object) -> str:
    """Neutraliza el texto del log para que no altere la tabla Markdown ni inyecte HTML."""
    text = str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"([\\`*_\[\]|])", r"\\\1", text)


def to_markdown(report: dict) -> str:
    summary = report["summary"]
    out = [
        "# Informe de triaje SSH",
        "",
        f"- Origen: {_md(report['source'])}",
        f"- Generado: {report['generated_at']}",
        f"- Logins fallidos: {summary['failed_logins']}",
        f"- Logins correctos: {summary['accepted_logins']}",
        "",
    ]
    if not report["alerts"]:
        return "\n".join([*out, "Sin alertas.", ""])
    out += [
        "| Severidad | IP | Fallos | Motivo | MITRE | Último evento |",
        "|---|---|---|---|---|---|",
    ]
    out += [
        f"| {a['severity']} | {a['ip']} | {a['failed_attempts']} | {_md(a['reason'])} "
        f"| [{a['mitre']['id']}]({a['mitre']['url']}) | {a['last_seen']} |"
        for a in report["alerts"]
    ]
    return "\n".join([*out, ""])


def to_text(report: dict) -> str:
    s = report["summary"]
    out = [
        f"{s['lines']} líneas | {s['failed_logins']} fallidos | {s['accepted_logins']} correctos"
        f" | {s['unique_ips']} IPs | {s['invalid_lines']} no válidas"
    ]
    out += [
        f"[{a['severity']:<8}] {a['ip']:<15} {a['mitre']['id']}  {a['reason']}"
        for a in report["alerts"]
    ]
    return "\n".join(out if report["alerts"] else [*out, "Sin alertas."])


def positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("debe ser un entero mayor que 0")
    return number


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Detecta fuerza bruta SSH en auth.log")
    parser.add_argument("log", type=Path, help="ruta del log")
    parser.add_argument("--threshold", type=positive_int, default=5, help="fallos en la ventana")
    parser.add_argument("--window", type=positive_int, default=10, help="ventana en minutos")
    parser.add_argument("--year", type=int, help="año del log si la fecha no lo incluye")
    parser.add_argument("--json", type=Path, metavar="ARCHIVO", help="exporta el informe a JSON")
    parser.add_argument("--markdown", type=Path, metavar="ARCHIVO", help="exporta a Markdown")
    parser.add_argument("--format", choices=("text", "json"), default="text", help="salida")
    args = parser.parse_args(argv)

    try:
        with args.log.open(encoding="utf-8", errors="replace") as handle:
            report = analyze(
                handle,
                source=args.log.name,
                threshold=args.threshold,
                window_minutes=args.window,
                medium_threshold=min(3, args.threshold),
                year=args.year,
            )
        as_json = json.dumps(report, indent=2, ensure_ascii=False)
        if args.json:
            args.json.write_text(as_json + "\n", encoding="utf-8")
        if args.markdown:
            args.markdown.write_text(to_markdown(report), encoding="utf-8")
    except OSError as exc:
        print(f"Error: {exc.filename}: {exc.strerror}", file=sys.stderr)
        return 2
    print(as_json if args.format == "json" else to_text(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
