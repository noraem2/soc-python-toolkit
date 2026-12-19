"""Genera un auth.log sintético e inofensivo con IPs reservadas para documentación (RFC 5737)."""

from __future__ import annotations

import argparse
import random
import sys
from datetime import datetime, timedelta
from pathlib import Path

HOST = "lab-server"
BRUTE_SUCCESS_IP = "203.0.113.45"
BRUTE_IP = "198.51.100.23"
SLOW_IP = "198.51.100.77"
STAFF = ("ana", "luis", "marta", "deploy")
GUESSES = ("root", "admin", "test", "oracle", "ubuntu")

Entry = tuple[datetime, str]


def _failed(user: str, ip: str, rng: random.Random) -> str:
    prefix = "" if user in STAFF or user == "root" else "invalid user "
    return f"Failed password for {prefix}{user} from {ip} port {rng.randint(1024, 65535)} ssh2"


def _accepted(user: str, ip: str, rng: random.Random) -> str:
    return f"Accepted password for {user} from {ip} port {rng.randint(1024, 65535)} ssh2"


def generate(start: datetime, seed: int = 42, benign_only: bool = False) -> list[str]:
    """Devuelve las líneas del log. La misma semilla produce siempre el mismo resultado."""
    # Datos de prueba, no criptografía.
    rng = random.Random(seed)  # noqa: S311  # nosec B311
    entries: list[Entry] = []
    for i in range(20):
        user, ip = rng.choice(STAFF), f"192.0.2.{rng.randint(10, 60)}"
        when = start + timedelta(minutes=i * 12, seconds=rng.randint(0, 59))
        if i % 7 == 0:  # errata ocasional de un usuario legítimo
            entries.append((when - timedelta(seconds=8), _failed(user, ip, rng)))
        entries.append((when, _accepted(user, ip, rng)))

    if not benign_only:
        attack = start + timedelta(hours=1)
        for i in range(12):
            entries.append(
                (attack + timedelta(seconds=i * 5), _failed("deploy", BRUTE_SUCCESS_IP, rng))
            )
        entries.append((attack + timedelta(seconds=75), _accepted("deploy", BRUTE_SUCCESS_IP, rng)))
        for i in range(25):
            when = start + timedelta(hours=2, seconds=i * 3)
            entries.append((when, _failed(rng.choice(GUESSES), BRUTE_IP, rng)))
        for i in range(4):
            when = start + timedelta(minutes=30 + i * 45)
            entries.append((when, _failed("root", SLOW_IP, rng)))

    entries.sort(key=lambda entry: entry[0])
    return [
        f"{when:%b} {when.day:>2} {when:%H:%M:%S} {HOST} sshd[{2000 + n}]: {message}"
        for n, (when, message) in enumerate(entries)
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Genera un auth.log sintético")
    parser.add_argument("-o", "--output", type=Path, help="archivo de salida (por defecto stdout)")
    parser.add_argument("--start", type=datetime.fromisoformat, help="inicio, en ISO 8601")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--benign-only", action="store_true", help="solo actividad legítima")
    parser.add_argument("--force", action="store_true", help="sobrescribe el archivo de salida")
    args = parser.parse_args(argv)

    start = args.start or datetime.now() - timedelta(hours=5)
    lines = generate(start, args.seed, args.benign_only)
    text = "\n".join(lines) + "\n"
    if args.output is None:
        sys.stdout.write(text)
        return 0
    try:
        with args.output.open("w" if args.force else "x", encoding="utf-8") as handle:
            handle.write(text)
    except FileExistsError:
        print(f"Error: {args.output} ya existe (usa --force)", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"Error: {exc.filename}: {exc.strerror}", file=sys.stderr)
        return 2
    print(f"{len(lines)} líneas escritas en {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
