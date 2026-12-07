"""Credential handling.

Passwords never live in `cluster.yaml` - that file is readable and
often committed. Instead there is a secrets file, in libpq's
`.pgpass` format, which the app points libpq at with `PGPASSFILE`.

    # /etc/ha-control/pgpass
    10.1.0.3:5432:*:postgres:thepassword
    10.1.1.12:6544:*:postgres:thepassword

`PGPASSFILE` is honoured by libpq, so no password is ever passed on a
command line (where it would show up in `ps`).
"""
from __future__ import annotations

import os
from pathlib import Path

DEFAULT_PASSFILE = Path(
    os.environ.get("HA_CONTROL_PGPASSFILE", "/etc/ha-control/pgpass")
)


def passfile_path() -> Path:
    return Path(os.environ.get("HA_CONTROL_PGPASSFILE", str(DEFAULT_PASSFILE)))


def ensure_env() -> None:
    """Point libpq at the secrets file, if there is one."""
    p = passfile_path()
    if p.exists():
        os.environ["PGPASSFILE"] = str(p)
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass


def write_entry(host: str, port: int, user: str, password: str,
                 path: Path | None = None) -> None:
    """Add or replace one .pgpass line."""
    p = path or passfile_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    line = f"{host}:{port}:*:{user}:{password}"
    lines = []
    if p.exists():
        lines = p.read_text().splitlines()
    prefix = f"{host}:{port}:*:{user}:"
    kept = [ln for ln in lines if not ln.startswith(prefix)]
    kept.append(line)
    p.write_text("\n".join(kept) + "\n")
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass


def has_entry(host: str, port: int, user: str,
              path: Path | None = None) -> bool:
    p = path or passfile_path()
    if not p.exists():
        return False
    prefix = f"{host}:{port}:*:{user}:"
    return any(ln.startswith(prefix) for ln in p.read_text().splitlines())
