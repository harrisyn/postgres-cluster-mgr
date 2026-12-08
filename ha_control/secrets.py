"""Credential handling.

Passwords never live in `cluster.yaml` - that file is readable and
often committed. Instead there is a secrets file, in libpq's
`.pgpass` format, which the app points libpq at with `PGPASSFILE`.

    # /etc/ha-control/pgpass
    10.0.0.1:5432:*:postgres:thepassword
    10.0.0.2:6544:*:postgres:thepassword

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


def _escape(field: str) -> str:
    """A .pgpass field: ':' and '\\' are escaped with a backslash."""
    return field.replace("\\", "\\\\").replace(":", "\\:")


def write_entry(host: str, port: int, user: str, password: str,
                 path: Path | None = None) -> None:
    """Add or replace one .pgpass line.

    The file is rewritten through a temporary file created 0600, so the
    passwords are never readable by anyone else, not even briefly.
    """
    p = path or passfile_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    prefix = f"{_escape(host)}:{port}:*:{_escape(user)}:"
    line = prefix + _escape(password)
    lines = p.read_text().splitlines() if p.exists() else []
    kept = [ln for ln in lines if not ln.startswith(prefix)]
    kept.append(line)
    tmp = p.with_name(p.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, ("\n".join(kept) + "\n").encode())
    finally:
        os.close(fd)
    os.replace(tmp, p)


def writable() -> bool:
    """Can the passfile be written? (The compose mounts it read-only.)"""
    p = passfile_path()
    target = p if p.exists() else p.parent
    return os.access(target, os.W_OK)


def has_entry(host: str, port: int, user: str,
              path: Path | None = None) -> bool:
    p = path or passfile_path()
    if not p.exists():
        return False
    prefix = f"{host}:{port}:*:{user}:"
    return any(ln.startswith(prefix) for ln in p.read_text().splitlines())


def _unescape(field: str) -> str:
    out, i = [], 0
    while i < len(field):
        if field[i] == "\\" and i + 1 < len(field):
            out.append(field[i + 1])
            i += 2
        else:
            out.append(field[i])
            i += 1
    return "".join(out)


def _split(line: str) -> list[str]:
    """Split a .pgpass line on the ':' that are not escaped."""
    parts, cur, i = [], [], 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and i + 1 < len(line):
            cur.append(line[i:i + 2])
            i += 2
            continue
        if ch == ":" and len(parts) < 4:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    parts.append("".join(cur))
    return parts


def read_entry(host: str, port: int, user: str,
               path: Path | None = None) -> str | None:
    """The password stored for host:port:user, or None.

    Only the exact entry ha-control wrote is matched (no wildcards), so
    a broad line cannot hand one role's password to another.
    """
    p = path or passfile_path()
    if not p.exists():
        return None
    for ln in p.read_text().splitlines():
        f = _split(ln)
        if len(f) != 5:
            continue
        h, pt, _db, u, pw = (_unescape(x) for x in f)
        if h == host and pt == str(port) and u == user:
            return pw
    return None
