"""Backups with pgBackRest, and the restore test that proves them.

What it sets up
    pgBackRest on every server that runs PostgreSQL directly on the
    host, all with the same repository: S3-compatible storage, or a
    folder that every server mounts. Every change is shipped as it
    happens (`archive_command`), so a restore can stop at any moment,
    not only at the last nightly copy. The repository is encrypted by
    pgBackRest (AES-256) before anything leaves the server.

Who runs it
    `Scheduler`, a thread of the control plane: a backup a day on
    whichever server is the primary at that moment, a full one every
    week, and a restore test every week. After a switch the new primary
    carries on in the same repository.

The restore test
    Restores the newest backup into a scratch directory, on a replica
    when there is one, starts a private PostgreSQL on it (no network, a
    socket in the scratch directory), reads every database, and removes
    it again. A backup nobody has restored is a hope.

Secrets
    The storage key and the encryption passphrase are in the vault and
    in one file per server that only root and postgres can read. They go
    there over stdin. The passphrase is made in the browser and never
    sent back: without it the backups cannot be read, by anyone.
"""
from __future__ import annotations

import datetime as dt
import json
import re
import shlex
import threading
import time

from . import history
from . import perf
from . import provision as pv
from . import transport as t
from . import validate as v
from . import vault
from .config import Cluster, Node
from .replication import _locate, run_on

STANZA = "ha-control"
CIPHER = "backup:passphrase"
S3_KEY = "backup:s3-key"
S3_SECRET = "backup:s3-secret"
# A server whose archive cannot be reached keeps its WAL. Past this it
# lets go of it instead of filling its disk and stopping the database.
QUEUE_MAX = "20GiB"
STOP_WAIT = 15              # seconds a stopping server waits for the storage
WARN_HOURS = 36
CRIT_HOURS = 72


class BackupError(RuntimeError):
    """A backup operation cannot go ahead."""


# ---------------------------------------------------------------------------
# The settings
# ---------------------------------------------------------------------------

_BUCKET = re.compile(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]")
_REGION = re.compile(r"[a-z0-9-]{1,40}")
_ENDPOINT = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(:[0-9]{1,5})?")
_PATH = re.compile(r"(/[A-Za-z0-9._-]+)+")
_SECRET = re.compile(r"[\x21-\x7e]{1,512}")


def check_settings(data: dict) -> dict:
    """The answers from the form, validated. No secret is in the result."""
    kind = str(data.get("type") or "")
    path = str(data.get("path") or "/ha-control").strip().rstrip("/")
    if not _PATH.fullmatch(path) or ".." in path.split("/"):
        raise BackupError("the folder has to be a plain path such as /backups/app")
    out: dict = {"type": kind, "path": path}
    if kind == "s3":
        for key, rx, what in (("bucket", _BUCKET, "bucket name"),
                              ("region", _REGION, "region"),
                              ("endpoint", _ENDPOINT, "endpoint")):
            val = str(data.get(key) or "").strip()
            if key == "endpoint":
                val = re.sub(r"^https://", "", val).rstrip("/")
                if val.startswith("http://"):
                    raise BackupError("the storage has to be reached over https")
            if not rx.fullmatch(val):
                raise BackupError(f"that is not a valid {what}")
            out[key] = val
    elif kind == "folder":
        if len(path.split("/")) < 3 or path.split("/")[1] in (
                "etc", "usr", "bin", "sbin", "lib", "boot", "dev", "proc", "sys",
                "root", "run", "tmp"):
            raise BackupError("choose a folder of its own on the shared disk, "
                              "such as /mnt/backups/postgres")
    else:
        raise BackupError("choose where the backups go: s3 or folder")
    for key, low, high, default in (("keep_days", 1, 365, 14), ("hour", 0, 23, 2),
                                    ("full_every", 1, 30, 7), ("test_every", 0, 90, 7)):
        try:
            n = int(data.get(key) if data.get(key) not in (None, "") else default)
        except (TypeError, ValueError):
            n = -1
        if not low <= n <= high:
            raise BackupError(f"{key.replace('_', ' ')} has to be between {low} and {high}")
        out[key] = n
    return out


def save_secrets(data: dict, kind: str) -> None:
    """Keep the secrets that came with the form; blank keeps the saved one."""
    for name, key, need, least in ((CIPHER, "passphrase", True, 20),
                                   (S3_KEY, "access_key", kind == "s3", 1),
                                   (S3_SECRET, "secret_key", kind == "s3", 1)):
        val = str(data.get(key) or "").strip()
        if not val:
            if need and vault.meta(name) is None:
                raise BackupError(f"the {key.replace('_', ' ')} is missing")
            continue
        if not _SECRET.fullmatch(val) or len(val) < least:
            raise BackupError(f"the {key.replace('_', ' ')} is too short or has "
                              "characters that cannot be used")
        if name == CIPHER and vault.meta(name) is not None \
                and vault.get_text(name) != val:
            raise BackupError("this cluster already has a passphrase, and the backups "
                              "made so far need it. Leave the field empty")
        vault.put(name, val, {"kind": "backup"})


def needs_passphrase() -> bool:
    return vault.available() and vault.meta(CIPHER) is None


def servers(cluster: Cluster) -> list[Node]:
    """The servers that can take backups, the primary first."""
    return sorted((n for n in cluster.nodes if not n.is_service
                   and n.name not in (cluster.fenced or [])),
                  key=lambda n: n.name != cluster.primary)


def conf_path(node: Node) -> str:
    return f"/etc/pgbackrest/ha-control-{v.port(node.port)}.conf"


def render_conf(node: Node, s: dict, secrets: dict, data_dir: str) -> str:
    lines = ["# Managed by ha-control. Holds secrets: root and postgres only.",
             "[global]", f"repo1-path={s['path']}",
             "repo1-cipher-type=aes-256-cbc", f"repo1-cipher-pass={secrets['cipher']}",
             "repo1-retention-full-type=time", f"repo1-retention-full={s['keep_days']}",
             "repo1-bundle=y", "compress-type=lz4", "start-fast=y", "process-max=2",
             f"archive-push-queue-max={QUEUE_MAX}", "log-level-console=warn",
             "log-level-file=off", f"lock-path=/tmp/pgbackrest-{node.port}"]
    if s["type"] == "s3":
        lines += ["repo1-type=s3", f"repo1-s3-bucket={s['bucket']}",
                  f"repo1-s3-region={s['region']}",
                  f"repo1-s3-endpoint={s['endpoint']}",
                  f"repo1-s3-key={secrets['key']}",
                  f"repo1-s3-key-secret={secrets['secret']}"]
        if not s["endpoint"].endswith("amazonaws.com"):
            lines.append("repo1-s3-uri-style=path")
    return "\n".join([*lines, "", f"[{STANZA}]", f"pg1-path={data_dir}",
                      f"pg1-port={node.port}", ""])


def _br(node: Node, *args: str) -> str:
    return " ".join(["runuser -u postgres -- pgbackrest",
                     f"--config={conf_path(node)}", f"--stanza={STANZA}", *args])


def archive_command(node: Node) -> str:
    """Ship one WAL file, without holding up a server that has to stop.

    PostgreSQL waits for this command before it finishes stopping, and
    pgBackRest goes on trying for minutes when the storage is away. That
    would hang a switch or a restart, so once postmaster.pid says
    "stopping" it gets STOP_WAIT more seconds. The file stays marked as
    not shipped and goes out at the next start. Exit 143, "ended by a
    signal", makes the archiver give up rather than try twice more;
    pgBackRest itself catches the signal and exits with a plain error.
    """
    return (f"pgbackrest --config={conf_path(node)} --stanza={STANZA} "
            "archive-push %p & p=$!; "
            "(n=0; while kill -0 $p; do "
            "if tail -n 1 postmaster.pid | grep -q stopping; then n=$((n+1)); fi; "
            f"if [ $n -gt {STOP_WAIT} ]; then kill $p; exit 9; fi; sleep 1; done) "
            ">/dev/null 2>&1 & w=$!; wait $p; r=$?; kill $w 2>/dev/null; wait $w; "
            "if [ $? -eq 9 ]; then r=143; fi; exit $r")


# ---------------------------------------------------------------------------
# Setting it up
# ---------------------------------------------------------------------------

def _pg_settings(node: Node) -> dict:
    rows = perf._rows(node, "SELECT name, setting FROM pg_settings WHERE name IN "  # noqa: SLF001
                      "('archive_mode', 'archive_command', 'archive_library', "
                      "'data_directory', 'archive_timeout')", limit=8)
    return {r["name"]: r["setting"] for r in rows}


def _secrets(s: dict) -> dict:
    out = {"cipher": vault.get_text(CIPHER)}
    if s["type"] == "s3":
        out |= {"key": vault.get_text(S3_KEY), "secret": vault.get_text(S3_SECRET)}
    if not all(out.values()):
        raise BackupError("the passphrase or the storage key is not saved")
    return out


def _install_script() -> str:
    return pv._script(  # noqa: SLF001
        "if command -v pgbackrest >/dev/null; then pgbackrest version; exit 0; fi",
        "command -v apt-get >/dev/null || { echo 'install pgbackrest on this server "
        "first (only Debian and Ubuntu are done for you)' >&2; exit 3; }",
        "apt-get update -q >/dev/null",
        "apt-get install -y -q --no-install-recommends pgbackrest >/dev/null",
        "pgbackrest version")


def _conf_script(node: Node, s: dict) -> str:
    """Write the configuration (stdin), check the repository is usable."""
    path = conf_path(node)
    folder = []
    if s["type"] == "folder":
        p = shlex.quote(s["path"])
        folder = [f"[ -d {p} ] || {{ mkdir -p {p}; chown postgres:postgres {p}; "
                  f"chmod 0750 {p}; }}",
                  f"runuser -u postgres -- test -w {p} || {{ echo 'postgres can not "
                  f"write to {s['path']}' >&2; exit 6; }}",
                  *_locate(node.port),
                  f'if [ "$(stat -c %d {p})" = "$(stat -c %d "$data")" ]; then '
                  "msg='the storage works, but it is on the same disk as the "
                  "database: it is lost together with it'; fi"]
    return pv._script(  # noqa: SLF001
        "msg='the storage works'", *folder,
        "install -d -m 0755 /etc/pgbackrest", "umask 077",
        f"tmp=$(mktemp {path}.XXXXXX)", 'cat > "$tmp"',
        'chown root:postgres "$tmp"; chmod 0640 "$tmp"', f'mv -f "$tmp" {path}',
        # A replica cannot create the stanza the online way. After a major
        # upgrade it exists for the old version, and has to be moved on.
        _br(node, "--no-online", "stanza-create") + " || "
        + _br(node, "--no-online", "stanza-upgrade"), 'echo "$msg"')


def plan_enable(cluster: Cluster, s: dict) -> pv.Plan:
    if not vault.available():
        raise BackupError("backups need the encrypted store, to keep their keys in")
    primary = cluster.primary_node
    hosts = servers(cluster)
    if primary.is_service:
        raise BackupError(
            f"{primary.name} runs PostgreSQL in a container. pgBackRest has to be "
            "inside the image for that, so it can not be added from here. Backups "
            "work when the primary runs directly on a server")
    p = pv.Plan(node=primary.name, host=primary.host, version=0, role="backups")
    restarts = []
    for n in hosts:
        try:
            cur = _pg_settings(n)
        except t.SQLError as exc:
            raise BackupError(f"{n.name} does not answer: {exc}") from exc
        cmd = cur.get("archive_command", "")
        used = cur["archive_mode"] != "off" and (
            (cmd not in ("", "(disabled)") and conf_path(n) not in cmd)
            or cur.get("archive_library"))
        if used:
            raise BackupError(f"{n.name} already ships its changes somewhere else "
                              f"(archive_command). Turn that off first, so that no "
                              "existing backup breaks")
        restart = cur["archive_mode"] == "off"
        p.steps.append(pv.Step(
            f"install on {n.name}", "install pgBackRest from the server's own packages",
            local=lambda n=n: run_on(n, _install_script(), timeout=600)))
        p.steps.append(pv.Step(
            f"storage on {n.name}", "save the settings, readable by root and postgres "
            "only, and check that the storage can be written",
            local=lambda n=n, d=cur["data_directory"]: run_on(
                n, _conf_script(n, s), stdin=render_conf(n, s, _secrets(s), d),
                timeout=180).splitlines()[-1]))
        p.steps.append(None)    # filled in below: replicas first
        p.steps[-1] = (n, restart)
    ship = [x for x in p.steps if isinstance(x, tuple)]
    p.steps = [x for x in p.steps if not isinstance(x, tuple)]
    for n, restart in sorted(ship, key=lambda x: x[0].name == primary.name):
        if restart:
            restarts.append(n.name)
        p.steps.append(perf._configure_step(  # noqa: SLF001
            cluster, n, f"ship changes from {n.name}",
            "send every change to the storage as it happens"
            + (", which needs one restart" + (
                " (a few seconds without the database)" if n.name == primary.name
                else "") if restart else ""),
            {"archive_mode": "on", "archive_command": archive_command(n),
             "archive_timeout": "300"}, restart))
    p.steps.append(pv.Step(
        "check", "send one change through and see it arrive in the storage",
        changes=False, local=lambda: run_on(
            primary, pv._script(_br(primary, "--archive-timeout=60", "check"),  # noqa: SLF001
                                "echo 'changes arrive in the storage'"), timeout=180)))
    if primary.name in restarts:
        p.warnings.append(f"applications lose their connection for a few seconds when "
                          f"{primary.name} restarts; pick a quiet moment")
    p.warnings.append("the first full backup starts right after this and can take hours "
                      "for a large database; it runs while the database is in use")
    left = [n.name for n in cluster.nodes if n.is_service]
    if left:
        p.warnings.append(f"{', '.join(left)} runs in a container and can not take "
                          "backups. If it becomes the primary, backups stop until you "
                          "switch back, and you get an alert")
    if s["type"] == "folder":
        p.warnings.append(f"{s['path']} has to be shared storage that is not on these "
                          "servers. A folder on the same disk is lost together with "
                          "the database")
    return p


def plan_disable(cluster: Cluster) -> pv.Plan:
    """Stop shipping. The backups made so far stay where they are."""
    p = pv.Plan(node=cluster.primary, host=cluster.primary_node.host, version=0,
                role="backups")
    for n in servers(cluster):
        p.steps.append(perf._configure_step(  # noqa: SLF001
            cluster, n, f"stop on {n.name}", "stop sending changes; no restart",
            {"archive_command": ""}, False))
    p.warnings.append("the backups made so far are kept, but nothing new is saved")
    return p


# ---------------------------------------------------------------------------
# What there is
# ---------------------------------------------------------------------------

def parse_info(text: str) -> dict:
    """pgBackRest's own list of backups, in our words."""
    data = json.loads(text or "[]")
    st = next((x for x in data if x.get("name") == STANZA), None)
    if st is None:
        return {"backups": [], "problem": None}
    code = (st.get("status") or {}).get("code", 0)
    backups = [{
        "label": b["label"], "type": b["type"],
        "at": b["timestamp"]["stop"], "seconds": b["timestamp"]["stop"]
        - b["timestamp"]["start"],
        "bytes": b["info"]["size"], "stored": b["info"]["repository"].get("delta"),
        "error": bool(b.get("error"))} for b in st.get("backup") or []]
    backups.sort(key=lambda b: -b["at"])
    return {"backups": backups,
            # 2: no backup yet, which the list already says.
            "problem": None if code in (0, 2) else (st["status"].get("message"))}


def info(node: Node) -> dict:
    return parse_info(run_on(node, pv._script(_br(node, "--output=json", "info")),  # noqa: SLF001
                             timeout=90))


def due(s: dict, backups: list[dict], now: float) -> str | None:
    """Which backup should run now: "full", "diff" or None."""
    full = max((b["at"] for b in backups if b["type"] == "full"), default=None)
    if full is None:
        return "full"
    last = max(b["at"] for b in backups)
    day = dt.datetime.fromtimestamp(now, dt.timezone.utc)
    slot = day.replace(hour=s["hour"], minute=0, second=0, microsecond=0)
    if slot > day:
        slot -= dt.timedelta(days=1)
    if last >= slot.timestamp():
        return None
    # Counted in days, not hours, so a full made at another time of day does
    # not push the next one back.
    made = dt.datetime.fromtimestamp(full, dt.timezone.utc).date()
    return "full" if (slot.date() - made).days >= s["full_every"] else "diff"


def archive_failing(cluster: Cluster) -> bool:
    """The primary's last tries to send its changes went wrong."""
    r = t.try_query(cluster.primary_node.dsn(), (
        "SELECT last_failed_time IS NOT NULL AND last_failed_time > "
        "coalesce(last_archived_time, '-infinity') AND "
        "last_failed_time > now() - interval '15 minutes' FROM pg_stat_archiver"),
        timeout=8)
    return bool(r is not None and r.rows and r.rows[0][0] == "t")


# ---------------------------------------------------------------------------
# Running one, testing one
# ---------------------------------------------------------------------------

def run_backup(node: Node, kind: str) -> str:
    if kind not in ("full", "diff"):
        raise BackupError("a backup is full or diff")
    return run_on(node, pv._script(_br(node, f"--type={kind}", "backup"),  # noqa: SLF001
                                   "echo done"), timeout=24 * 3600)


def test_script(node: Node, bytes_: int) -> str:
    """Restore into a scratch directory, open every database, clean up."""
    need = int(bytes_ * 1.1) // 1024 + 1024 * 1024
    # Started with -c options, which win over the restored auto.conf: no
    # network, no archiving, no replication, no preloaded extensions.
    opts = {"listen_addresses": "", "unix_socket_directories": "$d/run", "port": "5432",
            "archive_mode": "off", "archive_command": "", "hot_standby": "off",
            "ssl": "off", "shared_preload_libraries": "", "shared_buffers": "64MB",
            "maintenance_work_mem": "64MB",
            "max_connections": "20", "max_logical_replication_workers": "0",
            "primary_conninfo": "", "primary_slot_name": "", "autovacuum": "off",
            "logging_collector": "off", "cluster_name": "ha-control-restore-test",
            "hba_file": "$d/hba", "ident_file": "$d/ident", "huge_pages": "off"}
    flags = " ".join(f"-c {k}='{val}'" for k, val in opts.items())
    return pv._script(  # noqa: SLF001
        *_locate(node.port), "bin=/usr/lib/postgresql/$ver/bin",
        'base=$(dirname "$(dirname "$data")")',
        'd=$(mktemp -d "$base/ha-control-restore-test.XXXXXX")',
        "cleanup() {",
        '  runuser -u postgres -- "$bin/pg_ctl" -D "$d/data" -m immediate stop '
        ">/dev/null 2>&1 || true",
        '  rm -rf -- "$d"', "}", "trap cleanup EXIT", "trap 'exit 1' HUP INT TERM",
        'free=$(df -Pk "$d" | awk \'NR==2 {print $4}\')',
        f'[ "$free" -gt {need} ] || {{ echo "not enough free space on this server for '
        f'a test: it needs {need // 1048576 + 1} GB" >&2; exit 8; }}',
        'mkdir "$d/data" "$d/run"; echo "local all all peer" > "$d/hba"; : > "$d/ident"',
        'chown -R postgres:postgres "$d"; chmod 0700 "$d" "$d/data"',
        "s=$(date +%s)",
        _br(node, '--pg1-path="$d/data"', "--type=immediate", "--target-action=promote",
            "--archive-mode=off", "restore"),
        # Debian keeps these outside the data directory.
        '[ -e "$d/data/postgresql.conf" ] || runuser -u postgres -- touch '
        '"$d/data/postgresql.conf"',
        'if ! runuser -u postgres -- "$bin/pg_ctl" -D "$d/data" -l "$d/log" -w -t 3600 '
        f'-o "{flags}" start >/dev/null; then',
        '  echo "the restored copy did not start: $(grep -m1 -E \'FATAL|PANIC\' "$d/log" '
        '|| tail -n 1 "$d/log")" >&2; exit 9', "fi",
        'q() { runuser -u postgres -- psql -X -q -At -v ON_ERROR_STOP=1 -h "$d/run" '
        '-d "$1" -c "$2"; }',
        "for i in $(seq 1 600); do "
        "[ \"$(q postgres 'SELECT pg_is_in_recovery()')\" = f ] && break; sleep 1; done",
        'q postgres "SELECT datname FROM pg_database WHERE datallowconn AND NOT '
        'datistemplate" > "$d/dbs"',
        "while IFS= read -r db; do",
        '  n=$(q "dbname=\'$(printf %s "$db" | sed "s/[\\\\\\\\\']/\\\\\\\\&/g")\'" '
        '"SELECT count(*) FROM pg_class WHERE relkind IN (\'r\', \'p\')") || '
        '{ echo "a database in the restored copy can not be opened" >&2; exit 9; }',
        '  runuser -u postgres -- "$bin/pg_dump" -h "$d/run" -d "dbname=\'$(printf %s '
        '"$db" | sed "s/[\\\\\\\\\']/\\\\\\\\&/g")\'" >/dev/null 2>"$d/err" || '
        '{ echo "a table in the restored copy can not be read: '
        '$(head -n 1 "$d/err")" >&2; exit 9; }',
        '  printf "db %s %s\\n" "$n" "$db"', 'done < "$d/dbs"',
        'echo "seconds $(( $(date +%s) - s ))"')


def run_test(cluster: Cluster, backups: list[dict]) -> dict:
    if not backups:
        raise BackupError("there is no backup to test yet")
    hosts = servers(cluster)
    # A replica has the time; the primary is the fallback.
    node = next((n for n in hosts if n.name != cluster.primary), hosts[0])
    out = run_on(node, test_script(node, backups[0]["bytes"]), timeout=24 * 3600)
    dbs = [x.split(" ", 2)[2] for x in out.splitlines() if x.startswith("db ")]
    secs = [int(x.split()[1]) for x in out.splitlines() if x.startswith("seconds ")]
    want = {d["name"] for d in perf.databases(cluster.primary_node)}
    missing = sorted(want - set(dbs))
    # A database made after the backup is not missing from it.
    return {"node": node.name, "databases": dbs, "missing": missing,
            "seconds": secs[0] if secs else None, "backup": backups[0]["label"]}


# ---------------------------------------------------------------------------
# The schedule
# ---------------------------------------------------------------------------

class Scheduler:
    """Looks every few minutes whether a backup or a test is due."""

    def __init__(self, load, db: history.SealedDB | None = None, activity=None,
                 interval: float = 300.0, clock=time.time) -> None:
        self.load = load
        self.db = db or history.backup_db()
        self.activity = activity or (lambda *a: None)
        self.interval = interval
        self.clock = clock
        self.running: dict | None = None
        self.backups: list[dict] = []
        self.checked: float | None = None
        self.error: str | None = None
        self._ask: set[str] = set()
        self._wake = threading.Event()
        self._stopped = False
        self._retry = 0.0

    # -- kept across restarts ---------------------------------------------

    def note(self, key: str) -> dict | None:
        row = self.db.read("SELECT value FROM note WHERE key = ?", (key,))
        return json.loads(row[0][0]) if row else None

    def _keep(self, key: str, value: dict) -> None:
        self.db.write(lambda c: c.execute(
            "INSERT OR REPLACE INTO note VALUES (?, ?)", (key, json.dumps(value))))

    # -- one round --------------------------------------------------------

    def ask(self, what: str) -> None:
        """Run a "backup" or a "test" now."""
        if self.running:
            raise BackupError(f"a {self.running['what']} is already running")
        self._ask.add(what)
        self._wake.set()

    def wake(self) -> None:
        self._retry = 0.0
        self._wake.set()

    def tick(self) -> None:
        cluster = self.load()
        s = cluster.backup or {}
        if cluster.is_empty or not s.get("enabled"):
            self.backups, self.checked, self.error = [], None, None
            return
        asked, self._ask = self._ask, set()
        primary = cluster.primary_node
        try:
            if primary.is_service:
                raise BackupError(f"{primary.name} is the primary now and runs in a "
                                  "container, so it can not take backups")
            self._look(primary)
            now = self.clock()
            kind = due(s, self.backups, now)
            if "backup" in asked:
                kind = kind or "diff"
            elif now < self._retry:
                kind = None
            if kind:
                self._run("backup", primary.name, lambda: run_backup(primary, kind),
                          f"{kind} backup")
                self._look(primary)
            last = (self.note("test") or {}).get("at", 0)
            every = s.get("test_every", 7)
            if self.backups and ("test" in asked or (
                    every and now >= self._retry
                    and now - last >= every * 86400 - 3600)):
                self._test(cluster)
            self.error = None
        except Exception as exc:  # noqa: BLE001 - the thread goes on
            self.error = str(exc)[:500]
            self._retry = self.clock() + 3600

    def _look(self, primary: Node) -> None:
        got = info(primary)
        if got["problem"]:
            raise BackupError(got["problem"])
        self.backups = [b for b in got["backups"] if not b["error"]]
        self.checked = self.clock()

    def _run(self, what: str, target: str, fn, label: str):
        self.running = {"what": what, "target": target, "since": self.clock()}
        try:
            out = fn()
            self.activity("backups", f"{label} -> {target}", "ok", "")
            return out
        except Exception as exc:
            self.activity("backups", f"{label} -> {target}", "failed", str(exc)[:300])
            raise
        finally:
            self.running = None

    def _test(self, cluster: Cluster) -> None:
        at = self.clock()
        try:
            r = self._run("restore test", cluster.primary,
                          lambda: run_test(cluster, self.backups), "restore test")
            self._keep("test", {"at": at, "ok": True} | r)
        except Exception as exc:
            self._keep("test", {"at": at, "ok": False, "error": str(exc)[:300]})
            raise

    # -- the thread, and what others read ---------------------------------

    def start(self) -> None:
        def loop() -> None:
            while not self._stopped:
                self._wake.clear()
                try:
                    self.tick()
                except Exception as exc:  # noqa: BLE001
                    self.error = str(exc)[:500]
                if not self._ask:
                    self._wake.wait(self.interval)
        threading.Thread(target=loop, daemon=True, name="backups").start()

    def stop(self) -> None:
        self._stopped = True
        self._wake.set()

    def health(self) -> dict:
        """For the alert rules."""
        test = self.note("test")
        return {"last": self.backups[0]["at"] if self.backups else None,
                "checked": self.checked, "error": self.error,
                "running": bool(self.running), "test": test}

    def view(self) -> dict:
        return {"backups": self.backups[:60], "running": self.running,
                "checked": self.checked, "error": self.error, "test": self.note("test")}
