"""What would make this database faster or safer, in plain words.

Input: the facts `perf.py` collected (tables, indexes, column
statistics, query statistics, settings). Output: a list of findings,
each with what is wrong, why it matters, the numbers behind it, the
exact SQL, how to undo it, and - when it is safe to do from here - an
action. Nothing in this module connects to anything, and nothing in it
runs SQL.

The rules follow what experienced PostgreSQL people check first, and
what PgHero popularised: missing, unused, duplicate and broken indexes,
unindexed foreign keys, tables that need a vacuum, transaction ID
wraparound, integer keys running out, memory settings left at their
defaults, and tables big enough to partition.

Two cautions run through it:

* An index that looks unused on the primary may be what every read on
  a replica depends on, so `idx_scan` is always the sum over all nodes,
  and nothing is called unused before the counters cover two weeks.
* A recommendation is only made when the numbers support it. Without
  column statistics there is no missing-index advice at all, nor when
  the statistics are out of date.
* The counters are totals since the last reset, so a query that was
  dropped from the application months ago still looks slow. Where our
  own history is long enough, a missing index is only advised for
  queries that still run, with the numbers of the last days. What was
  left out, and why, is kept in `facts["held"]`.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import re
import time
from dataclasses import dataclass, field

from . import sqltext

# -- limits, in one place ---------------------------------------------------

INDEX_MIN_ROWS = 10_000        # a smaller table is fast to read whole
INDEX_MIN_CALLS = 20           # one-off reports do not earn an index
INDEX_MIN_MS = 5.0             # nor do queries that are already fast ...
INDEX_MIN_SHARE = 0.02         # ... unless they add up
INDEX_MIN_GAIN = 10            # rows read now / rows read with the index
GOOD_ENOUGH_ROWS = 100
UNUSED_MIN_BYTES = 1024 ** 2
UNUSED_MIN_DAYS = 14
PARTITION_BYTES = 50 * 1024 ** 3
PARTITION_ROWS = 100_000_000
STALE_RATIO = 0.3              # changed since the table was last analysed
LIGHT_PAGES = 1000             # 8 MB per run, and ...
LIGHT_RATIO = 0.05             # ... of the table: it is not read whole
DEAD_RATIO = 0.2
DEAD_MIN = 10_000
WRAP_WARN = 1_000_000_000      # autovacuum forces itself at 200 million
WRAP_NOW = 1_500_000_000       # PostgreSQL stops writes near 2.1 billion
SEQ_WARN = 0.6
SEQ_NOW = 0.85

LEVELS = ("now", "soon", "idea")


@dataclass
class Finding:
    kind: str
    level: str                  # now | soon | idea
    title: str
    why: str
    db: str = ""
    evidence: list[str] = field(default_factory=list)
    sql: list[str] = field(default_factory=list)
    undo: list[str] = field(default_factory=list)
    # {"label": button, "confirm": text to type or None, "restart": bool}
    action: dict | None = None
    note: str = ""
    weight: float = 0.0         # orders findings inside a level
    key: str = ""
    # For the code that applies it; never sent to the browser.
    target: dict = field(default_factory=dict)

    @property
    def id(self) -> str:
        raw = "\0".join((self.kind, self.db, self.key or self.title))
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def view(self) -> dict:
        return {"id": self.id, "kind": self.kind, "level": self.level,
                "title": self.title, "why": self.why, "db": self.db,
                "evidence": self.evidence, "sql": self.sql, "undo": self.undo,
                "action": self.action, "note": self.note}


def q(name: str) -> str:
    """A quoted identifier. Names come from the catalog, never the browser."""
    if "\0" in name or "\n" in name or "\r" in name:
        raise ValueError("a name with a line break is not supported")
    return '"' + name.replace('"', '""') + '"'


def full(schema: str, name: str) -> str:
    return f"{q(schema)}.{q(name)}"


def human(schema: str, name: str) -> str:
    return name if schema == "public" else f"{schema}.{name}"


def size(n: float) -> str:
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if n >= 10 or unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return ""


def count(n: float) -> str:
    n = float(n or 0)
    for limit, unit in ((1e9, "billion"), (1e6, "million")):
        if n >= limit:
            return f"{n / limit:.1f} {unit}"
    return f"{n:,.0f}"


def ms(n: float) -> str:
    if n >= 60_000:
        return f"{n / 60_000:.1f} min"
    if n >= 1000:
        return f"{n / 1000:.1f} s"
    return f"{n:.0f} ms" if n >= 10 else f"{n:.1f} ms"


def _is_plain_btree(ix: dict) -> bool:
    return bool(ix["am"] == "btree" and ix["valid"] and not ix["partial"]
                and not ix["expression"])


# ---------------------------------------------------------------------------
# Missing indexes
# ---------------------------------------------------------------------------

_NO_BTREE = ("json", "jsonb", "xml", "point", "line", "box", "path", "polygon",
             "circle", "tsvector", "tsquery")


def rows_left(rows: float, stat: dict | None) -> float | None:
    """How many rows one value of a column matches, on average."""
    if stat is None:
        return None
    nd = float(stat["n_distinct"] or 0)
    distinct = nd if nd > 0 else -nd * rows
    if distinct < 1:
        return None
    return max(1.0, rows * (1 - float(stat["null_frac"] or 0)) / distinct)


def _serves(ix: dict, words: frozenset = frozenset()) -> bool:
    """Can this index answer a query that uses these names? One that is
    being built counts, and so does one with extra stored columns. A
    partial one counts when the query names every column of its condition:
    whether the values match is not visible, and a second index next to a
    good one is the worse mistake."""
    if ix["am"] != "btree" or ix["expression"] \
            or not (ix["valid"] or ix.get("building")):
        return False
    if not ix["partial"]:
        return True
    if ix.get("predicate"):
        text = re.sub(r"'(?:[^']|'')*'(?:::[\w\s.\"]+)?", " ", ix["predicate"])
        need = {w for w in re.findall(r"\w+", text.lower()) if w not in _CONDITION}
        return bool(need) and need <= words
    return bool(ix.get("includes"))


_CONDITION = {"is", "not", "null", "true", "false", "and", "or", "any", "array", "in"}


def stale_statistics(table: dict) -> bool:
    """So much has changed since the last ANALYZE that estimates are off."""
    return table["modified"] > max(INDEX_MIN_ROWS, STALE_RATIO * float(table["rows"] or 0))


def _reads_little(qr: dict, table: dict) -> bool:
    """One run touches so few pages that it can not be reading this table
    whole: an index would not make it faster."""
    pages = (qr.get("hit") or 0) + (qr.get("read") or 0)
    heap = (table.get("heap_bytes") or 0) / 8192
    if not pages or not heap or not qr["calls"]:
        return False
    each = pages / qr["calls"]
    return each < LIGHT_PAGES and each < LIGHT_RATIO * heap


def _covering(indexes: list[dict], eq: list[str], tail: str | None,
              words: frozenset = frozenset()) -> bool:
    """An index already serves these columns (any order for equality)."""
    for ix in indexes:
        if ix["am"] == "hash" and ix["valid"] and not ix["partial"] \
                and tail is None and ix["columns"] == eq:
            return True
        if not _serves(ix, words):
            continue
        lead = ix["columns"][:len(eq)]
        if set(lead) == set(eq) and (
                tail is None or ix["columns"][len(eq):len(eq) + 1] == [tail]):
            return True
    return False


def candidate(use: sqltext.TableUse, table: dict, stats: dict,
              indexes: list[dict], joined_from_filter: bool,
              words: frozenset = frozenset()) -> dict | None:
    """The index this use of a table would want, or None."""
    rows = float(table["rows"] or 0)
    if rows < INDEX_MIN_ROWS or table["relkind"] != "r":
        return None
    cols = table["columns"]

    def usable(c: str) -> bool:
        t = cols.get(c)
        return bool(t) and t["type"] not in _NO_BTREE \
            and t["category"] not in ("A", "G") \
            and float((stats.get(c) or {}).get("avg_width") or 0) <= 200

    eq = [c for c in use.eq if usable(c)]
    if not eq and joined_from_filter:
        eq = [c for c in use.joins if usable(c)][:1]
    left = {c: rows_left(rows, stats.get(c)) for c in eq}
    if any(v is None for v in left.values()):
        return None             # no statistics: no advice
    eq.sort(key=lambda c: left[c])
    chosen, remain = [], rows
    for c in eq:
        after = max(1.0, remain * left[c] / rows)
        # A second or third column has to earn its place.
        if chosen and (remain <= GOOD_ENOUGH_ROWS or after > remain * 0.5
                       or len(chosen) == 3):
            break
        chosen.append(c)
        remain = after
    tail = None
    if remain > GOOD_ENOUGH_ROWS or not chosen:
        tails = [c for c in use.ranges if usable(c) and c not in chosen]
        if tails:
            tail = tails[0]
            # The planner's own default guess for a range.
            remain *= 0.1 if not chosen else 0.33
        elif chosen and use.sort and usable(use.sort[0]) \
                and use.sort[0] not in chosen:
            tail = use.sort[0]
    if not chosen and not tail:
        return None
    if rows / max(remain, 1) < INDEX_MIN_GAIN:
        return None
    if _covering(indexes, chosen, tail, words):
        return None
    # An index that already narrows it to a handful of rows is enough.
    for ix in indexes:
        if not _serves(ix, words):
            continue
        n = rows
        for c in ix["columns"]:
            if c not in use.eq or rows_left(rows, stats.get(c)) is None:
                break
            n = max(1.0, n * rows_left(rows, stats.get(c)) / rows)
        if n <= max(GOOD_ENOUGH_ROWS, remain * 2):
            return None
    return {"columns": chosen + ([tail] if tail else []), "rows": rows,
            "remain": remain}


def index_name(table: str, columns: list[str], taken: set[str]) -> str:
    base = re.sub(r"[^a-z0-9_]", "_", "_".join(["ha", table, *columns]).lower())
    base = base[:55].rstrip("_") + "_idx"
    name, i = base, 2
    while name in taken:
        name, i = f"{base[:58]}_{i}", i + 1
    return name


def _share(x: float) -> str:
    return "less than 1%" if x < 0.01 else f"{x:.0%}"


def _ago(at: float) -> str:
    """`at` is the start of the hour in which it was seen."""
    hours = int((time.time() - at) // 3600)
    if hours <= 1:
        return "within the last two hours"
    return f"{hours} hours ago" if hours < 48 else f"{hours // 24} days ago"


def missing_indexes(db: str, facts: dict) -> list[Finding]:
    if not facts.get("queries") or not facts.get("column_stats"):
        return []
    tables = facts["tables"]
    by_name: dict[str, list[dict]] = {}
    for tb in tables.values():
        by_name.setdefault(tb["name"], []).append(tb)

    def find(schema, name) -> dict | None:
        have = by_name.get(name) or []
        if schema is not None:
            have = [x for x in have if x["schema"] == schema]
        elif len(have) > 1:
            have = [x for x in have if x["schema"] == "public"]
        return have[0] if len(have) == 1 else None

    def columns_of(schema, name):
        tb = find(schema, name)
        return tb["columns"] if tb else None

    recent = facts.get("recent")

    def lately(qr: dict) -> dict | None:
        """The same statement with the numbers of the last days."""
        if recent is None:
            return qr
        if qr["qid"] not in recent["queries"]:
            return None
        calls, spent, last = recent["queries"][qr["qid"]]
        return qr | {"calls": calls, "total_ms": spent, "last": last,
                     "mean_ms": spent / max(calls, 1)}

    current = [(x, lately(x)) for x in facts["queries"]]
    total = sum(x["total_ms"] for _, x in current if x) or 1.0
    found: dict[tuple, dict] = {}
    held: dict[tuple, dict] = {}
    for ever, qr in current:
        gone = qr is None
        qr = qr or ever
        if qr.get("truncated") or ever["calls"] < INDEX_MIN_CALLS:
            continue
        if not gone and qr["mean_ms"] < INDEX_MIN_MS and \
                qr["total_ms"] / total < INDEX_MIN_SHARE:
            continue
        try:
            uses = sqltext.predicates(qr["query"], columns_of)
            words = frozenset(x.text.lower() for x in sqltext.tokens(qr["query"])
                              if x.is_name)
        except Exception:  # noqa: BLE001 - odd SQL is skipped, never fatal
            continue
        filtered = {id(u) for u in uses if u.eq or u.ranges}
        for u in uses:
            tb = find(u.schema, u.name)
            if tb is None:
                continue
            c = candidate(u, tb, facts["column_stats"].get(tb["oid"], {}),
                          facts["indexes"].get(tb["oid"], []),
                          bool(filtered - {id(u)}), words)
            if c is None:
                continue
            why = ("old" if gone else "statistics" if stale_statistics(tb)
                   else "light" if _reads_little(ever, tb) else None)
            if why:
                held.setdefault((tb["oid"], tuple(c["columns"])), {
                    "table": human(tb["schema"], tb["name"]),
                    "columns": c["columns"], "why": why})
                continue
            slot = found.setdefault((tb["oid"], tuple(c["columns"])),
                                    {**c, "table": tb, "queries": []})
            if qr not in slot["queries"]:
                slot["queries"].append(qr)
    # (a) next to (a, b): the longer one serves both.
    for key in list(found):
        oid, cols = key
        longer = [k for k in found if k[0] == oid and len(k[1]) > len(cols)
                  and k[1][:len(cols)] == cols]
        if longer:
            into = found[longer[0]]["queries"]
            into += [x for x in found[key]["queries"] if x not in into]
            del found[key]
    facts["held"] = [h for (oid, cols), h in held.items() if not any(
        k[0] == oid and k[1][:len(cols)] == cols for k in found)]
    period = f" in the last {recent['days']} days" if recent else ""
    out = []
    for (oid, cols), c in found.items():
        tb = c["table"]
        taken = {ix["name"] for x in facts["indexes"].values() for ix in x}
        name = index_name(tb["name"], list(cols), taken)
        spent = sum(x["total_ms"] for x in c["queries"])
        slowest = max(c["queries"], key=lambda x: x["mean_ms"])
        label = human(tb["schema"], tb["name"])
        width = sum(float((facts["column_stats"].get(oid, {}).get(x) or {})
                          .get("avg_width") or 8) for x in cols)
        est = c["rows"] * (width + 16) * 1.2
        # Inserts are left out: one bulk load would drown out the reads.
        writes = tb["updates"] + tb["deletes"]
        reads = tb["seq_scan"] + tb["idx_scan"]
        share = spent / total
        out.append(Finding(
            "missing-index",
            "now" if (slowest["mean_ms"] >= 500 and share >= 0.01) or (
                share >= 0.1 and spent >= 60_000) else "soon",
            f"Add an index on {label} ({', '.join(cols)})",
            f"To answer {'this query' if len(c['queries']) == 1 else 'these queries'}, "
            f"PostgreSQL has to look through up to {count(c['rows'])} rows of {label} "
            f"when only about {count(c['remain'])} match. An index lets it go "
            "straight to them, like the index at the back of a book.",
            db=db,
            evidence=[
                ("1 query would use it; it takes" if len(c["queries"]) == 1 else
                 f"{len(c['queries'])} queries would use it; together they take")
                + f" {_share(share)} of the time spent on queries in {db}{period}",
                f"The slowest takes {ms(slowest['mean_ms'])} on average and ran "
                f"{count(slowest['calls'])} times{period}",
                *([f"Last run {_ago(max(x['last'] for x in c['queries']))}"]
                  if recent else []),
                f"It would take roughly {size(est)} of disk",
                *([f"{label} is changed far more often than it is read, and "
                   "each index makes writes a little slower"]
                  if writes > 10 * max(reads, 1) else []),
            ],
            sql=[f"CREATE INDEX CONCURRENTLY {q(name)} ON "
                 f"{full(tb['schema'], tb['name'])} "
                 f"({', '.join(q(x) for x in cols)});"],
            undo=[f"DROP INDEX CONCURRENTLY {full(tb['schema'], name)};"],
            action={"label": "Create the index", "confirm": None,
                    "restart": False},
            note="Built in the background: the table stays readable and "
                 "writable. The numbers are an estimate from the table's "
                 "statistics; compare the query's average time a day later.",
            weight=spent, key=f"{oid}:{','.join(cols)}",
            target={"index": (tb["schema"], name), "bytes": est,
                    "queries": [sqltext.scrub(x["query"], 400)
                                for x in c["queries"][:3]]}))
    return out


def foreign_keys(db: str, facts: dict, covered: set) -> list[Finding]:
    out = []
    for fk in facts["foreign_keys"]:
        tb = facts["tables"].get(fk["table"])
        parent = facts["tables"].get(fk["parent"])
        if not tb or not parent or tb["relkind"] != "r" \
                or (tb["rows"] or 0) < INDEX_MIN_ROWS:
            continue
        ixs = facts["indexes"].get(tb["oid"], [])
        cols = fk["columns"]
        if any(_serves(ix) and set(ix["columns"][:len(cols)]) == set(cols)
               for ix in ixs) or (tb["oid"], cols[0]) in covered:
            continue
        # Only a parent that loses or renumbers rows pays for this.
        if not parent["deletes"]:
            continue
        a, b = human(tb["schema"], tb["name"]), human(parent["schema"], parent["name"])
        taken = {ix["name"] for x in facts["indexes"].values() for ix in x}
        name = index_name(tb["name"], cols, taken)
        out.append(Finding(
            "fk-index", "soon",
            f"Index the link from {a} to {b}",
            f"Every time a row is deleted from {b}, PostgreSQL checks that nothing "
            f"in {a} still points at it. Without an index on {', '.join(cols)} it "
            f"reads all {count(tb['rows'])} rows of {a} each time.",
            db=db,
            evidence=[f"{count(parent['deletes'])} rows have been deleted from {b}",
                      f"{a} has {count(tb['rows'])} rows and no index that "
                      f"starts with {', '.join(cols)}"],
            sql=[f"CREATE INDEX CONCURRENTLY {q(name)} ON "
                 f"{full(tb['schema'], tb['name'])} "
                 f"({', '.join(q(x) for x in cols)});"],
            undo=[f"DROP INDEX CONCURRENTLY {full(tb['schema'], name)};"],
            action={"label": "Create the index", "confirm": None,
                    "restart": False},
            note="Built in the background: the table stays readable and writable.",
            weight=parent["deletes"] * (tb["rows"] or 0),
            key=f"{tb['oid']}:{','.join(cols)}",
            target={"index": (tb["schema"], name),
                    "bytes": (tb["rows"] or 0) * 29}))
    return out


# ---------------------------------------------------------------------------
# Indexes that cost and do not help
# ---------------------------------------------------------------------------

def index_waste(db: str, facts: dict) -> list[Finding]:
    out = []
    dup_oids = set()
    stand_ins = set()       # what a dropped duplicate leaves its work to
    seen = facts.get("index_seen") or {}
    for oid, ixs in facts["indexes"].items():
        tb = facts["tables"].get(oid)
        if tb is None:
            continue
        label = human(tb["schema"], tb["name"])
        for ix in ixs:
            if not ix["valid"]:
                if ix["building"]:
                    continue
                out.append(Finding(
                    "invalid-index", "soon",
                    f"Remove the broken index {ix['name']}",
                    "Building this index was interrupted. PostgreSQL never uses it "
                    "to answer queries, but still updates it on every write.",
                    db=db, evidence=[f"On {label}, {size(ix['bytes'])}"],
                    sql=[f"DROP INDEX CONCURRENTLY {full(tb['schema'], ix['name'])};"],
                    undo=[ix["definition"] + ";"],
                    action=None if ix["constraint"] else {
                        "label": "Remove it", "confirm": ix["name"],
                        "restart": False},
                    weight=ix["bytes"], key=str(ix["oid"]),
                    target={"drop": (tb["schema"], ix["name"])}))
        if tb["is_partition"]:
            continue        # its indexes belong to the parent
        plain = [ix for ix in ixs if _is_plain_btree(ix)]
        for ix in plain:
            if ix["constraint"] or ix["unique"] or ix["replica_identity"]:
                continue
            for other in plain:
                if other is ix or other["oid"] in dup_oids:
                    continue
                n = len(ix["columns"])
                if other["columns"][:n] == ix["columns"] \
                        and other["opclasses"][:n] == ix["opclasses"] \
                        and other["options"][:n] == ix["options"] \
                        and (other.get("collations") or [])[:n] \
                        == (ix.get("collations") or [])[:n] \
                        and (len(other["columns"]) > n or other["unique"]
                             or other["oid"] < ix["oid"]
                             or other["constraint"]):
                    same = other["columns"] == ix["columns"]
                    dup_oids.add(ix["oid"])
                    stand_ins.add(other["oid"])
                    out.append(Finding(
                        "duplicate-index", "soon",
                        f"Drop {ix['name']}: {other['name']} already does its job",
                        ("Both indexes cover exactly the same columns. " if same else
                         f"{other['name']} starts with the same columns, so it "
                         "answers everything this one can. ")
                        + "The extra copy takes disk and slows every write.",
                        db=db,
                        evidence=[f"{ix['name']} on {label} "
                                  f"({', '.join(ix['columns'])}), {size(ix['bytes'])}",
                                  f"{other['name']} "
                                  f"({', '.join(other['columns'])})"],
                        sql=[f"DROP INDEX CONCURRENTLY "
                             f"{full(tb['schema'], ix['name'])};"],
                        undo=[ix["definition"] + ";"],
                        action={"label": "Drop the index", "confirm": ix["name"],
                                "restart": False},
                        weight=ix["bytes"], key=str(ix["oid"]),
                        target={"drop": (tb["schema"], ix["name"])}))
                    break
    days = facts.get("stats_days")
    if days is None or days < UNUSED_MIN_DAYS or facts.get("nodes_missing"):
        return out
    for oid, ixs in facts["indexes"].items():
        tb = facts["tables"].get(oid)
        if tb is None or tb["is_partition"]:
            continue
        for ix in ixs:
            if ix["oid"] in stand_ins or (
                    time.time() - seen.get(ix["oid"], 0) < UNUSED_MIN_DAYS * 86400):
                continue        # in use after the drop, or too new to tell
            if ix["scans"] or ix["oid"] in dup_oids or not ix["valid"] \
                    or ix["unique"] or ix["constraint"] or ix["replica_identity"] \
                    or ix["bytes"] < UNUSED_MIN_BYTES:
                continue
            fk = any(set(ix["columns"][:len(f["columns"])]) == set(f["columns"])
                     for f in facts["foreign_keys"] if f["table"] == oid)
            if fk:
                continue        # it guards deletes on the parent
            label = human(tb["schema"], tb["name"])
            out.append(Finding(
                "unused-index", "idea", f"Drop {ix['name']}: nothing uses it",
                "No query has used this index, on any server, since counting "
                "began. It still takes disk and slows every write to "
                f"{label}.",
                db=db,
                evidence=[f"Used 0 times in {days:.0f} days, counted on every node",
                          f"On {label}"
                          + (f" ({', '.join(ix['columns'])})" if ix["columns"] else "")
                          + f", {size(ix['bytes'])}"],
                sql=[f"DROP INDEX CONCURRENTLY {full(tb['schema'], ix['name'])};"],
                undo=[ix["definition"] + ";"],
                action={"label": "Drop the index", "confirm": ix["name"],
                        "restart": False},
                note="Keep it if it serves a job that runs less often than "
                     "that, such as a yearly report, or if it was created only "
                     "recently.",
                weight=ix["bytes"], key=str(ix["oid"]),
                target={"drop": (tb["schema"], ix["name"])}))
    return out


# ---------------------------------------------------------------------------
# Housekeeping
# ---------------------------------------------------------------------------

def upkeep(db: str, facts: dict) -> list[Finding]:
    out = []
    for tb in facts["tables"].values():
        if tb["relkind"] not in ("r", "m"):
            continue
        label = human(tb["schema"], tb["name"])
        name = full(tb["schema"], tb["name"])
        live, dead = tb["live"], tb["dead"]
        if tb["xid_age"] >= WRAP_WARN:
            out.append(Finding(
                "wraparound", "now" if tb["xid_age"] >= WRAP_NOW else "soon",
                f"Vacuum {label} before PostgreSQL has to stop writes",
                "PostgreSQL numbers every change and reuses the numbers after about "
                "two billion. A table that is not vacuumed for too long blocks the "
                "reuse, and in the end the whole server refuses writes to protect "
                "the data.",
                db=db, evidence=[f"{count(tb['xid_age'])} of about 2.1 billion used"],
                sql=[f"VACUUM (FREEZE, ANALYZE) {name};"],
                action={"label": "Vacuum now", "confirm": None, "restart": False},
                note="Runs in the background; reads and writes continue. If it "
                     "comes back, a very old open transaction or an unused "
                     "replication slot is holding it.",
                weight=tb["xid_age"], key=str(tb["oid"]),
                target={"vacuum": True}))
            continue
        if dead >= DEAD_MIN and dead > DEAD_RATIO * max(live + dead, 1):
            out.append(Finding(
                "bloat", "soon", f"Clean up {label}",
                "Updated and deleted rows leave old versions behind. The automatic "
                "clean-up has not kept up here, so queries read past rows that no "
                "longer exist.",
                db=db,
                evidence=[f"{count(dead)} dead rows next to {count(live)} live ones "
                          f"({dead / max(live + dead, 1):.0%})",
                          "Last cleaned: " + (tb["last_vacuum"] or "never")],
                sql=[f"VACUUM (ANALYZE) {name};"],
                action={"label": "Clean up now", "confirm": None, "restart": False},
                note="Runs in the background; reads and writes continue.",
                weight=dead, key=str(tb["oid"]), target={"vacuum": True}))
        elif tb["rows"] is None and live >= INDEX_MIN_ROWS or (
                live >= INDEX_MIN_ROWS and not tb["last_analyze"]
                and tb["modified"] >= INDEX_MIN_ROWS):
            out.append(Finding(
                "analyze", "soon", f"Refresh the statistics of {label}",
                "PostgreSQL plans each query from statistics about the table. This "
                "table has none, so it is guessing.",
                db=db, evidence=[f"{count(live)} rows, never analysed"],
                sql=[f"ANALYZE {name};"],
                action={"label": "Refresh now", "confirm": None, "restart": False},
                weight=live, key=str(tb["oid"]), target={"vacuum": True}))
        elif live >= INDEX_MIN_ROWS and stale_statistics(tb):
            out.append(Finding(
                "analyze", "soon", f"Refresh the statistics of {label}",
                "PostgreSQL plans each query from statistics about the table. Much of "
                "this table has changed since they were taken, so they are out of "
                "date. Index advice for it waits until they are refreshed.",
                db=db, evidence=[f"{count(tb['modified'])} changes since, next to "
                                 f"{count(live)} rows",
                                 "Last refreshed: " + (tb["last_analyze"] or "unknown")],
                sql=[f"ANALYZE {name};"],
                action={"label": "Refresh now", "confirm": None, "restart": False},
                weight=live, key=str(tb["oid"]), target={"vacuum": True}))
    for s in facts.get("sequences") or []:
        used = s["last"] / s["limit"] if s["limit"] else 0
        if used < SEQ_WARN:
            continue
        what = human(s["schema"], s["table"])
        out.append(Finding(
            "sequence", "now" if used >= SEQ_NOW else "soon",
            f"{what}.{s['column']} is running out of numbers",
            "New rows get the next number, and this column's type has a highest one. "
            f"When it is reached, every insert into {what} fails.",
            db=db,
            evidence=[f"{used:.0%} used: {count(s['last'])} of {count(s['limit'])}",
                      f"The column's type is {s['type']}"],
            sql=[f"ALTER TABLE {full(s['schema'], s['table'])} ALTER COLUMN "
                 f"{q(s['column'])} TYPE bigint;"],
            note="Not a button on purpose: this rewrites the table and blocks it "
                 "while it runs, and columns that reference it have to change "
                 "too. Plan it for a quiet moment.",
            weight=used, key=f"{s['schema']}.{s['table']}.{s['column']}"))
    return out


# ---------------------------------------------------------------------------
# Partitioning
# ---------------------------------------------------------------------------

_TIME = ("date", "timestamp", "timestamptz")


def partitioning(db: str, facts: dict) -> list[Finding]:
    ranged: dict[tuple, float] = {}
    for qr in facts.get("queries") or []:
        if qr.get("truncated"):
            continue
        try:
            uses = sqltext.predicates(qr["query"])
        except Exception:  # noqa: BLE001
            continue
        for u in uses:
            for c in u.ranges:
                key = (u.name, c)
                ranged[key] = ranged.get(key, 0) + qr["total_ms"]
    out = []
    for tb in facts["tables"].values():
        if tb["relkind"] != "r" or tb["is_partition"]:
            continue
        if tb["bytes"] < PARTITION_BYTES and (tb["rows"] or 0) < PARTITION_ROWS:
            continue
        times = [c for c, t in tb["columns"].items() if t["type"] in _TIME]
        if not times:
            continue
        asked = sorted((c for c in times if (tb["name"], c) in ranged),
                       key=lambda c: -ranged[(tb["name"], c)])
        named = [c for c in times if re.search(r"creat|insert|event|log|record|"
                                               r"occur|date|time|_at$", c)]
        col = (asked or named or [None])[0]
        if col is None:
            continue
        label = human(tb["schema"], tb["name"])
        new = f"{tb['name'][:50]}_parted"
        old = f"{tb['name'][:50]}_old"
        t_new, t_old = full(tb["schema"], new), full(tb["schema"], old)
        t_cur = full(tb["schema"], tb["name"])
        pk = next((ix for ix in facts["indexes"].get(tb["oid"], [])
                   if ix["primary"]), None)
        pk_cols = [c for c in (pk["columns"] if pk else [])]
        pk_with = pk_cols + ([col] if col not in pk_cols else [])
        first = (dt.date.today().replace(day=1) + dt.timedelta(days=32)).replace(day=1)
        nxt = (first + dt.timedelta(days=32)).replace(day=1)
        sql = [
            f"-- 1. A partitioned copy of the shape of {label}, one part per month.",
            f"CREATE TABLE {t_new} (LIKE {t_cur} INCLUDING DEFAULTS INCLUDING "
            f"CONSTRAINTS INCLUDING GENERATED INCLUDING STORAGE) "
            f"PARTITION BY RANGE ({q(col)});",
            *([f"ALTER TABLE {t_new} ADD PRIMARY KEY "
               f"({', '.join(q(c) for c in pk_with)});"] if pk_cols else []),
            f"CREATE TABLE {full(tb['schema'], new + '_default')} "
            f"PARTITION OF {t_new} DEFAULT;",
            "-- 2. One part per month you keep, for example:",
            f"CREATE TABLE {full(tb['schema'], new + first.strftime('_%Y_%m'))} PARTITION OF "
            f"{t_new} FOR VALUES FROM ('{first}') TO ('{nxt}');",
            "-- 3. Recreate the other indexes on the new table, then copy the rows",
            f"--    a month at a time: INSERT INTO {t_new} SELECT * FROM {t_cur}",
            f"--    WHERE {q(col)} >= '{first}' AND {q(col)} < '{nxt}';",
            "-- 4. In a quiet moment, copy what is new and swap the names:",
            f"BEGIN; ALTER TABLE {t_cur} RENAME TO {q(old)}; "
            f"ALTER TABLE {t_new} RENAME TO {q(tb['name'])}; COMMIT;",
        ]
        churn = tb["deletes"] > 0.1 * max(tb["inserts"], 1)
        out.append(Finding(
            "partition", "idea", f"Split {label} into monthly parts",
            f"{label} has grown large enough that upkeep, index builds and clearing "
            "old data are slow. Split by month, a query for recent rows reads only "
            "the recent parts, and removing an old month takes a moment instead of "
            "hours.",
            db=db,
            evidence=[f"{size(tb['bytes'])}, {count(tb['rows'] or 0)} rows",
                      (f"Queries already filter on {col}" if asked else
                       f"{col} looks like the time each row was added"),
                      *([f"{count(tb['deletes'])} rows deleted: old data is being "
                         "cleared row by row"] if churn else [])],
            sql=sql, undo=[f"-- Swap back: rename {t_old} to {q(tb['name'])}."],
            note="A guide, not a button: the table has to be rewritten, "
                 + (f"the primary key has to include {col}, " if col not in pk_cols
                    and pk_cols else "")
                 + "tables that reference it have to change, and the last step "
                   "needs a short pause of the applications. Try it on a copy "
                   "first.",
            weight=tb["bytes"], key=str(tb["oid"])))
    return out


# ---------------------------------------------------------------------------
# Server settings
# ---------------------------------------------------------------------------

def _round_mb(n: float) -> int:
    """Down to a tidy number of megabytes."""
    mb = int(n // 1024 ** 2)
    step = 256 if mb >= 2048 else 64 if mb >= 256 else 16
    return max(step, mb // step * step)


def settings(facts: dict, memory: int | None, shares: int = 1) -> list[Finding]:
    """Memory settings that were never changed from PostgreSQL's cautious
    defaults, sized from the server's memory (`shares`: PostgreSQL
    clusters on the same server)."""
    s = facts.get("settings") or {}
    if not s or not memory or memory < 1024 ** 3:
        return []
    ram = memory / max(shares, 1)
    conns = max(int(s.get("max_connections") or 100), 20)
    want: dict[str, tuple[int, str]] = {}
    if s["shared_buffers"] <= 128 * 1024 ** 2 and ram >= 2 * 1024 ** 3:
        want["shared_buffers"] = (_round_mb(min(ram * 0.25, 16 * 1024 ** 3)),
                                  "PostgreSQL's own memory for data")
    if s["effective_cache_size"] <= 4 * 1024 ** 3 and ram >= 8 * 1024 ** 3:
        want["effective_cache_size"] = (_round_mb(ram * 0.7),
                                        "how much it may assume is cached")
    if s["maintenance_work_mem"] <= 64 * 1024 ** 2 and ram >= 4 * 1024 ** 3:
        want["maintenance_work_mem"] = (_round_mb(min(ram * 0.05, 1024 ** 3)),
                                        "memory for index builds and clean-up")
    work = ram * 0.25 / conns
    if s["work_mem"] <= 4 * 1024 ** 2 and work >= 8 * 1024 ** 2:
        want["work_mem"] = (max(8, min(64, int(work // 1024 ** 2 // 4 * 4))),
                            "memory for each sort or join")
    if not want:
        return []
    restart = "shared_buffers" in want
    return [Finding(
        "memory", "soon", "Give PostgreSQL more of the server's memory",
        "PostgreSQL ships with settings small enough for a tiny machine, and these "
        "have never been changed. With more memory it reads from disk less often.",
        evidence=[f"The server has {size(memory)} of memory"
                  + (f", shared by {shares} PostgreSQL clusters" if shares > 1 else ""),
                  *[f"{k}: {size(s[k])} now, {size(val * 1024 ** 2)} suggested "
                    f"({why})" for k, (val, why) in want.items()],
                  *([f"{facts['cache_hit']:.1%} of reads come from memory today"]
                    if facts.get("cache_hit") is not None else [])],
        sql=[f"ALTER SYSTEM SET {k} = '{val}MB';" for k, (val, _) in want.items()],
        undo=[f"ALTER SYSTEM RESET {k};" for k in want],
        action={"label": "Apply", "confirm": "primary", "restart": restart},
        note=("Needs one short restart of each server, replicas first and the "
              "primary last. " if restart else "Takes effect without a restart. ")
             + "If something else runs on this server and needs the memory, "
               "leave it.",
        weight=1.0, key="memory",
        target={"settings": {k: f"{val}MB" for k, (val, _) in want.items()}})]


# ---------------------------------------------------------------------------

def advise(db: str, facts: dict) -> list[Finding]:
    """Every finding for one database, the most useful first."""
    missing = missing_indexes(db, facts)
    covered = set()
    for f in missing:
        oid, cols = f.key.split(":", 1)
        covered.add((int(oid), cols.split(",")[0]))
    return order(missing + foreign_keys(db, facts, covered)
                 + index_waste(db, facts) + upkeep(db, facts)
                 + partitioning(db, facts))


_KIND_ORDER = ("wraparound", "sequence", "missing-index", "bloat", "analyze",
               "memory", "fk-index", "invalid-index", "duplicate-index",
               "unused-index", "partition")


def order(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (
        LEVELS.index(f.level),
        _KIND_ORDER.index(f.kind) if f.kind in _KIND_ORDER else 99, -f.weight))
