"""One row per problem, not per wording.

`pg_stat_statements` counts a statement again for every way it is
written: another number of values in an IN list, another sort order,
another part of a dashboard built on the same subquery. To whoever has
to fix it that is one problem, shown five times.

Two steps bring them together, both on scrubbed text and nothing else:

* the *shape* leaves out what does not make it another statement:
  the values, how many there are in a list, their casts, case and space;
* the *work* is the part that decides which rows are read. A SELECT with
  the same FROM and WHERE is the same work whatever columns it returns
  and however it is sorted; so is an UPDATE of the same rows. Statements
  built on the same first WITH block do that block's work.

Statements that filter on different columns stay apart: each may need
an index of its own.
"""
from __future__ import annotations

import hashlib
import re
from functools import lru_cache

from . import sqltext
from .sqltext import Tok

VERSIONS = 12           # how many wordings of one problem are listed
_TEXT = 4000            # what the history keeps, so that ids agree with it

_OPS = re.compile(r"::|\?|[^?:]+|:")
_LISTY = {"?", ","}


def _values(toks: list[Tok]) -> list[Tok]:
    """Every value as one `?`, without its cast."""
    out: list[Tok] = []
    for tok in toks:
        if tok.kind in ("param", "num", "str"):
            out.append(Tok("value", "?"))
        elif tok.kind == "op" and ("?" in tok.text or ":" in tok.text):
            # Scrubbed text has `=?` and `?::`, read as one operator.
            for part in _OPS.findall(tok.text):
                out.append(Tok("value" if part == "?" else
                               "cast" if part == "::" else "op", part))
        elif not (tok.kind == "punct" and tok.text == ";"):
            out.append(tok)
    clean: list[Tok] = []
    i = 0
    while i < len(out):
        tok = out[i]
        if tok.kind == "cast" and clean and clean[-1].kind == "value":
            i += 1
            if i + 1 < len(out) and out[i + 1].text == ".":
                i += 2          # schema.type
            name = out[i].text if i < len(out) else ""
            i += 1
            if name in ("double", "character", "bit") and i < len(out) \
                    and out[i].word("precision", "varying"):
                i += 1
            if i < len(out) and out[i].text == "(":
                while i < len(out) and out[i].text != ")":
                    i += 1
                i += 1
            if name in ("timestamp", "time") and i + 2 < len(out) \
                    and out[i].word("with", "without") and out[i + 1].word("time"):
                i += 3
            while i < len(out) and out[i].text in ("[", "]"):
                i += 1
            continue
        clean.append(tok)
        i += 1
    return clean


def _write(toks: list[Tok]) -> str:
    """The tokens as text, with a list of values as a single value."""
    parts: list[str] = []
    for tok in toks:
        if tok.kind == "sub":
            inner = _write(tok.sub or [])
            text = "(?)" if set(inner.split()) <= _LISTY and "?" in inner \
                else f"( {inner} )"
        elif tok.kind == "qident":
            text = tok.text if re.fullmatch(r"[a-z_][a-z0-9_$]*", tok.text) \
                else f'"{tok.text}"'
        else:
            text = tok.text
        # VALUES (?), (?) is one row or many, ARRAY[?, ?] too.
        if text in ("?", "(?)") and parts[-2:] == [text, ","]:
            parts.pop()
            continue
        parts.append(text)
    return " ".join(parts)


def _cut(toks: list[Tok], *words: str) -> list[Tok]:
    """The tokens before the first of these words, at this level."""
    for i, tok in enumerate(toks):
        if tok.word(*words):
            return toks[:i]
    return toks


def _after(toks: list[Tok], word: str) -> list[Tok] | None:
    for i, tok in enumerate(toks):
        if tok.word(word):
            return toks[i:]
    return None


def _unwrap(toks: list[Tok]) -> list[Tok]:
    while len(toks) == 1 and toks[0].kind == "sub":
        toks = toks[0].sub or []
    return toks


def _first_block(toks: list[Tok]) -> list[Tok] | None:
    """The body of the first `WITH name AS (...)`, when it is a query over
    more than one table. A simple block ("who is asking") says nothing
    about the work the rest does."""
    for i, tok in enumerate(toks[1:], 1):
        if tok.word("as"):
            body = next((x for x in toks[i + 1:i + 4] if x.kind == "sub"), None)
            body = _unwrap(body.sub or []) if body else []
            source = _after(body, "from")
            if not body or not body[0].word("select") or source is None:
                return None
            source = _cut(source, "where", "group", "order", "limit")
            many = any(x.word("join") or x.text == "," for x in source)
            return body if many else None
        if i > 4:
            return None
    return None


@lru_cache(maxsize=4096)
def keys(text: str) -> tuple[str, str]:
    """(shape, work) of a scrubbed statement."""
    toks = _unwrap(sqltext._nest(_values(sqltext.tokens(text))))  # noqa: SLF001
    shape = _write(toks)
    work = shape
    if toks and not any(x.word("union", "intersect", "except") for x in toks):
        first = toks[0].text
        if first == "with":
            block = _first_block(toks)
            if block is not None:
                work = "with " + _write(_cut(block, "where", "group", "having",
                                             "order", "limit"))
        elif first == "select":
            rest = _after(toks, "from")
            if rest is not None:
                work = "read " + _write(_cut(rest, "group", "having", "window",
                                             "order", "limit", "offset", "fetch", "for"))
        elif first == "update":
            rest = _after(toks, "where")
            work = f"change {_write(_cut(toks, 'set'))} {_write(_cut(rest or [], 'returning'))}"
        elif first == "insert" and any(x.word("values") for x in toks):
            table = []
            for x in toks:
                if x.kind == "sub" or x.word("values"):
                    break
                table.append(x)
            work = "add " + _write(table)
    return shape, work


def issue_id(db: str, work: str) -> str:
    return hashlib.sha256(f"{db}\0{work}".encode()).hexdigest()[:16]


def id_of(db: str, query: str) -> str:
    return issue_id(db, keys(sqltext.scrub(query, _TEXT))[1])


def headline(text: str) -> str:
    """The statement with a long list of columns left out, so that what it
    reads from comes first."""
    depth, start, level = 0, None, None
    spans = []
    first = sqltext.first_word(text)
    begin = {"select": ("select",), "with": ("select",), "update": ("set",)}.get(first, ())
    end = "where" if first == "update" else "from"
    for m in sqltext._TOKEN.finditer(text):  # noqa: SLF001
        kind, word = m.lastgroup, m.group().lower()
        if kind == "punct" and word == "(":
            depth += 1
        elif kind == "punct" and word == ")":
            depth -= 1
        elif kind == "ident" and start is None and word in begin:
            start, level = m.end(), depth
        elif kind == "ident" and start is not None and word == end and depth == level:
            spans.append((start, m.start()))
            break
    for a, b in spans:
        if b - a > 60:
            text = f"{text[:a]} … {text[b:]}"
    return text


def difference(texts: list[str]) -> list[str]:
    """What is particular to each of these, from where they part."""
    words = [x.split(" ") for x in texts]
    same = 0
    while all(len(w) > same for w in words) and len({w[same] for w in words}) == 1:
        same += 1
    # A little of what they share, to see where in the statement it is.
    back = max(0, same - 4)
    return [("… " if back else "") + (" ".join(w[back:]) or "(ends here)") for w in words]


def group(rows: list[dict]) -> list[dict]:
    """Statements (as `perf.merge_statements` returns them) by the work
    they do, the one that takes the most time first."""
    out: dict[str, dict] = {}
    for r in rows:
        text = sqltext.scrub(r["query"], _TEXT)
        shape, work = keys(text)
        g = out.setdefault(issue_id(r["db"], work), {"db": r["db"], "shapes": {}})
        v = g["shapes"].get(shape)
        if v is None:
            v = g["shapes"][shape] = {"query": text, "qids": [], "logins": [], "nodes": [],
                                      "calls": 0, "total_ms": 0.0, "rows": 0,
                                      "hit": 0, "read": 0}
        v["qids"].append(r["qid"])
        for k in ("calls", "total_ms", "rows", "hit", "read"):
            v[k] += r.get(k) or 0
        for k in ("logins", "nodes"):
            v[k] += [x for x in r.get(k) or [] if x not in v[k]]
    issues = []
    for iid, g in out.items():
        versions = sorted(g["shapes"].values(), key=lambda v: -v["total_ms"])
        for v in versions:
            v["mean_ms"] = v["total_ms"] / max(v["calls"], 1)
        one = {"id": iid, "db": g["db"], "query": versions[0]["query"],
               "versions": versions, "logins": [], "nodes": [],
               "qids": [q for v in versions for q in v["qids"]],
               "slowest_ms": max(v["mean_ms"] for v in versions)}
        for k in ("calls", "total_ms", "rows", "hit", "read"):
            one[k] = sum(v[k] for v in versions)
        for k in ("logins", "nodes"):
            for v in versions:
                one[k] += [x for x in v[k] if x not in one[k]]
        one["mean_ms"] = one["total_ms"] / max(one["calls"], 1)
        issues.append(one)
    return sorted(issues, key=lambda x: -x["total_ms"])


def view(x: dict, total: float) -> dict:
    """What the browser gets for one problem."""
    touched = x["hit"] + x["read"]
    shown = x["versions"][:VERSIONS]
    parts = difference([v["query"] for v in shown]) if len(shown) > 1 else []
    return {
        "id": x["id"], "db": x["db"], "query": x["query"],
        "title": headline(x["query"])[:400],
        "calls": x["calls"], "mean_ms": round(x["mean_ms"], 3),
        "slowest_ms": round(x["slowest_ms"], 3),
        "total_ms": round(x["total_ms"], 1),
        "share": round(x["total_ms"] / total, 4) if total else 0,
        "rows": round(x["rows"] / max(x["calls"], 1), 1),
        "cached": round(x["hit"] / touched, 4) if touched else None,
        "logins": x["logins"], "nodes": x["nodes"],
        "version_count": len(x["versions"]),
        "versions": [{"query": v["query"], "part": part[:300], "calls": v["calls"],
                      "mean_ms": round(v["mean_ms"], 3),
                      "total_ms": round(v["total_ms"], 1)}
                     for v, part in zip(shown, parts)]}
