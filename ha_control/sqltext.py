"""Reading SQL text: hiding its values, and finding what it filters on.

Two small jobs, both on statements the databases report (never on SQL
that is going to be run):

* `scrub` hides every literal. A running statement holds the values an
  application sent - a patient's name, an e-mail address - and the
  console has no business showing them. `pg_stat_statements` already
  replaces values with `$1`, but not in every kind of statement.
* `predicates` finds, per table, the columns a statement compares,
  joins and sorts on. That is what an index recommendation starts from.

The parser is deliberately modest. It understands the shape of
ordinary application SQL and gives up on what it does not recognise: a
missed recommendation costs nothing, a wrong one costs an index.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

_TOKEN = re.compile(r"""
    (?P<comment>--[^\n]*|/\*.*?(?:\*/|\Z))
  | (?P<estr>[eE]'(?:[^'\\]|\\.|'')*(?:'|\Z))
  | (?P<str>(?:[uU]&|[bBxXnN])?'(?:[^']|'')*(?:'|\Z))
  | (?P<dollar>\$(?P<tag>[A-Za-z_]\w*)?\$.*?(?:\$(?P=tag)\$|\Z))
  | (?P<dollar2>\$\$.*?(?:\$\$|\Z))
  | (?P<param>\$\d+)
  | (?P<qident>"(?:[^"]|"")*(?:"|\Z))
  | (?P<num>(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?)
  | (?P<ident>[^\W\d][\w$]*)
  | (?P<cast>::)
  | (?P<op><=|>=|<>|!=|\|\||->>|->|@>|<@|[-+*/<>=~!@\#%^&|`?:]+)
  | (?P<punct>[(),.;\[\]])
  | (?P<ws>\s+)
  | (?P<other>.)
""", re.X | re.S)

# Statements that only read or write rows. Everything else (ALTER ROLE
# ... PASSWORD, CREATE, COPY, SET) is never shown.
READS_ROWS = ("select", "insert", "update", "delete", "merge", "with",
              "values", "table")


@dataclass
class Tok:
    kind: str       # ident | qident | param | num | str | op | punct | cast | sub
    text: str       # identifiers folded the way PostgreSQL folds them
    sub: list | None = None

    def word(self, *words: str) -> bool:
        return self.kind == "ident" and self.text in words

    @property
    def is_name(self) -> bool:
        return self.kind in ("ident", "qident")


def tokens(sql: str) -> list[Tok]:
    out = []
    for m in _TOKEN.finditer(sql):
        kind = m.lastgroup or "other"
        text = m.group()
        if kind in ("ws", "comment"):
            continue
        if kind in ("estr", "str", "dollar", "dollar2", "tag"):
            out.append(Tok("str", "'…'"))
        elif kind == "qident":
            out.append(Tok("qident", text.strip('"').replace('""', '"')))
        elif kind == "ident":
            out.append(Tok("ident", text.lower()))
        else:
            out.append(Tok(kind, text))
    return out


def first_word(sql: str) -> str:
    for tok in tokens(sql[:4000]):
        if tok.kind == "punct" and tok.text == "(":
            continue
        return tok.text if tok.kind == "ident" else ""
    return ""


def shows_rows_only(sql: str) -> bool:
    return first_word(sql) in READS_ROWS


def scrub(sql: str, limit: int = 2000) -> str:
    """The statement with every literal replaced, on one line."""
    sql = sql or ""
    # `\\'` ends a string or escapes the quote, depending on a session
    # setting nobody can see here. Show nothing from there on.
    doubt = sql.find("\\'")
    if doubt >= 0:
        sql = sql[:doubt]       # the open string is hidden as a whole
    out = []
    for m in _TOKEN.finditer(sql):
        kind = m.lastgroup
        if kind == "comment":
            out.append(" ")     # a comment can hold anything
        elif kind in ("estr", "str", "dollar", "dollar2", "tag"):
            out.append("'…'")
        elif kind == "num":
            out.append("?")
        elif kind == "ws":
            out.append(" ")
        else:
            out.append(m.group())
    text = re.sub(r"\s+", " ", "".join(out)).strip()
    return text if len(text) <= limit else text[:limit] + " …"


# ---------------------------------------------------------------------------
# What a statement filters on
# ---------------------------------------------------------------------------

@dataclass
class TableUse:
    """How one statement uses one table."""
    schema: str | None
    name: str
    eq: list[str] = field(default_factory=list)      # col = $1, col IN (...)
    ranges: list[str] = field(default_factory=list)  # col > $1, BETWEEN
    joins: list[str] = field(default_factory=list)   # col = other.col
    sort: list[str] = field(default_factory=list)    # ORDER BY, one table


_STOP = ("group", "order", "limit", "offset", "having", "window", "fetch",
         "for", "returning", "union", "intersect", "except", "on", "when")
_JOIN_WORDS = ("join", "inner", "left", "right", "full", "outer", "cross",
               "natural", "lateral")
_NOT_ALIAS = set(_STOP) | set(_JOIN_WORDS) | {
    "where", "set", "using", "values", "select", "from", "as", "only",
    "tablesample", "with", "default"}


def _nest(toks: list[Tok]) -> list[Tok]:
    """Fold every parenthesised group into one `sub` token."""
    stack: list[list[Tok]] = [[]]
    for tok in toks:
        if tok.kind == "punct" and tok.text == "(":
            stack.append([])
        elif tok.kind == "punct" and tok.text == ")":
            if len(stack) == 1:
                continue
            body = stack.pop()
            stack[-1].append(Tok("sub", "()", body))
        else:
            stack[-1].append(tok)
    while len(stack) > 1:           # cut-off text
        body = stack.pop()
        stack[-1].append(Tok("sub", "()", body))
    return stack[0]


def _is_query(sub: list[Tok]) -> bool:
    while len(sub) == 1 and sub[0].kind == "sub":
        sub = sub[0].sub or []
    return bool(sub) and sub[0].word("select", "with", "insert", "update",
                                     "delete")


def _split(toks: list[Tok], *words: str) -> list[list[Tok]]:
    parts: list[list[Tok]] = [[]]
    for tok in toks:
        if tok.word(*words):
            parts.append([])
        else:
            parts[-1].append(tok)
    return parts


def _table_ref(toks: list[Tok], i: int, scope: dict, ctes: set) -> int:
    """Read `[only] [schema.]name [as] [alias]` at i into the scope."""
    if i < len(toks) and toks[i].word("only", "lateral"):
        i += 1
    if i >= len(toks):
        return i
    if toks[i].kind == "sub":       # a subquery: an alias with no table
        i += 1
        use = None
    elif toks[i].is_name:
        schema, name = None, toks[i].text
        i += 1
        if i + 1 < len(toks) and toks[i].text == "." and toks[i + 1].is_name:
            schema, name = name, toks[i + 1].text
            i += 2
        if i < len(toks) and toks[i].kind == "sub":   # a function call
            i += 1
            use = None
        else:
            use = None if (schema is None and name in ctes) \
                else TableUse(schema, name)
            scope.setdefault(name, use)
    else:
        return i + 1
    if i < len(toks) and toks[i].word("as"):
        i += 1
    if i < len(toks) and toks[i].is_name and not (
            toks[i].kind == "ident" and toks[i].text in _NOT_ALIAS):
        if use is not None and scope.get(use.name) is use:
            scope.pop(use.name)
        scope[toks[i].text] = use
        i += 1
    elif use is None:
        scope.setdefault(f"?{i}", None)
    return i


def _column(toks: list[Tok]) -> tuple[str | None, str] | None:
    """`col` or `alias.col`, and nothing else (a wrapped column - a cast,
    lower(col), col + 1 - cannot use a plain index)."""
    if len(toks) == 1 and toks[0].is_name:
        return None, toks[0].text
    if len(toks) == 3 and toks[0].is_name and toks[1].text == "." \
            and toks[2].is_name:
        return toks[0].text, toks[2].text
    if len(toks) == 5 and all(x.is_name for x in toks[::2]) \
            and toks[1].text == toks[3].text == ".":
        return toks[2].text, toks[4].text
    return None


_VALUE_WORDS = ("now", "current_date", "current_timestamp", "localtimestamp",
                "interval", "date", "timestamp", "timestamptz", "true",
                "false", "array", "uuid", "text", "varchar", "int", "integer",
                "bigint", "numeric", "any", "at", "time", "zone")


def _is_value(toks: list[Tok]) -> bool:
    """A parameter or constant, possibly cast or shifted by an interval."""
    if not toks:
        return False
    after_cast = False
    for tok in toks:
        if tok.kind == "sub":
            if _is_query(tok.sub or []) or (tok.sub and not _is_list(tok.sub)):
                return False
        elif tok.kind == "qident":
            return False
        elif tok.kind == "ident" and tok.text not in _VALUE_WORDS \
                and not after_cast:
            return False
        after_cast = tok.kind == "cast" or (
            after_cast and tok.kind in ("ident",) )
    return True


def _is_list(toks: list[Tok]) -> bool:
    return all(_is_value(part) for part in _commas(toks) if part)


def _commas(toks: list[Tok]) -> list[list[Tok]]:
    parts: list[list[Tok]] = [[]]
    for tok in toks:
        if tok.kind == "punct" and tok.text == ",":
            parts.append([])
        else:
            parts[-1].append(tok)
    return parts


def _conjuncts(toks: list[Tok]) -> list[list[Tok]]:
    """Split on AND, keeping `BETWEEN a AND b` together."""
    out: list[list[Tok]] = [[]]
    between = False
    for tok in toks:
        if tok.word("between"):
            between = True
        if tok.word("and"):
            if between:
                between = False
                out[-1].append(tok)
            else:
                out.append([])
            continue
        out[-1].append(tok)
    return [c for c in out if c]


def _condition(toks: list[Tok], note) -> None:
    for c in _conjuncts(toks):
        if len(c) == 1 and c[0].kind == "sub" and not _is_query(c[0].sub or []):
            _condition(c[0].sub or [], note)
            continue
        if any(x.word("or", "not", "case", "is", "like", "ilike", "similar")
               for x in c):
            continue
        ops = [i for i, x in enumerate(c) if x.kind == "op"
               and x.text in ("=", "<", ">", "<=", ">=")]
        words = [i for i, x in enumerate(c) if x.word("in", "between")]
        if len(ops) == 1 and not words:
            i = ops[0]
            left, right = _column(c[:i]), _column(c[i + 1:])
            op = c[i].text
            if left and right and not _is_value(c[i + 1:]) \
                    and not _is_value(c[:i]):
                if op == "=":
                    note("join", left)
                    note("join", right)
            elif left and _is_value(c[i + 1:]):
                note("eq" if op == "=" else "range", left)
            elif right and _is_value(c[:i]):
                note("eq" if op == "=" else "range", right)
        elif len(words) == 1 and not ops:
            i = words[0]
            col = _column(c[:i])
            if not col:
                continue
            if c[i].text == "between":
                if all(_is_value(p) for p in _split(c[i + 1:], "and")):
                    note("range", col)
            elif len(c) == i + 2 and c[i + 1].kind == "sub" \
                    and not _is_query(c[i + 1].sub or []) \
                    and _is_list(c[i + 1].sub or []):
                note("eq", col)


def _scope(toks: list[Tok], ctes: set, columns_of, out: list[TableUse]) -> None:
    """One SELECT / UPDATE / DELETE, without its subqueries."""
    scope: dict[str, TableUse | None] = {}
    conds: list[list[Tok]] = []
    sort: list[Tok] = []
    i, mode = 0, None
    while i < len(toks):
        tok = toks[i]
        if tok.word("from", "join") or (tok.word("update") and i == 0) or (
                tok.word("using") and mode != "join"):
            mode = "from" if tok.text != "join" else "join"
            i = _table_ref(toks, i + 1, scope, ctes)
            continue
        if mode == "from" and tok.text == "," and tok.kind == "punct":
            i = _table_ref(toks, i + 1, scope, ctes)
            continue
        if tok.word("on", "where"):
            j = i + 1
            while j < len(toks) and not (
                    toks[j].kind == "ident" and toks[j].text in
                    (*_STOP, *_JOIN_WORDS, "where")):
                j += 1
            conds.append(toks[i + 1:j])
            mode = "where" if tok.text == "where" else "from"
            i = j
            continue
        if tok.word("order") and i + 1 < len(toks) and toks[i + 1].word("by"):
            j = i + 2
            while j < len(toks) and not toks[j].word(
                    "limit", "offset", "fetch", "for", "union", "returning"):
                j += 1
            sort = toks[i + 2:j]
            i = j
            continue
        if tok.word("set", "group", "having", "returning", "values"):
            mode = None
        i += 1

    tables = [u for u in scope.values() if u is not None]

    def owner(col) -> TableUse | None:
        alias, name = col
        if alias is not None:
            return scope.get(alias)
        if len(scope) == 1:
            return next(iter(scope.values()))
        # An unqualified column in a join: only when exactly one table
        # has it, and every table in the scope is known.
        if None in scope.values():
            return None
        have = [u for u in tables if name in (columns_of(u.schema, u.name) or ())]
        return have[0] if len(have) == 1 else None

    def note(kind: str, col) -> None:
        use = owner(col)
        if use is None:
            return
        dest = {"eq": use.eq, "range": use.ranges, "join": use.joins}[kind]
        if col[1] not in dest:
            dest.append(col[1])

    for c in conds:
        _condition(c, note)
    if sort and len(scope) == 1 and tables:
        dirs = set()
        cols = []
        for part in _commas(sort):
            down = bool(part) and part[-1].word("desc")
            if part and part[-1].word("asc", "desc"):
                part = part[:-1]
            col = _column(part)
            if col is None:
                cols = []
                break
            cols.append(col[1])
            dirs.add(down)
        if len(dirs) == 1:      # one index serves one direction (either way)
            tables[0].sort = cols
    out.extend(tables)


def predicates(sql: str, columns_of=lambda schema, name: None) -> list[TableUse]:
    """Every table a statement reads by, with the columns it uses.

    `columns_of(schema, name)` answers the column names of a table, for
    unqualified columns in a join.
    """
    out: list[TableUse] = []
    top = _nest(tokens(sql))

    def walk(toks: list[Tok], ctes: set) -> None:
        names = set(ctes)
        if toks and toks[0].word("with"):
            for i, tok in enumerate(toks):
                if tok.is_name and i + 1 < len(toks):
                    j = i + 1
                    if toks[j].kind == "sub" and j + 1 < len(toks):
                        j += 1
                    if toks[j].word("as"):
                        names.add(tok.text)
                if tok.word("select", "insert", "update", "delete") and i:
                    main = toks[i:]
                    break
            else:
                main = []
            for tok in toks[:len(toks) - len(main)]:
                if tok.kind == "sub":
                    walk(tok.sub or [], names)
            toks = main
        for part in _split(toks, "union", "intersect", "except"):
            if part and part[0].word("all", "distinct"):
                part = part[1:]
            if part and part[0].word("select", "update", "delete", "insert"):
                if part[0].word("insert"):
                    at = next((i for i, x in enumerate(part)
                               if x.word("select")), None)
                    if at is None:
                        continue
                    part = part[at:]
                _scope(part, names, columns_of, out)
            for tok in part:
                if tok.kind == "sub":
                    nested(tok.sub or [], names)

    def nested(toks: list[Tok], names: set) -> None:
        if _is_query(toks):
            walk(toks, names)
        else:
            for tok in toks:
                if tok.kind == "sub":
                    nested(tok.sub or [], names)

    walk(top, set())
    return out
