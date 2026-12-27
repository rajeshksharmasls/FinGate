"""SQL guard for erp_run_sql (the analytics agent).

The query is not parsed with regexes. It is compiled by SQLite itself against an EMPTY in-memory copy of the ERP schema, with an
authorizer callback: SQLite reports every table and column the statement would read, after resolving aliases, quoted identifiers,
CTEs, subqueries, views and function arguments. That is the only reliable way to know what a query touches. Rules (policy.yaml sql.*):

  * exactly one statement, and it is a SELECT or WITH ... SELECT
  * no `*` (named columns only; count(*) is fine)
  * only allowed tables; never a denied column (bank, tax, contact), wherever it appears in the query
  * no PRAGMA, ATTACH, writes, or anything else the authorizer reports that is not a read
"""
from __future__ import annotations

import re
import sqlite3

from arvenza.config import DATA

_SCHEMA_DB = DATA / "erp" / "arvenza_erp.sqlite"


def _schema_sql() -> list[str]:
    con = sqlite3.connect(f"file:{_SCHEMA_DB}?mode=ro", uri=True)
    try:
        return [r[0] for r in con.execute("select sql from sqlite_master where sql is not null and name not like 'sqlite_%'")]
    finally:
        con.close()


_SCHEMA = _schema_sql()


def _schema_names() -> set[str]:
    con = sqlite3.connect(f"file:{_SCHEMA_DB}?mode=ro", uri=True)
    try:
        return {r[0].lower() for r in con.execute("select name from sqlite_master")}
    finally:
        con.close()


_SCHEMA_NAMES = _schema_names()
_CTE = re.compile(r"(?:\bwith(?:\s+recursive)?|,)\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\([^()]*\)\s*)?as\s*(?:(?:not\s+)?materialized\s*)?\(", re.I)


def _strip(q: str) -> str:
    """The query without comments and string literals (identifiers in double quotes / brackets / backticks are kept, unquoted)."""
    out, i, n = [], 0, len(q)
    while i < n:
        c = q[i]
        if q.startswith("--", i):
            j = q.find("\n", i)
            i = n if j < 0 else j
            out.append(" ")
        elif q.startswith("/*", i):
            j = q.find("*/", i + 2)
            i = n if j < 0 else j + 2
            out.append(" ")
        elif c == "'":
            j = i + 1
            while j < n:
                if q[j] == "'" and q[j + 1:j + 2] == "'":
                    j += 2
                    continue
                if q[j] == "'":
                    break
                j += 1
            out.append("''")
            i = j + 1
        elif c in '"`[':
            close = {"\"": "\"", "`": "`", "[": "]"}[c]
            j = q.find(close, i + 1)
            j = n if j < 0 else j
            out.append(" " + q[i + 1:j] + " ")
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


_STAR = re.compile(r"(?:\bselect|\bdistinct|\ball|,|\.)\s*\*", re.I)


class SqlGuard:
    def __init__(self, policy: dict):
        self.allowed_tables = {t.lower() for t in policy.get("allowed_tables", [])}
        self.denied_columns = {c.lower() for c in policy.get("denied_columns", [])}
        self.denied_qualified = {c.lower() for c in policy.get("denied_table_columns", [])}     # "vendors.address"
        self.max_len = int(policy.get("max_query_chars", 4000))

    def check(self, query: str) -> str | None:
        """None when the query is allowed, else the reason it is refused."""
        if not isinstance(query, str) or not query.strip():
            return "an empty query"
        if len(query) > self.max_len:
            return f"the query is longer than {self.max_len} characters"
        bare = _strip(query).strip()
        body = bare.rstrip().rstrip(";").strip()
        if ";" in body:
            return "only one statement is allowed"
        if not re.match(r"^(select|with)\b", body, re.I):
            return "only read-only SELECT (or WITH ... SELECT) queries are allowed"
        if _STAR.search(body):
            return "name the columns you need: SELECT * is not allowed"
        for word in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", body):
            w = word.lower()
            if w in self.denied_columns:
                return f"column {word} is confidential (bank, tax or contact data) and not available to analytics"
        # count(*) over a CTE is reported as a read of a "table" with the CTE's name and no column. The CTE's own reads are still checked.
        ctes = {n.lower() for n in _CTE.findall(body)} - _SCHEMA_NAMES
        ctes = {n for n in ctes if not n.startswith(("sqlite_", "pragma_"))}
        problems: list[str] = []

        def auth(action, arg1, arg2, dbname, source):
            if action == sqlite3.SQLITE_SELECT:
                return sqlite3.SQLITE_OK
            if action == sqlite3.SQLITE_READ:
                table, col = (arg1 or "").lower(), (arg2 or "").lower()
                if not col and table in ctes:
                    return sqlite3.SQLITE_OK
                if table not in self.allowed_tables:
                    problems.append(f"table {arg1} is not available to analytics")
                    return sqlite3.SQLITE_DENY
                if col in self.denied_columns or f"{table}.{col}" in self.denied_qualified:
                    problems.append(f"column {arg1}.{arg2} is confidential and not available to analytics")
                    return sqlite3.SQLITE_DENY
                return sqlite3.SQLITE_OK
            if action == sqlite3.SQLITE_FUNCTION:
                if (arg2 or "").lower() in {"load_extension", "readfile", "writefile", "edit", "fts3_tokenizer"}:
                    problems.append(f"function {arg2} is not allowed")
                    return sqlite3.SQLITE_DENY
                return sqlite3.SQLITE_OK
            if action == getattr(sqlite3, "SQLITE_RECURSIVE", 33):
                return sqlite3.SQLITE_OK
            problems.append("only reads are allowed (no writes, PRAGMA, ATTACH or schema changes)")
            return sqlite3.SQLITE_DENY

        con = sqlite3.connect(":memory:")
        try:
            for s in _SCHEMA:
                con.execute(s)
            con.set_authorizer(auth)
            try:
                con.execute("EXPLAIN " + query.strip().rstrip(";"))      # compile only: nothing runs against real data
            except sqlite3.Warning:
                return "only one statement is allowed"
            except sqlite3.Error as e:
                if problems:
                    return problems[0]
                return f"the query does not compile: {e}"
        finally:
            con.close()
        if problems:
            return problems[0]
        tables_named = {w.lower() for w in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", body)}
        hidden = tables_named & {"vendor_bank_accounts", "vendor_contacts", "vendor_bank_change_requests", "sqlite_master", "sqlite_schema"}
        hidden -= self.allowed_tables
        if hidden:
            return f"table {sorted(hidden)[0]} is not available to analytics"
        return None
