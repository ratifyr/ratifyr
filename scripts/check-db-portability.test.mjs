// node --test scripts/check-db-portability.test.mjs -- the database portability guard's rules on synthetic files.
import assert from "node:assert/strict";
import { test } from "node:test";
import { KEYWORDS, scanFile } from "./check-db-portability.mjs";

const STORE = "agent/src/some_store.py";
// One string per keyword rule that trips that rule and no other.
const SAMPLES = {
  "ON CONFLICT": "INSERT INTO t (a) VALUES (%s) ON CONFLICT (a) DO NOTHING",
  RETURNING: "INSERT INTO t (a) VALUES (%s) RETURNING id",
  "pg_": "SELECT pg_try_advisory_lock(%s)",
  "::": "SELECT %s::uuid",
  "set_config(": "SELECT set_config('app.org', %s, true)",
  citext: "ALTER TABLE t ALTER COLUMN a TYPE citext",
  LIMIT: "SELECT a FROM t ORDER BY a LIMIT 1",
  ILIKE: "SELECT a FROM t WHERE a ILIKE %s",
  "DISTINCT ON": "SELECT DISTINCT ON (a) a, b FROM t",
  "= ANY(": "SELECT a FROM t WHERE id = ANY(%s)",
  jsonb: "SELECT jsonb_set(a, '{b}', %s) FROM t",
  string_agg: "SELECT STRING_AGG(a, ',') FROM t",
  MERGE: "MERGE dbo.t AS t USING x AS s ON t.a = s.a",
  HOLDLOCK: "SELECT a FROM t WITH (HOLDLOCK)",
  TOP: "SELECT TOP (1) a FROM t",
  SYSUTCDATETIME: "UPDATE t SET at = SYSUTCDATETIME()",
  "sp_": "EXEC sp_getapplock @Resource = %s",
  "ISNULL(": "SELECT ISNULL(a, 0) FROM t",
  ISJSON: "SELECT a FROM t WHERE ISJSON(a) = 1",
  JSON_VALUE: "SELECT JSON_VALUE(a, '$.b') FROM t",
  TRY_CAST: "SELECT TRY_CAST(a AS INT) FROM t",
  "OUTPUT INSERTED": "INSERT INTO t (a) OUTPUT INSERTED.id VALUES (%s)",
  NVARCHAR: "SELECT CAST(a AS NVARCHAR(50)) FROM t",
};

test("every keyword rule has a sample, and each sample in a store module is one finding of that rule", () => {
  assert.deepEqual(Object.keys(SAMPLES).sort(), KEYWORDS.map(([label]) => label).sort());
  for (const [label, sql] of Object.entries(SAMPLES)) {
    assert.deepEqual(scanFile(STORE, `x = 1\n_SQL = "${sql}"\n`), [`${STORE}:2: ${label} in a string`], label);
  }
});

test("a driver import is one finding outside the driver files, in any import form", () => {
  for (const line of ["import pyodbc", "from psycopg import sql", "    from psycopg_pool import ConnectionPool"]) {
    assert.deepEqual(scanFile(STORE, `x = 1\n${line}\n`), [`${STORE}:2: driver import: ${line.trim()}`], line);
  }
  assert.deepEqual(scanFile(STORE, "import pyodbc_like_name\nimportant = 'from pyodbc'\n"), []);
});

test("an allowed file is not flagged", () => {
  for (const rel of ["agent/src/db/pool.py", "agent/src/db/conn.py", "agent/src/checkpoint.py", "agent/src/move_from_sqlserver.py"]) {
    assert.deepEqual(scanFile(rel, 'import pyodbc\nimport psycopg\n_SQL = "MERGE dbo.t WITH (HOLDLOCK)"\n'), [], rel);
  }
  assert.deepEqual(scanFile("agent/src/db/dialect.py", '_SQL = "SELECT pg_try_advisory_lock(%s)"\n'), []);
  assert.equal(scanFile("agent/src/db/dialect.py", "import pyodbc\n").length, 1, "dialect.py may hold SQL, not a driver");
});

test("comments and docstrings are prose, never flagged", () => {
  const src = [
    '"""Module docstring: MERGE WITH (HOLDLOCK), SYSUTCDATETIME(), import pyodbc."""',
    "# MERGE dbo.t WITH (HOLDLOCK) -- a comment",
    "x = 1  # ON CONFLICT ... RETURNING id; don't write \"MERGE\" here",
    "# import pyodbc",
    "class Store:",
    '    """Upserts with MERGE; see repo_test_config.set_config(owner, repo)."""',
    "",
    "    def put(self, a: int,",
    "            b: str) -> None:",
    "        '''Uses ISNULL( and TOP n.'''",
    "        return None",
  ].join("\n");
  assert.deepEqual(scanFile(STORE, src), []);
});

test("measured false-positive shapes stay unflagged", () => {
  const src = [
    'label = f"{node} :: {test}"',
    'host = "[::1]"',
    "addr = 'http://[::1]:8080'",
    'prose = "merge the branch, returning a value; the top result"',
    'name = "repo_test_config.set_config"',
    'tsp = "wasp_x grasp_y"',
    'rule = "a claim ACROSS A RANGE or an ABSENCE OF A LIMIT (unbounded)"',
  ].join("\n");
  assert.deepEqual(scanFile(STORE, src), []);
});

test("strings are tokenized as Python does: prefixes, triple quotes, escapes, a # inside a string", () => {
  const src = [
    "a = 1",
    'b = rb"x" + f"MERGE {t}"',
    'c = "say \\"hi\\" # then RETURNING id"',
    "d = (",
    "    '''",
    "    SELECT TOP (1) a",
    "    '''",
    ")",
    "e = 'it\\'s'  # an escaped quote does not end the string, so this MERGE is a comment",
  ].join("\n");
  assert.deepEqual(scanFile(STORE, src), [
    `${STORE}:2: MERGE in a string`,
    `${STORE}:3: RETURNING in a string`,
    `${STORE}:6: TOP in a string`,
  ]);
});
