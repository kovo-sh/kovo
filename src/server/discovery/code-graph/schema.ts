/**
 * SQLite DDL for the code graph (`STRICT` tables; Flash-native `defs(path, line, kind)` columns so `kovo-graph sql`
 * reads like `rg -n` output). Bulk-loaded with journaling off, then switched to `journal_mode=DELETE` so the finished
 * file opens `readOnly` from a read-only directory with no `-wal` / `-shm` siblings.
 */

import type { SQLOutputValue } from 'node:sqlite'
import type { ExtractedFile } from './types.ts'

export const CODE_GRAPH_SCHEMA_SQL = `
PRAGMA user_version = 2;
PRAGMA journal_mode = OFF;
PRAGMA synchronous = OFF;

CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT, WITHOUT ROWID;

CREATE TABLE files(
  id           INTEGER PRIMARY KEY,
  path         TEXT    NOT NULL UNIQUE,
  grammar      TEXT    NOT NULL,
  lines        INTEGER NOT NULL,
  sha1         TEXT    NOT NULL,
  parse_errors INTEGER NOT NULL
) STRICT;

CREATE TABLE defs(
  id         INTEGER PRIMARY KEY,
  file_id    INTEGER NOT NULL REFERENCES files(id),
  parent_id  INTEGER REFERENCES defs(id),
  path       TEXT    NOT NULL,
  name       TEXT    NOT NULL,
  name_via   TEXT    NOT NULL CHECK (name_via IN ('name','binder')),
  qualname   TEXT    NOT NULL,
  owner      TEXT,
  is_local   INTEGER NOT NULL CHECK (is_local IN (0,1)),
  kind       TEXT    NOT NULL,
  callable   INTEGER NOT NULL CHECK (callable IN (0,1)),
  start_line INTEGER NOT NULL,
  line       INTEGER NOT NULL,
  end_line   INTEGER NOT NULL
) STRICT;

CREATE TABLE calls(
  id            INTEGER PRIMARY KEY,
  file_id       INTEGER NOT NULL REFERENCES files(id),
  caller_id     INTEGER REFERENCES defs(id),
  line          INTEGER NOT NULL,
  callee        TEXT    NOT NULL,
  receiver      TEXT,
  receiver_kind TEXT    NOT NULL CHECK (receiver_kind IN ('none','self','self_field','name','expr')),
  receiver_name TEXT,
  node_type     TEXT    NOT NULL
) STRICT;

CREATE TABLE header_refs(
  id     INTEGER PRIMARY KEY,
  def_id INTEGER NOT NULL REFERENCES defs(id),
  role   TEXT    NOT NULL CHECK (role IN ('decoration','heritage')),
  head   TEXT    NOT NULL,
  via    TEXT    NOT NULL,
  line   INTEGER NOT NULL
) STRICT;

CREATE TABLE typed_bindings(
  id        INTEGER PRIMARY KEY,
  scope_id  INTEGER NOT NULL REFERENCES defs(id),
  name      TEXT    NOT NULL,
  type_head TEXT    NOT NULL,
  line      INTEGER NOT NULL
) STRICT;

CREATE TABLE imports(
  id               INTEGER PRIMARY KEY,
  file_id          INTEGER NOT NULL REFERENCES files(id),
  line             INTEGER NOT NULL,
  bound            TEXT    NOT NULL,
  specifier        TEXT    NOT NULL,
  resolved_file_id INTEGER REFERENCES files(id)
) STRICT;

CREATE TABLE call_edges(
  caller_id INTEGER,
  call_id   INTEGER NOT NULL REFERENCES calls(id),
  target_id INTEGER NOT NULL REFERENCES defs(id),
  tier      TEXT    NOT NULL,
  rank      INTEGER NOT NULL,
  n         INTEGER NOT NULL
) STRICT;

CREATE TABLE name_counts(
  name      TEXT    NOT NULL,
  owned     INTEGER NOT NULL,
  target_id INTEGER NOT NULL,
  cnt       INTEGER NOT NULL,
  PRIMARY KEY (name, owned)
) STRICT, WITHOUT ROWID;

-- Source the graph does not (fully) hold: paths the walk or parser left out (one JSON array in \`meta\`), and indexed
-- files whose syntax-error regions were not extracted.
CREATE VIEW coverage_gaps AS
  SELECT j.value ->> 'path' AS path, j.value ->> 'reason' AS reason, j.value ->> 'detail' AS detail
  FROM meta, json_each(meta.value) j WHERE meta.key = 'skipped'
  UNION ALL
  SELECT path, 'syntax_errors', parse_errors || ' region(s) not extracted' FROM files WHERE parse_errors > 0;
`

export const CODE_GRAPH_INDEX_SQL = `
CREATE INDEX defs_name      ON defs(name, is_local);
CREATE INDEX defs_owner     ON defs(owner, name);
CREATE INDEX defs_qualname  ON defs(qualname);
CREATE INDEX defs_path      ON defs(path, start_line, end_line);
CREATE INDEX defs_parent    ON defs(parent_id);
CREATE INDEX calls_callee   ON calls(callee);
CREATE INDEX calls_caller   ON calls(caller_id);
CREATE INDEX header_refs_head ON header_refs(role, head);
CREATE INDEX header_refs_def  ON header_refs(def_id);
CREATE INDEX typed_bindings_name ON typed_bindings(name, scope_id);
CREATE INDEX imports_bound  ON imports(file_id, bound);
CREATE INDEX call_edges_target ON call_edges(target_id, rank);
CREATE INDEX call_edges_caller ON call_edges(caller_id, rank);
CREATE INDEX call_edges_call   ON call_edges(call_id);

CREATE VIEW heritage AS
  SELECT DISTINCT d.name AS type, h.head AS super FROM header_refs h JOIN defs d ON d.id = h.def_id
  WHERE h.role = 'heritage';

CREATE VIEW supertypes AS
  WITH RECURSIVE s(type, super) AS (
    SELECT type, super FROM heritage
    UNION
    SELECT s.type, h.super FROM s JOIN heritage h ON h.type = s.super)
  SELECT type, super FROM s;

PRAGMA journal_mode = DELETE;
`

/** One-line schema reminder printed on a `kovo-graph sql` error. */
export const CODE_GRAPH_SCHEMA_HINT =
  'schema: files(id,path,grammar,lines,parse_errors) · view coverage_gaps(path,reason,detail) · ' +
  'defs(id,file_id,parent_id,path,name,qualname,owner,is_local,kind,callable,start_line,line,end_line) · ' +
  'calls(id,file_id,caller_id,line,callee,receiver,receiver_kind,receiver_name,node_type) · ' +
  'header_refs(id,def_id,role,head,via,line) · typed_bindings(scope_id,name,type_head,line) · ' +
  'imports(file_id,line,bound,specifier,resolved_file_id) · call_edges(caller_id,call_id,target_id,tier,rank,n) · ' +
  'name_counts(name,owned,target_id,cnt) · views heritage(type,super), supertypes(type,super)'

/** Column codec for {@link rowsOf} / {@link rowOf}: integer, text, or their nullable forms. */
export type ColumnCodec = 'int' | 'str' | 'int?' | 'str?'
type Decoded<S extends Record<string, ColumnCodec>> = {
  -readonly [K in keyof S]: S[K] extends 'int'
    ? number
    : S[K] extends 'str'
      ? string
      : S[K] extends 'int?'
        ? number | null
        : string | null
}
type SqlRow = Record<string, SQLOutputValue>

function decodeColumn(row: SqlRow, col: string, codec: ColumnCodec): number | string | null {
  const v = row[col]
  if (v === null && (codec === 'int?' || codec === 'str?')) return null
  if ((codec === 'int' || codec === 'int?') && (typeof v === 'number' || typeof v === 'bigint')) {
    return Number(v)
  }
  if ((codec === 'str' || codec === 'str?') && typeof v === 'string') return v
  throw new Error(
    `code-graph: column '${col}' is ${v === null ? 'NULL' : typeof v}, expected ${codec}`,
  )
}

/** Decode one SQLite row against a column shape; a missing / mistyped column fails closed. */
export function rowOf<S extends Record<string, ColumnCodec>>(row: SqlRow, shape: S): Decoded<S> {
  const cols = Object.entries(shape).map(([col, codec]) => [col, decodeColumn(row, col, codec)])
  return Object.fromEntries(cols) as Decoded<S>
}

export function rowsOf<S extends Record<string, ColumnCodec>>(
  rows: readonly SqlRow[],
  shape: S,
): Decoded<S>[] {
  return rows.map(r => rowOf(r, shape))
}

/** `meta` row: `{ path: [{ start, end }] }`, the functions of each file written as an argument of a call. */
export const ARGUMENT_FUNCTIONS_KEY = 'argument_functions'

export const argumentFunctionsJson = (
  files: readonly Pick<ExtractedFile, 'relPath' | 'argumentFunctions'>[],
): string =>
  JSON.stringify(
    Object.fromEntries(
      files
        .filter(f => f.argumentFunctions.length > 0)
        .map(f => [f.relPath, f.argumentFunctions]),
    ),
  )
