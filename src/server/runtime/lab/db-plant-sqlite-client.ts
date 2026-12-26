/**
 * The universal SQLite client ladder of the lab DB plant (`layer: runtime`, `db-plant.ts` sibling): the structured
 * engine argv that runs one SQL text against one SQLite file through whichever client the lab container ships.
 *
 *   1. `sqlite3_cli`: the in-container `sqlite3` CLI (the fast path; SQL is its own positional argument);
 *   2. `python3_stdlib`: in-container `python3 -I` with the stdlib `sqlite3` module;
 *   3. `node_sqlite`: in-container `node` with the built-in `node:sqlite` module (Node >= 22.5);
 *   4. `helper_container`: a digest-pinned helper image (rung 2's script) sharing the app container's volumes through
 *      `--volumes-from`, run `--rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges` as a
 *      non-root numeric user (SANDBOX-RULE admits `--volumes-from` only in that hardened shape).
 *
 * Rungs 2-4 never splice anything into code: the file, the access mode and the SQL text ride as positional arguments
 * of a fixed script (the same argv channel and byte ceiling as the CLI's SQL positional), with no shell anywhere. Every rung keeps the CLI's semantics: a `read` opens the file read-only
 * and refuses an absent file (never creates one); a `write` runs every statement fail-stop (`-bail`), and stdout is
 * the CLI's list mode (one line per row, cells joined by `|`, NULL as the empty string; rungs 2-4 print a BLOB as
 * lowercase hex, as the driver's `asText` does).
 *
 * {@link sqliteSessionArgv} is the same ladder as one long-lived read-only client over stdin, so every rung can hold a
 * snapshot transaction open across statements. Rungs 2-4 take one JSON line per statement ({@link sqliteScriptFrame}).
 */
import type { DbConnection } from './db-plant.ts'

/** Which client runs a SQLite connection's statements (`helper_container.user`: numeric non-root `uid:gid`). */
export type SqliteClient =
  | { readonly kind: 'sqlite3_cli' }
  | { readonly kind: 'python3_stdlib' }
  | { readonly kind: 'node_sqlite' }
  | { readonly kind: 'helper_container'; readonly user: string }

export type SqliteClientRung = SqliteClient['kind']

export type SqliteAccess = 'read' | 'write'

type SqliteConnection = Extract<DbConnection, { engine: 'sqlite' }>

/** Python 3.14 slim (Debian trixie), pinned by its multi-arch index digest: stdlib `sqlite3`, no shell needed. */
export const SQLITE_HELPER_IMAGE =
  'docker.io/library/python:3.14.8-slim-trixie@sha256:fbecd461fc72d21b2143c6eaba25143738079154a6d0ea3da3aec724f50eed4a'

/** The helper's identity while it only `stat`s the file (`nobody:nogroup`), and its fallback for a root-owned file. */
export const SQLITE_HELPER_PROBE_USER = '65534:65534'

/** Rung 2 (and the helper): a read opens `mode=ro`, a write `mode=rw` (neither creates a file) in autocommit. */
const PYTHON_SCRIPT = [
  'import sqlite3, sys',
  'from urllib.parse import quote',
  'f, a, q = sys.argv[1:4]',
  "w = a == 'write'",
  "c = sqlite3.connect('file:' + quote(f) + ('?mode=rw' if w else '?mode=ro'), uri=True, isolation_level=None)",
  'if w:',
  '    c.executescript(q)',
  'else:',
  '    for r in c.execute(q).fetchall():',
  "        sys.stdout.buffer.write(('|'.join('' if v is None else v.hex() if isinstance(v, bytes) else str(v) for v in r) + '\\n').encode('utf-8'))",
].join('\n')

/**
 * Rung 2 (and the helper) as a session: one `{ sql, end }` JSON line per statement, answered by its rows and the `end`
 * line. `execute` under `isolation_level=None` runs exactly one statement and never commits on its own (unlike
 * `executescript`), so a `BEGIN` stays open until its `COMMIT`. Any error ends the process (`-bail`).
 */
const PYTHON_SESSION_SCRIPT = [
  'import json, sqlite3, sys',
  'from urllib.parse import quote',
  "c = sqlite3.connect('file:' + quote(sys.argv[1]) + '?mode=ro', uri=True, isolation_level=None)",
  'o = sys.stdout.buffer',
  "t = lambda v: '' if v is None else v.hex() if isinstance(v, bytes) else str(v)",
  'for line in sys.stdin.buffer:',
  '    q = json.loads(line)',
  "    for r in c.execute(q['sql']):",
  "        o.write(('|'.join(map(t, r)) + '\\n').encode('utf-8'))",
  "    o.write((q['end'] + '\\n').encode('utf-8'))",
  '    o.flush()',
].join('\n')

/** A `node:sqlite` cell in the CLI's list mode (`String(Uint8Array)` would print `0,255`). */
const NODE_CELL =
  "const cell = v => v === null ? '' : v instanceof Uint8Array ? Buffer.from(v).toString('hex') : String(v)"

/** Rung 3: `statSync` refuses an absent file before `DatabaseSync` could create it; writes run through `exec`. */
const NODE_SCRIPT = [
  "const fs = require('node:fs')",
  "const { DatabaseSync } = require('node:sqlite')",
  'const [f, a, q] = process.argv.slice(1)',
  "const w = a === 'write'",
  "if (!fs.statSync(f).isFile()) throw new Error('not a regular file: ' + f)",
  NODE_CELL,
  'const db = new DatabaseSync(f, { readOnly: !w })',
  'if (w) db.exec(q)',
  'else for (const r of db.prepare(q).all())',
  "  fs.writeSync(1, Object.values(r).map(cell).join('|') + '\\n')",
].join('\n')

/** Rung 3 as a session: the protocol of {@link PYTHON_SESSION_SCRIPT}; lines are split on `\n` alone, as JSON allows U+2028. */
const NODE_SESSION_SCRIPT = [
  "const fs = require('node:fs')",
  "const { DatabaseSync } = require('node:sqlite')",
  'const [f] = process.argv.slice(1)',
  "if (!fs.statSync(f).isFile()) throw new Error('not a regular file: ' + f)",
  NODE_CELL,
  'const db = new DatabaseSync(f, { readOnly: true })',
  "let buf = ''",
  "process.stdin.setEncoding('utf8').on('data', d => {",
  '  buf += d',
  "  for (let i; (i = buf.indexOf('\\n')) >= 0; ) {",
  '    const { sql, end } = JSON.parse(buf.slice(0, i))',
  '    buf = buf.slice(i + 1)',
  "    const rows = db.prepare(sql).all().map(r => Object.values(r).map(cell).join('|') + '\\n')",
  "    process.stdout.write(rows.join('') + end + '\\n')",
  '  }',
  '})',
].join('\n')

/** Helper probe: the file's owner `uid:gid` as the helper (sharing the app volumes) sees it. */
const STAT_SCRIPT = [
  'import os, stat, sys',
  's = os.stat(sys.argv[1])',
  "sys.exit('not a regular file') if not stat.S_ISREG(s.st_mode) else print(f'{s.st_uid}:{s.st_gid}')",
].join('\n')

/** The script's positional arguments (`file`, `access`, `sql`), in the order both scripts unpack them. */
const scriptArgs = (conn: SqliteConnection, sql: string, access: SqliteAccess): string[] => [
  conn.file,
  access,
  sql,
]

/** The hardened helper `run` prefix: the only shape SANDBOX-RULE admits `--volumes-from` in (`-i`: a stdin session). */
function helperRun(container: string, user: string, stdin: 'closed' | 'open' = 'closed'): string[] {
  return [
    'run',
    ...(stdin === 'open' ? ['-i'] : []),
    '--rm',
    '--network',
    'none',
    '--read-only',
    '--cap-drop',
    'ALL',
    '--security-opt',
    'no-new-privileges',
    '--user',
    user,
    '--pull',
    'missing',
    '--volumes-from',
    container,
    SQLITE_HELPER_IMAGE,
  ]
}

/** The structured engine argv running `sql` once against `conn.file` through `client` (no shell, no host network). */
export function sqliteClientArgv(
  conn: SqliteConnection,
  client: SqliteClient,
  sql: string,
  access: SqliteAccess,
): string[] {
  switch (client.kind) {
    case 'sqlite3_cli':
      return [
        'exec',
        conn.container,
        'sqlite3',
        '-batch',
        '-bail',
        '-noheader',
        ...(access === 'read' ? ['-readonly'] : []),
        conn.file,
        sql,
      ]
    case 'python3_stdlib':
      return [
        'exec',
        conn.container,
        'python3',
        '-I',
        '-c',
        PYTHON_SCRIPT,
        ...scriptArgs(conn, sql, access),
      ]
    case 'node_sqlite':
      return [
        'exec',
        '--env',
        'NODE_OPTIONS=',
        conn.container,
        'node',
        '--experimental-sqlite',
        '-e',
        NODE_SCRIPT,
        '--',
        ...scriptArgs(conn, sql, access),
      ]
    case 'helper_container':
      return [
        ...helperRun(conn.container, client.user),
        'python3',
        '-I',
        '-c',
        PYTHON_SCRIPT,
        ...scriptArgs(conn, sql, access),
      ]
    default:
      return assertNever(client)
  }
}

/** The structured engine argv of one long-lived READ-ONLY session on `conn.file` through `client`, fed over stdin. */
export function sqliteSessionArgv(conn: SqliteConnection, client: SqliteClient): string[] {
  const python = ['python3', '-I', '-c', PYTHON_SESSION_SCRIPT, conn.file]
  switch (client.kind) {
    case 'sqlite3_cli': {
      const flags = ['-batch', '-bail', '-noheader', '-readonly']
      return ['exec', '-i', conn.container, 'sqlite3', ...flags, conn.file]
    }
    case 'python3_stdlib':
      return ['exec', '-i', conn.container, ...python]
    case 'node_sqlite':
      return [
        ...['exec', '-i', '--env', 'NODE_OPTIONS=', conn.container],
        ...['node', '--experimental-sqlite', '-e', NODE_SESSION_SCRIPT, '--', conn.file],
      ]
    case 'helper_container':
      return [...helperRun(conn.container, client.user, 'open'), ...python]
    default:
      return assertNever(client)
  }
}

/** How long an online backup waits for a lock another connection holds before the reset is refused. */
export const SQLITE_RESET_BUSY_MS = 1_000

/** A `sqlite3` dot-command argument: its double-quoted form resolves backslash escapes. */
const dotArgument = (text: string): string =>
  `"${text.replaceAll('\\', '\\\\').replaceAll('"', '\\"')}"`

/**
 * Rung 2's online backup: `backup` alone retries a busy file without end, so its progress callback ends it on the first
 * step (after the connection's own `timeout`) answering `SQLITE_BUSY` (5) or `SQLITE_LOCKED` (6).
 */
const PYTHON_BACKUP_SCRIPT = [
  'import sqlite3, sys',
  'from urllib.parse import quote',
  'f, s, t = sys.argv[1:4]',
  "o = lambda p, m: sqlite3.connect('file:' + quote(p) + '?mode=' + m, uri=True, isolation_level=None, timeout=int(t) / 1000)",
  'def busy(status, remaining, total):',
  '    if status in (5, 6):',
  "        raise sqlite3.OperationalError('SQLITE_BUSY')",
  "o(s, 'ro').backup(o(f, 'rw'), progress=busy)",
].join('\n')

/** The argv writing `s0File` over `conn.file` in place, or the rung that has no bounded backup. */
export type SqliteBackup =
  | { readonly kind: 'argv'; readonly argv: string[] }
  | { readonly kind: 'unsupported'; readonly rung: SqliteClientRung }

/** SQLite's online backup of `s0File` onto `conn.file` through `client`: same inode, under SQLite's own locks. */
export function sqliteBackupArgv(
  conn: SqliteConnection,
  client: SqliteClient,
  s0File: string,
): SqliteBackup {
  switch (client.kind) {
    case 'sqlite3_cli': {
      const flags = ['-batch', '-bail', '-cmd', `.timeout ${SQLITE_RESET_BUSY_MS}`]
      const restore = `.restore main ${dotArgument(s0File)}`
      return {
        kind: 'argv',
        argv: ['exec', conn.container, 'sqlite3', ...flags, conn.file, restore],
      }
    }
    case 'python3_stdlib': {
      const python = ['python3', '-I', '-c', PYTHON_BACKUP_SCRIPT]
      const args = [conn.file, s0File, String(SQLITE_RESET_BUSY_MS)]
      return { kind: 'argv', argv: ['exec', conn.container, ...python, ...args] }
    }
    case 'node_sqlite':
    case 'helper_container':
      return { kind: 'unsupported', rung: client.kind }
    default:
      return assertNever(client)
  }
}

/** One statement for a rung 2-4 session: a single JSON line, so no byte of `sql` can end the frame early. */
export const sqliteScriptFrame = (sql: string, sentinel: string): string =>
  `${JSON.stringify({ sql, end: sentinel })}\n`

/**
 * The no-op argv proving `rung` runs in (or, for the helper, beside) `conn.container`; it exits 0 only when the
 * client and its SQLite module load. The helper probe prints the file's owner `uid:gid` as seen through the volumes.
 */
export function sqliteClientProbeArgv(conn: SqliteConnection, rung: SqliteClientRung): string[] {
  switch (rung) {
    case 'sqlite3_cli':
      return ['exec', conn.container, 'sqlite3', '-version']
    case 'python3_stdlib':
      return ['exec', conn.container, 'python3', '-I', '-c', 'import sqlite3']
    case 'node_sqlite':
      return [
        'exec',
        '--env',
        'NODE_OPTIONS=',
        conn.container,
        'node',
        '--experimental-sqlite',
        '-e',
        "require('node:sqlite')",
      ]
    case 'helper_container':
      return [
        ...helperRun(conn.container, SQLITE_HELPER_PROBE_USER),
        'python3',
        '-I',
        '-c',
        STAT_SCRIPT,
        conn.file,
      ]
    default:
      return assertNever(rung)
  }
}

/** Rungs in ladder order: in-container clients first, the helper container last. */
export const SQLITE_CLIENT_RUNGS: readonly SqliteClientRung[] = [
  'sqlite3_cli',
  'python3_stdlib',
  'node_sqlite',
  'helper_container',
]

/**
 * The helper's run-as identity from the probe's `uid:gid` owner line: the owner itself when non-root (a root group
 * maps to `nogroup`), else the unprivileged probe identity (a root-owned file then stays read-only: writes fail closed).
 * Null when the line is not one numeric `uid:gid`.
 */
export function helperUserOf(ownerLine: string): string | null {
  // @syntactic-regex: wire-grammar POSIX `stat -c %u:%g` output (numeric uid:gid) — not a semantic classifier.
  const match = /^(\d+):(\d+)$/.exec(ownerLine.trim())
  if (!match) return null
  const [uid, gid] = [Number(match[1]), Number(match[2])]
  if (!Number.isSafeInteger(uid) || !Number.isSafeInteger(gid)) return null
  if (uid === 0) return SQLITE_HELPER_PROBE_USER
  return `${uid}:${gid === 0 ? 65534 : gid}`
}

function assertNever(value: never): never {
  throw new Error(`Unhandled SQLite client variant ${JSON.stringify(value)}`)
}
