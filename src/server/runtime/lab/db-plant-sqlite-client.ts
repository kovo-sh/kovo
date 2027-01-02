/**
 * The universal SQLite client ladder of the lab DB plant (`layer: runtime`, `db-plant.ts` sibling): the structured
 * engine argv that runs one SQL text against one SQLite file through whichever client the lab container ships.
 *
 *   1. `sqlite3_cli`: the in-container `sqlite3` CLI (the fast path; SQL is its own positional argument);
 *   2. `python3_stdlib`: in-container `python3 -I` with the stdlib `sqlite3` module;
 *   3. `node_sqlite`: in-container `node` with the built-in `node:sqlite` module (Node >= 22.5);
 *   4. `helper_container`: a digest-pinned helper image (rung 2's script) sharing the app container's volumes through
 *      `--volumes-from`, run `--rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges` as a
 *      non-root numeric user (SANDBOX-RULE admits `--volumes-from` only in that hardened shape). A guest's engine knows
 *      the image by the ref it loaded it under (`DbConnection.helperImage`). Only a write mounts those volumes writable:
 *      a probe, a read and a session mount them `:ro`, so an `S_0` freeze never takes Kovo's own reader for a writer.
 *
 * Rungs 2-4 never splice anything into code: the file, the access mode and the SQL text ride as positional arguments
 * of a fixed script (the same argv channel and byte ceiling as the CLI's SQL positional), with no shell anywhere. Rung 3
 * also gets them as `--env` values and reads those first: an image may link `node` to Bun, whose `-e` drops every
 * argument after `--`. Every rung keeps the CLI's semantics: a `read` opens the file read-only
 * and refuses an absent file (never creates one); a `write` runs every statement fail-stop (`-bail`), and stdout is
 * the CLI's list mode (one line per row, cells joined by `|`, NULL as the empty string; rungs 2-4 print a BLOB as
 * lowercase hex, as the driver's `asText` does).
 *
 * {@link sqliteSessionArgv} is the same ladder as one long-lived read-only client over stdin, so every rung can hold a
 * snapshot transaction open across statements. Rungs 2-4 take one JSON line per statement ({@link sqliteScriptFrame}).
 */
import { SQLITE_OPEN_PROBE } from './db-engine/sqlite-open-probe.ts'
import type { DbConnection } from './db-plant.ts'
import { LAB_SQLITE_HELPER_ROLE, labHelperRunLabels } from './lab-labels.ts'
import { UNLOGGED } from './sandbox-rule-log-driver.ts'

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

/**
 * The helper's private tmpfs for {@link PYTHON_OPEN_RO_MOUNT}'s copies. A path of its own, never `/tmp`: the app may hold
 * its database in a volume there. It is as large as the engine's default (a share of the host's memory).
 */
const WAL_COPY_DIR = '/kovo-wal-copy'

/** `ro(f)`: one read-only connection (never creates a file) in autocommit. */
const PYTHON_RO = [
  'import contextlib, json, os, sqlite3, sys',
  'from urllib.parse import quote',
  "def ro(f, more=''):",
  "    return sqlite3.connect('file:' + quote(f) + '?mode=ro' + more, uri=True, isolation_level=None)",
].join('\n')

/**
 * `opened(f)` in the app container. A `read_only: true` container refuses SQLite the `-shm` a WAL database in its rootfs
 * needs, and the helper cannot see that file. It is opened `immutable=1` only while `sealed(f)`: every mount over it is
 * the root, mounted read-only, so nothing can write it (a volume may have a writer elsewhere), and it has no bytes in a
 * `-wal` or hot `-journal`, which `immutable=1` would silently skip. Any other file opens as before, or is refused.
 * mountinfo writes a path's blanks and backslashes in octal; its fields 5 and 6 are the mount point and its options.
 */
const PYTHON_OPEN = [
  PYTHON_RO,
  'def sealed(f):',
  "    f, m = os.path.realpath(f), '/proc/self/mountinfo'",
  '    pending = lambda p: os.path.exists(p) and os.path.getsize(p) > 0',
  "    if not os.path.exists(m) or pending(f + '-wal') or pending(f + '-journal'):",
  '        return False',
  "    p = ''.join('\\\\%03o' % ord(c) if c in ' \\t\\n\\\\' else c for c in f) + '/'",
  "    with open(m, encoding='utf-8', errors='surrogateescape') as h:",
  "        mounts = [line.split(' ')[4:6] for line in h]",
  "    over = [(at, o) for at, o in mounts if p.startswith(at.rstrip('/') + '/')]",
  "    return all(at == '/' for at, o in over) and over != [] and 'ro' in over[-1][1].split(',')",
  'def opened(f):',
  "    return contextlib.closing(ro(f, '&immutable=1' if sealed(f) else ''))",
].join('\n')

/**
 * `opened(f)` on a `:ro` mount. SQLite reads a WAL database there, uncheckpointed frames included, while its `-shm`
 * exists; without one (its last client closed, or left only a `-wal`) it cannot create it and refuses. Only then is the
 * database copied to the private tmpfs (the last argument) and opened there; `immutable=1` would skip the `-wal`.
 *
 * The copy is one committed state even if the app starts writing meanwhile: the `-wal` is copied after the database, so
 * it holds every frame a checkpoint moved during the copy, unless it was restarted or replaced. That changes its
 * header (new salts) or inode, and the whole open is tried again.
 */
const PYTHON_OPEN_RO_MOUNT = [
  PYTHON_RO,
  'import shutil, tempfile',
  'def wal_mode(f):',
  "    with open(f, 'rb') as h:",
  "        return h.read(20)[18:] == b'\\x02\\x02'",
  'def mark(f):',
  '    s = os.stat(f)',
  '    try:',
  "        with open(f + '-wal', 'rb') as h:",
  '            wal = (os.fstat(h.fileno()).st_ino, h.read(32))',
  '    except FileNotFoundError:',
  '        wal = None',
  '    return s.st_ino, s.st_size, s.st_mtime_ns, wal',
  'def copied(f, to):',
  '    f = os.path.realpath(f)',
  '    before = mark(f)',
  '    try:',
  '        shutil.copyfile(f, to)',
  '        if before[3] is not None:',
  "            shutil.copyfile(f + '-wal', to + '-wal')",
  '        return mark(f) == before',
  '    except FileNotFoundError:',
  '        return False',
  '@contextlib.contextmanager',
  'def opened(f):',
  '    while True:',
  '        with contextlib.closing(ro(f)) as c:',
  '            try:',
  `                c.execute('${SQLITE_OPEN_PROBE}').fetchone()`,
  '            except sqlite3.OperationalError as e:',
  '                refused = e.sqlite_errorcode & 255 in (sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_READONLY)',
  '                if not refused or not wal_mode(f):',
  '                    raise',
  '            else:',
  '                yield c',
  '                return',
  '        with tempfile.TemporaryDirectory(dir=sys.argv[-1]) as d:',
  "            if copied(f, d + '/db'):",
  "                with contextlib.closing(ro(d + '/db')) as c:",
  '                    yield c',
  '                return',
].join('\n')

/** One row in the CLI's list mode. */
const PYTHON_ROW = [
  "t = lambda v: '' if v is None else v.hex() if isinstance(v, bytes) else str(v)",
  "row = lambda r: ('|'.join(map(t, r)) + '\\n').encode('utf-8')",
].join('\n')

/** Rung 2 (and the helper), after its `opened`: a read opens `mode=ro`, a write `mode=rw` (neither creates a file). */
const PYTHON_ONE_SHOT = [
  PYTHON_ROW,
  'f, a, q = sys.argv[1:4]',
  "if a == 'write':",
  "    sqlite3.connect('file:' + quote(f) + '?mode=rw', uri=True, isolation_level=None).executescript(q)",
  'else:',
  '    with opened(f) as c:',
  '        for r in c.execute(q).fetchall():',
  '            sys.stdout.buffer.write(row(r))',
].join('\n')

/**
 * Rung 2 (and the helper) as a session, after its `opened`: one `{ sql, end }` JSON line per statement, answered by its
 * rows and the `end` line. `execute` under `isolation_level=None` runs exactly one statement and never commits on its
 * own (unlike `executescript`), so a `BEGIN` stays open until its `COMMIT`. The file is opened again for every
 * transaction (a statement outside one is its own), so a copy is never older than what it answers. Any error ends the
 * process (`-bail`).
 */
const PYTHON_SESSION = [
  PYTHON_ROW,
  'o = sys.stdout.buffer',
  'lines = iter(sys.stdin.buffer)',
  'for line in lines:',
  '    with opened(sys.argv[1]) as c:',
  '        while line is not None:',
  '            q = json.loads(line)',
  "            for r in c.execute(q['sql']):",
  '                o.write(row(r))',
  "            o.write((q['end'] + '\\n').encode('utf-8'))",
  '            o.flush()',
  '            line = next(lines, None) if c.in_transaction else None',
].join('\n')

/** A `node:sqlite` cell in the CLI's list mode (`String(Uint8Array)` would print `0,255`). */
const NODE_CELL =
  "const cell = v => v === null ? '' : v instanceof Uint8Array ? Buffer.from(v).toString('hex') : String(v)"

/** {@link PYTHON_OPEN}'s rule for rung 3: `readable(f)` is the name a read opens. */
const NODE_READABLE = [
  'const readable = f => {',
  '  const r = fs.realpathSync(f)',
  "  const m = '/proc/self/mountinfo'",
  '  const pending = p => fs.existsSync(p) && fs.statSync(p).size > 0',
  "  if (!fs.existsSync(m) || pending(r + '-wal') || pending(r + '-journal')) return f",
  "  const octal = c => '\\\\' + c.charCodeAt(0).toString(8).padStart(3, '0')",
  "  const p = r.replace(/[ \\t\\n\\\\]/g, octal) + '/'",
  "  const mounts = fs.readFileSync(m, 'utf8').trim().split('\\n').map(l => l.split(' ').slice(4, 6))",
  "  const over = mounts.filter(([at]) => p.startsWith(at === '/' ? at : at + '/'))",
  "  const ro = over.every(([at]) => at === '/') && over.at(-1)?.[1].split(',').includes('ro')",
  "  return ro ? require('node:url').pathToFileURL(r).href + '?immutable=1' : f",
  '}',
].join('\n')

/** Rung 3: `statSync` refuses an absent file before `DatabaseSync` could create it; writes run through `exec`. */
const NODE_SCRIPT = [
  "const fs = require('node:fs')",
  "const { DatabaseSync } = require('node:sqlite')",
  'const { env, argv } = process',
  'const f = env.KOVO_SQLITE_FILE || argv[1]',
  'const a = env.KOVO_SQLITE_ACCESS || argv[2]',
  'const q = env.KOVO_SQLITE_SQL || argv[3]',
  "const w = a === 'write'",
  "if (!fs.statSync(f).isFile()) throw new Error('not a regular file: ' + f)",
  NODE_CELL,
  NODE_READABLE,
  'const db = new DatabaseSync(w ? f : readable(f), { readOnly: !w })',
  'const s = w ? db.exec(q) : db.prepare(q)',
  // Row by row, so that no more than one is in memory. Node has had `iterate` since 22.13.
  'if (!w) for (const r of s.iterate ? s.iterate() : s.all())',
  "  fs.writeSync(1, Object.values(r).map(cell).join('|') + '\\n')",
].join('\n')

/** Rung 3 as a session: the protocol of {@link PYTHON_SESSION}; lines are split on `\n` alone, as JSON allows U+2028. */
const NODE_SESSION_SCRIPT = [
  "const fs = require('node:fs')",
  "const { DatabaseSync } = require('node:sqlite')",
  'const { env, argv } = process',
  'const f = env.KOVO_SQLITE_FILE || argv[1]',
  "if (!fs.statSync(f).isFile()) throw new Error('not a regular file: ' + f)",
  NODE_CELL,
  NODE_READABLE,
  'const db = new DatabaseSync(readable(f), { readOnly: true })',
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

/** Rung 3's probe: the module loads, and a value given by `--env` arrives (the scripts above take theirs that way). */
const NODE_PROBE_SCRIPT = [
  "require('node:sqlite')",
  'const { env } = process',
  "if (env.KOVO_SQLITE_PROBE !== 'ok') process.exit(1)",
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

/**
 * The hardened helper `run` prefix: the only shape SANDBOX-RULE admits `--volumes-from` in (`-i`: a stdin session). A
 * `read` cannot write the app's volumes; a `write` can, and so rightly blocks an `S_0` freeze while it runs. For a
 * run, its lab booted or attached, it carries the run's labels, so a fork never takes Kovo's own helper for a service of the target.
 */
function helperRun(
  { container, helperImage = SQLITE_HELPER_IMAGE, runId }: SqliteConnection,
  user: string,
  access: SqliteAccess,
  stdin: 'closed' | 'open' = 'closed',
): string[] {
  return [
    'run',
    ...(stdin === 'open' ? ['-i'] : []),
    '--rm',
    ...(runId === undefined ? [] : labHelperRunLabels(runId, LAB_SQLITE_HELPER_ROLE)),
    '--network',
    'none',
    '--read-only',
    '--cap-drop',
    'ALL',
    '--security-opt',
    'no-new-privileges',
    ...UNLOGGED,
    '--user',
    user,
    '--pull',
    'missing',
    ...(access === 'read' ? ['--tmpfs', `${WAL_COPY_DIR}:rw,noexec,nosuid,nodev`] : []),
    '--volumes-from',
    access === 'read' ? `${container}:ro` : container,
    helperImage,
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
        `${PYTHON_OPEN}\n${PYTHON_ONE_SHOT}`,
        ...scriptArgs(conn, sql, access),
      ]
    case 'node_sqlite':
      return [
        'exec',
        '--env',
        'NODE_OPTIONS=',
        '--env',
        `KOVO_SQLITE_FILE=${conn.file}`,
        '--env',
        `KOVO_SQLITE_ACCESS=${access}`,
        '--env',
        `KOVO_SQLITE_SQL=${sql}`,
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
        ...helperRun(conn, client.user, access),
        'python3',
        '-I',
        '-c',
        `${PYTHON_OPEN_RO_MOUNT}\n${PYTHON_ONE_SHOT}`,
        ...scriptArgs(conn, sql, access),
        ...(access === 'read' ? [WAL_COPY_DIR] : []),
      ]
    default:
      return assertNever(client)
  }
}

/** The structured engine argv of one long-lived READ-ONLY session on `conn.file` through `client`, fed over stdin. */
export function sqliteSessionArgv(conn: SqliteConnection, client: SqliteClient): string[] {
  const python = (open: string) => ['python3', '-I', '-c', `${open}\n${PYTHON_SESSION}`, conn.file]
  switch (client.kind) {
    case 'sqlite3_cli': {
      const flags = ['-batch', '-bail', '-noheader', '-readonly']
      return ['exec', '-i', conn.container, 'sqlite3', ...flags, conn.file]
    }
    case 'python3_stdlib':
      return ['exec', '-i', conn.container, ...python(PYTHON_OPEN)]
    case 'node_sqlite':
      return [
        ...['exec', '-i', '--env', 'NODE_OPTIONS=', '--env', `KOVO_SQLITE_FILE=${conn.file}`],
        conn.container,
        ...['node', '--experimental-sqlite', '-e', NODE_SESSION_SCRIPT, '--', conn.file],
      ]
    case 'helper_container':
      return [
        ...helperRun(conn, client.user, 'read', 'open'),
        ...python(PYTHON_OPEN_RO_MOUNT),
        WAL_COPY_DIR,
      ]
    default:
      return assertNever(client)
  }
}

/** One statement for a rung 2-4 session: a single JSON line, so no byte of `sql` can end the frame early. */
export const sqliteScriptFrame = (sql: string, sentinel: string): string =>
  `${JSON.stringify({ sql, end: sentinel })}\n`

/**
 * The no-op argv proving `rung` runs in (or, for the helper, beside) `conn.container`; it exits 0 only when the
 * client and its SQLite module load. The helper probe prints the file's owner `uid:gid` as seen through the volumes; it
 * runs as `probeUser` (numeric non-root `uid:gid`), which no other rung reads.
 */
export function sqliteClientProbeArgv(
  conn: SqliteConnection,
  rung: SqliteClientRung,
  probeUser: string = SQLITE_HELPER_PROBE_USER,
): string[] {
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
        '--env',
        'KOVO_SQLITE_PROBE=ok',
        conn.container,
        'node',
        '--experimental-sqlite',
        '-e',
        NODE_PROBE_SCRIPT,
      ]
    case 'helper_container':
      return [...helperRun(conn, probeUser, 'read'), 'python3', '-I', '-c', STAT_SCRIPT, conn.file]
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
 * The helper's run-as identity from a `uid:gid` line (the probe's owner line, or a container's configured user): each
 * id itself when non-root, else the unprivileged probe identity's (`nobody` / `nogroup`). A root-owned file keeps its
 * non-root group, so a group-readable one stays readable; writes to it fail closed unless that group may write.
 * Null when the line is not one numeric `uid:gid`.
 */
export function helperUserOf(ownerLine: string): string | null {
  // @syntactic-regex: wire-grammar POSIX `stat -c %u:%g` output (numeric uid:gid) — not a semantic classifier.
  const match = /^(\d+):(\d+)$/.exec(ownerLine.trim())
  if (!match) return null
  const [uid, gid] = [Number(match[1]), Number(match[2])]
  if (!Number.isSafeInteger(uid) || !Number.isSafeInteger(gid)) return null
  return `${uid === 0 ? 65534 : uid}:${gid === 0 ? 65534 : gid}`
}

function assertNever(value: never): never {
  throw new Error(`Unhandled SQLite client variant ${JSON.stringify(value)}`)
}
