/**
 * The SQLite client ladder of the lab DB plant: a container without the `sqlite3` CLI still plants through
 * in-container `python3` (stdlib `sqlite3`) or `node` (`node:sqlite`), and a container without any client through the
 * hardened `--volumes-from` helper container. Every rung runs its real script against a real temp SQLite DB (the fake
 * engine only maps `exec` / `run` onto host processes, after SANDBOX-RULE admission). The fast-path `sqlite3` failure
 * is re-thrown verbatim when `sqlite3` is present, and SANDBOX-RULE refuses every unhardened `--volumes-from` shape.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import { sqliteCheckOf } from '../src/server/runtime/lab-copy-gate/databases.ts'
import {
  createDbPlant,
  type DbConnection,
  type DbPlantExecutor,
} from '../src/server/runtime/lab/db-plant.ts'
import {
  helperUserOf,
  SQLITE_HELPER_IMAGE,
  sqliteClientArgv,
  sqliteClientProbeArgv,
  sqliteScriptFrame,
  sqliteSessionArgv,
} from '../src/server/runtime/lab/db-plant-sqlite-client.ts'
import {
  describeSqliteClientResolution,
  resolveSqliteClient,
} from '../src/server/runtime/lab/lab-db-discovery.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const signal = new AbortController().signal
const dir = mkdtempSync(join(tmpdir(), 'kovo-sqlite-ladder-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const hasPython = spawnSync('python3', ['-I', '-c', 'import sqlite3']).status === 0

type Client = 'sqlite3' | 'python3' | 'node' | 'helper'

/** Every `--env K=V` pair of `argv` from `argv[from]` on (the process env the engine would hand the client). */
function envPairs(argv: readonly string[], from: number): Record<string, string> {
  const env: Record<string, string> = {}
  for (let i = from; i < argv.length; i += 1) {
    if (argv[i] !== '--env') continue
    const kv = argv[i + 1]!
    env[kv.slice(0, kv.indexOf('='))] = kv.slice(kv.indexOf('=') + 1)
  }
  return env
}

function spawnClient(cmd: string, args: readonly string[], env: Record<string, string>): string {
  const res = spawnSync(cmd, args, {
    env: { ...env, PATH: process.env.PATH ?? '' },
    encoding: 'utf8',
  })
  if (res.status !== 0) throw new Error(`Docker command failed: ${res.stderr.trim()}`)
  return res.stdout
}

/**
 * A lab engine whose app container ships only `present` clients: an `exec` of an absent client fails as the engine
 * does (exit 127), a present one runs on the host with exactly the argv's `--env` values; `run` is the helper image.
 */
function engine(
  present: ReadonlySet<Client>,
  log: string[][],
  helperImage = SQLITE_HELPER_IMAGE,
): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      log.push([...argv])
      if (argv[0] === 'run') {
        if (!present.has('helper')) throw new Error('Docker command failed (run): pull denied')
        const image = argv.indexOf(helperImage)
        assert.ok(image > 0, JSON.stringify(argv))
        const [cmd, ...args] = argv.slice(image + 1)
        assert.equal(cmd, 'python3')
        return spawnClient('python3', args, envPairs(argv.slice(0, image), 1))
      }
      assert.equal(argv[0], 'exec')
      let i = 1
      while (argv[i] === '--env') i += 2
      const [, cmd, ...args] = argv.slice(i)
      if (!present.has(cmd as Client))
        throw new Error(`Docker command failed (exec): exec: "${cmd}": executable file not found`)
      if (cmd === 'sqlite3') {
        if (args[0] === '-version') return '3.50.0\n'
        throw new Error('Docker command failed (exec): Parse error: malformed database schema')
      }
      return spawnClient(cmd === 'node' ? process.execPath : cmd!, args, envPairs(argv, 1))
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
}

function seed(file: string): void {
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE tenants (id INTEGER PRIMARY KEY, name TEXT);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL REFERENCES tenants(id), body TEXT);
    INSERT INTO tenants VALUES (1, 'alpha'), (2, 'beta');
  `)
  db.close()
}

function cell(file: string, id: string): unknown {
  const db = new DatabaseSync(file)
  try {
    return (db.prepare('SELECT body FROM notes WHERE id = ?').get(Number(id)) as { body: unknown })
      .body
  } finally {
    db.close()
  }
}

const owner = { table: 'tenants', pk: '1' }
const request = {
  table: 'notes',
  column: 'body',
  owner,
  scope: { kind: 'cross_tenant', tenantRoot: owner },
} as const

/** Introspect, insert one owned row and read it back through the port; asserts the canary landed in the file. */
async function plantsThrough(
  present: ReadonlySet<Client>,
  name: string,
  helperImage?: string,
): Promise<string[][]> {
  const file = join(dir, `${name}.sqlite`)
  seed(file)
  const log: string[][] = []
  const conn: DbConnection = {
    ...{ engine: 'sqlite', container: 'app', file },
    ...(helperImage === undefined ? {} : { helperImage }),
  }
  const plant = createDbPlant(conn, engine(present, log, helperImage))
  const graph = await plant.introspect(signal)
  assert.deepEqual([...graph.tables.keys()].sort(), ['notes', 'tenants'])
  const [out] = await plant.insertOwned([request], signal)
  assert.equal(out?.kind, 'planted', JSON.stringify(out))
  if (out?.kind !== 'planted') return log
  assert.match(out.canary.plaintext, /^kovo_tc_[0-9a-f]{32}$/)
  assert.equal(cell(file, out.canary.cell.pk), out.canary.plaintext)
  assert.deepEqual(await plant.readback(out.canary.cell, signal), {
    kind: 'value',
    value: out.canary.plaintext,
  })
  return log
}

const execClients = (log: readonly string[][]): string[] =>
  log.map(a => (a[0] === 'run' ? 'helper' : a[a.findIndex((t, i) => i > 0 && t === 'app') + 1]!))

describe(
  'SQLite client ladder rungs',
  { skip: !hasPython && 'python3 with sqlite3 missing' },
  () => {
    it('falls back to python3 stdlib sqlite3 when the container lacks the sqlite3 CLI', async () => {
      const log = await plantsThrough(new Set(['python3', 'node']), 'python')
      const clients = execClients(log)
      assert.deepEqual(clients.slice(0, 3), ['sqlite3', 'sqlite3', 'python3'])
      assert.ok(
        clients.slice(3).every(c => c === 'python3'),
        clients.join(','),
      )
      assert.equal(
        log[1]!.at(-1),
        '-version',
        'the ladder probes sqlite3 itself before any other rung',
      )
    })

    it('falls back to node:sqlite when neither sqlite3 nor python3 is present', async () => {
      const log = await plantsThrough(new Set(['node']), 'node')
      assert.deepEqual(execClients(log).slice(0, 4), ['sqlite3', 'sqlite3', 'python3', 'node'])
      assert.ok(
        execClients(log)
          .slice(4)
          .every(c => c === 'node'),
      )
    })

    it('falls back to the hardened --volumes-from helper container, run as the file owner', async () => {
      const log = await plantsThrough(new Set(['helper']), 'helper')
      const runs = log.filter(a => a[0] === 'run')
      assert.ok(runs.length >= 3, 'the probe plus every read / write ride the helper')
      const owned = helperUserOf(`${process.getuid?.() ?? 0}:${process.getgid?.() ?? 0}`)
      assert.equal(
        runs[0]![runs[0]!.indexOf('--user') + 1],
        '65534:65534',
        'the probe runs as nobody',
      )
      for (const run of runs.slice(1)) assert.equal(run[run.indexOf('--user') + 1], owned)
      for (const run of runs) {
        assert.equal(run[run.indexOf('--network') + 1], 'none')
        const access = run.includes('write') ? 'app' : 'app:ro'
        assert.equal(run[run.indexOf('--volumes-from') + 1], access)
        assert.ok(run.includes('--rm') && run.includes('--read-only'))
      }
      assert.ok(runs.some(run => run.includes('write')) && runs.some(run => run.includes('read')))
    })

    it("runs the helper by the connection's own ref of it, never by the pinned one", async () => {
      const loaded = `sha256:${'b'.repeat(64)}`
      const log = await plantsThrough(new Set(['helper']), 'helper-loaded', loaded)
      const runs = log.filter(a => a[0] === 'run')
      assert.ok(runs.length >= 3, 'the probe plus every read / write ride the helper')
      for (const run of runs) {
        assert.equal(run[run.indexOf('--volumes-from') + 2], loaded)
        assert.equal(run.includes(SQLITE_HELPER_IMAGE), false)
      }
    })

    it('a read through python3 / node never creates an absent file', async () => {
      for (const present of [new Set<Client>(['python3']), new Set<Client>(['node'])]) {
        const file = join(dir, `absent-${[...present][0]}.sqlite`)
        const conn: DbConnection = { engine: 'sqlite', container: 'app', file }
        await assert.rejects(createDbPlant(conn, engine(present, [])).introspect(signal))
        assert.equal(existsSync(file), false)
      }
    })
  },
)

/** How a container's `node` differs from Node: Bun's `-e` drops what follows `--`; a broken one fails the probe. */
type NodeFault = 'drops_positionals' | 'drops_env' | 'no_sqlite_module'

/** The host argv and env of a `node` exec in a container whose `node` has `fault`. */
function faultyNode(argv: readonly string[], fault: NodeFault) {
  assertSandboxRuleArgv(argv, 'lab')
  const at = argv.indexOf('node')
  const args = argv.slice(at + 1)
  const end = args.indexOf('--')
  // Node names the module's absence by this very throw; the script after it never runs.
  if (fault === 'no_sqlite_module')
    args[args.indexOf('-e') + 1] = `throw new Error("Cannot find module 'node:sqlite'")`
  return {
    args: fault === 'drops_positionals' && end >= 0 ? args.slice(0, end) : args,
    env: fault === 'drops_env' ? {} : envPairs(argv.slice(0, at), 1),
  }
}

/** {@link engine} whose `node` has `fault`. */
function faultyEngine(
  present: ReadonlySet<Client>,
  log: string[][],
  fault: NodeFault,
): DbPlantExecutor {
  const inner = engine(present, log)
  return {
    ...inner,
    async run(argv, ...rest) {
      if (argv[0] !== 'exec' || !argv.includes('node')) return inner.run(argv, ...rest)
      log.push([...argv])
      const { args, env } = faultyNode(argv, fault)
      return spawnClient(process.execPath, args, env)
    },
  }
}

describe('a container whose node is Bun (`-e` drops every argument after `--`)', () => {
  const node = { kind: 'node_sqlite' } as const
  const connOf = (name: string) => {
    const file = join(dir, name)
    seed(file)
    return { engine: 'sqlite', container: 'app', file } as const
  }
  const ran = (argv: readonly string[]): string => {
    const { args, env } = faultyNode(argv, 'drops_positionals')
    return spawnClient(process.execPath, args, env)
  }

  it('probes, writes, reads and holds a session by --env alone', () => {
    const conn = connOf("bun it's = $HOME.sqlite")
    assert.equal(ran(sqliteClientProbeArgv(conn, 'node_sqlite')), '')
    ran(sqliteClientArgv(conn, node, "INSERT INTO tenants\nVALUES (3, 'a=b')", 'write'))
    const rows = '1|alpha\n2|beta\n3|a=b\n'
    const sql = 'SELECT id, name FROM tenants ORDER BY id'
    assert.equal(ran(sqliteClientArgv(conn, node, sql, 'read')), rows)
    assert.throws(
      () => ran(sqliteClientArgv(conn, node, 'DELETE FROM tenants', 'read')),
      /readonly database/,
    )

    const { args, env } = faultyNode(sqliteSessionArgv(conn, node), 'drops_positionals')
    const session = spawnSync(process.execPath, args, {
      env: { ...env, PATH: process.env.PATH ?? '' },
      input: sqliteScriptFrame(sql, 'end-1') + sqliteScriptFrame('SELECT 7', 'end-2'),
      encoding: 'utf8',
    })
    assert.equal(session.status, 0, session.stderr)
    assert.equal(session.stdout, `${rows}end-1\n7\nend-2\n`)
  })

  it('plants through the whole ladder', async () => {
    const conn = connOf('bun-plant.sqlite')
    const log: string[][] = []
    const plant = createDbPlant(conn, faultyEngine(new Set(['node']), log, 'drops_positionals'))
    const [out] = await plant.insertOwned([request], signal)
    assert.ok(out?.kind === 'planted', JSON.stringify(out))
    assert.equal(cell(conn.file, out.canary.cell.pk), out.canary.plaintext)
    assert.ok(execClients(log).includes('node'))
  })

  it("the copy gate's check of a file gets its path by --env", async () => {
    const { file } = connOf('bun-check.sqlite')
    const bun = {
      async exec(
        container: string,
        { cmd, env = [] }: { readonly cmd: readonly string[]; readonly env?: readonly string[] },
      ) {
        const argv = ['exec', ...env.flatMap(kv => ['--env', kv]), container, ...cmd]
        return { exitCode: 0, stdout: ran(argv), stderr: '' }
      },
    }
    assert.equal(await sqliteCheckOf(bun, 'reader', file, signal), 'whole')
  })

  for (const fault of ['drops_env', 'no_sqlite_module'] as const)
    it(`a node that fails its probe (${fault}) is passed over for the next rung`, async t => {
      if (!hasPython) return t.skip('python3 with sqlite3 missing')
      const conn = connOf(`${fault}.sqlite`)
      const log: string[][] = []
      const exec = faultyEngine(new Set(['node', 'helper']), log, fault)
      const resolution = await resolveSqliteClient(conn, exec, signal)
      assert.deepEqual(
        resolution.probes.map(p => `${p.rung}:${p.code}`),
        [
          'sqlite3_cli:absent',
          'python3_stdlib:absent',
          'node_sqlite:absent',
          'helper_container:available',
        ],
      )
      assert.equal(resolution.kind === 'client' && resolution.client.kind, 'helper_container')
      assert.deepEqual(execClients(log), ['sqlite3', 'python3', 'node', 'helper'])

      // With python3 in the container, the ladder never asks its node at all.
      const both = faultyEngine(new Set(['python3', 'node']), [], fault)
      const first = await resolveSqliteClient(conn, both, signal)
      assert.equal(first.kind === 'client' && first.client.kind, 'python3_stdlib')
    })
})

describe('SQLite client ladder verdicts', () => {
  it('re-throws the fast-path failure verbatim when sqlite3 is present (no other rung runs)', async () => {
    const log: string[][] = []
    const conn: DbConnection = { engine: 'sqlite', container: 'app', file: '/data/app.db' }
    await assert.rejects(
      createDbPlant(conn, engine(new Set(['sqlite3', 'python3']), log)).introspect(signal),
      /malformed database schema/,
    )
    // The probing catalog read fails, the ladder finds `sqlite3` present (one `-version` probe) and no other rung runs;
    // the catalog reads waiting on the probe then run on that same resolved `sqlite3` client (introspection is parallel).
    assert.ok(
      execClients(log).every(c => c === 'sqlite3'),
      JSON.stringify(execClients(log)),
    )
    assert.equal(log.filter(a => a.includes('-version')).length, 1)
  })

  it('reports no_sqlite_client with every rung absent when no client exists', async () => {
    const conn: DbConnection = { engine: 'sqlite', container: 'app', file: '/data/app.db' }
    const resolution = await resolveSqliteClient(conn, engine(new Set(), []), signal)
    assert.equal(resolution.kind, 'no_sqlite_client')
    assert.deepEqual(
      resolution.probes.map(p => `${p.rung}:${p.code}`),
      [
        'sqlite3_cli:absent',
        'python3_stdlib:absent',
        'node_sqlite:absent',
        'helper_container:absent',
      ],
    )
    await assert.rejects(
      createDbPlant(conn, engine(new Set(), [])).introspect(signal),
      (err: Error) =>
        err.message.includes('executable file not found') &&
        err.message.includes('no_sqlite_client [sqlite3_cli: absent'),
    )
  })

  it('names the first available rung with the reason code of every rung it probed', async () => {
    const conn: DbConnection = { engine: 'sqlite', container: 'app', file: '/data/app.db' }
    const resolution = await resolveSqliteClient(conn, engine(new Set(['node']), []), signal)
    assert.equal(resolution.kind === 'client' && resolution.client.kind, 'node_sqlite')
    assert.match(
      describeSqliteClientResolution(resolution),
      /^client node_sqlite \[sqlite3_cli: absent \(.+\); python3_stdlib: absent \(.+\); node_sqlite: available\]$/,
    )
  })

  it('maps the helper probe owner line onto a non-root run-as identity', () => {
    assert.equal(helperUserOf('1000:1000\n'), '1000:1000')
    assert.equal(helperUserOf('1000:0'), '1000:65534')
    assert.equal(helperUserOf('0:0'), '65534:65534')
    assert.equal(helperUserOf('root:root'), null)
  })
})

describe('SANDBOX-RULE --volumes-from admission', () => {
  const conn = { engine: 'sqlite', container: 'app', file: '/data/app.db' } as const
  const helper = sqliteClientArgv(
    conn,
    { kind: 'helper_container', user: '1000:1000' },
    'SELECT 1',
    'read',
  )
  const at = (flag: string): number => helper.indexOf(flag)
  const replace = (flag: string, value: string): string[] =>
    helper.map((t, i) => (i === at(flag) + 1 ? value : t))
  const drop = (flag: string, withValue: boolean): string[] =>
    helper.filter((_, i) => i !== at(flag) && !(withValue && i === at(flag) + 1))
  const insert = (...flags: string[]): string[] => [helper[0]!, ...flags, ...helper.slice(1)]

  it('admits the hardened helper argv (probe and statement) for the lab role', () => {
    assert.equal(assertSandboxRuleArgv(helper, 'lab'), 'run')
    assert.equal(
      assertSandboxRuleArgv(sqliteClientProbeArgv(conn, 'helper_container'), 'lab'),
      'run',
    )
    assert.equal(assertSandboxRuleArgv(['container', ...helper], 'lab'), 'container')
  })

  const unhardened: Record<string, string[]> = {
    'a named network': replace('--network', 'lab-net'),
    'no --rm': drop('--rm', false),
    'a detached run': insert('--detach'),
    'no --cap-drop ALL': drop('--cap-drop', true),
    'no no-new-privileges': drop('--security-opt', true),
    'a root user': replace('--user', '0:0'),
    'no --user': drop('--user', true),
    'a path / mode value': replace('--volumes-from', 'app:z'),
    'a flag-shaped value': replace('--volumes-from', '--privileged'),
    'a second network': insert('--network', 'lab-net'),
  }
  for (const [what, argv] of Object.entries(unhardened))
    it(`refuses --volumes-from with ${what}`, () => {
      assert.throws(() => assertSandboxRuleArgv(argv, 'lab'), /SANDBOX-RULE violation/)
    })

  it('names the image of a session, a statement and a probe by the ref of the connection', () => {
    const helperImage = `sha256:${'b'.repeat(64)}`
    const client = { kind: 'helper_container', user: '1000:1000' } as const
    for (const [at, image] of [
      [conn, SQLITE_HELPER_IMAGE],
      [{ ...conn, helperImage }, helperImage],
    ] as const)
      for (const argv of [
        sqliteSessionArgv(at, client),
        sqliteClientArgv(at, client, 'SELECT 1', 'read'),
        sqliteClientProbeArgv(at, 'helper_container'),
      ]) {
        assert.equal(assertSandboxRuleArgv(argv, 'lab'), 'run')
        assert.equal(argv[argv.indexOf('--volumes-from') + 2], image)
      }
  })

  it('refuses --volumes-from outside the lab role and on create', () => {
    assert.throws(() => assertSandboxRuleArgv(helper, 'relay'), /SANDBOX-RULE violation/)
    assert.throws(() => assertSandboxRuleArgv(helper, 'worker'), /SANDBOX-RULE violation/)
    const create = ['create', ...helper.slice(1).filter(t => t !== '--rm')]
    assert.throws(() => assertSandboxRuleArgv(create, 'lab'), /flag_not_allowlisted/)
  })
})
