/**
 * pmr-911cc7d2b678: no launcher writes a child-process DB snapshot scope handoff, so the binding module exposes no env
 * reader: a run's DB snapshot scope comes only from its own LabRunner or an attachable origin (`run-session.ts`).
 *
 * Introspect-first discovery: a web container configured with `POSTGRES_HOST=db` declares a server engine in its env
 * but is no DB server, so it neither aborts the binding nor a fork's discovery, while the real MySQL server is expanded
 * to its sibling `billing` database under the admin login. Clean twins: a verified server whose listing fails, a server
 * that is only starting, and an unreadable process list all still refuse.
 *
 * A fork that left out the SQLite file of a sidecar its app may dial names that gap on every whole-lab read, and still
 * answers the reads its own server holds. Hermetic; synthetic names only.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { labForkIds, labRunIds } from '../src/server/core/ids/lab-ids.ts'
import type { TeardownHost } from '../src/server/core/fx/run-scope.ts'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'
import { createSqlClient } from '../src/server/runtime/lab/db-plant-read-session.ts'
import type { DbConnection, DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { labForkDbSnapshots } from '../src/server/orchestration/run-fork-prewarm.ts'
import { expandServerSiblingDatabases } from '../src/server/runtime/lab/lab-db-anchor.ts'
import type { LabDbGap } from '../src/server/runtime/lab/lab-db-anchor.ts'
import { discoverKovoLabDbConnections } from '../src/server/runtime/lab/lab-db-scope-kovo.ts'
import * as binding from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { openForkLifetime } from '../src/server/runtime/lab/lab-fork-lifetime.ts'
import { discoverLabForkLiveDbs } from '../src/server/runtime/lab/lab-fork-universe-discovery.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { catalogAnswer, rowLines } from './helpers/db-row-stream.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { loneScopeOf } from './helpers/db-scope-read.ts'

test('lab DB snapshot binding exports only the port binders (no unwritten env scope handoff reader)', () => {
  assert.deepEqual(Object.keys(binding).sort(), [
    ...['bindForkDbSnapshotPort', 'bindLabCopySnapshotPort', 'bindLabDbSnapshotPort'],
  ])
})

const signal = AbortSignal.timeout(10_000)
const WEB = 'kovo-lab-web-0011aabbcc'
const DB = 'kovo-lab-db-0011aabbcc'
const ROOT_PW = 'lab-root-pw'
const APP_PW = 'lab-app-pw'
const SCOPE = { kind: 'kovo_lab', labRunId: labRunIds.of('run-a') } as const
const WEB_PROCESSES = '/proc/1/comm:node\n/proc/42/comm:grep\n'

interface Lab {
  /** The web container's process list, or null: it cannot be read. */
  readonly webProcesses?: string | null
  /** Server binaries the web container ships. */
  readonly webBins?: readonly string[]
  readonly listingFails?: boolean
  readonly dbUp?: boolean
  readonly rootAttested?: boolean
}

/** A web container with `POSTGRES_HOST=db` beside a MySQL server whose app schema lives in `billing`. */
function lab(options: Lab = {}): { readonly exec: DbPlantExecutor; readonly sql: string[][] } {
  const { webProcesses = WEB_PROCESSES, webBins = [], listingFails = false, dbUp = true } = options
  const { rootAttested = true } = options
  const sql: string[][] = []
  const env = {
    [WEB]: ['POSTGRES_HOST=db', 'POSTGRES_USER=app'],
    [DB]: [
      ...['MYSQL_DATABASE=appdb', 'MYSQL_USER=app', `MYSQL_PASSWORD=${APP_PW}`],
      ...(rootAttested ? [`MYSQL_ROOT_PASSWORD=${ROOT_PW}`] : []),
    ],
  }
  const missing = (bin: string): never => {
    throw new Error(`exec: "${bin}": executable file not found in $PATH`)
  }
  const web = (command: readonly string[]): string => {
    const [bin = '', arg] = command
    if (bin === 'find' && arg === '/proc') return webProcesses ?? missing(bin)
    return webBins.includes(bin) ? `${bin} 17.2\n` : missing(bin)
  }
  const mysql = (argv: readonly string[]): string => {
    if (argv.at(-1) === '--version') return 'mysql 8.4\n'
    sql.push([...argv])
    if (!dbUp) throw new Error(`Command failed: ${argv.join(' ')}\nERROR 2002 (HY000)`)
    const text = argv.at(-1)!.replace(/^--execute=/, '')
    const root = argv.includes('--user=root') && argv.includes(`MYSQL_PWD=${ROOT_PW}`)
    if (text.includes('information_schema.SCHEMATA')) {
      if (listingFails) throw new Error(`Command failed: ${argv.join(' ')}\nERROR 1045 (28000)`)
      return root ? rowLines([{ n: 'billing' }]) : ''
    }
    const billing = argv.includes('--database=billing')
    // The image grants the app login its own database only.
    if (billing && !root) throw new Error('ERROR 1044 (42000): Access denied to billing')
    const invoices = {
      columns: [
        { t: 'invoices', c: 'id', ty: 'bigint', cls: 'signed_int', fill: 'engine_filled' },
        { t: 'invoices', c: 'body', ty: 'text', cls: 'text', fill: 'nullable' },
      ],
      primaryKeys: [{ t: 'invoices', c: 'id', seq: 1 }],
    }
    return catalogAnswer('mysql', text, billing ? invoices : {}) ?? ''
  }
  const exec: DbPlantExecutor = {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      if (argv[0] === 'ps') return `${WEB} web \n${DB} db \n`
      if (argv[0] === 'inspect') {
        const id = argv.at(-1) as keyof typeof env
        return JSON.stringify([`/${id}`, env[id], '/', [], {}])
      }
      if (argv[1] === WEB) return web(argv.slice(2))
      const at = argv.indexOf(WEB)
      return at >= 0 ? web(argv.slice(at + 1)) : mysql(argv)
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  return { exec, sql }
}

const portOf = (exec: DbPlantExecutor) => {
  const port = binding.bindLabDbSnapshotPort({
    exec,
    connections: s => discoverKovoLabDbConnections(exec, SCOPE, s, new Set()),
  })
  return port.kind === 'bound' ? port : assert.fail('unbound port')
}
const reasonOf = async (exec: DbPlantExecutor): Promise<string> => {
  const read = await portOf(exec).captureScope(signal)
  return read.kind === 'refused' ? read.reason : assert.fail(read.kind)
}

describe('introspect-first lab DB discovery', () => {
  test('a web container with POSTGRES_HOST=db never hides the MySQL sibling `billing`', async () => {
    const { exec, sql } = lab()
    const { capture, tables } = loneScopeOf(await portOf(exec).captureScope(signal))
    assert.equal(capture.kind, 'complete', JSON.stringify(capture))
    assert.deepEqual(tables, ['invoices'])
    const billing = sql.filter(argv => argv.includes('--database=billing'))
    assert.ok(billing.length > 0 && billing.every(argv => argv.includes('--user=root')))

    const fork = await discoverLabForkLiveDbs(exec, SCOPE, signal)
    assert.equal(fork.kind, 'discovered', JSON.stringify(fork))
    assert.deepEqual(
      fork.kind === 'discovered' &&
        fork.conns.map(c => c.engine !== 'sqlite' && [c.container, c.database, c.user]),
      [
        [DB, 'appdb', 'app'],
        [DB, 'billing', 'root'],
      ],
    )
  })

  test('clean twin: a verified server whose siblings cannot be listed still fails closed', async () => {
    const { exec } = lab({ listingFails: true })
    const reason = await reasonOf(exec)
    assert.match(reason, new RegExp(`^lab_db_discovery_failed: mysql@${DB} databases: .*1045`, 's'))
    assert.ok(!reason.includes(ROOT_PW) && !reason.includes(APP_PW), 'value-free detail')
    const fork = await discoverLabForkLiveDbs(exec, SCOPE, signal)
    assert.equal(fork.kind === 'gaps' && fork.reason, 'db_sibling_discovery_gap')
  })

  test('a server only its app login lists refuses whole-lab reads naming why; its whole-server clone still forks', async () => {
    const { exec } = lab({ rootAttested: false })
    assert.match(await reasonOf(exec), /^database_unverified; app_login_only: mysql@/)
    const fork = await discoverLabForkLiveDbs(exec, SCOPE, signal)
    assert.equal(fork.kind, 'discovered', JSON.stringify(fork))
  })

  for (const [what, options] of [
    ['an unreadable process list', { webProcesses: null }],
    ['a process list without PID 1', { webProcesses: '/proc/42/comm:grep\n' }],
    ['a malformed process list', { webProcesses: `${WEB_PROCESSES}grep: denied\n` }],
    ['a running server process', { webProcesses: `${WEB_PROCESSES}/proc/7/comm:postgres\n` }],
    ['a shipped server that is only starting', { webBins: ['postgres'] }],
  ] as const satisfies readonly (readonly [string, Lab])[])
    test(`clean twin: ${what} keeps the silent candidate, so whole-lab reads and forks refuse`, async () => {
      const { exec } = lab(options)
      assert.match(await reasonOf(exec), /^database_unverified; postgres: /)
      const fork = await discoverLabForkLiveDbs(exec, SCOPE, signal)
      assert.equal(fork.kind === 'gaps' && fork.reason, 'db_sibling_discovery_gap')
    })

  test('clean twin: a DB server that is down is never dropped, and its password never disclosed', async () => {
    const reason = await reasonOf(lab({ dbUp: false }).exec)
    assert.match(reason, /^database_unverified; mysql: .*ERROR 2002/s)
    assert.ok(!reason.includes(APP_PW), 'value-free detail')
  })

  test('the admin login reads a sibling inside a READ ONLY transaction and refuses writes', async () => {
    const { exec } = lab()
    const app: DbConnection = {
      engine: 'mysql',
      container: DB,
      user: 'app',
      database: 'appdb',
      auth: { kind: 'password_env', password: APP_PW },
    }
    const { conns } = await expandServerSiblingDatabases([app], exec, signal)
    const billing = conns.find(c => c.engine !== 'sqlite' && c.database === 'billing')!
    assert.equal(billing.engine !== 'sqlite' && billing.user, 'root')
    // Answers each frame with its sentinel only; every frame written is recorded.
    const echo = String.raw`require('readline').createInterface({ input: process.stdin }).on('line', l => {
      const m = /^SELECT '(.*)';$/.exec(l); if (m) process.stdout.write(m[1] + '\n') })`
    const frames: string[] = []
    const lifetime = new AbortController()
    const readSession = {
      lifetimeSignal: lifetime.signal,
      spawn(host: TeardownHost, _argv: readonly string[]) {
        const dc = spawnDisposable(host, process.execPath, ['-e', echo], {
          stdio: ['pipe', 'pipe', 'pipe'],
        })
        const stdin = dc.child.stdin!
        const write = stdin.write.bind(stdin)
        stdin.write = ((chunk: string) => {
          frames.push(chunk)
          return write(chunk)
        }) as typeof stdin.write
        return dc
      },
    }
    try {
      await createSqlClient(billing, {
        run: exec.run,
        listSqliteFiles: noSqliteSearch,
        readSession,
      }).readSnapshot(signal, async run => {
        await run('SELECT 1', 'read', signal)
        await assert.rejects(run('DELETE FROM invoices', 'write', signal), /write refused/)
      })
    } finally {
      lifetime.abort(new Error('test over'))
    }
    assert.match(frames[0]!, /START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY/)
    assert.ok(!frames.some(frame => frame.includes('DELETE')))
  })
})

describe('a fork that left a database out', () => {
  const DSN_GAP: LabDbGap = {
    permanence: 'standing',
    reason: 'dsn_unread',
    detail: 'sqlite@555555555555: /state/s.db',
  }
  const EMPTY_GAP: LabDbGap = {
    permanence: 'standing',
    reason: 'no_tables',
    detail: 'sqlite@aaaaaaaaaaaa: /srv/app-a/libs/captcha.sq3',
  }
  /** A fork's port as a run binds it, over the clone of its one database server. */
  const forkPort = (gaps: readonly LabDbGap[]) => {
    const { exec } = lab()
    const billing: DbConnection = {
      ...{ engine: 'mysql', container: DB, user: 'root', database: 'billing' },
      auth: { kind: 'password_env', password: ROOT_PW },
    }
    const port = labForkDbSnapshots({
      lifetime: openForkLifetime(labForkIds.of('fork-1'), async () => ({
        kind: 'gone',
        faults: [],
      })),
      sql: {
        ...{ kind: 'bound', connections: [billing], gaps },
        dbExecutor: { ...exec, endpoint: { kind: 'host' } },
      },
    })
    return port.kind === 'bound' ? port : assert.fail('unbound port')
  }
  const targets = [{ table: 'invoices', pk: '1', owner: null }]
  const ownership = { personas: [] }

  for (const gap of [DSN_GAP, EMPTY_GAP])
    test(`refuses every whole-lab read by ${gap.reason}, and answers the ones its server holds`, async () => {
      const port = forkPort([gap])
      const named = `${gap.reason}: ${gap.detail}`
      const reason = `database_unverified; ${named}`
      assert.deepEqual(await port.captureScope(signal), { kind: 'refused', reason })
      assert.deepEqual(await port.scanGrantRows(0, signal), { kind: 'refused', reason })
      const digest = await port.digestScope(signal)
      assert.ok(digest.kind !== 'attested', JSON.stringify(digest))
      assert.deepEqual([digest.reason, digest.detail], ['database_unverified', named])

      const captured = await port.capture(targets, ownership, signal)
      assert.equal(captured.capture.kind, 'complete', JSON.stringify(captured.capture))
      const planted = await port.capturePlant(0, targets, ownership, signal)
      assert.equal(planted.capture.kind, 'complete', JSON.stringify(planted.capture))
      // A table no verified database holds may be in the one left out.
      const elsewhere = [{ table: 'grants', pk: '1', owner: null }]
      const missing = await port.capture(elsewhere, ownership, signal)
      assert.deepEqual(missing.capture, { kind: 'refused', reason })
    })

  test('clean twin: a fork that left nothing out reads its whole lab', async () => {
    const port = forkPort([])
    assert.equal(loneScopeOf(await port.captureScope(signal)).capture.kind, 'complete')
    assert.equal((await port.digestScope(signal)).kind, 'attested')
  })
})
