/**
 * Council 2 Wave 0 warm-pod core: the proof-round fresh-heap guardrail, measured-RSS standby sizing, the Redis adapter's
 * fail-closed attestation and reset, cloned-server statement journals (`csvlog`, `general_log`) and fork-owned FS
 * sentinel mounts. Every engine call goes through a recorded in-process executor (the `docker` wire boundary).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { resolveLabForkStandbyDepth } from '../src/server/run-safety-budgets.ts'
import type { AttachMount } from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import {
  forkSetRssOf,
  LabForkRssLedger,
  measureForkSetRss,
} from '../src/server/runtime/lab/lab-fork-memory.ts'
import { REDIS_ADAPTER } from '../src/server/runtime/lab/lab-fork-redis-server.ts'
import {
  bootedForkMountArgs,
  mintForkSentinelWriteDir,
} from '../src/server/runtime/lab/lab-fork-shared-mounts.ts'
import {
  parseMysqlGeneralLog,
  parsePgCsvlog,
  readForkStatements,
} from '../src/server/runtime/lab/lab-fork-statement-journal.ts'
import {
  checkoutWarmPod,
  resetOrReuseWarmPod,
  resetWarmPod,
} from '../src/server/runtime/lab/lab-fork-warm-pod.ts'
import type { WarmPodSidecar, WarmPodView } from '../src/server/runtime/lab/lab-fork-warm-pod.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import type { LabFsSentinelMount } from '../src/server/runtime/lab/lab-runner-types.ts'

const GIB = 1024 ** 3
const NO_SIGNAL = new AbortController().signal
const PG_SUPERUSERS = ['postgres']
const PROOF = { kind: 'proof' } as const
const EXPLORE = { kind: 'explore' } as const

/** A recording engine executor answering each argv by its first matching prefix. */
function engine(answers: readonly (readonly [string, string | Error])[]) {
  const calls: string[][] = []
  const run = async (argv: string[]): Promise<string> => {
    calls.push(argv)
    const line = argv.join(' ')
    const hit = answers.find(([prefix]) => line.startsWith(prefix))
    if (hit === undefined) throw new Error(`unexpected argv ${line}`)
    if (hit[1] instanceof Error) throw hit[1]
    return hit[1]
  }
  return { run, calls }
}

const bound = (sidecars: readonly WarmPodSidecar[], run = engine([]).run) =>
  ({ kind: 'bound', run, sidecars }) as const
const pod = (heapEpoch: number, over: Partial<WarmPodView> = {}): WarmPodView => ({
  heapEpoch,
  reset: bound([{ kind: 'cloned_redis', container: 'kovo-redis-1' }]),
  persistentMounts: 'unmutated',
  ...over,
})

test('proof rounds always check out a fresh zero-traffic app container (heapEpoch === 0)', () => {
  for (const idle of [null, pod(0), pod(1), pod(9)]) {
    const out = checkoutWarmPod(PROOF, idle)
    assert.deepEqual(out, { kind: 'fresh_app', stateIsolation: 'clean_s0_heap', heapEpoch: 0 })
  }
  assert.deepEqual(checkoutWarmPod(EXPLORE, pod(3)), {
    kind: 'warm',
    stateIsolation: 'db_reset_dirty_heap',
    heapEpoch: 3,
  })
  assert.equal(checkoutWarmPod(EXPLORE, null).kind, 'fresh_app')
})

test('db_reset_dirty_heap is refused on proof rounds: a pod a proof dialed always goes cold', () => {
  for (const effect of [
    { kind: 'read_only' } as const,
    { kind: 'dirty', reason: 'mutating_hop' } as const,
  ])
    assert.deepEqual(resetOrReuseWarmPod(pod(0), PROOF, effect), {
      kind: 'cold_fork',
      reason: 'proof_round_spent',
    })
})

test('explore rounds reuse on zero writes, reset when resettable, else fail closed to a cold fork', () => {
  assert.deepEqual(resetOrReuseWarmPod(pod(2), EXPLORE, { kind: 'read_only' }), {
    kind: 'reuse',
    heapEpoch: 3,
  })
  const dirty = { kind: 'dirty', reason: 'mutating_hop' } as const
  const reset = resetOrReuseWarmPod(pod(1), EXPLORE, dirty)
  assert.equal(reset.kind, 'reset')
  const unbound = pod(1, { reset: { kind: 'unbound', reason: 'fork_reset_port_unbound' } })
  assert.deepEqual(resetOrReuseWarmPod(unbound, EXPLORE, dirty), {
    kind: 'cold_fork',
    reason: 'fork_reset_port_unbound',
  })
  const stuck = pod(1, {
    reset: bound([{ kind: 'unresettable', name: 'worker-queue', reason: 'no adapter' }]),
  })
  assert.deepEqual(resetOrReuseWarmPod(stuck, EXPLORE, dirty), {
    kind: 'cold_fork',
    reason: 'sidecar_unresettable:worker-queue',
  })
  const mounted = pod(1, { persistentMounts: 'mutated' })
  assert.equal(resetOrReuseWarmPod(mounted, EXPLORE, { kind: 'read_only' }).kind, 'cold_fork')
})

test('resetWarmPod reloads Redis S_0 and re-reads each DB journal; any failure goes cold', async () => {
  const csv = `${pgRow({ message: 'statement: SELECT 1', location: 'exec_simple_query, postgres.c:1' })}\n`
  const ok = engine([
    ['exec kovo-redis-1 redis-cli DEBUG RELOAD NOSAVE', 'OK\n'],
    ['exec kovo-pg-1 cat /var/lib/postgresql/data/log/kovo.csv', csv],
  ])
  let templated = 0
  const db: WarmPodSidecar = {
    kind: 'cloned_db',
    resetToTemplate: async () => void (templated += 1),
    journal: {
      engine: 'postgres',
      container: 'kovo-pg-1',
      csvlogFile: '/var/lib/postgresql/data/log/kovo.csv',
      superuserRoles: ['postgres'],
    },
  }
  const redis: WarmPodSidecar = { kind: 'cloned_redis', container: 'kovo-redis-1' }
  assert.deepEqual(await resetWarmPod(bound([db, redis], ok.run), NO_SIGNAL), { kind: 'reset' })
  assert.equal(templated, 1)
  assert.deepEqual(ok.calls.at(-1), REDIS_ADAPTER.resetArgv('kovo-redis-1'))

  const refused = engine([['exec kovo-redis-1', 'ERR DEBUG command not allowed\n']])
  assert.deepEqual(await resetWarmPod(bound([redis], refused.run), NO_SIGNAL), {
    kind: 'cold_fork',
    reason: 'redis_reset_refused',
  })
  const torn = engine([['exec kovo-pg-1', csv.slice(0, -5)]])
  assert.deepEqual(await resetWarmPod(bound([db], torn.run), NO_SIGNAL), {
    kind: 'cold_fork',
    reason: 'journal_truncated',
  })
  const failing = engine([['exec kovo-redis-1', new Error('engine gone')]])
  const out = await resetWarmPod(bound([redis], failing.run), NO_SIGNAL)
  assert.deepEqual(out, { kind: 'cold_fork', reason: 'reset_failed: engine gone' })
})

test('measured RSS sizes standby depth instead of the cgroup limit, and falls back to the limit when unmeasured', async () => {
  const set = ['kovo-lab-fork-a', 'kovo-relay-a', 'kovo-pgfork-a']
  const stats =
    'kovo-lab-fork-a\t300MiB / 4GiB\nkovo-relay-a\t2.5MiB / 64MiB\nkovo-pgfork-a\t97.5MiB / 7.6GiB\n'
  assert.deepEqual(forkSetRssOf(stats, set), { kind: 'measured', bytes: 400 * 1024 ** 2 })
  assert.equal(forkSetRssOf(stats, [...set, 'missing']).kind, 'unmeasured')
  assert.equal(forkSetRssOf('kovo-lab-fork-a\t-- / --\n', ['kovo-lab-fork-a']).kind, 'unmeasured')

  const ledger = new LabForkRssLedger()
  const none = { kind: 'none' } as const
  const estimate = ledger.forkMemoryBytes('run-1', '4g', none)
  assert.equal(estimate, 4 * GIB) // limit-only until a fork set is measured
  assert.equal(
    resolveLabForkStandbyDepth({ observedBootMs: null, demand: 3, forkMemoryBytes: estimate }),
    2,
  )

  const docker = engine([['stats --no-stream --no-trunc --format', stats]])
  ledger.sample('run-1', () => measureForkSetRss(docker.run, set, NO_SIGNAL))
  ledger.sample('run-1', async () => ({ kind: 'measured', bytes: 100 * 1024 ** 2 }))
  await ledger.drop('run-2') // another run's drop never touches run-1
  await new Promise(resolve => setImmediate(resolve))
  const measured = ledger.forkMemoryBytes('run-1', '4g', none)
  assert.equal(measured, 400 * 1024 ** 2) // the run's peak, never the lighter later sample
  assert.equal(
    resolveLabForkStandbyDepth({ observedBootMs: null, demand: 3, forkMemoryBytes: measured }),
    3,
  )
  assertSandboxRuleArgv(docker.calls[0] ?? [], 'lab')
  assert.deepEqual(docker.calls[0]?.slice(-3), set)

  ledger.sample('run-1', async () => {
    throw new Error('stats endpoint refused')
  })
  await ledger.drop('run-1')
  assert.equal(ledger.forkMemoryBytes('run-1', '4g', none), 4 * GIB)
  assert.throws(() => assertSandboxRuleArgv(['stats', 'kovo-lab-fork-a'], 'lab'), /no-stream/)
})

test('REDIS_ADAPTER attests a cloneable live server and fails closed on old, guarded or unreadable ones', () => {
  const info = (version: string) => `# Server\r\nredis_version:${version}\r\ntcp_port:6379\r\n`
  const open = 'requirepass\n\n'
  assert.deepEqual(REDIS_ADAPTER.attest(info('7.2.4'), open), {
    kind: 'cloneable',
    version: '7.2.4',
    port: 6379,
  })
  assert.deepEqual(REDIS_ADAPTER.attest(info('6.2.14'), open), {
    kind: 'unresettable',
    reason: 'redis_reload_nosave_absent',
  })
  assert.deepEqual(REDIS_ADAPTER.attest(info('7.2.4'), 'requirepass\nhunter2\n'), {
    kind: 'unresettable',
    reason: 'redis_auth_unsupported',
  })
  assert.equal(REDIS_ADAPTER.attest('', open).kind, 'unresettable')
  assert.equal(REDIS_ADAPTER.attest(info('7.2.4'), 'ERR unknown\n').kind, 'unresettable')

  const live = { kind: 'cloneable', version: '7.2.4', port: 6379 } as const
  const { entrypoint, args } = REDIS_ADAPTER.serverCommand(live)
  assert.equal(entrypoint, 'redis-server')
  const flag = (name: string) => args[args.indexOf(name) + 1]
  assert.equal(flag('--dir'), REDIS_ADAPTER.s0Dir) // the immutable read-only S_0 mount
  assert.equal(flag('--save'), '')
  assert.equal(flag('--appendonly'), 'no')
  assert.equal(flag('--enable-debug-command'), 'local')
  assert.equal(flag('--enable-protected-configs'), 'no')
  assert.equal(REDIS_ADAPTER.savedRdbOf('dir\n/data\n', 'OK\n'), '/data/dump.rdb')
  assert.equal(REDIS_ADAPTER.savedRdbOf('dir\n/data\n', 'ERR Background save in progress\n'), null)
  assert.equal(REDIS_ADAPTER.debt, 'residual_heuristic')
  for (const argv of [
    REDIS_ADAPTER.resetArgv('kovo-redis-1'),
    REDIS_ADAPTER.readinessProbe('kovo-redis-1'),
    REDIS_ADAPTER.snapshotArgv('app-a-redis-1').save,
    REDIS_ADAPTER.attestArgv('app-a-redis-1').info,
  ])
    assertSandboxRuleArgv(argv, 'lab')
})

/** One PostgreSQL 16 `csvlog` row (26 columns), CSV-quoted as the server writes it. */
function pgRow(input: {
  readonly message: string
  readonly location: string
  readonly severity?: string
}) {
  const cols = Array.from({ length: 26 }, () => '')
  cols[0] = '2026-12-24 10:00:00.001 UTC'
  cols[5] = '6763a1.2f'
  cols[11] = input.severity ?? 'LOG'
  cols[13] = input.message
  cols[21] = input.location
  return cols.map(c => (c === '' ? '' : `"${c.replace(/"/g, '""')}"`)).join(',')
}

test('csvlog: only the server statement logger locations yield statements; user-logged text never does', () => {
  const rows = [
    pgRow({
      message: 'connection authorized: user=app',
      location: 'PerformAuthentication, postinit.c:1',
    }),
    pgRow({
      message: "statement: SELECT * FROM t\nWHERE a = 'x\"y'",
      location: 'exec_simple_query, postgres.c:1',
    }),
    pgRow({
      message: 'execute S_1: SELECT $1::int',
      location: 'exec_execute_message, postgres.c:2',
    }),
    pgRow({ message: 'statement: DELETE FROM t', location: 'exec_stmt_raise, pl_exec.c:3' }),
    pgRow({ message: 'syntax error', location: 'scanner_yyerror, scan.l:4', severity: 'ERROR' }),
  ]
  const read = parsePgCsvlog(`${rows.join('\n')}\n`, 0, PG_SUPERUSERS)
  assert.equal(read.kind, 'complete')
  if (read.kind !== 'complete') return
  assert.deepEqual(
    read.statements.map(s => [s.record, s.kind, s.sql, s.session]),
    [
      [1, 'simple', "SELECT * FROM t\nWHERE a = 'x\"y'", '6763a1.2f'],
      [2, 'execute', 'SELECT $1::int', '6763a1.2f'],
    ],
  )
  assert.equal(read.cursor, 5)
  const after = parsePgCsvlog(`${rows.join('\n')}\n`, 2, PG_SUPERUSERS)
  assert.deepEqual(after.kind === 'complete' ? after.statements.map(s => s.record) : after, [2])

  const bare = parsePgCsvlog(
    `${pgRow({ message: 'statement: SELECT 1', location: '' })}\n`,
    0,
    PG_SUPERUSERS,
  )
  assert.deepEqual(bare, { kind: 'unattested', reason: 'csvlog_location_absent' })
  const torn = parsePgCsvlog(`${rows[1]}\n${rows[2]?.slice(0, 40)}`, 0, PG_SUPERUSERS)
  assert.equal(torn.kind, 'truncated')
  assert.equal(torn.kind === 'truncated' ? torn.cursor : -1, 1)
  assert.deepEqual(parsePgCsvlog('"a","b"\n', 0, PG_SUPERUSERS), {
    kind: 'unattested',
    reason: 'csvlog_columns',
  })
  assert.deepEqual(parsePgCsvlog('', 3, PG_SUPERUSERS), {
    kind: 'unattested',
    reason: 'csvlog_rotated',
  })
})

test('general_log TABLE: hex arguments decode byte-exact; session events are skipped', async () => {
  const hex = (sql: string) => Buffer.from(sql, 'utf8').toString('hex').toUpperCase()
  const tsv = [
    `2026-12-24 10:00:00.000001\t12\tConnect\t${hex('app@10.0.0.2 on appdb')}`,
    `2026-12-24 10:00:00.000002\t12\tQuery\t${hex("SELECT 'a\tb'\nFROM t")}`,
    `2026-12-24 10:00:00.000003\t12\tPrepare\t${hex('SELECT ? FROM t')}`,
    `2026-12-24 10:00:00.000004\t12\tExecute\t${hex('SELECT 7 FROM t')}`,
    `2026-12-24 10:00:00.000005\t12\tQuit\t`,
  ].join('\n')
  const read = parseMysqlGeneralLog(`${tsv}\n`, 0)
  assert.equal(read.kind, 'complete')
  assert.deepEqual(read.kind === 'complete' ? read.statements.map(s => [s.kind, s.sql]) : read, [
    ['simple', "SELECT 'a\tb'\nFROM t"],
    ['prepare', 'SELECT ? FROM t'],
    ['execute', 'SELECT 7 FROM t'],
  ])
  assert.equal(parseMysqlGeneralLog(`${tsv}\n`, 4).kind, 'complete')
  assert.equal(parseMysqlGeneralLog(tsv, 0).kind, 'truncated')
  assert.deepEqual(parseMysqlGeneralLog('x\t1\tQuery\tZZ\n', 0), {
    kind: 'unattested',
    reason: 'general_log_row_unreadable',
  })

  const mysql = engine([
    ['exec kovo-myfork-1 mysql --user=kovo_host --batch --skip-column-names -e', `${tsv}\n`],
  ])
  const source = {
    engine: 'mysql',
    container: 'kovo-myfork-1',
    client: ['mysql', '--user=kovo_host'],
  } as const
  const out = await readForkStatements(mysql.run, source, 0, NO_SIGNAL)
  assert.equal(out.kind === 'complete' ? out.statements.length : -1, 3)
  assertSandboxRuleArgv(mysql.calls[0] ?? [], 'lab')
})

/** A run sentinel tree on disk (`<hostDir>/read` + `<hostDir>/write/`) and its armed spec. */
function sentinelTree(t: TestContext): LabFsSentinelMount {
  const hostDir = mkdtempSync(join(tmpdir(), 'kovo-c2w0-sentinel-'))
  t.after(() => rmSync(hostDir, { recursive: true, force: true }))
  writeFileSync(join(hostDir, 'read'), 'f'.repeat(64))
  mkdirSync(join(hostDir, 'write'))
  return {
    hostDir,
    readPath: '/kovo-sentinel/read',
    writeDir: '/kovo-sentinel/write',
    readSecret: 'f'.repeat(64),
  }
}

test('a fork whose live primary never mounted the sentinel gets its own private out-of-root pair', t => {
  const spec = sentinelTree(t)
  const appMounts: AttachMount[] = [
    { kind: 'volume', name: 'app-a_uploads', target: '/app/uploads', readOnly: false },
  ]
  const dir = mintForkSentinelWriteDir(spec, appMounts)
  assert.ok(dir !== null)
  assert.deepEqual(dir.own, [])
  assert.equal(dir.added.length, 2)
  const [write, read] = dir.added
  assert.match(write ?? '', new RegExp(`source=${dir.hostDir},target=/kovo-sentinel/write$`))
  assert.match(read ?? '', /target=\/kovo-sentinel\/read,readonly$/)
  assert.ok(readdirSync(spec.hostDir).includes(dir.hostDir.split('/').at(-1) ?? ''))
  const args = bootedForkMountArgs([], { clone: null, own: [], added: dir.added })
  assert.deepEqual(args, { shared: [], own: ['--mount', write, '--mount', read] })

  // A live mount at (or above) a sentinel target: the fork never shadows it, and mints nothing.
  const covering: AttachMount[] = [
    { kind: 'bind', source: '/srv/x', target: '/kovo-sentinel', readOnly: true },
  ]
  const before = readdirSync(spec.hostDir).length
  assert.equal(mintForkSentinelWriteDir(spec, covering), null)
  assert.equal(readdirSync(spec.hostDir).length, before)
  // No armed sentinel, or a pre-planted read-only one: nothing to mount.
  assert.equal(mintForkSentinelWriteDir(undefined, appMounts), null)
  assert.equal(mintForkSentinelWriteDir({ ...spec, readOnly: true }, appMounts), null)
})
