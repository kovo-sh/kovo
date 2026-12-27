/**
 * Council 2 Wave 0 warm-pod core: the proof-round fresh-heap guardrail, measured-RSS standby sizing, cloned-server statement journals (`csvlog`, `general_log`) and fork-owned FS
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
import {
  bootedForkMountArgs,
  forkFsSentinelOf,
  mintForkSentinelWriteDir,
} from '../src/server/runtime/lab/lab-fork-shared-mounts.ts'
import {
  parseMysqlGeneralLog,
  parsePgCsvlog,
  readForkStatements,
} from '../src/server/runtime/lab/lab-fork-statement-journal.ts'
import {
  CLEAN_S0_HEAP,
  resetOrReuseWarmPod,
  resetWarmPod,
} from '../src/server/runtime/lab/lab-fork-warm-pod.ts'
import type {
  WarmPodRoundEffect,
  WarmPodSidecar,
  WarmPodView,
} from '../src/server/runtime/lab/lab-fork-warm-pod.ts'
import { readLaunchedFork } from '../src/server/runtime/lab/lab-fork-write-surface.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import type { LabFsSentinelMount } from '../src/server/runtime/lab/lab-runner-types.ts'

const GIB = 1024 ** 3
const NO_SIGNAL = new AbortController().signal
const PG_SUPERUSERS = ['postgres']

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
const clonedDb = (
  resetToTemplate: () => Promise<void> = async () => undefined,
): WarmPodSidecar => ({
  kind: 'cloned_db',
  engine: 'postgres',
  restore: { kind: 'frozen_s0', resetToTemplate },
  journal: {
    kind: 'journal_attested',
    journal: {
      engine: 'postgres',
      container: 'kovo-pg-1',
      csvlogFile: '/var/lib/postgresql/data/log/kovo.csv',
      superuserRoles: ['postgres'],
    },
  },
})
const pod = (heapEpoch: number, over: Partial<WarmPodView> = {}): WarmPodView => ({
  heap: heapEpoch === 0 ? CLEAN_S0_HEAP : { kind: 'db_reset_dirty_heap', heapEpoch },
  reset: bound([clonedDb()]),
  writeSurface: { rootfs: 'read_only', writableMounts: [], clonedMounts: [] },
  ...over,
})

test('a drained pod never counts as a clean S_0 heap again', () => {
  const settled = resetOrReuseWarmPod(pod(0), { kind: 'read_only' })
  assert.deepEqual(settled, {
    kind: 'reuse',
    heap: { kind: 'db_reset_dirty_heap', heapEpoch: 1 },
  })
})

test('explore rounds reuse on zero writes, reset when resettable, else fail closed to a cold fork', () => {
  assert.deepEqual(resetOrReuseWarmPod(pod(2), { kind: 'read_only' }), {
    kind: 'reuse',
    heap: { kind: 'db_reset_dirty_heap', heapEpoch: 3 },
  })
  const dirty = { kind: 'dirty', reason: 'mutating_hop' } as const
  const reset = resetOrReuseWarmPod(pod(1), dirty)
  assert.equal(reset.kind, 'reset')
  const unbound = pod(1, { reset: { kind: 'unbound', reason: 'fork_reset_port_unbound' } })
  assert.deepEqual(resetOrReuseWarmPod(unbound, dirty), {
    kind: 'cold_fork',
    reason: 'fork_reset_port_unbound',
  })
  const stuck = pod(1, {
    reset: bound([{ kind: 'unresettable', name: 'worker-queue', reason: 'no adapter' }]),
  })
  assert.deepEqual(resetOrReuseWarmPod(stuck, dirty), {
    kind: 'cold_fork',
    reason: 'sidecar_unresettable:worker-queue:no adapter',
  })
  const mounted = pod(1, {
    writeSurface: { rootfs: 'read_only', writableMounts: ['/app/uploads'], clonedMounts: [] },
  })
  assert.equal(resetOrReuseWarmPod(mounted, { kind: 'read_only' }).kind, 'cold_fork')
})

test('the engine-read write surface: a staged DB, image volumes and a covered clone reset, any other mount goes cold', async () => {
  const clone = { Type: 'volume', Name: 'kovo-clone-1', Destination: '/app/uploads', RW: true }
  const staged = { Type: 'bind', Source: '/kovo/staged', Destination: '/srv/db', RW: true }
  const image = { Type: 'volume', Name: 'c0'.repeat(32), Destination: '/var/cache/app', RW: true }
  const bind = { Type: 'bind', Source: '/srv/up', Destination: '/srv/up', RW: true }
  const shared = { Type: 'volume', Name: 'live-media', Destination: '/media', RW: true }
  const launched = {
    container: 'kovo-lab-fork-a',
    launchArgv: [
      ...['run', '--mount', 'type=volume,source=kovo-clone-1,target=/app/uploads'],
      ...['--mount', 'type=volume,source=live-media,target=/media', 'app:1'],
    ],
    owners: [
      { kind: 'app_volume_clone', target: '/app/uploads', volumeName: 'kovo-clone-1' },
      { kind: 'host_staged_db', target: '/srv/db' },
    ],
  } as const
  const resets: string[] = []
  const covering = (
    target: string,
    reset = async () => void resets.push(target),
  ): WarmPodSidecar => ({
    ...{ kind: 'cloned_mounts', targets: [target] },
    ...{ takeSnapshot: async () => undefined, resetToSnapshot: reset },
  })
  const dirty = { kind: 'dirty', reason: 'db_rows_changed' } as const
  const settle = async (
    mounts: readonly object[],
    sidecars: readonly WarmPodSidecar[] = [clonedDb()],
    effect: WarmPodRoundEffect = dirty,
  ) => {
    const { run } = engine([
      ['inspect --type container', JSON.stringify([true, mounts, 'c1', '2026-01-01T00:00:00Z'])],
    ])
    const { writeSurface } = await readLaunchedFork(run, launched, NO_SIGNAL)
    return resetOrReuseWarmPod(pod(0, { writeSurface, reset: bound(sidecars) }), effect)
  }
  const settled = await settle([staged, image])
  assert.equal(settled.kind, 'reset')
  // The kept pod is dirty from here on: a proof round installs `heapEpoch: 0` alone.
  assert.deepEqual(settled.kind === 'reset' && settled.heap, {
    kind: 'db_reset_dirty_heap',
    heapEpoch: 1,
  })
  assert.equal(CLEAN_S0_HEAP.heapEpoch, 0)
  for (const [mount, target] of [
    [clone, '/app/uploads'],
    [bind, '/srv/up'],
    [shared, '/media'],
  ] as const)
    assert.deepEqual(await settle([staged, image, mount]), {
      kind: 'cold_fork',
      reason: `writable_mounts:${target}`,
    })
  const uploads = covering('/app/uploads')
  const kept = await settle([staged, image, clone], [clonedDb(), uploads])
  assert.equal(kept.kind === 'reset' && kept.port.sidecars.length, 2)
  // No DB read speaks for a mount: a round that left the DB alone still resets the clones, and only them.
  const quiet = { kind: 'read_only' } as const
  const read = await settle([staged, image, clone], [clonedDb(), uploads], quiet)
  assert.ok(read.kind === 'reset')
  assert.deepEqual(read.port.sidecars, [uploads])
  assert.deepEqual(await resetWarmPod(read.port, NO_SIGNAL), { kind: 'reset' })
  assert.deepEqual(resets, ['/app/uploads'])
  assert.equal((await settle([staged, image], undefined, quiet)).kind, 'reuse')
  assert.equal((await settle([{ ...clone, RW: false }], undefined, quiet)).kind, 'reuse')
  // A reset of another mount, or another volume at the clone's target, covers nothing.
  const cold = { kind: 'cold_fork', reason: 'writable_mounts:/app/uploads' }
  assert.deepEqual(await settle([clone], [covering('/elsewhere')]), cold)
  assert.deepEqual(await settle([{ ...clone, Name: 'live-media' }], [uploads]), cold)
  const stuck = covering('/app/uploads', () => Promise.reject(new Error('still differs')))
  assert.deepEqual(await resetWarmPod(bound([stuck]), NO_SIGNAL), {
    kind: 'cold_fork',
    reason: 'reset_failed: still differs',
  })
})

test('resetWarmPod resets each cloned DB and re-reads its journal; any failure goes cold', async () => {
  const csv = `${pgRow({ message: 'statement: SELECT 1', location: 'exec_simple_query, postgres.c:1' })}\n`
  const ok = engine([['exec kovo-pg-1 cat /var/lib/postgresql/data/log/kovo.csv', csv]])
  let templated = 0
  const db = clonedDb(async () => void (templated += 1))
  assert.deepEqual(await resetWarmPod(bound([db], ok.run), NO_SIGNAL), { kind: 'reset' })
  assert.equal(templated, 1)
  assert.equal(ok.calls.length, 1)

  const torn = engine([['exec kovo-pg-1', csv.slice(0, -5)]])
  assert.deepEqual(await resetWarmPod(bound([db], torn.run), NO_SIGNAL), {
    kind: 'cold_fork',
    reason: 'journal_truncated',
  })
  const gone = clonedDb(() => Promise.reject(new Error('engine gone')))
  const out = await resetWarmPod(bound([gone], ok.run), NO_SIGNAL)
  assert.deepEqual(out, { kind: 'cold_fork', reason: 'reset_failed: engine gone' })
})

test('measured RSS sizes standby depth instead of the cgroup limit, and falls back to the limit when unmeasured', async () => {
  const set = ['kovo-lab-fork-a', 'kovo-relay-a', 'kovo-pgfork-a']
  const stats =
    'kovo-lab-fork-a\t300MiB / 4GiB\nkovo-relay-a\t2.5MiB / 64MiB\nkovo-pgfork-a\t97.5MiB / 7.6GiB\n'
  assert.deepEqual(forkSetRssOf(stats, set), { kind: 'measured', bytes: 400 * 1024 ** 2 })
  assert.equal(forkSetRssOf(stats, [...set, 'missing']).kind, 'unmeasured')
  assert.equal(forkSetRssOf('kovo-lab-fork-a\t-- / --\n', ['kovo-lab-fork-a']).kind, 'unmeasured')

  const ledger = new LabForkRssLedger(() => {})
  const none = { kind: 'none' } as const
  const demand = { armed: true, waiting: 0, activeNonIdle: 3, arrivalsInFastestBootWindow: 0 }
  const host = { hostAvailableBytes: 16 * GIB, hostCpus: 8, forkCpus: 1 }
  const load = { ...demand, stocked: 0, launching: 0, ...host }
  const estimate = ledger.forkMemoryBytes('run-1', 'independent_boot', '4g', none)
  assert.equal(estimate, 4 * GIB) // limit-only until a fork set is measured
  assert.equal(resolveLabForkStandbyDepth({ ...load, forkMemoryBytes: estimate }).depth, 2)

  const docker = engine([['stats --no-stream --no-trunc --format', stats]])
  ledger.sample('run-1', 'independent_boot', () => measureForkSetRss(docker.run, set, NO_SIGNAL))
  ledger.sample('run-1', 'independent_boot', async () => ({
    kind: 'measured',
    bytes: 100 * 1024 ** 2,
  }))
  await ledger.drop('run-2') // another run's drop never touches run-1
  await new Promise(resolve => setImmediate(resolve))
  const measured = ledger.forkMemoryBytes('run-1', 'independent_boot', '4g', none)
  assert.equal(measured, 400 * 1024 ** 2) // the run's peak, never the lighter later sample
  assert.equal(resolveLabForkStandbyDepth({ ...load, forkMemoryBytes: measured }).depth, 3)
  assertSandboxRuleArgv(docker.calls[0] ?? [], 'lab')
  assert.deepEqual(docker.calls[0]?.slice(-3), set)

  ledger.sample('run-1', 'independent_boot', async () => {
    throw new Error('stats endpoint refused')
  })
  await ledger.drop('run-1')
  assert.equal(ledger.forkMemoryBytes('run-1', 'independent_boot', '4g', none), 4 * GIB)
  assert.throws(() => assertSandboxRuleArgv(['stats', 'kovo-lab-fork-a'], 'lab'), /no-stream/)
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
  assert.ok(dir.kind === 'private_write_dir')
  assert.deepEqual(forkFsSentinelOf(dir), { kind: 'private_write_dir', hostDir: dir.hostDir })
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
  const refusal = (armed: LabFsSentinelMount | undefined, mounts: readonly AttachMount[]) =>
    forkFsSentinelOf(mintForkSentinelWriteDir(armed, mounts))
  assert.deepEqual(refusal(spec, covering), { kind: 'not_carried', why: 'target_occupied' })
  // The live primary holds the run's read bind without its write bind: half a pair is no sentinel.
  const half: AttachMount[] = [
    { kind: 'bind', source: join(spec.hostDir, 'read'), target: spec.readPath, readOnly: true },
  ]
  assert.deepEqual(refusal(spec, half), { kind: 'not_carried', why: 'live_pair_incomplete' })
  assert.equal(readdirSync(spec.hostDir).length, before)
  // No armed sentinel, or a pre-planted read-only one: nothing to mount.
  assert.deepEqual(refusal(undefined, appMounts), { kind: 'not_armed' })
  assert.deepEqual(refusal({ ...spec, readOnly: true }, appMounts), {
    kind: 'not_carried',
    why: 'pre_planted_read_only',
  })
})
