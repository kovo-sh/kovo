/**
 * DEVEX-FRICTION-FIX a: `gateDisabled` pool nodes never take a merge gate (pre-enqueue checks and coding workers do), and
 * the sliding-window host circuit breaker (lib/gate-worker-health.mts `computeBreaker` / `selectQuarantined`) keeps a
 * degraded host off gate picks, failing open to the healthiest host when every one trips. Real-process cases spawn
 * scripts/pool-scheduler.mjs against a fixed pool probe (KOVO_POOL_PROBE_FIXTURE) and a temp gate ledger; the
 * `remote-gate` case fails ssh through a `false` binary (KOVO_SSH_BIN) and reads the row it records.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  BREAKER_WINDOW_MS,
  computeBreaker,
  drainUnhealthyGateNodes,
  gateWorkerHealthPath,
  selectQuarantined,
  type HealthRow,
} from '../scripts/lib/gate-worker-health.mts'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const NOW = Date.parse('2026-12-01T12:00:00Z')
const at = (minutesAgo: number) => new Date(NOW - minutesAgo * 60_000).toISOString()
const infra = (node: string, minutesAgo: number): HealthRow => ({
  kind: 'gate_infra',
  at: at(minutesAgo),
  node,
  reason: 'gate_infra_setup',
})
const pass = (node: string, minutesAgo: number): HealthRow => ({
  kind: 'gate_pass',
  at: at(minutesAgo),
  node,
})
const run = (node: string, minutesAgo: number, hostSpecific: string[] = []): HealthRow => ({
  kind: 'gate_run',
  at: at(minutesAgo),
  node,
  hostSpecific,
  real: [],
})
const remote = (name: string, extra: object = {}) => ({
  name,
  host: name,
  local: false,
  interactive: false,
  online: true,
  ...extra,
})
const byNode = (rows: HealthRow[]) =>
  Object.fromEntries(computeBreaker(rows, NOW).map(b => [b.node, b]))

test('computeBreaker: 3 consecutive infra faults trip; 2 do not; rows outside the window are ignored', () => {
  const b = byNode([
    pass('a', 20),
    infra('a', 3),
    infra('a', 2),
    infra('a', 1),
    infra('b', 2),
    infra('b', 1),
    infra('c', 40),
    infra('c', 35),
    infra('c', 31),
    pass('c', 5),
  ])
  assert.deepEqual(
    { ...b.a, lastFailureAt: undefined },
    { node: 'a', events: 4, failures: 3, consecutive: 3, lastFailureAt: undefined, tripped: true },
  )
  assert.equal(b.a.lastFailureAt, NOW - 60_000)
  assert.equal(b.b.tripped, false, 'two failures are below the trip floor')
  assert.equal(b.c.events, 1, `rows older than ${BREAKER_WINDOW_MS}ms age out (the cooldown)`)
  assert.equal(b.c.tripped, false)
})

test('computeBreaker: >= 50% host-specific / infra failures trip without a streak; a minority never does', () => {
  const b = byNode([
    run('a', 25, ['tests/x.test.ts']),
    pass('a', 20),
    infra('a', 15),
    run('a', 10, ['tests/y.test.ts']),
    pass('a', 5),
    ...[29, 25, 21, 17, 13, 9].map(m => pass('b', m)),
    infra('b', 8),
    infra('b', 7),
    infra('b', 6),
    pass('b', 1),
  ])
  assert.equal(b.a.failures, 3)
  assert.equal(b.a.consecutive, 0)
  assert.equal(b.a.tripped, true, '3/5 failing events')
  assert.equal(b.b.tripped, false, '3/10 failing events, streak broken by a pass')
})

test('computeBreaker: a passing merge-batch gate_run is no event (its remote-gate gate_pass is the one pass)', () => {
  const b = byNode([pass('a', 20), run('a', 20), infra('a', 3), infra('a', 2), infra('a', 1)])
  assert.equal(b.a.events, 4)
  assert.equal(b.a.tripped, true)
})

test('computeBreaker: the failing parts of one merge gate are one event; the same host failing three gates trips', () => {
  // Recorded 2027-01-01: one overloaded gate left four failing parts and kept a worker off every check for 30 minutes.
  const gate = (node: string, minutesAgo: number) =>
    ['tests/w.test.ts', 'tests/x.test.ts', 'tests/y.test.ts', 'tests/z.test.ts'].map(f =>
      run(node, minutesAgo, [f]),
    )
  const b = byNode([pass('a', 20), ...gate('a', 5), ...[9, 6, 3].flatMap(m => gate('b', m))])
  assert.deepEqual([b.a.events, b.a.failures, b.a.consecutive, b.a.tripped], [2, 1, 1, false])
  assert.deepEqual([b.b.events, b.b.failures, b.b.consecutive, b.b.tripped], [3, 3, 3, true])
})

test('selectQuarantined: the tripped remote is quarantined; every remote tripped fails open to the healthiest', () => {
  const tripA = computeBreaker([infra('a', 3), infra('a', 2), infra('a', 1)], NOW)
  const one = selectQuarantined([remote('a'), remote('b')], tripA)
  assert.deepEqual(
    one.quarantined.map(q => q.node),
    ['a'],
  )
  assert.equal(one.failOpen, null)
  const rows = [
    ...[4, 3, 2, 1].map(m => infra('a', m)),
    pass('b', 9),
    infra('b', 3),
    infra('b', 2),
    infra('b', 1),
  ]
  const all = selectQuarantined(
    [remote('a'), remote('b'), { name: 'local', local: true }],
    computeBreaker(rows, NOW),
  )
  assert.deepEqual(
    all.quarantined.map(q => q.node),
    ['a'],
  )
  assert.equal(all.failOpen?.node, 'b', 'b failed 3/4, a 4/4: b is kept placeable')
})

test('drainUnhealthyGateNodes: drops gateDisabled nodes and quarantined hosts with a POOL_HOST_QUARANTINED line', t => {
  const dir = mkdtempSync(join(tmpdir(), 'gate-breaker-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const rows = [infra('a', 3), infra('a', 2), infra('a', 1)]
  writeFileSync(gateWorkerHealthPath(dir), rows.map(r => `${JSON.stringify(r)}\n`).join(''))
  const lines: string[] = []
  const env = { KOVO_GATE_STATE_DIR: dir }
  const nodes = [remote('a'), remote('b'), remote('slow', { gateDisabled: true })]
  const kept = drainUnhealthyGateNodes(nodes, { env, say: l => lines.push(l), now: NOW })
  assert.deepEqual(
    kept.map(n => n.name),
    ['b'],
  )
  assert.match(
    lines.join('\n'),
    /^POOL_HOST_QUARANTINED node=a failures=3\/3 \(100%\) consecutive=3 window_ms=1800000 /m,
  )
  const onlyA = drainUnhealthyGateNodes([remote('a')], { env, say: l => lines.push(l), now: NOW })
  assert.deepEqual(
    onlyA.map(n => n.name),
    ['a'],
    'the only remote fails open',
  )
  assert.match(
    lines.at(-1) ?? '',
    /^POOL_HOST_QUARANTINE_FAIL_OPEN node=a .*reason=every_gate_host_tripped/,
  )
})

interface Sandbox {
  readonly dir: string
  readonly gate: string
  readonly env: NodeJS.ProcessEnv
}
function sandbox(t: { after(fn: () => void): void }, nodes: unknown[]): Sandbox {
  const dir = mkdtempSync(join(tmpdir(), 'gate-breaker-proc-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state')
  const gate = join(dir, 'gate')
  mkdirSync(state)
  mkdirSync(gate)
  const names = nodes.map(n => (typeof n === 'string' ? n : (n as { name: string }).name))
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: dir,
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: gate,
    KOVO_TMPDIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'leases.json'),
    KOVO_COMPUTE_POOL: JSON.stringify({ nodes: [{ name: 'local', disabled: true }, ...nodes] }),
    KOVO_POOL_PROBE_FIXTURE: probeFixture({
      local: null,
      ...Object.fromEntries(names.map(n => [n, IDLE_PROBE])),
    }),
  }
  delete env.NODE_TEST_CONTEXT
  return { dir, gate, env }
}
const scheduler = (sb: Sandbox, args: string[]) => {
  const r = spawnSync(process.execPath, [join(ROOT, 'scripts/pool-scheduler.mjs'), ...args], {
    cwd: ROOT,
    env: sb.env,
    encoding: 'utf8',
  })
  const json = r.stdout.trim().split('\n').at(-1) ?? ''
  return { status: r.status, stderr: r.stderr, out: JSON.parse(json) as Record<string, unknown> }
}
const pick = (sb: Sandbox, job: string, extra: string[] = []) =>
  scheduler(sb, ['pick', '--job', job, '--dry-run', '--json', ...extra])

test('real process: a gateDisabled node takes no merge gate but takes static checks and coding workers', t => {
  const sb = sandbox(t, [{ name: 'kovo-test-slow', gateDisabled: true }, 'kovo-test-fast'])
  for (const job of ['merge-gate', 'merge-train-check']) {
    const r = pick(sb, job)
    assert.equal(r.out.node, 'kovo-test-fast', `${job} skips the gateDisabled node`)
    const pinned = pick(sb, job, ['--node-name', 'kovo-test-slow'])
    assert.equal(pinned.out.action, 'refuse', `${job} pinned to it is refused, not left waiting`)
    assert.equal(pinned.out.reason, 'node_gate_disabled')
  }
  for (const job of ['pre-enqueue-check', 'worker-gate', 'coding-worker']) {
    const there = pick(sb, job, ['--node-name', 'kovo-test-slow'])
    assert.deepEqual([there.out.action, there.out.node], ['place', 'kovo-test-slow'], job)
  }
})

test('real process: a gateDisabled node with a live scan takes no static check until the scan ends', t => {
  const sb = sandbox(t, [{ name: 'kovo-test-slow', gateDisabled: true }, 'kovo-test-fast'])
  // `load1 load5 nproc memTotalKb memAvailKb hasClaude hasDocker hasKvm heavy diskKb containers rssKb standing scanLocks`
  const scanning = (locks: number) =>
    `0.1 0.1 32 134217728 125829120 1 1 1 0 524288000 0 0 0 ${locks} -1 1 0`
  const withScans = (locks: number): Sandbox => ({
    ...sb,
    env: {
      ...sb.env,
      KOVO_POOL_PROBE_FIXTURE: probeFixture({
        local: null,
        'kovo-test-slow': scanning(locks),
        'kovo-test-fast': scanning(locks),
      }),
    },
  })
  const there = ['--node-name', 'kovo-test-slow']
  const busy = withScans(2)
  for (const job of ['pre-enqueue-check', 'worker-gate']) {
    const held = pick(busy, job, there)
    assert.deepEqual([held.out.action, held.out.reason], ['wait', 'nodes_unavailable'], job)
    assert.match(JSON.stringify(held.out.rejected), /"kovo-test-slow","reason":"scan_running"/)
    assert.equal(
      pick(busy, job).out.node,
      'kovo-test-fast',
      `${job}: a gate node takes it beside a scan`,
    )
    assert.equal(pick(withScans(0), job, there).out.action, 'place', job)
  }
  assert.equal(pick(busy, 'coding-worker', there).out.action, 'place')
})

test('real process: a quarantined gateDisabled node takes no pre-enqueue check', t => {
  const sb = sandbox(t, [{ name: 'kovo-test-slow', gateDisabled: true }, 'kovo-test-fast'])
  const at = (m: number) => new Date(Date.now() - m * 60_000).toISOString()
  const rows = [3, 2, 1].map(m => ({
    kind: 'gate_infra',
    at: at(m),
    node: 'kovo-test-slow',
    reason: 'gate_infra_setup',
  }))
  writeFileSync(gateWorkerHealthPath(sb.gate), rows.map(r => `${JSON.stringify(r)}\n`).join(''))
  const r = pick(sb, 'pre-enqueue-check')
  assert.equal(r.out.node, 'kovo-test-fast')
  assert.match(r.stderr, /POOL_HOST_QUARANTINED node=kovo-test-slow /)
  assert.notEqual(
    pick(sb, 'pre-enqueue-check', ['--node-name', 'kovo-test-slow']).out.action,
    'place',
  )
})

test('real process: a degraded host is quarantined from gate picks; all hosts degraded fails open', t => {
  const sb = sandbox(t, ['kovo-test-a', 'kovo-test-b'])
  const now = Date.now()
  const rows = (node: string) =>
    [3, 2, 1].map(m => ({
      kind: 'gate_infra',
      at: new Date(now - m * 60_000).toISOString(),
      node,
      reason: 'gate_infra_setup',
    }))
  const ledger = join(sb.gate, 'gate-worker-health.jsonl')
  writeFileSync(
    ledger,
    rows('kovo-test-a')
      .map(r => `${JSON.stringify(r)}\n`)
      .join(''),
  )
  for (const job of ['merge-gate', 'pre-enqueue-check']) {
    const r = pick(sb, job, ['--node-name', 'kovo-test-a'])
    assert.notEqual(r.out.action, 'place', `${job} never places on the quarantined host`)
    assert.match(r.stderr, /POOL_HOST_QUARANTINED node=kovo-test-a failures=3\/3/)
    assert.equal(pick(sb, job).out.node, 'kovo-test-b')
  }
  assert.equal(pick(sb, 'coding-worker', ['--node-name', 'kovo-test-a']).out.node, 'kovo-test-a')
  writeFileSync(
    ledger,
    [...rows('kovo-test-a'), ...rows('kovo-test-b')].map(r => `${JSON.stringify(r)}\n`).join(''),
  )
  const open = pick(sb, 'merge-gate')
  assert.equal(open.out.action, 'place', 'never every host quarantined')
  assert.match(open.stderr, /POOL_HOST_QUARANTINE_FAIL_OPEN node=kovo-test-\w+ /)
})

test('real process: remote-gate records a host-faulting no-verdict exit as a gate_infra ledger row', t => {
  const sb = sandbox(t, ['kovo-test-a'])
  const args = ['remote-gate', '--host', 'kovo-test-a', '--node-name', 'kovo-test-a', '--json']
  const r = spawnSync(process.execPath, [join(ROOT, 'scripts/pool-scheduler.mjs'), ...args], {
    cwd: ROOT,
    env: { ...sb.env, KOVO_SSH_BIN: 'false' },
    encoding: 'utf8',
  })
  assert.equal(r.status, 75, r.stderr)
  const rows = readFileSync(join(sb.gate, 'gate-worker-health.jsonl'), 'utf8').trim().split('\n')
  assert.equal(rows.length, 1)
  const row = JSON.parse(rows[0]!) as Record<string, string>
  assert.deepEqual(
    { kind: row.kind, node: row.node, reason: row.reason },
    { kind: 'gate_infra', node: 'kovo-test-a', reason: 'ssh_unreachable' },
  )
})
