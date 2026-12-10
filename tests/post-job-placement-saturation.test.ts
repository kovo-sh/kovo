/**
 * Post-job placement on a saturated pool (scripts/lib/post-job-placement.mts): a `pool_saturated` remote-only pick
 * compares the least-loaded remote with the dispatcher host's own headroom (`pool-scheduler.mjs status --json`) and
 * places on the remote through a lease-recording pinned pick when it has at least as much headroom; when that pinned
 * pick declines it waits (re-running the remote-only pick each INFLIGHT_RAMP_MS, up to the kind's lease TTL) instead
 * of loading the busier local host. Every other wait reason, and every pre-pick short-circuit, keeps the local
 * placement. Scripted scheduler via the injected spawnSync; fake clock (no real sleeping).
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import type { SpawnSyncOptions } from 'node:child_process'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const pjp = await import(pathToFileURL(join(REPO_ROOT, 'scripts/lib/post-job-placement.mts')).href)
const { INFLIGHT_RAMP_MS } = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/pool-headroom.mjs')).href
)
const { leaseTtlMs } = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/pool-profiles.mjs')).href
)
const JOB = { stream: 'feat', branch: 'agents/feat', localWorktree: REPO_ROOT }
const KIND = 'pre-enqueue-check'
const NODE = 'kovo-worker-1'
const ENV = { ...process.env, KOVO_POOL_OFF: '', CI: '' }
type Res = { status: number | null; stdout?: string; stderr?: string }

const SATURATED = { action: 'wait', reason: 'pool_saturated', bestNode: NODE, bestHeadroom: 0.2 }
const PINNED_PLACE = { action: 'place', node: NODE, host: NODE, local: false, leaseId: 'lease-9' }
const statusWithLocal = (ratio: number) => ({
  nodes: [
    { name: 'local', local: true, online: true, headroom: { effectiveFreeRatio: ratio } },
    { name: NODE, local: false, online: true, headroom: { effectiveFreeRatio: 0.2 } },
  ],
})

/**
 * Scripted pool-scheduler: `pick` answers by whether it is the remote-only or the pinned pick. `picks` / `statuses`
 * script successive remote-only picks / status reads (the last entry repeats).
 */
function scripted(script: {
  pick?: object
  status?: object
  pinned?: object
  picks?: object[]
  statuses?: object[]
}) {
  const calls: string[][] = []
  const picks = script.picks ?? [script.pick!]
  const statuses = script.statuses ?? [script.status ?? {}]
  let pickN = 0
  let statusN = 0
  const nth = (xs: object[], n: number) => xs[Math.min(n, xs.length - 1)]
  const spawn = (_cmd: string, args: string[], _opts: SpawnSyncOptions): Res => {
    const sub = args[0]?.endsWith('pool-scheduler.mjs') ? args[1] : null
    calls.push(args.slice(1))
    const json = (d: object | undefined, ok: boolean): Res => ({
      status: ok ? 0 : 3,
      stdout: d ? `${JSON.stringify(d)}\n` : '',
    })
    if (sub === 'status') return json(nth(statuses, statusN++), true)
    if (sub === 'pick') {
      const d = args.includes('--node-name') ? script.pinned : nth(picks, pickN++)
      return json(d, (d as { action?: string } | undefined)?.action === 'place')
    }
    return { status: 0, stdout: '', stderr: '' }
  }
  return { calls, spawn, subs: () => calls.map(c => c[0]) }
}

/** Fake clock: `sleep` advances `now` (never blocks); `sleeps` records each requested interval. */
function fakeClock() {
  let t = 1_000
  const sleeps: number[] = []
  return { now: () => t, sleep: (ms: number) => void (sleeps.push(ms), (t += ms)), sleeps }
}

function place(spawnSync: unknown, env: object = ENV, clock = fakeClock()) {
  const lines: string[] = []
  const p = pjp.withPostJobPlacement(
    JOB,
    KIND,
    { repoRoot: REPO_ROOT, env, say: (l: string) => lines.push(l), spawnSync, clock },
    (placed: unknown) => placed,
  )
  return { p, lines, sleeps: clock.sleeps }
}
const logLine = (at: string) => `[kovo-dispatch] POST_JOB_PLACEMENT job=feat kind=${KIND} ${at}`

describe('post-job placement on a saturated pool', () => {
  test('remote headroom >= local: a lease-recording pinned pick places on the best remote', () => {
    const s = scripted({ pick: SATURATED, status: statusWithLocal(0.1), pinned: PINNED_PLACE })
    const { p, lines } = place(s.spawn)
    assert.deepEqual(p, { where: 'remote', node: NODE, host: NODE, leaseId: 'lease-9' })
    assert.deepEqual(s.subs(), ['pick', 'status', 'pick', 'release'])
    const pinned = s.calls[2]!
    assert.equal(pinned[pinned.indexOf('--node-name') + 1], NODE)
    assert.equal(pinned[pinned.indexOf('--job') + 1], KIND)
    assert.equal(pinned[pinned.indexOf('--lease-pid') + 1], String(process.pid))
    assert.ok(!pinned.includes('--dry-run') && !pinned.includes('--no-lease'))
    assert.deepEqual(s.calls[3], ['release', '--lease-id', 'lease-9', '--json'])
    assert.deepEqual(lines, [
      logLine(`host=${NODE} reason=saturated_least_loaded (local=0.10 best=0.20)`),
    ])
  })

  test('equal headroom still prefers the remote (the dispatcher host runs the merge train)', () => {
    const s = scripted({ pick: SATURATED, status: statusWithLocal(0.2), pinned: PINNED_PLACE })
    assert.equal(place(s.spawn).p.where, 'remote')
  })

  test('(d) local has more headroom: placed local, no pinned pick, no wait', () => {
    const s = scripted({ pick: SATURATED, status: statusWithLocal(0.35), pinned: PINNED_PLACE })
    const { p, lines } = place(s.spawn)
    assert.deepEqual(p, { where: 'local', why: 'pick: pool_saturated; local=0.35 best=0.20' })
    assert.deepEqual(s.subs(), ['pick', 'status'])
    assert.deepEqual(lines, [
      logLine('host=local reason=no_remote_eligible (pick: pool_saturated; local=0.35 best=0.20)'),
    ])
    assert.deepEqual(place(s.spawn).sleeps, [], '(d) local better: no wait')
  })

  test('(a) local worse, pinned declines: waits one ramp window, the second remote-only pick places', () => {
    const picks = [SATURATED, PINNED_PLACE]
    const s = scripted({ picks, status: statusWithLocal(0.1), pinned: SATURATED })
    const { p, lines, sleeps } = place(s.spawn)
    assert.deepEqual(p, { where: 'remote', node: NODE, host: NODE, leaseId: 'lease-9' })
    assert.deepEqual(s.subs(), ['pick', 'status', 'pick', 'pick', 'release'])
    assert.ok(s.calls[3]!.includes('--exclude-node') && !s.calls[3]!.includes('--node-name'))
    assert.deepEqual(sleeps, [INFLIGHT_RAMP_MS])
    assert.deepEqual(lines, [
      `[kovo-dispatch] POST_JOB_PLACEMENT_WAIT job=feat kind=${KIND} waited_ms=0 local=0.10 best=0.20`,
      logLine(
        `host=${NODE} reason=saturated_wait (local=0.10 best=0.20) waited_ms=${INFLIGHT_RAMP_MS}`,
      ),
    ])
  })

  test('(b) local headroom recovers above the best remote during the wait: placed local', () => {
    const statuses = [statusWithLocal(0.1), statusWithLocal(0.1), statusWithLocal(0.4)]
    const s = scripted({ picks: [SATURATED], statuses, pinned: SATURATED })
    const { p, lines, sleeps } = place(s.spawn)
    assert.deepEqual(p, { where: 'local', why: 'pick: pool_saturated; local=0.40 best=0.20' })
    assert.deepEqual(s.subs(), ['pick', 'status', 'pick', 'pick', 'status', 'pick', 'status'])
    assert.deepEqual(sleeps, [INFLIGHT_RAMP_MS, INFLIGHT_RAMP_MS])
    assert.equal(lines.filter(l => l.includes('POST_JOB_PLACEMENT_WAIT')).length, 2)
    assert.match(
      lines.at(-1)!,
      /host=local reason=no_remote_eligible \(pick: pool_saturated; local=0\.40 best=0\.20\) waited_ms=120000$/,
    )
  })

  test('(c) the lease-TTL deadline is reached: placed local with saturated_wait_deadline', () => {
    const s = scripted({ picks: [SATURATED], status: statusWithLocal(0.1), pinned: SATURATED })
    const { p, lines, sleeps } = place(s.spawn)
    const ttl = leaseTtlMs(KIND)
    assert.deepEqual(p, { where: 'local', why: 'saturated_wait_deadline; local=0.10 best=0.20' })
    assert.equal(
      sleeps.reduce((a, b) => a + b, 0),
      ttl,
    )
    assert.ok(sleeps.every(ms => ms > 0 && ms <= INFLIGHT_RAMP_MS))
    assert.equal(lines.filter(l => l.includes('POST_JOB_PLACEMENT_WAIT')).length, sleeps.length)
    assert.equal(
      lines.at(-1),
      logLine(`host=local reason=saturated_wait_deadline (local=0.10 best=0.20) waited_ms=${ttl}`),
    )
  })

  test('the pool stops reporting saturation mid-wait: the pre-wait local rule applies', () => {
    const picks = [SATURATED, { action: 'wait', reason: 'no_eligible_node', bestNode: null }]
    const s = scripted({ picks, status: statusWithLocal(0.1), pinned: SATURATED })
    const { p } = place(s.spawn)
    assert.deepEqual(p, { where: 'local', why: 'pick: no_eligible_node' })
  })

  test('unreadable local headroom fails closed to the local placement (no pinned pick)', () => {
    const s = scripted({ pick: SATURATED, status: { nodes: [] }, pinned: PINNED_PLACE })
    const { p } = place(s.spawn)
    assert.deepEqual(p, { where: 'local', why: 'pick: pool_saturated; local=unknown best=0.20' })
    assert.deepEqual(s.subs(), ['pick', 'status'])
  })

  test('(e) no_eligible_node keeps the local placement without reading headroom or pinning', () => {
    const s = scripted({ pick: { action: 'wait', reason: 'no_eligible_node', bestNode: null } })
    const { p, lines } = place(s.spawn)
    assert.deepEqual(p, { where: 'local', why: 'pick: no_eligible_node' })
    assert.deepEqual(s.subs(), ['pick'])
    assert.deepEqual(lines, [
      logLine('host=local reason=no_remote_eligible (pick: no_eligible_node)'),
    ])
  })

  test('insufficient_cores keeps the local placement without pinning', () => {
    const pick = { action: 'wait', reason: 'insufficient_cores', bestNode: NODE, bestHeadroom: 0.4 }
    const s = scripted({ pick, status: statusWithLocal(0.1), pinned: PINNED_PLACE })
    assert.deepEqual(place(s.spawn).p, { where: 'local', why: 'pick: insufficient_cores' })
    assert.deepEqual(s.subs(), ['pick'])
  })

  test('(e) KOVO_POOL_OFF and the test context short-circuit before any scheduler call', () => {
    const s = scripted({ pick: SATURATED, status: statusWithLocal(0.1), pinned: PINNED_PLACE })
    const off = place(s.spawn, { ...ENV, KOVO_POOL_OFF: '1' })
    assert.deepEqual(off.p, { where: 'local', why: 'KOVO_POOL_OFF=1 / CI' })
    const testEnv = { ...ENV, NODE_TEST_CONTEXT: 'child', KOVO_SSH_BIN: '', KOVO_COMPUTE_POOL: '' }
    const inTest = place(undefined, testEnv)
    assert.deepEqual(inTest.p, { where: 'local', why: 'test-context' })
    assert.deepEqual(s.calls, [])
  })
})
