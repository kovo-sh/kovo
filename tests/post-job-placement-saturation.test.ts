/**
 * Post-job placement on a saturated pool (scripts/lib/post-job-placement.mts): a `pool_saturated` remote-only pick
 * compares the least-loaded remote with the dispatcher host's own headroom (`pool-scheduler.mjs status --json`) and
 * places on the remote through a lease-recording pinned pick when it has at least as much headroom. Every other wait
 * reason, and every pre-pick short-circuit, keeps the local placement. Scripted scheduler via the injected spawnSync.
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import type { SpawnSyncOptions } from 'node:child_process'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const pjp = await import(pathToFileURL(join(REPO_ROOT, 'scripts/lib/post-job-placement.mts')).href)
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

/** Scripted pool-scheduler: `pick` answers by whether it is the remote-only or the pinned pick. */
function scripted(script: { pick: object; status?: object; pinned?: object }) {
  const calls: string[][] = []
  const spawn = (_cmd: string, args: string[], _opts: SpawnSyncOptions): Res => {
    const sub = args[0]?.endsWith('pool-scheduler.mjs') ? args[1] : null
    calls.push(args.slice(1))
    const json = (d: object | undefined, ok: boolean): Res => ({
      status: ok ? 0 : 3,
      stdout: d ? `${JSON.stringify(d)}\n` : '',
    })
    if (sub === 'status') return json(script.status, true)
    if (sub === 'pick') {
      const d = args.includes('--node-name') ? script.pinned : script.pick
      return json(d, (d as { action?: string } | undefined)?.action === 'place')
    }
    return { status: 0, stdout: '', stderr: '' }
  }
  return { calls, spawn, subs: () => calls.map(c => c[0]) }
}

function place(spawnSync: unknown, env: object = ENV) {
  const lines: string[] = []
  const p = pjp.withPostJobPlacement(
    JOB,
    KIND,
    { repoRoot: REPO_ROOT, env, say: (l: string) => lines.push(l), spawnSync },
    (placed: unknown) => placed,
  )
  return { p, lines }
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

  test('local has more headroom: placed local, no pinned pick', () => {
    const s = scripted({ pick: SATURATED, status: statusWithLocal(0.35), pinned: PINNED_PLACE })
    const { p, lines } = place(s.spawn)
    assert.deepEqual(p, { where: 'local', why: 'pick: pool_saturated; local=0.35 best=0.20' })
    assert.deepEqual(s.subs(), ['pick', 'status'])
    assert.deepEqual(lines, [
      logLine('host=local reason=no_remote_eligible (pick: pool_saturated; local=0.35 best=0.20)'),
    ])
  })

  test('the pinned pick declines: placed local', () => {
    const s = scripted({ pick: SATURATED, status: statusWithLocal(0.1), pinned: SATURATED })
    const { p } = place(s.spawn)
    assert.equal(p.where, 'local')
    assert.match(
      p.why,
      /^pick: pool_saturated; local=0\.10 best=0\.20; pinned kovo-worker-1 declined$/,
    )
    assert.deepEqual(s.subs(), ['pick', 'status', 'pick'])
  })

  test('unreadable local headroom fails closed to the local placement (no pinned pick)', () => {
    const s = scripted({ pick: SATURATED, status: { nodes: [] }, pinned: PINNED_PLACE })
    const { p } = place(s.spawn)
    assert.deepEqual(p, { where: 'local', why: 'pick: pool_saturated; local=unknown best=0.20' })
    assert.deepEqual(s.subs(), ['pick', 'status'])
  })

  test('no_eligible_node keeps the local placement without reading headroom or pinning', () => {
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

  test('KOVO_POOL_OFF and the test context short-circuit before any scheduler call', () => {
    const s = scripted({ pick: SATURATED, status: statusWithLocal(0.1), pinned: PINNED_PLACE })
    const off = place(s.spawn, { ...ENV, KOVO_POOL_OFF: '1' })
    assert.deepEqual(off.p, { where: 'local', why: 'KOVO_POOL_OFF=1 / CI' })
    const testEnv = { ...ENV, NODE_TEST_CONTEXT: 'child', KOVO_SSH_BIN: '', KOVO_COMPUTE_POOL: '' }
    const inTest = place(undefined, testEnv)
    assert.deepEqual(inTest.p, { where: 'local', why: 'test-context' })
    assert.deepEqual(s.calls, [])
  })
})
