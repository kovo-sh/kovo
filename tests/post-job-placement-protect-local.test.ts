/**
 * Post-job placement protects the dispatcher host (scripts/lib/post-job-placement.mts):
 *   (a) a transiently full pool (gate_priority / insufficient_ram / nodes_unavailable / pool_saturated) with a protected
 *       local host (headroom below HEADLESS_FIRST_MIN_RATIO, or already running a heavy post-job gate) keeps waiting,
 *       probing every 20s, and places remotely once a worker frees up;
 *   (b) it never falls back to the overloaded local host after a 60s window: only the KOVO_POST_JOB_REMOTE_WAIT_MAX_MS
 *       budget (default 10 min) ends the wait;
 *   (c) local preflight-review / pre-enqueue-check placements hold ONE local gate slot (a `local` lease in the pool
 *       ledger): concurrent real processes run their local gates strictly one at a time.
 * Scripted scheduler via the injected spawnSync and a fake clock (no real sleeping); (c) spawns real processes.
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import type { SpawnSyncOptions } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PJP = join(REPO_ROOT, 'scripts/lib/post-job-placement.mts')
const pjp = await import(pathToFileURL(PJP).href)
const JOB = { stream: 'feat', branch: 'agents/feat', localWorktree: REPO_ROOT }
const NODE = 'kovo-worker-1'
/** post-job-placement's probe cadence and default remote-wait budget (the brief's contract values). */
const PROBE_MS = 20_000
const REMOTE_WAIT_MAX_MS = 600_000
type Res = { status: number | null; stdout?: string; stderr?: string }

const PLACE = { action: 'place', node: NODE, host: NODE, local: false, leaseId: 'lease-7' }
const wait = (reason: string) => ({ action: 'wait', reason, bestNode: null, bestHeadroom: null })
const statusWithLocal = (ratio: number) => ({
  nodes: [{ name: 'local', local: true, online: true, headroom: { effectiveFreeRatio: ratio } }],
})

/** A scratch pool ledger (KOVO_POOL_LEASES_PATH) so the local gate slot never touches the operator's real one. */
function scratchLedger(t: { after: (fn: () => void) => void }) {
  const dir = mkdtempSync(join(tmpdir(), 'pjp-protect-local-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const path = join(dir, 'pool-leases.json')
  const env = {
    ...process.env,
    KOVO_POOL_OFF: '',
    CI: '',
    KOVO_POOL_LEASES_PATH: path,
    KOVO_POOL_EVENTS_OFF: '1',
  } as Record<string, string | undefined>
  const leases = (): { node: string; jobKind: string }[] => {
    try {
      return JSON.parse(readFileSync(path, 'utf8')).leases
    } catch {
      return [] // no ledger file yet: nothing recorded
    }
  }
  /** A live `local` gate lease owned by this test process (the dispatcher host already runs a heavy gate). */
  const holdLocalGate = () => {
    const now = Date.now()
    const lease = { id: 'held', node: 'local', jobKind: 'preflight-review', pid: process.pid }
    const rec = {
      ...lease,
      startedAt: now,
      renewedAt: now,
      ttlMs: 3_600_000,
      expiresAt: now + 3_600_000,
    }
    writeFileSync(path, JSON.stringify({ version: 2, leases: [rec], lastPlacedAt: {} }))
  }
  return { dir, path, env, leases, holdLocalGate }
}

/** Scripted pool-scheduler: successive remote-only picks / status reads (the last entry repeats). */
function scripted(picks: object[], statuses: object[]) {
  const subs: string[] = []
  let pickN = 0
  let statusN = 0
  const nth = (xs: object[], n: number) => xs[Math.min(n, xs.length - 1)]
  const spawnSync = (_cmd: string, args: string[], _opts: SpawnSyncOptions): Res => {
    const sub = String(args[1])
    subs.push(sub)
    const json = (d: object, ok: boolean): Res => ({
      status: ok ? 0 : 3,
      stdout: `${JSON.stringify(d)}\n`,
    })
    if (sub === 'status') return json(nth(statuses, statusN++)!, true)
    if (sub === 'pick') {
      const d = nth(picks, pickN++)!
      return json(d, (d as { action: string }).action === 'place')
    }
    return { status: 0, stdout: '' }
  }
  return { subs, spawnSync }
}

function fakeClock() {
  let t = 5_000
  const sleeps: number[] = []
  return { now: () => t, sleep: (ms: number) => void (sleeps.push(ms), (t += ms)), sleeps }
}

function place(kind: string, spawnSync: unknown, env: object) {
  const lines: string[] = []
  const clock = fakeClock()
  const deps = { repoRoot: REPO_ROOT, env, say: (l: string) => lines.push(l), spawnSync, clock }
  const p = pjp.withPostJobPlacement(JOB, kind, deps, (placed: unknown) => placed)
  return { p, lines, sleeps: clock.sleeps }
}
const waits = (lines: string[]) => lines.filter(l => l.includes('POST_JOB_PLACEMENT_WAIT'))

describe('(a) saturated remotes + protected local: wait, then place remotely', () => {
  test('overloaded local: gate_priority -> insufficient_ram -> a freed worker places remote', t => {
    const { env } = scratchLedger(t)
    const s = scripted(
      [wait('gate_priority'), wait('insufficient_ram'), PLACE],
      [statusWithLocal(0.1)],
    )
    const { p, lines, sleeps } = place('preflight-review', s.spawnSync, env)
    assert.deepEqual(p, { where: 'remote', node: NODE, host: NODE, leaseId: 'lease-7' })
    assert.deepEqual(sleeps, [PROBE_MS, PROBE_MS])
    assert.deepEqual(s.subs, ['pick', 'status', 'pick', 'status', 'pick', 'release'])
    assert.equal(waits(lines).length, 2)
    assert.match(
      waits(lines)[0]!,
      /waited_ms=0 reason=local_protected_wait \(pick: gate_priority; local=0\.10 best=unknown\)$/,
    )
    assert.match(
      lines.at(-1)!,
      /POST_JOB_PLACEMENT job=feat kind=preflight-review host=kovo-worker-1 reason=local_protected_wait \(pick: insufficient_ram; local=0\.10 best=unknown\) waited_ms=40000$/,
    )
  })

  test('healthy headroom but a live local gate lease: local is protected, the wait places remote', t => {
    const ledger = scratchLedger(t)
    ledger.holdLocalGate()
    const s = scripted([wait('nodes_unavailable'), PLACE], [statusWithLocal(0.8)])
    const { p, lines, sleeps } = place('pre-enqueue-check', s.spawnSync, ledger.env)
    assert.equal(p.where, 'remote')
    assert.deepEqual(sleeps, [PROBE_MS])
    assert.match(
      waits(lines)[0]!,
      /reason=local_protected_wait \(pick: nodes_unavailable; local=0\.80/,
    )
  })

  test('healthy local with no gate running: 6 x 5s remote re-probe, then local (holding the slot)', t => {
    const ledger = scratchLedger(t)
    const s = scripted([wait('gate_priority')], [statusWithLocal(0.8)])
    let during: { node: string; jobKind: string }[] = []
    const lines: string[] = []
    const deps = {
      repoRoot: REPO_ROOT,
      env: ledger.env,
      say: (l: string) => lines.push(l),
      spawnSync: s.spawnSync,
    }
    const p = pjp.withPostJobPlacement(
      JOB,
      'preflight-review',
      { ...deps, clock: fakeClock() },
      (x: unknown) => {
        during = ledger.leases()
        return x
      },
    )
    assert.deepEqual(p, { where: 'local', why: 'pick: gate_priority; local=0.80 best=unknown' })
    assert.deepEqual(
      during.map(l => [l.node, l.jobKind]),
      [['local', 'preflight-review']],
      'the local gate slot is held while the gate runs',
    )
    assert.deepEqual(ledger.leases(), [], 'and released after it')
    const spill = waits(lines)
    assert.equal(
      spill.length,
      6,
      'FIX-LOCAL-CPU-SATURATION b: 30s remote re-probe before the local spill',
    )
    assert.ok(spill.every(l => l.includes('reason=remote_headroom_wait (pick: gate_priority')))
  })
})

describe('(b) overloaded local never receives the fallback while remotes are configured', () => {
  test('still waiting past 60s; only the 10 min budget ends the wait', t => {
    const { env } = scratchLedger(t)
    const s = scripted([wait('nodes_unavailable')], [statusWithLocal(0.05)])
    const { p, lines, sleeps } = place('pre-enqueue-check', s.spawnSync, env)
    assert.ok(sleeps.length > 60_000 / PROBE_MS, 'more probes than one 60s window')
    assert.ok(
      sleeps.every(ms => ms >= 15_000 && ms <= 30_000),
      `probe cadence: ${sleeps.join(',')}`,
    )
    assert.equal(
      sleeps.reduce((a, b) => a + b, 0),
      REMOTE_WAIT_MAX_MS,
    )
    const why = 'pick: nodes_unavailable; local=0.05 best=unknown'
    assert.deepEqual(p, { where: 'local', why: `local_protected_wait_deadline; ${why}` })
    assert.equal(waits(lines).length, sleeps.length)
    assert.match(
      lines.at(-1)!,
      new RegExp(`reason=local_protected_wait_deadline .* waited_ms=${REMOTE_WAIT_MAX_MS}$`),
    )
  })

  test('KOVO_POST_JOB_REMOTE_WAIT_MAX_MS bounds the wait; a malformed value fails fast', t => {
    const { env } = scratchLedger(t)
    const s = scripted([wait('pool_saturated')], [statusWithLocal(0.1)])
    const short = place('kernel-review', s.spawnSync, {
      ...env,
      KOVO_POST_JOB_REMOTE_WAIT_MAX_MS: '90000',
    })
    assert.equal(
      short.sleeps.reduce((a, b) => a + b, 0),
      90_000,
    )
    assert.match(short.p.why, /^local_protected_wait_deadline; /)
    const bad = { ...env, KOVO_POST_JOB_REMOTE_WAIT_MAX_MS: '10m' }
    assert.throws(
      () => place('kernel-review', s.spawnSync, bad),
      /KOVO_POST_JOB_REMOTE_WAIT_MAX_MS/,
    )
  })

  test('a busy local gate slot: the local gate keeps probing and takes the remote that frees up', t => {
    const ledger = scratchLedger(t)
    ledger.holdLocalGate()
    const s = scripted([wait('no_eligible_node'), PLACE], [statusWithLocal(0.9)])
    const { p, lines, sleeps } = place('preflight-review', s.spawnSync, ledger.env)
    assert.deepEqual(p, { where: 'remote', node: NODE, host: NODE, leaseId: 'lease-7' })
    assert.deepEqual(sleeps, [PROBE_MS])
    assert.match(waits(lines)[0]!, /reason=local_gate_busy \(pick: no_eligible_node\)$/)
    assert.match(lines.at(-1)!, /host=kovo-worker-1 reason=local_gate_busy_wait waited_ms=20000$/)
  })

  test('post-job sessions are not heavy gates: no local slot is taken', t => {
    const ledger = scratchLedger(t)
    ledger.holdLocalGate()
    const s = scripted([wait('no_eligible_node')], [])
    const { p, sleeps } = place('kernel-review', s.spawnSync, ledger.env)
    assert.deepEqual(p, { where: 'local', why: 'pick: no_eligible_node' })
    assert.deepEqual(sleeps, [])
  })
})

describe('(c) local serializes heavy post-job gates (real processes)', () => {
  test('three concurrent local preflight-review gates never overlap; the slot is released', async t => {
    const ledger = scratchLedger(t)
    const log = join(ledger.dir, 'runs.log')
    const code = [
      `import { appendFileSync } from 'node:fs'`,
      `const pjp = await import(${JSON.stringify(pathToFileURL(PJP).href)})`,
      `const cell = new Int32Array(new SharedArrayBuffer(4))`,
      `const nap = ms => Atomics.wait(cell, 0, 0, ms)`,
      `const clock = { now: () => Date.now(), sleep: () => nap(25) }`,
      `const job = ${JSON.stringify(JOB)}`,
      `const deps = { repoRoot: ${JSON.stringify(REPO_ROOT)}, say: l => console.log(l), clock }`,
      `pjp.withPostJobPlacement(job, 'preflight-review', deps, () => {`,
      `  appendFileSync(${JSON.stringify(log)}, 'start ' + process.pid + ' ' + Date.now() + '\\n')`,
      `  nap(250)`,
      `  appendFileSync(${JSON.stringify(log)}, 'end ' + process.pid + ' ' + Date.now() + '\\n')`,
      `})`,
    ].join('\n')
    const env = { ...ledger.env, KOVO_POOL_OFF: '1' }
    const run = () =>
      new Promise<{ status: number | null; out: string; err: string }>(done => {
        const { child: c } = spawnDisposable(
          t,
          process.execPath,
          ['--input-type=module', '-e', code],
          {
            cwd: REPO_ROOT,
            env,
          },
        )
        let out = ''
        let err = ''
        c.stdout?.on('data', b => (out += b))
        c.stderr?.on('data', b => (err += b))
        c.on('close', status => done({ status, out, err }))
      })
    const results = await Promise.all([run(), run(), run()])
    for (const r of results) assert.equal(r.status, 0, r.err)
    const events = readFileSync(log, 'utf8')
      .trim()
      .split('\n')
      .map(l => l.split(' '))
      .map(([what, pid, ts]) => ({ what: what!, pid: pid!, ts: Number(ts) }))
    assert.equal(events.length, 6)
    let running = 0
    for (const e of events) {
      running += e.what === 'start' ? 1 : -1
      assert.ok(running <= 1, `overlapping local gates: ${JSON.stringify(events)}`)
    }
    for (let i = 0; i < events.length; i += 2) assert.equal(events[i]!.pid, events[i + 1]!.pid)
    const out = results.map(r => r.out).join('')
    assert.match(
      out,
      /POST_JOB_PLACEMENT_WAIT job=feat kind=preflight-review waited_ms=\d+ reason=local_gate_busy/,
    )
    assert.equal(
      out
        .split('\n')
        .filter(l => l.includes('host=local reason=no_remote_eligible (KOVO_POOL_OFF=1 / CI)'))
        .length,
      3,
    )
    assert.deepEqual(ledger.leases(), [], 'every local gate slot released')
  })
})
