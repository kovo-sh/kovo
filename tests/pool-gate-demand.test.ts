/**
 * Gate-first admission pause (scripts/lib/pool-gate-demand.mts): a tracked merge-gate pick that waits or lands on
 * `local` records a gate demand in the pool-leases ledger; while it is fresh every non-gate, non-lightweight job
 * gets the `gate_priority` capacity wait (no bestNode); a remote merge-gate placement clears it; it expires after
 * GATE_DEMAND_TTL_MS. The last case drives the REAL `scripts/pool-scheduler.mjs` process (ssh-shim probes).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const url = (...p: string[]) => pathToFileURL(join(REPO_ROOT, 'scripts', ...p)).href
const demandLib = await import(url('lib', 'pool-gate-demand.mts'))
const headroom = await import(url('lib', 'pool-headroom.mjs'))
const leases = await import(url('lib', 'pool-leases.mjs'))
const rbl = await import(url('lib', 'run-batch-leases.mjs'))
const sched = await import(url('pool-scheduler.mjs'))

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
function tmp(): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-gate-demand-')))
  roots.push(d)
  return d
}
const readLedger = (p: string) => JSON.parse(readFileSync(p, 'utf8'))

const GB = 1024 * 1024
function node(name: string, o: Record<string, unknown> = {}) {
  const local = name === 'local'
  return {
    name,
    local,
    interactive: local,
    ...(local ? {} : { host: name }),
    online: true,
    load1: 0,
    load5: 0,
    nproc: 32,
    memTotalKb: 92 * GB,
    memAvailKb: 80 * GB,
    hasClaude: true,
    hasDocker: true,
    hasKvm: true,
    heavyProcs: null,
    ...o,
  }
}
const NOW = 10_000_000
const TTL = demandLib.GATE_DEMAND_TTL_MS as number
const gateTx = (path: string, decision: object, o: Record<string, unknown> = {}) =>
  leases.transactPlacement({
    path,
    now: NOW,
    jobKind: 'merge-gate',
    select: () => decision,
    lease: null,
    ...o,
  })

describe('pool gate demand', () => {
  it('a tracked merge-gate wait or local placement records the demand; untracked picks do not', () => {
    const path = join(tmp(), 'pool-leases.json')
    gateTx(path, { action: 'wait', reason: 'pool_saturated' })
    assert.equal(
      leases.readLeaseSnapshot({ path, now: NOW }).gateDemand,
      null,
      'untracked pick records nothing',
    )
    gateTx(path, { action: 'wait', reason: 'pool_saturated' }, { trackGateDemand: true })
    assert.deepEqual(readLedger(path).gateDemand, { ts: NOW, label: 'merge-gate' })
    const path2 = join(tmp(), 'pool-leases.json')
    gateTx(
      path2,
      { action: 'place', node: 'local', local: true },
      { trackGateDemand: true, now: NOW + 5 },
    )
    assert.equal(readLedger(path2).gateDemand.ts, NOW + 5)
    assert.equal(leases.readLeaseSnapshot({ path, now: NOW + 1 }).gateDemand.ts, NOW)
  })

  it('pauses non-gate, non-lightweight jobs with a bestNode-less gate_priority wait', () => {
    const gateDemand = { ts: NOW, label: 'merge-gate' }
    const state = [node('local'), node('box-a')]
    const d = sched.selectNode(state, 'coding-worker', {}, { gateDemand })
    assert.equal(d.action, 'wait')
    assert.equal(d.reason, 'gate_priority')
    assert.equal(d.bestNode, null)
    assert.ok(headroom.CAPACITY_WAIT_REASONS.includes('gate_priority'))
    for (const kind of headroom.GATE_JOB_KINDS)
      assert.equal(sched.selectNode(state, kind, {}, { gateDemand }).action, 'place', kind)
    assert.equal(
      sched.selectNode(state, 'coding-worker', {}, { gateDemand, lightweight: true }).action,
      'place',
    )
    assert.equal(sched.selectNode(state, 'coding-worker', {}, { gateDemand: null }).action, 'place')
  })

  it('run-batch placement: heavy jobs pause, lightweight jobs and gates still place', () => {
    const path = join(tmp(), 'pool-leases.json')
    writeFileSync(
      path,
      JSON.stringify({ version: 2, leases: [], lastPlacedAt: {}, gateDemand: { ts: Date.now() } }),
    )
    const ledger = rbl.createInflightLedger({ path, env: {} })
    const nodes = [node('box-a')]
    try {
      const heavy = ledger.place({ name: 'w1', kind: 'coding-worker' }, { nodes })
      assert.equal(heavy.decision.reason, 'gate_priority')
      assert.equal(heavy.lease, null)
      const light = ledger.place(
        { name: 'ops', kind: 'coding-worker', lightweight: true },
        { nodes },
      )
      assert.equal(light.decision.action, 'place')
      const gate = ledger.place({ name: 'g', kind: 'worker-gate' }, { nodes })
      assert.equal(gate.decision.action, 'place')
    } finally {
      for (const j of ledger.entries()) ledger.remove(j)
    }
  })

  it('a remote merge-gate placement clears the demand (untracked rescue / sharded paths too)', () => {
    const path = join(tmp(), 'pool-leases.json')
    gateTx(path, { action: 'wait', reason: 'pool_saturated' }, { trackGateDemand: true })
    gateTx(path, { action: 'place', node: 'box-a', local: false, host: 'box-a' })
    assert.equal(readLedger(path).gateDemand, null)
    assert.equal(leases.readLeaseSnapshot({ path, now: NOW }).gateDemand, null)
  })

  it('an unrefreshed demand expires after the merge-gate lease TTL', () => {
    const path = join(tmp(), 'pool-leases.json')
    gateTx(path, { action: 'wait', reason: 'pool_saturated' }, { trackGateDemand: true })
    assert.equal(TTL, sched.leaseTtlMs('merge-gate'))
    assert.ok(leases.readLeaseSnapshot({ path, now: NOW + TTL - 1 }).gateDemand)
    assert.equal(leases.readLeaseSnapshot({ path, now: NOW + TTL }).gateDemand, null)
    const seen: unknown[] = []
    leases.transactPlacement({
      path,
      now: NOW + TTL,
      jobKind: 'coding-worker',
      select: ({ gateDemand }: { gateDemand: unknown }) => (
        seen.push(gateDemand),
        { action: 'wait', reason: 'x' }
      ),
      lease: null,
    })
    assert.deepEqual(seen, [null])
  })
})

/** Probe line `l1 l5 nproc memTotal memAvail claude docker kvm heavy dk dc dr ds pc pm codex bench` (headless). */
const probeLine = (load: number) =>
  `${load} ${load} 32 ${64 * GB} ${60 * GB} 1 1 0 0 ${500 * GB} 0 0 0 -1 -1 0 0`

function schedulerEnv(dir: string, ledger: string, load: number): Record<string, string> {
  const bin = join(dir, `bin-${load}`)
  mkdirSync(bin)
  const ssh = join(bin, 'ssh')
  writeFileSync(
    ssh,
    `#!/bin/sh\ncase "$6" in\n  box-a) echo "${probeLine(load)}" ;;\n  *) exit 255 ;;\nesac\n`,
  )
  chmodSync(ssh, 0o755)
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env))
    if (v !== undefined && !k.startsWith('NODE_TEST')) env[k] = v
  return Object.assign(env, {
    KOVO_SSH_BIN: ssh,
    KOVO_STATE_DIR: dir,
    KOVO_POOL_LEASES_PATH: ledger,
    KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'box-a', host: 'box-a' }]),
    KOVO_POOL_LEASES_OFF: '',
  })
}
function runScheduler(args: string[], env: Record<string, string>) {
  const r = spawnSync(
    process.execPath,
    [join(REPO_ROOT, 'scripts', 'pool-scheduler.mjs'), ...args],
    {
      cwd: REPO_ROOT,
      env,
      encoding: 'utf8',
      timeout: 10_000,
    },
  )
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}
const pick = (job: string, env: Record<string, string>) =>
  JSON.parse(
    runScheduler(
      ['pick', '--job', job, '--json', '--lease-pid', String(process.pid)],
      env,
    ).stdout.trim(),
  )

describe('pool gate demand (real pool-scheduler process, ssh-shim probes)', () => {
  it('saturated merge-gate pick pauses coding workers; a remote gate placement resumes them', () => {
    const dir = tmp()
    const ledger = join(dir, 'pool-leases.json')
    const busy = schedulerEnv(dir, ledger, 32)
    const gateWait = pick('merge-gate', busy)
    assert.equal(gateWait.action, 'wait')
    assert.equal(readLedger(ledger).gateDemand.label, 'merge-gate')

    const idle = schedulerEnv(dir, ledger, 0)
    const paused = runScheduler(['pick', '--job', 'coding-worker', '--json'], idle)
    assert.equal(paused.code, sched.WAIT_EXIT_CODE)
    assert.equal(JSON.parse(paused.stdout.trim()).reason, 'gate_priority')
    assert.match(paused.stderr, /GATE_PRIORITY_PAUSE reason=gate_priority job=coding-worker/)
    assert.match(runScheduler(['status'], idle).stdout, /gate demand: ACTIVE \(merge-gate/)

    const gate = pick('merge-gate', idle)
    assert.equal(gate.action, 'place')
    assert.equal(gate.node, 'box-a')
    assert.equal(readLedger(ledger).gateDemand, null)
    assert.equal(pick('coding-worker', idle).action, 'place')
  })
})
