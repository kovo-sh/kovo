/**
 * PRE-ENQUEUE-TESTS a: the pre-enqueue check runs the branch's impacted fast suites by default, so a branch that fails
 * on its own bounces (`fast-test`) before it breaks a merge-train batch; a runner infra fault is a deferral, never a
 * branch failure. KOVO_PRE_ENQUEUE_RUN_TESTS=0 is the only opt-out: static-only (merge-tree conflict check,
 * commit-trailer guards, the gate's static ratchets and tsc; never `node --test`), also on the node (`tree` mode).
 * Placement admits the check at merge-gate's floor (headless gate floor + gate-priority tier, never paused by demand).
 */
import { after, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncOptions } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { FAILING_TEST, preEnqueueRepo, REPO_ROOT } from './helpers/pre-enqueue-fixture.ts'
import { probeFixture, HALF_LOADED_PROBE } from './helpers/pool-probe-fixture.ts'

type Rec = Record<string, any>
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const pre = await load('scripts/lib/pre-enqueue-check.mts')
const pjp = await load('scripts/lib/post-job-placement.mts')
const pool = await load('scripts/pool-scheduler.mjs')
const headroom = await load('scripts/lib/pool-headroom.mjs')

const KIND = 'pre-enqueue-check'
const SCHEDULER = join(REPO_ROOT, 'scripts', 'pool-scheduler.mjs')
const { NODE_TEST_CONTEXT: _parent, KOVO_PRE_ENQUEUE_RUN_TESTS: _optIn, ...BASE_ENV } = process.env
/** No KOVO_PRE_ENQUEUE_RUN_TESTS at all: the default. */
const DEFAULT_ENV = {
  ...BASE_ENV,
  KOVO_NO_FLAKE_RETRY: '1',
  KOVO_FAST_TEST_TIMINGS: '0',
  KOVO_PRE_ENQUEUE_STATIC_CHECKS: '0',
}
/** The opt-out (static-only). */
const ENV = { ...DEFAULT_ENV, KOVO_PRE_ENQUEUE_RUN_TESTS: '0' }

const repo = preEnqueueRepo()
after(() => repo.dispose())
/** `agents/<stream>`: a typed source change plus a FAILING test the graph selector impacts. */
function branch(stream: string, src = 'export const b: string = "b"\n') {
  const name = `agents/${stream}`
  repo.git('checkout', '-q', '-b', name, 'main')
  repo.commit({ 'src/b.ts': src, 'tests/b.test.ts': `import '../src/b.ts'\n${FAILING_TEST}` })
  repo.git('checkout', '-q', 'main')
  return name
}
const RUNNER_RE = /run-fast-tests|\s--test(\s|$)/
const reply = (status: number, stdout: string) =>
  ({ status, stdout, stderr: '', pid: 0, output: [], signal: null }) as const
/** Real spawns, recorded; the static-ratchet registry print answers an empty registry, the fast runner one FAIL. */
function recorder(runnerStatus = 1) {
  const calls: string[] = []
  const spawn = (cmd: string, args: string[], opts: SpawnSyncOptions) => {
    const line = [cmd, ...args].join(' ')
    calls.push(line)
    if (line.includes('--print-static-checks')) return reply(0, '')
    if (RUNNER_RE.test(line))
      return reply(
        runnerStatus,
        '  FAIL tests/b.test.ts (1 failed)\n  - [unlisted] pre-enqueue boom\n',
      )
    return spawnSync(cmd, args, { ...opts, encoding: 'utf8' })
  }
  return { calls, spawn, ran: (re: RegExp) => calls.some(c => re.test(c)) }
}

describe('pre-enqueue check: impacted suites by default, static-only opt-out', () => {
  test('KOVO_PRE_ENQUEUE_RUN_TESTS=0: merge-tree + trailers + static ratchets + tsc; node --test never spawns', () => {
    const rec = recorder()
    const env = { ...ENV, KOVO_PRE_ENQUEUE_STATIC_CHECKS: '1' }
    const r = pre.runPreEnqueueCheck(
      { repoRoot: repo.repo, branch: branch('static'), skip: false },
      { env, spawnSync: rec.spawn },
    )
    assert.equal(r.ok, true, JSON.stringify(r)) // the failing impacted test never ran
    assert.deepEqual([r.tsc, r.selected, r.selection, r.ran], ['ok', 0, 'static-only', undefined])
    assert.ok(rec.ran(/typescript\/bin\/tsc/), rec.calls.join('\n'))
    assert.ok(rec.ran(/--print-static-checks/), 'the static-ratchet phase was consulted')
    assert.ok(!rec.ran(RUNNER_RE), rec.calls.join('\n'))
    const line = pre.formatPreEnqueueLine('job=static', r)
    assert.match(line, /^PRE_ENQUEUE_CHECK job=static ok=1 selected=0 elapsed_ms=\d+/)
    assert.match(line, / tsc=ok selection="static-only"$/)
  })
})

/** A headless 96-core node whose live load leaves exactly `ratio` of its usable cores free. */
const headlessAt = (ratio: number) => ({
  name: 'kovo-worker-4',
  host: 'kovo-worker-4',
  local: false,
  interactive: false,
  online: true,
  load1: 96 * 0.85 * (1 - ratio),
  load5: 0,
  nproc: 96,
  memTotalKb: 128 * 1024 * 1024,
  memAvailKb: 120 * 1024 * 1024,
  hasClaude: true,
  hasDocker: true,
  hasKvm: true,
  heavyProcs: { total: 0 },
})

describe('pre-enqueue-check admission floor = merge-gate', () => {
  const pick = (kind: string, ratio: number, opts: Rec = {}) =>
    pool.selectNode([headlessAt(ratio)], kind, {}, opts)
  const gateFloor = { minHeadroom: headroom.GATE_PRIORITY_ADMISSION_RATIO }

  test('admits wherever merge-gate admits (20% headroom), waits where it waits; gate demand never pauses it', () => {
    for (const ratio of [0.1, 0.2, 0.3]) {
      assert.equal(pick('merge-gate', ratio).action, 'place', `merge-gate @${ratio}`)
      assert.equal(pick(KIND, ratio, gateFloor).action, 'place', `${KIND} @${ratio}`)
    }
    assert.equal(pick('merge-gate', 0.06).reason, 'pool_saturated')
    assert.equal(pick(KIND, 0.06, gateFloor).reason, 'pool_saturated')
    const gateDemand = { ts: Date.now(), label: 'merge-gate' }
    assert.equal(pick(KIND, 0.5, { gateDemand }).action, 'place')
    const [check, gate] = [pool.resolveProfile(KIND), pool.resolveProfile('merge-gate')]
    // Its fast suites size slots from live free cores like a gate shard: it bills the shard's sustained cores.
    assert.ok(check.cores === gate.cores && check.ramGb <= gate.ramGb, 'a gate-shard burst')
  })

  test('the remote-only pick runs at the gate-priority floor (scripted scheduler)', () => {
    const picks: string[][] = []
    const spawn = (_cmd: string, args: string[]) => {
      if (args[1] === 'pick') picks.push(args)
      const d = { action: 'place', node: 'kovo-worker-4', host: 'kovo-worker-4', local: false }
      return { status: 0, stdout: `${JSON.stringify({ ...d, leaseId: 'l-1' })}\n` }
    }
    const env = { ...ENV, KOVO_POOL_OFF: '', CI: '' }
    const job = { stream: 'feat', branch: 'agents/feat', localWorktree: REPO_ROOT }
    const deps = { repoRoot: REPO_ROOT, env, say: () => {}, spawnSync: spawn }
    const p = pjp.withPostJobPlacement(job, KIND, deps, (placed: Rec) => placed)
    assert.equal(p.where, 'remote')
    const args = picks[0]!
    assert.equal(args[args.indexOf('--exclude-node') + 1], 'local')
    assert.equal(
      args[args.indexOf('--min-headroom') + 1],
      String(headroom.GATE_PRIORITY_ADMISSION_RATIO),
    )
  })

  test('real scheduler: a 15%-headroom remote takes the check (and merge-gate), not a standard job', t => {
    const dir = mkdtempSync(join(tmpdir(), 'pec-floor-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    mkdirSync(join(dir, 'bin'))
    const ssh = join(dir, 'bin', 'ssh')
    // 64 cores, load 46: effectiveFreeRatio 0.154, below the 0.22 standard tier.
    const probe = '46.00 46.00 64 268435456 268435456 1 1 1 0'
    writeFileSync(ssh, '#!/bin/sh\nexit 255\n') // probes are fixed; a stray ssh call fails
    chmodSync(ssh, 0o755)
    const env = {
      ...ENV,
      KOVO_POOL_OFF: '',
      CI: '',
      KOVO_SSH_BIN: ssh,
      KOVO_COMPUTE_POOL: 'local,kovo-worker-4',
      KOVO_POOL_PROBE_FIXTURE: probeFixture({ local: HALF_LOADED_PROBE, 'kovo-worker-4': probe }),
      KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
      KOVO_POOL_LEASES_OFF: '',
    }
    const floor = String(headroom.GATE_PRIORITY_ADMISSION_RATIO)
    const run = (job: string, ...extra: string[]) => {
      const argv = [SCHEDULER, 'pick', '--job', job, '--exclude-node', 'local', ...extra, '--json']
      const r = spawnSync(process.execPath, argv, {
        cwd: REPO_ROOT,
        env,
        encoding: 'utf8',
        timeout: 20_000,
      })
      return JSON.parse(r.stdout.trim().split('\n').pop() ?? 'null') as Rec
    }
    assert.equal(run(KIND, '--dry-run', '--min-headroom', floor).node, 'kovo-worker-4')
    assert.equal(run('merge-gate', '--dry-run').node, 'kovo-worker-4')
    assert.equal(run('tsc', '--dry-run').reason, 'pool_saturated')
  })
})
