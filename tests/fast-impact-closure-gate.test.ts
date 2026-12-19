/**
 * FAST_IMPACT_P0 merge-gate lane + async post-merge full sweep (scripts/lib/post-merge-full-sweep.mts).
 *
 * Admission: an all-p0 non-kernel batch gates on its bounded closure + the contract/parity/merge-infra guards via the
 * gate's own `--shard 1/1 --shard-files`; any kernel / proof-kernel / build-config / gate-runner path, a FULL or
 * kernel-dependency selector verdict, or a closure over the ceiling fails closed to the unchanged default gate; a
 * p1/p2 batch keeps normal selection. Landing: merge-batch-landing `fastForward` only ledgers a marked tip's owed sweep
 * (no runner spawned); the hourly runner CLI (real process) coalesces under its lock, records a pass, confirms a failure on the
 * same SHA before stamping main-red.lock, and records a killed sweep as inconclusive (no lock).
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { fastForward } from '../scripts/lib/merge-batch-landing.mts'
import {
  type FastImpactInput,
  type FastImpactPlan,
  admitFastImpactGate,
  planFastImpactGate,
  planFastImpactInTip,
} from '../scripts/lib/post-merge-full-sweep.mts'
import { parseRedLock } from '../scripts/lib/merge-train-red-lock.mts'
import type { ImpactResult } from '../scripts/lib/test-impact.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RUNNER = join(ROOT, 'scripts/lib/post-merge-full-sweep.mts')
const GUARDS = [
  'tests/kernel-parity-pin.test.ts',
  'tests/merge-infra-verdict-guard.test.ts',
  'tests/sys-contract-canary.test.ts',
]
// Built, not literal: a literal kernel directory would make this suite a directory referrer of the whole kernel.
const KERNEL_FILE = ['src', 'server', 'kernel', 'confirm.ts'].join('/')
const PROOF_KERNEL_FILE = ['src', 'server', 'proof-kernel', 'seal.ts'].join('/')
const LEAF_FILES = ['src/client/leaf-a.ts', 'src/client/leaf-b.ts']

function impact(closureTests: string[], over: Partial<ImpactResult> = {}): ImpactResult {
  return {
    mode: 'scoped',
    reason: 'graph-scoped',
    selectedTests: closureTests,
    alwaysOnTests: [],
    closureTests,
    opaqueTests: [],
    opaqueSources: [],
    kernelTouched: false,
    changedFiles: LEAF_FILES,
    telemetry: { urlResolvedEdges: 0, opaqueScriptSources: 0 },
    fastTestCount: 3023,
    scannedFiles: 0,
    elapsedMs: 0,
    ...over,
  }
}

function input(over: Partial<FastImpactInput> = {}): FastImpactInput {
  return {
    priorities: ['critical'],
    changedFiles: LEAF_FILES,
    impact: () => impact(['tests/leaf-a.test.ts', 'tests/leaf-b.test.ts']),
    select: () => ({ kind: 'graph', reason: 'graph', selectedTests: [], fastTestCount: 3023 }),
    exists: () => true,
    ...over,
  }
}

const unreachable = (): never => {
  throw new Error('selection port must not run')
}

test('2-file non-kernel p0 branch: FAST_IMPACT_P0 runs closure + guard suites (< 400)', () => {
  const plan = planFastImpactGate(input())
  assert.equal(plan.kind, 'fast_impact_p0')
  if (plan.kind !== 'fast_impact_p0') return
  assert.ok(plan.tests.length < 400)
  for (const g of GUARDS) assert.ok(plan.tests.includes(g), `guard ${g}`)
  assert.ok(
    plan.tests.includes('tests/leaf-a.test.ts') && plan.tests.includes('tests/leaf-b.test.ts'),
  )
  assert.equal(plan.closure, 2)
})

test('kernel / proof-kernel / package.json / tsconfig / gate-runner paths always fail closed', () => {
  for (const hard of [
    KERNEL_FILE,
    PROOF_KERNEL_FILE,
    'package.json',
    'worker/package.json',
    'tsconfig.json',
    'scripts/merge-batch.mjs',
    'scripts/worker-gate.sh',
    'scripts/run-fast-tests.sh',
  ]) {
    const plan = planFastImpactGate(
      input({ changedFiles: [LEAF_FILES[0]!, hard], impact: unreachable, select: unreachable }),
    )
    assert.equal(plan.kind, 'full_sync', hard)
    assert.ok(plan.reason.includes(hard), plan.reason)
  }
})

test('high fan-out, FULL selector, kernel dependency, or a missing guard fail closed', () => {
  const wide = Array.from({ length: 401 }, (_, i) => `tests/wide-${i}.test.ts`)
  const cases: [string, Partial<FastImpactInput>][] = [
    ['closure 401', { impact: () => impact(wide), select: unreachable }],
    [
      'impact full',
      { impact: () => impact([], { mode: 'full', reason: 'hub' }), select: unreachable },
    ],
    ['kernel dep', { impact: () => impact(['tests/a.test.ts'], { kernelTouched: true }) }],
    ['selector full', { select: () => ({ kind: 'full', reason: 'protected test' }) }],
    ['missing guard', { exists: f => f !== GUARDS[1] }],
  ]
  for (const [why, over] of cases)
    assert.equal(planFastImpactGate(input(over)).kind, 'full_sync', why)
})

test('p1 / p2 / ticketless members keep normal selection (no selection work)', () => {
  for (const priorities of [
    ['high'],
    ['normal'],
    ['critical', 'normal'],
    ['critical', null],
    [],
  ] as const) {
    const plan = planFastImpactGate(input({ priorities, impact: unreachable, select: unreachable }))
    assert.equal(plan.kind, 'normal', JSON.stringify(priorities))
  }
})

/** Hermetic git repo: `main` + one tip commit; KOVO_STATE_DIR / KOVO_TMPDIR scoped to the test. */
function repoFixture(t: { after: (fn: () => void) => void }, files: Record<string, string>) {
  const dir = mkdtempSync(join(tmpdir(), 'fast-impact-'))
  const repo = join(dir, 'repo')
  const stateDir = join(dir, 'state')
  mkdirSync(repo, { recursive: true })
  mkdirSync(stateDir, { recursive: true })
  const saved = { ...process.env }
  process.env.KOVO_STATE_DIR = stateDir
  process.env.KOVO_TMPDIR = join(dir, 'tmp')
  t.after(() => {
    for (const k of ['KOVO_STATE_DIR', 'KOVO_TMPDIR', 'KOVO_POST_MERGE_SWEEP_CMD']) {
      if (saved[k] === undefined) delete process.env[k]
      else process.env[k] = saved[k]
    }
    rmSync(dir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.name', 't')
  git('config', 'user.email', 't@t')
  git('config', 'commit.gpgsign', 'false')
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '-A')
  git('commit', '-qm', 'base')
  const base = git('rev-parse', 'HEAD')
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), body)
  }
  git('add', '-A')
  git('commit', '-qm', 'tip')
  const tip = git('rev-parse', 'HEAD')
  git('update-ref', 'refs/heads/main', base)
  git('checkout', '-q', '--detach', tip)
  return { repo, stateDir, base, tip, git }
}

const queue = (stateDir: string, entries: { branch: string; priority: string }[]) =>
  writeFileSync(
    join(stateDir, 'merge-train-queue.json'),
    JSON.stringify({
      schema: 'kovo.merge-train-queue/v1',
      entries: entries.map(e => ({ ...e, sha: 'x', state: 'in_flight' })),
    }),
  )

test('real priority lookup + diff: kernel p0 fails closed to the default gate; p2 stays normal', async t => {
  const fx = repoFixture(t, { [KERNEL_FILE]: 'export const x = 1\n' })
  queue(fx.stateDir, [
    { branch: 'agents/p0-fix', priority: 'critical' },
    { branch: 'agents/p2-feat', priority: 'normal' },
  ])
  const req = { repo: fx.repo, baseSha: fx.base, tipSha: fx.tip }
  const p0 = await planFastImpactInTip({ ...req, branches: ['agents/p0-fix'] })
  assert.equal(p0.kind, 'full_sync')
  assert.ok(p0.reason.includes(KERNEL_FILE), p0.reason)
  assert.equal((await planFastImpactInTip({ ...req, branches: ['agents/p2-feat'] })).kind, 'normal')
  assert.equal((await planFastImpactInTip({ ...req, branches: ['agents/unknown'] })).kind, 'normal')
  const ctx = { stateDir: fx.stateDir }
  const admitted = await admitFastImpactGate({ ...req, branches: ['agents/p0-fix'] }, ctx)
  assert.equal(admitted.files, null, 'the default synchronous gate runs')
  assert.ok(admitted.line.startsWith('FAST_IMPACT_P0 full_sync'), admitted.line)
})

const ledger = (stateDir: string) => {
  const file = join(stateDir, 'post-merge-full-sweep.jsonl')
  if (!existsSync(file)) return []
  return readFileSync(file, 'utf8')
    .trim()
    .split('\n')
    .map(l => JSON.parse(l) as { event: string; sha: string; tests?: string[] })
}
async function waitFor(stateDir: string, event: string) {
  for (const t0 = Date.now(); Date.now() - t0 < 4000; await new Promise(r => setTimeout(r, 40))) {
    const row = ledger(stateDir).find(r => r.event === event)
    if (row) return row
  }
  assert.fail(`no ${event} record: ${JSON.stringify(ledger(stateDir))}`)
}

const fastPlan = async (): Promise<FastImpactPlan> => ({
  kind: 'fast_impact_p0',
  tests: [...GUARDS, 'tests/leaf.test.ts'].sort(),
  closure: 1,
  reason: 'stub',
})

test('admitted p0 tip gates on --shard-files-from; its landing owes a full sweep the timer run passes', async t => {
  const fx = repoFixture(t, { 'src/client/leaf.ts': 'export {}\n' })
  process.env.KOVO_POST_MERGE_SWEEP_CMD = 'echo full-suite-ok'
  const req = { repo: fx.repo, baseSha: fx.base, tipSha: fx.tip, branches: ['agents/p0-fix'] }
  const admitted = await admitFastImpactGate(req, { stateDir: fx.stateDir }, fastPlan)
  assert.deepEqual(admitted.files, [...GUARDS, 'tests/leaf.test.ts'].sort())
  assert.ok(admitted.line.startsWith('FAST_IMPACT_P0 admitted'), admitted.line)
  assert.deepEqual(fastForward(fx.repo, 'main', fx.base, fx.tip, 'p0'), { ok: true })
  assert.equal(fx.git('rev-parse', 'refs/heads/main'), fx.tip)
  assert.deepEqual(
    ledger(fx.stateDir).map(r => [r.event, r.sha]),
    [['scheduled', fx.tip]],
    'the landing ledgers only; no runner spawned',
  )
  assert.ok(!existsSync(join(fx.stateDir, 'merge-logs')), 'no per-landing runner log')
  const ran = spawnSync(
    process.execPath,
    [RUNNER, 'run', '--repo', fx.repo, '--base', 'main', '--state-dir', fx.stateDir],
    { encoding: 'utf8', env: process.env },
  )
  assert.equal(ran.status, 0, ran.stderr)
  assert.equal((await waitFor(fx.stateDir, 'passed')).sha, fx.tip)
  assert.ok(!existsSync(join(fx.stateDir, 'main-red.lock')))
  assert.ok(
    !existsSync(join(fx.stateDir, 'post-merge-full-sweep.lock')),
    'the runner released its lock',
  )
})

test('an unmarked landing schedules nothing', t => {
  const fx = repoFixture(t, { 'src/client/leaf.ts': 'export {}\n' })
  assert.deepEqual(fastForward(fx.repo, 'main', fx.base, fx.tip, 'p1'), { ok: true })
  assert.deepEqual(ledger(fx.stateDir), [])
})

const runCli = (fx: { repo: string; stateDir: string }, env: Record<string, string> = {}) =>
  spawnSync(
    process.execPath,
    [RUNNER, 'run', '--repo', fx.repo, '--base', 'main', '--state-dir', fx.stateDir],
    {
      encoding: 'utf8',
      env: { ...process.env, ...env },
    },
  )
const schedule = (stateDir: string, sha: string) =>
  writeFileSync(
    join(stateDir, 'post-merge-full-sweep.jsonl'),
    `${JSON.stringify({ at: 'x', sha, event: 'scheduled', base: 'main' })}\n`,
    { flag: 'a' },
  )

test('runner lock: a live holder coalesces; one sweep of the newest head covers every pending landing', t => {
  const fx = repoFixture(t, { 'src/client/leaf.ts': 'export {}\n' })
  fx.git('update-ref', 'refs/heads/main', fx.tip)
  schedule(fx.stateDir, fx.base)
  schedule(fx.stateDir, fx.tip)
  const lock = join(fx.stateDir, 'post-merge-full-sweep.lock')
  writeFileSync(lock, String(process.pid))
  const held = runCli(fx, { KOVO_POST_MERGE_SWEEP_CMD: 'true' })
  assert.equal(held.status, 0, held.stderr)
  assert.deepEqual(
    ledger(fx.stateDir).map(r => r.event),
    ['scheduled', 'scheduled', 'coalesced'],
  )
  rmSync(lock)
  const ran = runCli(fx, { KOVO_POST_MERGE_SWEEP_CMD: 'true' })
  assert.equal(ran.status, 0, ran.stderr)
  const sweeps = ledger(fx.stateDir).filter(r => r.event === 'started')
  assert.deepEqual(
    sweeps.map(r => r.sha),
    [fx.tip],
    'one coalesced sweep of the head',
  )
  assert.equal(runCli(fx, { KOVO_POST_MERGE_SWEEP_CMD: 'true' }).status, 0)
  assert.equal(ledger(fx.stateDir).filter(r => r.event === 'started').length, 1, 'covered: idle')
  assert.ok(!existsSync(lock), 'lock released')
})

test('a SIGTERM-killed sweep is inconclusive: no lock, nothing blamed', t => {
  const fx = repoFixture(t, { 'src/client/leaf.ts': 'export {}\n' })
  fx.git('update-ref', 'refs/heads/main', fx.tip)
  schedule(fx.stateDir, fx.tip)
  const r = runCli(fx, {
    KOVO_POST_MERGE_SWEEP_CMD: 'echo "FAIL tests/x.test.ts (1 unlisted)"; kill -TERM $$',
  })
  assert.equal(r.status, 75, r.stderr)
  assert.equal(ledger(fx.stateDir).at(-1)?.event, 'inconclusive')
  assert.ok(!existsSync(join(fx.stateDir, 'main-red.lock')))
})

test('a failure confirmed red on the swept SHA stamps main-red.lock + a regression incident', t => {
  const fx = repoFixture(t, {
    'tests/x.test.ts': '// fixture\n',
    // The swept SHA's own scoped runner: the classifier re-runs the failing file on it BASE_CONFIRM_RUNS times.
    'scripts/run-fast-tests.sh':
      'echo "TEST_FAIL tests/x.test.ts: 1 of 1 test(s) failed: c1"\nexit 1\n',
  })
  fx.git('update-ref', 'refs/heads/main', fx.tip)
  schedule(fx.stateDir, fx.tip)
  const r = runCli(fx, {
    KOVO_POST_MERGE_SWEEP_CMD: 'echo "FAIL tests/x.test.ts (1 unlisted)"; exit 1',
  })
  assert.equal(r.status, 1, r.stderr)
  const incident = ledger(fx.stateDir).at(-1)
  assert.equal(incident?.event, 'regression')
  assert.deepEqual(incident?.tests, ['tests/x.test.ts'])
  const lock = parseRedLock(readFileSync(join(fx.stateDir, 'main-red.lock'), 'utf8'))
  assert.equal(lock.source, 'merge_batch_main_red')
  assert.equal(lock.sha, fx.tip)
  assert.deepEqual(lock.failedTests, ['tests/x.test.ts'])
})
