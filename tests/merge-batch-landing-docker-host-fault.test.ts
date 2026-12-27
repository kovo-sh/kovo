/**
 * pmr-07881779c5a1: runLandingChecks (the real LANDING_SH over the real merge-stream.sh run_docker_fidelity) maps a
 * docker-fidelity host fault (exit 75, no verdict) to fault 'infra', never the 'lane' fault that ejects a clean
 * member; a real suite failure stays 'lane', and a tip with no boundary diff passes.
 * The pre-enqueue check runs the same lane on the branch's own merged commit (`thenDockerSuites`): a red suite is the
 * branch's failure before it is queued, a host fault defers to the merge gate.
 * Landing overhead: scripts/velocity-gate.mjs `merge_overhead_median_sec` counts a landing's time outside its gate runs
 * (real LANDING_TIMING lines), so slow gates alone never trip the merge-speed tripwire and a slow preflight does.
 * Real processes: a real git repo and a `docker` shim on PATH (< 5s, no Docker daemon).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test, type TestContext } from 'node:test'
import { runLandingChecks } from '../scripts/lib/merge-batch-landing.mts'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import { preEnqueueDeferral } from '../scripts/lib/pre-enqueue-deferral.mts'
import { thenDockerSuites } from '../scripts/lib/pre-enqueue-docker-suites.mts'
import { createLandingTiming } from '../scripts/lib/merge-batch-landing-timing.mts'

const tmp = mkdtempSync(join(tmpdir(), 'mbl-df-host-fault-'))
const savedPath = process.env.PATH
const savedTmp = process.env.KOVO_TMPDIR
after(() => {
  process.env.PATH = savedPath
  if (savedTmp === undefined) delete process.env.KOVO_TMPDIR
  else process.env.KOVO_TMPDIR = savedTmp
  rmSync(tmp, { recursive: true, force: true })
})

function sh(cmd: string, cwd: string): string {
  const r = spawnSync('bash', ['-c', cmd], { cwd, encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout.trim()
}

// base -> tip touches worker/ (a boundary path) and ships a failing fidelity suite; `plain` touches nothing boundary.
const repo = join(tmp, 'repo')
mkdirSync(join(repo, 'worker'), { recursive: true })
mkdirSync(join(repo, 'tests'))
writeFileSync(join(repo, 'worker/a.txt'), 'a\n')
const g = 'git -c user.email=t@t -c user.name=t -c commit.gpgsign=false'
sh(`git init -q && ${g} add -A && ${g} commit -qm base`, repo)
const base = sh('git rev-parse HEAD', repo)
writeFileSync(join(repo, 'docs.md'), 'x\n')
sh(`${g} add -A && ${g} commit -qm plain`, repo)
const plain = sh('git rev-parse HEAD', repo)
writeFileSync(join(repo, 'worker/a.txt'), 'b\n')
writeFileSync(join(repo, 'tests/docker-boundary-fidelity.test.ts'), 'process.exit(1)\n')
sh(`${g} add -A && ${g} commit -qm tip`, repo)
const tip = sh('git rev-parse HEAD', repo)
const VM_SUITE = 'tests/lab-vm-snapshot-x.test.ts'
writeFileSync(
  join(repo, VM_SUITE),
  '/**\n * @landing-docker-images postgres:16-alpine\n */\nprocess.exit(1)\n',
)
sh(`${g} add -A && ${g} commit -qm vm`, repo)
const vmTip = sh('git rev-parse HEAD', repo)
const bin = join(tmp, 'bin')
mkdirSync(bin)
writeFileSync(
  join(bin, 'docker'),
  `#!/usr/bin/env bash\n[[ "$*" == *'-f '* ]] && echo ${sh(`git rev-parse ${tip}:worker`, repo)}\nexit 0\n`,
)
chmodSync(join(bin, 'docker'), 0o755)
process.env.PATH = `${bin}:${savedPath}`
process.env.KOVO_TMPDIR = join(tmp, 'kovo-tmp')
mkdirSync(process.env.KOVO_TMPDIR)

// runLandingChecks forwards the lane's stderr to process.stderr. Here that stream carries the stub suite's own
// `node --test` failure report (`✖ … test at tests/docker-boundary-fidelity.test.ts:1:1`, `FAIL tests/docker-…`),
// which in a gate log (a warm runner shares the gate's stderr) the failure digests would blame on the real
// tests/docker-boundary-fidelity.test.ts. Capture it per call so it is asserted here and never reaches the gate log.
async function check(baseSha: string, tipSha: string) {
  const write = process.stderr.write
  let stderr = ''
  process.stderr.write = ((chunk: string | Uint8Array) => {
    stderr += typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8')
    return true
  }) as typeof process.stderr.write
  try {
    const got = await runLandingChecks({
      repo,
      baseSha,
      tipSha,
      refs: ['agents/s1'],
      integration: false,
      stateDir: join(tmp, 'state'),
    })
    return { got, stderr }
  } finally {
    process.stderr.write = write
  }
}

test('a docker fidelity host fault (exit 75) is infra, never a lane ejection', async () => {
  const { got, stderr } = await check('deadbeefdeadbeefdeadbeefdeadbeefdeadbeef', tip)
  assert.equal(got.ok, false)
  assert.ok(!got.ok && got.fault === 'infra', JSON.stringify(got))
  assert.match(got.ok ? '' : got.reason, /docker boundary fidelity host fault/)
  assert.match(
    stderr,
    /docker boundary fidelity cannot diff deadbeef\.\.\w{8}; no verdict \(infra fault\)/,
  )
})

test('a real fidelity suite failure is still a lane fault', async () => {
  const { got, stderr } = await check(base, tip)
  assert.ok(!got.ok && got.fault === 'lane', JSON.stringify(got))
  assert.match(
    got.ok ? '' : got.reason,
    /docker landing suites \(tests\/docker-boundary-fidelity\.test\.ts\) exited 1/,
  )
  assert.match(stderr, /^== merge-stream: docker boundary fidelity \(.*worker\/a\.txt\)$/m)
  assert.match(stderr, /^FAIL tests\/docker-boundary-fidelity\.test\.ts$/m)
})

test('the suite that failed is the one the log and the reason name', async () => {
  const { got, stderr } = await check(tip, vmTip)
  assert.ok(!got.ok && got.fault === 'lane', JSON.stringify(got))
  assert.equal(got.reason, `landing checks: docker landing suites (${VM_SUITE}) exited 1`)
  assert.deepEqual(stderr.match(/^FAIL tests\/.*$/gm), [`FAIL ${VM_SUITE}`])
})

const STATS = {
  ...{ elapsedMs: 5, selected: 1, deferredBuild: 0, selection: 'all' },
  phasesMs: { plan: 1, setup: 1, tsc: 1, static: 1, tests: 1 },
}
const CHECKED: PreEnqueueResult = { ok: true, tsc: 'ok', ...STATS }
/** The same lane before the branch is queued, and what it left behind. */
function beforeQueueing(main: string, merged: string, checked: PreEnqueueResult = CHECKED) {
  const said: string[] = []
  const env = process.env
  const got = thenDockerSuites(checked, { repoRoot: repo, main, merged, env }, l => said.push(l))
  assert.equal(sh('git worktree list', repo).split('\n').length, 1, 'no worktree is left')
  assert.deepEqual(readdirSync(process.env.KOVO_TMPDIR!), [])
  return { got, said }
}

test('a branch that breaks a Docker suite fails its pre-enqueue check, naming the suite', () => {
  const { got } = beforeQueueing(tip, vmTip)
  assert.ok(!got.ok, JSON.stringify(got))
  assert.deepEqual([got.reason, got.failedFiles], ['docker-suite', [VM_SUITE]])
  assert.ok(got.firstError.includes(VM_SUITE), got.firstError)
  assert.ok(got.phasesMs!.tests > 1, 'the suites count as tests')
})

test('a pre-enqueue lane without a verdict defers to the merge gate', () => {
  const { got } = beforeQueueing('deadbeefdeadbeefdeadbeefdeadbeefdeadbeef', tip)
  assert.ok(got.ok, JSON.stringify(got))
  assert.match(preEnqueueDeferral(got) ?? '', /cannot diff deadbeef/)
})

test('a branch that triggers no suite passes unchanged, and one that already failed runs none', () => {
  const { got, said } = beforeQueueing(base, plain)
  assert.ok(got.ok && got.skipped === undefined, JSON.stringify(got))
  assert.match(said.join('\n'), /^PRE_ENQUEUE_DOCKER_SUITES ok=1 ms=\d+$/)
  const why = { detail: 'd', failedFiles: [], firstError: 'e' }
  const failed: PreEnqueueResult = { ok: false, reason: 'tsc', ...why, ...STATS }
  assert.deepEqual(beforeQueueing(tip, vmTip, failed), { got: failed, said: [] })
})

test('no boundary diff passes', async () => {
  const { got, stderr } = await check(base, plain)
  assert.deepEqual(got, { ok: true, reason: '' })
  assert.doesNotMatch(stderr, /docker boundary fidelity/)
})

const { computeVelocity } = (await import(
  new URL('../scripts/velocity-gate.mjs', import.meta.url).href
)) as {
  computeVelocity: (o: object) => {
    tripped: { id: string; value: number }[]
    metrics: Record<string, { value: number; sampleCount: number }>
  }
}
const OVERHEAD = 'merge_overhead_median_sec'
const NOW = Date.parse('2026-12-26T12:00:00Z')

function landingRig(t: TestContext) {
  const state = mkdtempSync(join(tmpdir(), 'kovo-velocity-overhead-'))
  t.after(() => rmSync(state, { recursive: true, force: true }))
  const logDir = join(state, 'merge-logs')
  mkdirSync(logDir)
  let n = 0
  /** One landing (seconds per phase) `ageHours` ago, on its own gate log. */
  const land = (s: { preflight: number; gate: number; split?: number }, ageHours = 1) => {
    n += 1
    let clock = 0
    const at = (sec: number) => () => void (clock += sec * 1000)
    const logPath = join(logDir, `merge-batch-1-agents_x-${n}.log`)
    const timing = createLandingTiming({
      now: () => clock,
      startedAt: 0,
      claimedAt: {},
      claimWindow: { kind: 'head' },
      logDir,
      say: () => {},
    })
    timing.time(timing.shared, 'preflight', at(s.preflight))
    timing.time({}, 'gate', at(s.split ?? 0)) // another group's gate of the same run
    const phases = {}
    timing.time(phases, 'gate', at(s.gate))
    const line = timing.landed({ group: 1, sha: `${n}`, branches: ['agents/x'], phases, logPath })
    const when = new Date(NOW - ageHours * 3_600_000)
    utimesSync(logPath, when, when)
    return line
  }
  const run = () => {
    const env = { KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state }
    const none = join(state, 'none')
    const paths = { mergeLogsDir: logDir, workerLogsDir: none, timingsFile: none, redLock: none }
    const r = computeVelocity({ env, now: NOW, skipGh: true, ...paths })
    return { metric: r.metrics[OVERHEAD]!, tripped: r.tripped.map(x => x.id) }
  }
  return { logDir, land, run }
}

test('slow gates alone stay green: only the time outside them counts', t => {
  const r = landingRig(t)
  for (let i = 0; i < 3; i++) r.land({ preflight: 12, gate: 300, split: 200 })
  const { metric, tripped } = r.run()
  assert.deepEqual([metric.value, metric.sampleCount], [12, 3])
  assert.deepEqual(tripped, [])
})

test('a slow preflight trips it, from three landings on', t => {
  const r = landingRig(t)
  for (let i = 0; i < 2; i++) r.land({ preflight: 61, gate: 100 })
  assert.deepEqual(r.run().tripped, [], 'two landings are too few')
  r.land({ preflight: 61, gate: 100 })
  const { metric, tripped } = r.run()
  assert.equal(metric.value, 61)
  assert.deepEqual(tripped, [OVERHEAD])
})

test('a landing counts once, inside the window only: the standing log echo and old logs are ignored', t => {
  const r = landingRig(t)
  r.land({ preflight: 500, gate: 1 }, 7)
  const line = r.land({ preflight: 10, gate: 100 })
  writeFileSync(join(r.logDir, 'merge-queue-daemon-standing.log'), `${line}\n${line}\n`)
  const { metric } = r.run()
  assert.deepEqual([metric.value, metric.sampleCount], [10, 1])
})
