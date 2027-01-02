/**
 * pmr-07881779c5a1: runLandingChecks (the real LANDING_SH over the real merge-stream.sh run_docker_fidelity) maps a
 * docker-fidelity host fault (exit 75, no verdict) to fault 'infra', never the 'lane' fault that ejects a clean
 * member; a real suite failure stays 'lane', and a tip with no boundary diff passes.
 * The pre-enqueue check runs the same lane on the branch's own merged commit (`thenDockerSuites`): a red suite is the
 * branch's failure before it is queued, a host fault defers to the merge gate. Both keep all that the lane printed in the
 * merge logs, and a log that cannot be written changes no verdict.
 * Landing overhead: scripts/velocity-gate.mjs `merge_overhead_median_sec` counts a landing's time outside its gate runs
 * (real LANDING_TIMING lines), so slow gates alone never trip the merge-speed tripwire and a slow preflight does.
 * Checks end with the use of their tip: a gate that gave no verdict, went red or threw stops the suites still running
 * beside it, and the batch returns at once; a passing gate's checks, and those of a red gate that lands anyway
 * (FLAKY_UNREACHABLE), are awaited. A stopped check is no verdict: no process, worktree or log of it is left.
 * A gate ends with its tip too: a suite that fails beside it ends the gate, and the batch settles on that suite as it
 * would have after a passing gate (blame, split, base re-run), once: a base that moved meanwhile or a split around it
 * never gates that tip again. A lane without a verdict leaves the gate alone.
 * Real processes: a real git repo and a `docker` shim on PATH (< 5s, no Docker daemon).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { appendFlakyRows, readFlakyRows } from '../scripts/lib/flaky-test-ledger.mts'
import { runLandingChecks } from '../scripts/lib/merge-batch-landing.mts'
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import { withSpecChecks } from '../scripts/lib/merge-batch-spec-checks.mts'
import type { GateRequest, GateResult } from '../scripts/lib/merge-train-speculative.mts'
import { TRAIN_CHILD_KILL_AFTER_MS } from '../scripts/lib/merge-train-kernel-review-child.mts'
import { preEnqueueMerge } from '../scripts/lib/kovo-dispatch-merge-failure.mts'
import { formatPreEnqueueLine, type PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import {
  preEnqueueDeferral,
  preEnqueueStanding,
  recordPreEnqueueVerdict,
} from '../scripts/lib/pre-enqueue-deferral.mts'
import { thenDockerSuites } from '../scripts/lib/pre-enqueue-docker-suites.mts'
import { createLandingTiming } from '../scripts/lib/merge-batch-landing-timing.mts'
import { fakeBashTool } from './helpers/fake-tool.ts'
import { processAlive } from './helpers/process-alive.ts'

const tmp = mkdtempSync(join(tmpdir(), 'mbl-df-host-fault-'))
const savedPath = process.env.PATH
const savedTmp = process.env.KOVO_TMPDIR
const savedGate = process.env.KOVO_GATE_STATE_DIR
after(() => {
  process.env.PATH = savedPath
  if (savedTmp === undefined) delete process.env.KOVO_TMPDIR
  else process.env.KOVO_TMPDIR = savedTmp
  if (savedGate === undefined) delete process.env.KOVO_GATE_STATE_DIR
  else process.env.KOVO_GATE_STATE_DIR = savedGate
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
writeFileSync(join(repo, 'worker/Dockerfile'), 'a\n')
// What goes into the worker image starts the wipe suite as well; here it passes.
writeFileSync(join(repo, 'tests/attorney-sandbox-wipe-docker.test.ts'), '')
const g = 'git -c user.email=t@t -c user.name=t -c commit.gpgsign=false'
sh(`git init -q && ${g} add -A && ${g} commit -qm base`, repo)
const base = sh('git rev-parse HEAD', repo)
writeFileSync(join(repo, 'docs.md'), 'x\n')
sh(`${g} add -A && ${g} commit -qm plain`, repo)
const plain = sh('git rev-parse HEAD', repo)
writeFileSync(join(repo, 'worker/Dockerfile'), 'b\n')
writeFileSync(join(repo, 'tests/docker-boundary-fidelity.test.ts'), 'process.exit(1)\n')
sh(`${g} add -A && ${g} commit -qm tip`, repo)
const tip = sh('git rev-parse HEAD', repo)
const VM_SUITE = 'tests/lab-vm-snapshot-x.test.ts'
/** On one line here: at the start of a line the tag would make this file itself a Docker suite. */
const TAGGED = '/**\n * @landing-docker-images postgres:16-alpine\n */\n'
writeFileSync(join(repo, VM_SUITE), `${TAGGED}process.exit(1)\n`)
sh(`${g} add -A && ${g} commit -qm vm`, repo)
const vmTip = sh('git rev-parse HEAD', repo)
// A suite whose output says more than any status line keeps, a credential included.
const SECRET = `ghp_${'a1B2'.repeat(9)}`
writeFileSync(
  join(repo, VM_SUITE),
  `${TAGGED}for (let i = 0; i < 300; i++) console.log('container log line ' + i)
console.log('the container was given ${SECRET}')
process.exitCode = 1
`,
)
sh(`${g} add -A && ${g} commit -qm loud`, repo)
const loudTip = sh('git rev-parse HEAD', repo)
const bin = join(tmp, 'bin')
mkdirSync(bin)
fakeBashTool(
  join(bin, 'docker'),
  `[[ "$*" == *'-f '* ]] && echo ${sh(`git rev-parse ${tip}:worker`, repo)}\nexit 0\n`,
)
process.env.PATH = `${bin}:${savedPath}`
process.env.KOVO_TMPDIR = join(tmp, 'kovo-tmp')
mkdirSync(process.env.KOVO_TMPDIR)
const gateDir = join(tmp, 'gate')
process.env.KOVO_GATE_STATE_DIR = gateDir

// runLandingChecks forwards the lane's stderr to process.stderr. Here that stream carries the stub suite's own
// `node --test` failure report (`✖ … test at tests/docker-boundary-fidelity.test.ts:1:1`, `FAIL tests/docker-…`),
// which in a gate log (a warm runner shares the gate's stderr) the failure digests would blame on the real
// tests/docker-boundary-fidelity.test.ts. Capture it per call so it is asserted here and never reaches the gate log.
async function check(baseSha: string, tipSha: string, stateDir = join(tmp, 'state')) {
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
      stateDir,
      stop: null,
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
  assert.match(stderr, /^== merge-stream: docker boundary fidelity \(.*worker\/Dockerfile\)$/m)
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
  const log = / log=(\S+)$/.exec(preEnqueueDeferral(got) ?? '')?.[1] ?? ''
  assert.match(readFileSync(log, 'utf8'), /cannot diff deadbeef/)
})

/** Every line of the loud suite is in the log, its credential is not. */
function assertWhole(log: string) {
  const text = readFileSync(log, 'utf8')
  assert.equal(text.match(/^.*container log line \d+$/gm)?.length, 300, text)
  assert.match(text, /the container was given \[redacted\]/)
  assert.ok(!text.includes(SECRET))
}

test('all that a failed suite printed is kept, and the status line, the saved verdict and the repair text name the file', () => {
  const { got } = beforeQueueing(tip, loudTip)
  assert.ok(!got.ok, JSON.stringify(got))
  const line = formatPreEnqueueLine('job=s', got)
  const log = / log=(\S+) first_error="/.exec(line)?.[1] ?? ''
  assert.equal(join(log, '..'), join(gateDir, 'merge-logs'), line)
  assertWhole(log)
  const queue = join(repo, '.git/queue')
  recordPreEnqueueVerdict(queue, {
    ...{ branch: 'agents/s', sha: loudTip },
    result: { ...got, testedMain: tip },
    askedAt: new Date().toISOString(),
  })
  const [row] = readdirSync(join(queue, 'pre-enqueue-verdicts'))
  const saved = JSON.parse(readFileSync(join(queue, 'pre-enqueue-verdicts', row!), 'utf8'))
  assert.equal(saved.verdict.log, `log=${log}`)
  sh(`git update-ref refs/heads/main ${tip}`, repo)
  const standing = preEnqueueStanding(queue, 'agents/s', loudTip)
  assert.ok(standing.kind === 'refused' && standing.line.includes(` log=${log} `))
  assert.ok(preEnqueueMerge('s', got).summary.includes(log.split('/').at(-1)!))
})

test('the landing check keeps the same output the same way', async () => {
  const { got } = await check(tip, loudTip)
  assert.ok(!got.ok && got.fault === 'lane', JSON.stringify(got))
  assertWhole(got.logPath)
})

test('a log that cannot be written changes no verdict, and the line says so', async t => {
  // A file where the log folder belongs: nobody can write below it, root included.
  const blocked = join(tmp, 'blocked')
  mkdirSync(blocked)
  writeFileSync(join(blocked, 'merge-logs'), '')
  process.env.KOVO_GATE_STATE_DIR = blocked
  t.after(() => void (process.env.KOVO_GATE_STATE_DIR = gateDir))
  const { got } = beforeQueueing(tip, loudTip)
  assert.ok(!got.ok, JSON.stringify(got))
  assert.deepEqual([got.reason, got.failedFiles], ['docker-suite', [VM_SUITE]])
  assert.match(
    formatPreEnqueueLine('job=s', got),
    / log="not written: E[A-Z]+: [^"]+" first_error="/,
  )
  const landed = await check(tip, loudTip, blocked)
  assert.ok(!landed.got.ok && landed.got.fault === 'lane', JSON.stringify(landed.got))
  assert.equal(landed.got.logPath, '')
  assert.match(landed.got.reason, /exited 1 \(log="not written: /)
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

const mb = (await import(new URL('../scripts/merge-batch.mjs', import.meta.url).href)) as {
  runMergeBatch: (
    o: object,
    deps: object,
  ) => Promise<{ results: { branch: string; status: string; outcome: string; note: string }[] }>
}
const UNREACHED = 'tests/unreached.test.ts'
const BAD_TEST = 'tests/bad.test.ts'
const FAST_PHASE = 'fast behavioral suites / quarantine / orphan check'
/** A complete worker-gate log whose one failing test is `UNREACHED`. */
const FLAKY_LOG = `== gate scope
Scoped fast-test run: 2/2 file(s) selected (skipped full 9-suite corpus; concurrency=2)
Fast-test summary (3s): 1/2 files passed, 1 failed (5/6 cases passed)

Failing test files (unlisted failures):
  FAIL ${UNREACHED} (1 unlisted / 3 cases, 12ms) — boom
    - [unlisted] a case (${UNREACHED}:9:3)

== phase summary
  FAIL        9.0s  ${FAST_PHASE}
worker-gate: FAILED_PHASES=${FAST_PHASE}

worker-gate: FAIL (42s)
`
/** `FLAKY_LOG` when the runner killed `UNREACHED` at its wall cap. */
const TIMEOUT_LOG = FLAKY_LOG.replace(
  /  FAIL tests[^]*?9:3\)/,
  `  FAIL ${UNREACHED} (1 unlisted / 0 cases, 55012ms) — <timeout> — TIMEOUT (>55s)
    - [unlisted] <timeout> (${UNREACHED})
      TIMEOUT (>55s)`,
).replace('Fast-test', `GATE_FILE_VERDICT {"file":"${UNREACHED}","verdict":"timeout"}\nFast-test`)

/**
 * One batch of `agents/vm`, whose diff runs `VM_SUITE`: it waits for `release()` with a child of its own, and fails
 * once released when `fails`. Not in the batch by default: `agents/ok` runs no suite, `agents/bad` adds `BAD_TEST`.
 */
function landingBatch(t: TestContext, fails = false) {
  const dir = mkdtempSync(join(tmp, 'batch-'))
  const [own, state, live] = [join(dir, 'repo'), join(dir, 'state'), join(dir, 'live')] as const
  for (const d of [join(own, 'scripts'), join(own, 'tests'), state, live])
    mkdirSync(d, { recursive: true })
  const suite = `${TAGGED}import { spawn } from 'node:child_process'
import { existsSync, writeFileSync } from 'node:fs'
const child = spawn('sleep', ['1000'], { stdio: 'ignore' })
writeFileSync('${live}/pid-' + process.pid, String(child.pid))
const poll = setInterval(() => {
  if (!existsSync('${live}/release')) return
  clearInterval(poll)
  child.kill()
  process.exitCode = ${fails ? 1 : 0}
}, 10)
`
  writeFileSync(join(own, 'scripts/kernel-manifest.json'), '{"files":[]}\n')
  writeFileSync(join(own, 'docs.md'), 'x\n')
  writeFileSync(join(own, VM_SUITE), suite)
  sh(`git init -q -b main && ${g} add -A && ${g} commit -qm base`, own)
  writeFileSync(join(own, VM_SUITE), `${suite}// changed\n`)
  sh(`git checkout -qb agents/vm && ${g} commit -qam vm && git checkout -q main`, own)
  writeFileSync(join(own, 'docs.md'), 'y\n')
  sh(`git checkout -qb agents/ok && ${g} commit -qam ok && git checkout -q main`, own)
  writeFileSync(join(own, BAD_TEST), 'process.exit(1)\n')
  sh(
    `git checkout -qb agents/bad && ${g} add -A && ${g} commit -qm bad && git checkout -q main`,
    own,
  )
  const saved = process.env.KOVO_STATE_DIR
  process.env.KOVO_STATE_DIR = state
  t.after(() => {
    if (saved === undefined) delete process.env.KOVO_STATE_DIR
    else process.env.KOVO_STATE_DIR = saved
  })
  const runs = () => readdirSync(live).filter(f => f.startsWith('pid-'))
  const alive = () =>
    runs()
      .flatMap(f => [f.slice('pid-'.length), readFileSync(join(live, f), 'utf8')])
      .filter(pid => pid !== '' && processAlive(Number(pid))) // '': the suite is still writing it
  const release = () => writeFileSync(join(live, 'release'), '')
  const hold = () => rmSync(join(live, 'release'), { force: true })
  const main = () => sh('git rev-parse main', own)
  t.after(release)
  /** Run the batch: `end` is the gate's, reached once the suite runs beside it (a tip that runs one). */
  async function run(
    end: (req: GateRequest) => Promise<object>,
    branches = ['agents/vm'],
    priorities: Record<string, string> = {},
  ) {
    let stderr = ''
    t.mock.method(process.stderr, 'write', (chunk: string | Uint8Array) => {
      stderr += Buffer.from(chunk).toString('utf8')
      return true
    })
    const opts = { repo: own, branches, priorities, base: 'main', stateDir: state }
    const settled = mb.runMergeBatch(
      { ...opts, remoteGate: 'off', opusReview: false },
      {
        gate: async (req: GateRequest) => {
          req.onStarted?.()
          if (!req.branches.includes('agents/vm') || existsSync(join(live, 'release')))
            return end(req)
          // It comes unless its lane has ended: released, failed (`dropped`), or without a verdict (said on stderr).
          const from = stderr.length
          const noVerdict = new RegExp(
            `no verdict \\(infra fault\\)|SPEC_CHECKS_\\w+ tip=${req.tipSha}`,
          )
          while (alive().length < 2) {
            const released = existsSync(join(live, 'release'))
            const ended = released || req.dropped?.aborted || noVerdict.test(stderr.slice(from))
            assert.ok(!ended, `the suite never ran: ${stderr}`)
            await delay(10)
          }
          return end(req)
        },
        kernelReview: () => ({ kind: 'pass', ok: true, note: '' }),
        rerunOnBase: async () => ({ kind: 'conclusive', value: {} }), // green on the base
        flakyDispatch: { env: { KOVO_FLAKY_AUTODISPATCH: '0' } },
        skipSync: true,
      },
    )
    return settled
      .finally(() => t.mock.restoreAll())
      .then(s => ({ row: s.results[0]!, rows: s.results, stderr }))
  }
  const left = () => ({
    processes: alive(),
    worktrees: sh('git worktree list', own).split('\n').length,
    logs: existsSync(join(state, 'merge-logs')) ? readdirSync(join(state, 'merge-logs')) : [],
  })
  /** The gate log of a red gate whose one failing test the branch does not reach. */
  const redLog = (log = FLAKY_LOG) => {
    const path = join(state, 'gate.log')
    writeFileSync(path, log)
    return path
  }
  return { state, run, runs, release, hold, main, left, redLog }
}

for (const [name, reply, status, outcome] of [
  ['gave no verdict', { ok: false, unavailable: true }, 'GATE_UNAVAILABLE', 'infra_fault'],
  ['went red', { ok: false, logPath: 'gate.log' }, 'GATE_FAILED', 'violation'],
  ['threw', null, '', ''],
] as const)
  test(`a gate that ${name} stops the suite still running beside it, and the batch returns`, async t => {
    const b = landingBatch(t)
    let endedAt = 0
    const got = b.run(async () => {
      endedAt = Date.now()
      if (reply === null) throw new Error('the gate broke')
      return 'logPath' in reply ? { ...reply, logPath: b.redLog() } : reply
    })
    if (reply === null) await assert.rejects(got, /the gate broke/)
    else {
      const { row, stderr } = await got
      assert.deepEqual([row.status, row.outcome], [status, outcome], stderr)
      assert.doesNotMatch(row.note, /landing/, 'the stopped check names nothing')
      assert.match(stderr, /^SPEC_CHECKS_STOPPED tip=\w{40} on=\w{40} \(no verdict\)$/m)
      assert.doesNotMatch(stderr, /SPEC_CHECKS_FAILED|^FAIL tests/m)
    }
    assert.ok(Date.now() - endedAt < TRAIN_CHILD_KILL_AFTER_MS, 'ended by SIGTERM')
    assert.deepEqual(b.left(), { processes: [], worktrees: 1, logs: [] })
    assert.equal(b.runs().length, 1)
  })

/** A gate that ends only when it is told that its verdict is of no use. */
const untilDropped = ({ dropped }: GateRequest): Promise<object> =>
  new Promise(res =>
    dropped!.addEventListener('abort', () =>
      res({ ok: false, unavailable: true, host: 'dropped' }),
    ),
  )

test('a suite that fails beside a running gate ends the gate, and the batch fails on that suite', async t => {
  const b = landingBatch(t, true)
  const { row, stderr } = await b.run(req => (b.release(), untilDropped(req)))
  assert.deepEqual([row.status, row.outcome], ['GATE_FAILED', 'violation'], stderr)
  assert.equal(row.note, `landing checks: docker landing suites (${VM_SUITE}) exited 1`)
  const { processes, worktrees, logs } = b.left()
  assert.deepEqual([processes, worktrees], [[], 1])
  assert.deepEqual(
    logs.map(l => l.replace(/-.*/, '')),
    ['landing'],
    'the suite log is kept',
  )
  assert.equal(b.runs().length, 1, 'the landing ran no second check')
})

for (const [when, siblingFirst] of [
  ['before', false],
  ['after', true],
] as const)
  test(`a shared batch whose suite fails lands the other member, and gates the broken one once more (it fails ${when} the other landed)`, async t => {
    const b = landingBatch(t, true)
    const from = b.main()
    const gated: string[] = []
    let refused = () => {}
    const vmRefused = new Promise<void>(res => (refused = res))
    const { rows, stderr } = await b.run(
      async req => {
        const group = req.branches.join()
        gated.push(group)
        if (group === 'agents/ok') {
          if (!siblingFirst) await vmRefused
          return { ok: true }
        }
        if (group === 'agents/vm' && siblingFirst) {
          b.hold() // its suite has only just been started
          while (b.main() === from) await delay(10)
        }
        b.release()
        const reply = await untilDropped(req)
        if (group === 'agents/vm') refused()
        return reply
      },
      ['agents/vm', 'agents/ok'],
      { 'agents/ok': 'critical' }, // it waits for nobody, so the two gate side by side
    )
    assert.deepEqual(
      rows.map(r => [r.branch, r.status]),
      [
        ['agents/vm', 'GATE_FAILED'],
        ['agents/ok', 'MERGED'],
      ],
      stderr,
    )
    assert.deepEqual(gated.toSorted(), ['agents/ok', 'agents/ok,agents/vm', 'agents/vm'], stderr)
    assert.doesNotMatch(stderr, /^REGATE /m)
    assert.match(rows[0]!.note, new RegExp(`docker landing suites \\(${VM_SUITE}\\) exited 1`))
  })

test('the rest of a red batch that its own suite refuses is settled on that, not gated a second time', async t => {
  const b = landingBatch(t, true)
  const gated: string[] = []
  const red = { ok: false, logPath: b.redLog(FLAKY_LOG.replaceAll(UNREACHED, BAD_TEST)) }
  const { rows, stderr } = await b.run(
    async req => {
      gated.push(req.branches.join())
      if (req.branches.includes('agents/bad')) return red
      b.release()
      return untilDropped(req)
    },
    ['agents/bad', 'agents/vm'],
  )
  assert.deepEqual(gated, ['agents/bad,agents/vm', 'agents/vm', 'agents/bad'], stderr)
  assert.deepEqual(
    rows.map(r => r.status),
    ['GATE_FAILED', 'GATE_FAILED'],
  )
  assert.match(rows[0]!.note, /^gate failed/, 'its own gate, with no proof from the refused one')
  assert.match(rows[1]!.note, new RegExp(`docker landing suites \\(${VM_SUITE}\\) exited 1`))
})

test('a passing gate waits for its checks', async t => {
  const b = landingBatch(t)
  const got = b.run(async () => {
    setTimeout(b.release, 300)
    return { ok: true }
  })
  const { row, stderr } = await got
  assert.equal(row.status, 'MERGED', `${row.note}\n${stderr}`)
  assert.equal(b.runs().length, 1)
  assert.doesNotMatch(stderr, /SPEC_CHECKS_/)
})

for (const [how, log, cause] of [
  ['failed', FLAKY_LOG, 'unknown'],
  ['timed out', TIMEOUT_LOG, 'timeout'],
] as const)
  test(`a red gate whose one open flake ${how} lands on the checks that ran beside it (cause ${cause})`, async t => {
    const b = landingBatch(t)
    appendFlakyRows(b.state, [
      {
        kind: 'flaky_test',
        origin: 'gate_rerun',
        ...{ id: 'f', test: UNREACHED, cases: [], baseSha: base, fails: 1, runs: 3, log: '' },
        cause: 'unknown',
        quarantine: 'skipped:cap_zero',
        ts: new Date().toISOString(),
      },
    ])
    const { row, stderr } = await b.run(async () => {
      setTimeout(b.release, 300)
      return { ok: false, logPath: b.redLog(log) }
    })
    assert.equal(row.status, 'MERGED', `${row.note}\n${stderr}`)
    assert.match(row.note, /FLAKY_UNREACHABLE/)
    assert.equal(b.runs().length, 1, 'the landing ran no second check')
    assert.doesNotMatch(stderr, /SPEC_CHECKS_/)
    const last = readFlakyRows(b.state).at(-1)
    assert.equal(last?.kind === 'flaky_test' ? last.cause : last?.kind, cause)
  })

test("a speculative candidate's checks end with its use", async () => {
  const lc = { ok: true, reason: '' } as const
  const kr = { kind: 'pass', ok: true, note: '' } as const
  /** Checks that end only when stopped; `until` holds the gate open. */
  const candidate = (reply: GateResult | null, until: Promise<unknown> = Promise.resolve()) => {
    const dropped = new AbortController()
    const seen = { started: 0, stopped: 0, begin: () => {} }
    const gate = withSpecChecks(
      async req => {
        seen.begin = () => req.onStarted?.()
        seen.begin()
        await until
        if (reply === null) throw new Error('the gate broke')
        return reply
      },
      (baseSha, tipSha, members, _time, stop) => {
        seen.started += 1
        return new Promise((res, rej) => {
          if (reply?.host === 'checks-pass')
            res({ baseSha, tip: tipSha, refs: members.map(m => m.name).join(','), kr, lc })
          stop?.addEventListener('abort', () => rej(stop.reason))
          stop?.addEventListener('abort', () => (seen.stopped += 1))
        })
      },
      logPath => logPath === 'open-flaky.log',
      () => {},
    )
    const members = [{ name: 'agents/x', sha: 's' }]
    const at = {
      baseSha: 'b',
      tipSha: 't',
      label: 'x',
      hint: 'any',
      branches: ['agents/x'],
      members,
    }
    const got = gate({
      ...at,
      priorityLane: 'speculative',
      shardRequest: DEFAULT_SHARD_REQUEST,
      dropped: dropped.signal,
    })
    return { got, seen, dropped }
  }
  for (const reply of [
    { ok: false, unavailable: true },
    { ok: false, logPath: 'red.log' },
  ]) {
    const c = candidate(reply)
    assert.equal(await (await c.got).checks?.settled, null, 'no verdict')
    assert.equal(c.seen.stopped, 1)
  }
  const broken = candidate(null)
  await assert.rejects(broken.got, /the gate broke/)
  assert.equal(broken.seen.stopped, 1)
  // Its red verdict may still land, and a passing one does: both wait for the head, until the candidate is dropped.
  for (const reply of [{ ok: true }, { ok: false, logPath: 'open-flaky.log' }]) {
    const c = candidate(reply)
    const { checks } = await c.got
    assert.equal(c.seen.stopped, 0)
    c.dropped.abort()
    assert.equal(await checks?.settled, null)
    assert.equal(c.seen.stopped, 1)
  }
  // Dropped while its gate runs: the checks end now, and a late start begins none.
  let open = () => {}
  const running = candidate({ ok: true }, new Promise<void>(res => (open = res)))
  running.dropped.abort()
  assert.equal(running.seen.stopped, 1)
  open()
  await running.got
  const late = candidate({ ok: true }, delay(1))
  late.dropped.abort()
  late.seen.begin()
  await late.got
  assert.equal(late.seen.started, 1)
  // A verdict that was there before the stop stays one.
  const done = await candidate({ ok: true, host: 'checks-pass' }).got
  await done.checks?.stop()
  assert.deepEqual((await done.checks?.settled)?.lc, lc)
})

test("a candidate's gate ends with a lane that failed on its tip, and only then", async () => {
  const kr = { kind: 'pass', ok: true, note: '' } as const
  const reason = 'landing checks: x'
  const failed = (fault: 'lane' | 'infra') => ({ ok: false, fault, reason, logPath: '' }) as const
  /** The candidate's gate: it ends when told to, or passes after a while. */
  const gated = async (lc: ReturnType<typeof failed> | null, dropped = new AbortController()) => {
    const gate = withSpecChecks(
      async ({ onStarted, dropped }) => {
        onStarted?.()
        for (let i = 0; i < 50 && !dropped?.aborted; i++) await delay(2)
        return dropped?.aborted ? { ok: false, unavailable: true } : { ok: true }
      },
      async (baseSha, tip, members) => {
        if (lc === null) dropped.abort()
        return {
          baseSha,
          tip,
          refs: members.map(m => m.name).join(','),
          kr,
          lc: lc ?? { ok: true, reason: '' },
        }
      },
      () => false,
      () => {},
    )
    const members = [{ name: 'agents/x', sha: 's' }]
    const at = {
      baseSha: 'b',
      tipSha: 't',
      label: 'x',
      hint: 'any',
      branches: ['agents/x'],
      members,
    }
    const lane = { priorityLane: 'speculative', shardRequest: DEFAULT_SHARD_REQUEST } as const
    return gate({ ...at, ...lane, dropped: dropped.signal })
  }
  const lane = await gated(failed('lane'))
  assert.deepEqual([lane.ok, lane.unavailable, lane.refused], [false, true, true])
  assert.equal((await lane.checks?.settled)?.lc.ok, false, 'the failure stays with it')
  // No verdict of the lane: the gate runs to its own.
  const infra = await gated(failed('infra'))
  assert.deepEqual([infra.ok, infra.refused], [true, false])
  // Dropped by the train: nothing is held against the tip.
  const dropped = await gated(null)
  assert.deepEqual([dropped.unavailable, dropped.refused], [true, false])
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
