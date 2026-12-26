/**
 * Worker cost alerts: the dispatcher records what a worker cost on its DONE line, and the perf digest compares each
 * window's medians with the 7 days before it. The self-check seconds are recorded ones (one pool node's workers,
 * 2026-12-19 to 26, summed per worker and grouped by the hour the worker ended), as is the `main` log around the change
 * that made self-checks expensive on Dec 26.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'

import {
  COST_SUSPECT_PATHS,
  compareCost,
  costSuspects,
  parseLandings,
} from '../scripts/lib/cost-regression.mts'
import { DISPATCH_DONE_MARKER } from '../scripts/lib/dispatch-summary-marker.mts'
import { reduceWorkerLogs, workerCostSamples } from '../scripts/lib/perf-telemetry-layers.mts'
import {
  formatWorkerCost,
  frameSelfCheckRuns,
  parseWorkerCost,
  SELF_CHECK_COST_TAG,
  selfCheckRuns,
  workerCost,
} from '../scripts/lib/worker-cost.mts'
import { computePerfTelemetry } from '../scripts/perf-telemetry-digest.mts'

const HOUR = 3_600_000
const recorded = JSON.parse(
  readFileSync('tests/fixtures/perf-telemetry/self-check-2026-12.json', 'utf8'),
) as { selfCheckSecByHour: Record<string, number[]>; mainLog: string }

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cost-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'worker-logs'))
  return dir
}

const doneLine = (cost: string, mode = 'implement') =>
  `${DISPATCH_DONE_MARKER} status=clean exit=0 mode=${mode} model=m branch=b head=h dur=4m00s ` +
  `subagents=0 mem_peak=1 mem_cap=18G log=/l${cost}`
const checked = (sec: number, cpuSec: number | null = null) =>
  doneLine(` ${formatWorkerCost(workerCost(cpuSec, [{ wallSec: sec, cost: null }]))}`)

function writeLog(dir: string, name: string, line: string, atMs: number) {
  const path = join(dir, 'worker-logs', `batch-${name}.log`)
  writeFileSync(path, `${line}\n`)
  utimesSync(path, atMs / 1000, atMs / 1000)
}

/** The workers recorded up to `until` as dispatch logs, each dated in the middle of its hour. */
function recordedState(t: TestContext, until: string): string {
  const dir = scratch(t)
  for (const [hour, secs] of Object.entries(recorded.selfCheckSecByHour))
    if (Date.parse(`${hour}:00:00Z`) < Date.parse(until))
      secs.forEach((sec, i) =>
        writeLog(dir, `${hour}-${i}`, checked(sec), Date.parse(`${hour}:30:00Z`)),
      )
  return dir
}

const digestAt = (dir: string, now: string, previous: unknown = null) =>
  computePerfTelemetry({
    stateDir: dir,
    trainStateDir: dir,
    queueDir: dir,
    runsDir: dir,
    repo: dir,
    windowHours: 4,
    nowMs: Date.parse(now),
    previous,
  })

test('the recorded Dec 26 hours alert; a normal day does not; an empty window is unknown', t => {
  const badNow = '2026-12-26T04:00:00Z'
  const badDir = recordedState(t, badNow)
  const bad = digestAt(badDir, badNow)
  assert.equal(bad.status, 'alert')
  const [breach, ...more] = bad.breaches
  assert.deepEqual(more, [])
  assert.ok(breach && 'suspects' in breach)
  assert.deepEqual(
    [breach.metric, breach.value, breach.baseline, breach.threshold, breach.samples],
    ['selfCheckP50Sec', 223, 86, 172, 72],
  )
  assert.equal(breach.suspects, null) // no git history here: unknown, never "none"

  const normalNow = '2026-12-24T12:00:00Z'
  const normal = digestAt(recordedState(t, normalNow), normalNow)
  assert.equal(normal.cost.selfCheckP50Sec.status, 'healthy')
  assert.equal(normal.cost.selfCheckP50Sec.lastHealthySince, '2026-12-24T08:00:00.000Z')
  assert.deepEqual(normal.breaches, [])
  // No CPU or pre-enqueue sample was recorded, so the digest as a whole cannot claim to be healthy.
  assert.equal(normal.cost.implementCpuP50Sec.status, 'unknown')
  assert.equal(normal.status, 'unknown')

  const empty = digestAt(badDir, '2026-12-26T12:00:00Z', normal)
  assert.equal(empty.cost.selfCheckP50Sec.status, 'unknown')
  assert.equal(empty.cost.selfCheckP50Sec.lastHealthySince, '2026-12-24T08:00:00.000Z')
  assert.equal(empty.status, 'unknown')
})

test('the recorded main log names fe7cbe274a and leaves unrelated landings out', () => {
  const suspects = costSuspects(parseLandings(recorded.mainLog)).map(s => s.sha)
  assert.ok(suspects.includes('fe7cbe274a'), suspects.join())
  assert.ok(!suspects.includes('0506d54a6a'), suspects.join()) // an auth fix
  assert.ok(!suspects.includes('894a4d6b49'), suspects.join()) // a test-only landing
})

test('every suspect path is a file of this repo', () => {
  for (const p of COST_SUSPECT_PATHS) assert.ok(existsSync(p), p)
})

test('3 workers never alert; exactly twice the median with 10 does; a thin history is unknown', () => {
  const week = Array.from({ length: 40 }, () => 60)
  const n = (count: number, sec: number) => Array.from({ length: count }, () => sec)
  assert.equal(compareCost('selfCheckP50Sec', n(3, 900), week).status, 'unknown')
  assert.equal(compareCost('selfCheckP50Sec', n(10, 120), week).status, 'alert')
  assert.equal(compareCost('selfCheckP50Sec', n(10, 119), week).status, 'healthy')
  assert.equal(compareCost('selfCheckP50Sec', n(10, 900), n(9, 60)).status, 'unknown')
  assert.equal(compareCost('selfCheckP50Sec', [], week).status, 'unknown')
})

test('self-check runs are read from tool results, with and without a cost line', () => {
  // The producer still prints the two lines this parser reads (its real output: worker-self-check-impact-tests.test.ts).
  const producer = readFileSync('scripts/worker-self-check.sh', 'utf8')
  assert.match(producer, /printf 'worker-self-check: %s in %ss\\n'/)
  assert.ok(
    producer.includes(
      `${SELF_CHECK_COST_TAG} wall_s=%s cpu_s=%s tests_run=%s tests_deferred=%s tests_chosen=%s status=%s`,
    ),
  )
  const bare = 'worker-self-check: FAILED: tsc (exit 2)\n\nworker-self-check: FAILED in 71s\n'
  assert.deepEqual(selfCheckRuns(bare), [{ wallSec: 71, cost: null }])
  const costed =
    `${SELF_CHECK_COST_TAG} wall_s=63 cpu_s=410.5 tests_run=12 tests_deferred=30\n` +
    'worker-self-check: OK in 63s\n'
  const run = { wallSec: 63, cost: { cpuSec: 410.5, tests: 12, deferred: 30 } }
  assert.deepEqual(selfCheckRuns(costed), [run])
  const result = (content: unknown) => ({
    type: 'user',
    message: { content: [{ type: 'tool_result', content }] },
  })
  assert.deepEqual(frameSelfCheckRuns(result(costed)), [run])
  assert.deepEqual(frameSelfCheckRuns(result([{ type: 'text', text: bare }])).length, 1)
  const said = { type: 'assistant', message: { content: [{ type: 'text', text: costed }] } }
  assert.deepEqual(frameSelfCheckRuns(said), [])

  const cost = workerCost(900.4, [run, { wallSec: 71, cost: null }])
  const back = parseWorkerCost(doneLine(` ${formatWorkerCost(cost)}`))
  assert.deepEqual(back, {
    cpuSec: 900,
    selfChecks: 2,
    selfCheckSec: 134,
    selfCheckCpuSec: 411,
    selfCheckTests: 12,
    selfCheckDeferred: 30,
    selfCheckNoCostLine: 1,
  })
})

test('unmeasured stays unmeasured: an old DONE line, no scope and no self-check are never 0', () => {
  const old = reduceWorkerLogs([doneLine('')])
  assert.deepEqual([old.runs, old.costedWorkers, old.selfCheckP50Sec], [1, 0, null])
  const none = doneLine(` ${formatWorkerCost(workerCost(null, []))}`)
  assert.match(none, / cpu_sec=- self_checks=0 self_check_sec=- /)
  assert.deepEqual(workerCostSamples([none]), { selfCheckSec: [], implementCpuSec: [] })
  const research = doneLine(` ${formatWorkerCost(workerCost(50, []))}`, 'research')
  const w = reduceWorkerLogs([checked(60, 400), checked(90, 800), none, research])
  assert.deepEqual(
    [w.costedWorkers, w.selfCheckWorkers, w.selfCheckP50Sec, w.selfCheckP90Sec],
    [4, 2, 60, 90],
  )
  assert.equal(w.implementCpuP50Sec, 400) // the research worker's CPU is no implement sample
  assert.equal(w.selfCheckTestsRun, null)
})

test('runDispatch records the scope CPU and the self-check of a real worker process', async t => {
  const dir = scratch(t)
  const { DEFAULT_EXPECTED_MODEL: model, runDispatch } = (await import(
    new URL('../scripts/dispatch-worker.mjs', import.meta.url).href
  )) as {
    DEFAULT_EXPECTED_MODEL: string
    runDispatch: (argv: string[], deps: object) => Promise<{ summary: string }>
  }
  mkdirSync(join(dir, 'cg'))
  writeFileSync(join(dir, 'cg', 'memory.peak'), '1000\n')
  writeFileSync(join(dir, 'cg', 'cpu.stat'), 'usage_usec 454000000\nuser_usec 1\n')
  const frames = [
    { type: 'system', subtype: 'init', model },
    { type: 'assistant', message: { model, content: [] } },
    {
      type: 'user',
      message: { content: [{ type: 'tool_result', content: 'worker-self-check: OK in 63s\n' }] },
    },
    { type: 'result', subtype: 'success', is_error: false, result: 'done' },
  ]
  const shim = (name: string, body: string) =>
    writeFileSync(join(dir, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 })
  shim('systemd-run', 'while [ "$1" != "--" ]; do shift; done; shift; exec "$@"')
  // Prints the session after the scope's first sample (1 s).
  writeFileSync(join(dir, 'frames'), `${frames.map(f => JSON.stringify(f)).join('\n')}\n`)
  shim('claude', `sleep 1.5; cat '${join(dir, 'frames')}'`)
  const res = await runDispatch(['--mode', 'research', '--worktree', dir, '--prompt', 'x'], {
    env: {
      ...process.env,
      PATH: `${dir}:${process.env.PATH ?? ''}`,
      HOME: dir,
      KOVO_STATE_DIR: dir,
      KOVO_WORKER_MEM_CAP: '1',
    },
    claudeBin: join(dir, 'claude'),
    platform: 'linux',
    cgroupRoot: dir,
    memCapRun: (_cmd: string, args: string[]) => ({
      status: 0,
      stdout: args.includes('ControlGroup') ? 'ControlGroup=/cg\n' : '',
      stderr: '',
    }),
    stdout: { write: () => true },
    stderr: { write: () => true },
  })
  const done = res.summary.split('\n')[0] ?? ''
  const cost = parseWorkerCost(done)
  assert.deepEqual([cost?.cpuSec, cost?.selfChecks, cost?.selfCheckSec], [454, 1, 63], done)
  assert.equal(cost?.selfCheckNoCostLine, 1)
})

test('the digest CLI names the landing after the last healthy digest, then says unknown', t => {
  const dir = scratch(t)
  const now = Date.now()
  const git = (atMs: number, ...args: string[]) => {
    const date = new Date(atMs).toISOString()
    return execFileSync(
      'git',
      ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@t.invalid', ...args],
      {
        encoding: 'utf8',
        env: { ...process.env, GIT_AUTHOR_DATE: date, GIT_COMMITTER_DATE: date },
      },
    ).trim()
  }
  const land = (atMs: number, file: string, subject: string) => {
    mkdirSync(join(dir, file, '..'), { recursive: true })
    writeFileSync(join(dir, file), subject)
    git(atMs, 'add', file)
    git(atMs, 'commit', '-q', '-m', subject)
    return git(atMs, 'rev-parse', 'HEAD').slice(0, 10)
  }
  git(now, 'init', '-q', '-b', 'main')
  const selector = 'scripts/lib/preflight-test-select.ts'
  const before = land(now - 30 * HOUR, selector, 'selector: long before')
  const culprit = land(now - 6 * HOUR, selector, 'selector: run everything')
  const other = land(now - 5 * HOUR, 'src/a.ts', 'unrelated')
  for (let i = 0; i < 12; i++) {
    writeLog(dir, `old-${i}`, checked(60, 400), now - 48 * HOUR)
    writeLog(dir, `new-${i}`, checked(600, 4_000), now - HOUR)
  }
  // The last healthy window started 7 h ago: the culprit landed inside it, before this window.
  const since = new Date(now - 7 * HOUR).toISOString()
  const json = join(dir, 'perf-telemetry-latest.json')
  const healthy = { lastHealthySince: since }
  writeFileSync(json, JSON.stringify({ cost: { selfCheckP50Sec: healthy } }))
  const run = () => {
    const args = ['--state-dir', dir, '--runs-dir', dir, '--repo', dir]
    const r = spawnSync(process.execPath, ['scripts/perf-telemetry-digest.mts', ...args], {
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, r.stderr)
    return JSON.parse(readFileSync(json, 'utf8')) as ReturnType<typeof computePerfTelemetry>
  }
  const first = run()
  assert.equal(first.status, 'alert')
  const suspects = first.breaches.map(b => [b.metric, 'suspects' in b ? b.suspects : undefined])
  assert.deepEqual(suspects, [
    ['selfCheckP50Sec', [{ sha: culprit, subject: 'selector: run everything' }]],
    ['implementCpuP50Sec', []], // no healthy digest on record: only this window's landings
  ])
  const md = readFileSync(join(dir, 'perf-telemetry-latest.md'), 'utf8')
  assert.match(
    md,
    new RegExp(`BREACH \`selfCheckP50Sec\` = 600 \\(threshold >= 120\\).*${culprit} selector`),
  )
  assert.ok(!md.includes(before) && !md.includes(other))
  assert.match(md, /- p50ElapsedMs: unknown \(0 pre-enqueue checks in the window, needs 10\)/)

  rmSync(join(dir, 'worker-logs'), { recursive: true })
  const second = run()
  assert.equal(second.status, 'unknown')
  assert.equal(second.cost.selfCheckP50Sec.lastHealthySince, since) // carried until healthy again
})
