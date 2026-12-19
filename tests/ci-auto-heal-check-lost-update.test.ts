// ci-auto-heal state writes are locked forward-only read-modify-writes: a lock-free `--check` that loaded the
// state before a concurrent `--heal` landed must never roll the landed attempt back to `dispatching`, and a
// dispatch infra exit (quota-gated / no pool node) must defer without burning a persisted heal attempt.
// Real process: spawns scripts/ci-auto-heal.mjs with a PATH-free `gh` shim (KOVO_GH_BIN) and a stub
// `scripts/kovo-dispatch.mjs` inside the sandbox --root.
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')
const RUN_ID = 48700000123
const HEAD = 'c'.repeat(40)
const JOBS = {
  jobs: [
    {
      name: 'fast-tests (1)',
      conclusion: 'failure',
      steps: [{ name: 'Run fast hermetic unit suites', conclusion: 'failure' }],
    },
  ],
}
const LOG =
  'fast-tests (1)\tRun fast hermetic unit suites\t2026-12-10T22:30:00.000Z   ' +
  'FAIL tests/widget.test.ts (1 unlisted / 4 cases, 120ms) — exit 1\n' +
  'fast-tests (1)\tRun fast hermetic unit suites\t2026-12-10T22:30:00.000Z       ' +
  'AssertionError: expected 1 to equal 2'
const RUNS = [
  {
    databaseId: RUN_ID,
    headSha: HEAD,
    status: 'completed',
    conclusion: 'failure',
    createdAt: '2026-12-10T22:00:00Z',
    url: `https://example.invalid/runs/${RUN_ID}`,
    attempt: 1,
  },
]

interface HealStateFile {
  consecutive: number
  runs: Record<
    string,
    {
      attempts: { n: number; at: string; outcome: string }[]
      ownedFix?: { stream: string; status: string; detail?: string }
    }
  >
}

function setup(
  t: { after: (fn: () => void) => void },
  { landedState }: { landedState?: unknown } = {},
) {
  const dir = mkdtempSync(join(tmpdir(), 'ci-heal-lost-update-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = join(dir, 'repo')
  mkdirSync(join(root, 'scripts'), { recursive: true })
  execFileSync('git', ['init', '-q', '-b', 'main', root])
  const stateDir = join(dir, 'state')
  mkdirSync(stateDir, { recursive: true })
  const stateFile = join(stateDir, 'ci-heal-state.json')
  const gh = join(dir, 'fake-gh')
  // `--log-failed` is the slow round-trip during which the concurrent healer lands its fix.
  const landing =
    landedState === undefined
      ? ''
      : `fs.writeFileSync(${JSON.stringify(stateFile)}, ${JSON.stringify(JSON.stringify(landedState))});`
  writeFileSync(
    gh,
    [
      `#!${process.execPath}`,
      "const fs = require('node:fs')",
      'const a = process.argv.slice(2)',
      `if (a[1] === 'list') process.stdout.write(${JSON.stringify(JSON.stringify(RUNS))})`,
      `else if (a.includes('--log-failed')) { ${landing} process.stdout.write(${JSON.stringify(LOG)}) }`,
      `else if (a.includes('jobs')) process.stdout.write(${JSON.stringify(JSON.stringify(JOBS))})`,
      'else process.exit(1)',
    ].join('\n'),
    { mode: 0o755 },
  )
  const dispatchCalls = join(dir, 'dispatch-calls')
  const stubDispatch = (exitCode: number) =>
    writeFileSync(
      join(root, 'scripts', 'kovo-dispatch.mjs'),
      `import { appendFileSync } from 'node:fs'\nappendFileSync(${JSON.stringify(dispatchCalls)}, 'x')\nprocess.exit(${exitCode})\n`,
    )
  const run = (args: string[]) => {
    const env = {
      ...process.env,
      KOVO_GH_BIN: gh,
      KOVO_CI_HEAL_STATE_DIR: stateDir,
      KOVO_GATE_STATE_DIR: stateDir,
      KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
    }
    const res = spawnSync(process.execPath, [SCRIPT, '--root', root, '--json', ...args], {
      env,
      encoding: 'utf8',
      timeout: 4_000,
    })
    assert.equal(res.error, undefined)
    return { status: res.status, json: JSON.parse(res.stdout.trim().split('\n').at(-1) ?? '{}') }
  }
  const readState = () => JSON.parse(readFileSync(stateFile, 'utf8')) as HealStateFile
  const dispatchCount = () => {
    try {
      return readFileSync(dispatchCalls, 'utf8').length
    } catch {
      return 0
    }
  }
  return { stateFile, run, readState, stubDispatch, dispatchCount }
}

const attempt = (outcome: string) => ({
  n: 1,
  at: '2026-12-10T22:05:00Z',
  stream: `ci-heal-${RUN_ID}`,
  outcome,
})
const stateWith = (outcome: string) => ({
  version: 1,
  consecutive: 1,
  runs: {
    [RUN_ID]: {
      headSha: HEAD,
      firstSeenAt: '2026-12-10T22:01:00Z',
      rerunCount: 0,
      attempts: [attempt(outcome)],
    },
  },
  lastGreen: null,
})

describe('ci-auto-heal state lost update', () => {
  it('a lock-free --check never rolls a heal that landed meanwhile back to dispatching', t => {
    const sb = setup(t, { landedState: stateWith('merged') })
    writeFileSync(sb.stateFile, JSON.stringify(stateWith('dispatching')))
    const res = sb.run(['--check'])
    assert.equal(res.status, 1)
    assert.equal(res.json.status, 'FAILED')
    const after = sb.readState()
    assert.deepEqual(
      after.runs[RUN_ID]!.attempts.map(a => a.outcome),
      ['merged'],
      'merged is terminal: a stale --check snapshot must not overwrite it',
    )
    assert.equal(after.consecutive, 1)
  })

  it('a dispatch infra exit (quota-gated, exit 3) defers without consuming a heal attempt or retrying', t => {
    const sb = setup(t)
    sb.stubDispatch(3)
    const res = sb.run(['--heal', '--max-attempts', '2'])
    assert.equal(res.status, 0)
    assert.equal(res.json.status, 'HEAL_DEFERRED')
    assert.equal(res.json.reason, 'dispatch_infra_exit_3')
    assert.equal(sb.dispatchCount(), 1, 'no tight retry loop on an infra exit')
    const after = sb.readState()
    assert.equal(after.consecutive, 0, 'the attempt budget is refunded')
    assert.deepEqual(
      after.runs[RUN_ID]!.attempts.map(a => a.outcome),
      ['dispatch_deferred'],
    )
  })

  it('a real dispatch failure still consumes the attempt budget; the owned fix failing too escalates', t => {
    const sb = setup(t)
    sb.stubDispatch(1)
    const res = sb.run(['--heal', '--max-attempts', '1'])
    assert.equal(res.status, 2)
    assert.equal(res.json.status, 'COORDINATOR_ESCALATE')
    assert.match(
      res.json.reason,
      /^max_attempts_exhausted\(1\);owned_fix=ci-heal-\d+-owned:failed:dispatch_failed/,
    )
    assert.equal(sb.dispatchCount(), 2, 'the one attempt, then the one owned fix job')
    const after = sb.readState()
    assert.equal(after.consecutive, 1)
    assert.deepEqual(
      after.runs[RUN_ID]!.attempts.map(a => a.outcome),
      ['dispatch_failed'],
    )
    assert.equal(after.runs[RUN_ID]!.ownedFix?.status, 'failed')
  })
})

describe('ci-auto-heal deferral bound', () => {
  it('an attempt refunds at most once per run: a still-degraded dispatch path escalates, never re-dispatches forever', t => {
    const sb = setup(t)
    sb.stubDispatch(3)
    const ticks = [1, 2, 3, 4].map(() => sb.run(['--heal', '--max-attempts', '1']).json)
    assert.deepEqual(
      ticks.map(j => j.status),
      ['HEAL_DEFERRED', 'HEAL_DEFERRED', 'HEAL_DEFERRED', 'COORDINATOR_ESCALATE'],
    )
    // One refunded deferral, then the attempt is consumed; the owned fix job likewise defers once, then fails.
    assert.equal(sb.dispatchCount(), 4)
    const after = sb.readState()
    assert.equal(after.consecutive, 1)
    assert.deepEqual(
      after.runs[RUN_ID]!.attempts.map(a => [a.n, a.outcome]),
      [
        [1, 'dispatch_deferred'],
        [1, 'dispatch_deferred'],
      ],
    )
    const owned = after.runs[RUN_ID]!.ownedFix
    assert.equal(owned?.status, 'failed')
    assert.match(owned?.detail ?? '', /^dispatch_deferred_twice/)
  })
})
