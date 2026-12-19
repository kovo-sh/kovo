// Hermetic: pure-timeout CI flake classification + rerun-without-red-lock. No real gh / git / network.
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Fn = (...a: any[]) => any
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const heal = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')).href
)) as Record<string, any>

const HEAD = 'a'.repeat(40)
const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})

const STEP = 'fast-tests (2)\tRun fast hermetic unit suites\t2026-12-04T10:01:00.000Z '
const logOf = (...msgs: string[]) => msgs.map(m => `${STEP}${m}`).join('\n')
const timeoutLog = logOf(
  'Failing test files (unlisted failures):',
  '  FAIL tests/widget.test.ts (1 unlisted / 4 cases, 25210ms) — widget renders — test timed out after 25000ms',
  '    - [unlisted] widget renders (tests/widget.test.ts:12:3)',
  '      test timed out after 25000ms',
  'run-fast-tests: FAIL',
  '##[error]Process completed with exit code 1.',
)
const fileKillLog = logOf(
  '  FAIL tests/slow.test.ts (1 unlisted / 0 cases, 55002ms) — <timeout> — TIMEOUT (>55s)',
  '    - [unlisted] <timeout> (tests/slow.test.ts)',
)
const timeoutJobs = {
  jobs: [
    {
      name: 'fast-tests (2)',
      conclusion: 'failure',
      steps: [
        { name: 'Set up job', conclusion: 'success' },
        { name: 'Run fast hermetic unit suites', conclusion: 'failure' },
      ],
    },
  ],
}

describe('pure timeout flake classification', () => {
  it('accepts pure node:test 25000ms timeouts and run-fast-tests file kills', () => {
    const failedSteps = ['Run fast hermetic unit suites']
    assert.equal(heal.isPureTimeoutFlake({ log: timeoutLog, failedSteps }), true)
    assert.equal(heal.isPureTimeoutFlake({ log: fileKillLog, failedSteps }), true)
    assert.equal(heal.isPureTimeoutFlake({ log: timeoutLog.split('\n'), failedSteps }), true)
  })

  it('fails closed when no failed step is readable (bare log, empty or missing failedSteps)', () => {
    assert.equal(heal.isPureTimeoutFlake(timeoutLog), false)
    assert.equal(heal.isPureTimeoutFlake({ log: timeoutLog, failedSteps: [] }), false)
    assert.equal(heal.isPureTimeoutFlake({ log: timeoutLog }), false)
  })

  it('rejects logs with any assertion, compile, lint, or format evidence', () => {
    for (const bad of [
      'AssertionError [ERR_ASSERTION]: Expected values to be strictly equal',
      'code: ERR_ASSERTION',
      'actual !== expected',
      "src/x.ts(3,1): error TS2322: Type 'string' is not assignable",
      'npx tsc --noEmit failed',
      'oxfmt: 2 files need formatting',
      'TypeError: cannot read properties of undefined',
    ]) {
      assert.equal(heal.isPureTimeoutFlake(`${timeoutLog}\n${STEP}${bad}`), false, bad)
    }
  })

  it('rejects when there is no timeout signal, a non-timeout failing file, or a non-test failed step', () => {
    assert.equal(heal.isPureTimeoutFlake(''), false)
    assert.equal(
      heal.isPureTimeoutFlake(
        logOf('  FAIL tests/widget.test.ts (1 unlisted / 4 cases, 120ms) — exit 1'),
      ),
      false,
    )
    const mixed = `${timeoutLog}\n${STEP}  FAIL tests/other.test.ts (1 unlisted / 2 cases, 90ms) — other case — exit 1`
    assert.equal(heal.isPureTimeoutFlake(mixed), false)
    assert.equal(
      heal.isPureTimeoutFlake({
        log: timeoutLog,
        failedSteps: ['Run fast hermetic unit suites', 'Static boundary checks'],
      }),
      false,
    )
  })
})

function sandbox() {
  const dir = mkdtempSync(join(tmpdir(), 'accel-v2-heal-'))
  tmpRoots.push(dir)
  const root = join(dir, 'repo')
  mkdirSync(join(root, 'scripts'), { recursive: true })
  writeFileSync(
    join(root, 'scripts', 'kernel-manifest.json'),
    JSON.stringify({ version: 1, files: [], entries: [] }),
  )
  const env = {
    KOVO_CI_HEAL_STATE_DIR: join(dir, 'state'),
    KOVO_GATE_STATE_DIR: join(dir, 'state'),
    KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
    KOVO_GH_BIN: 'gh',
  }
  return {
    root,
    env,
    lockFile: join(dir, 'state', 'main-red.lock'),
    stateFile: join(dir, 'state', 'ci-heal-state.json'),
  }
}

function scenario({
  attempt,
  log,
  rerunCode = 0,
}: {
  attempt?: number
  log: string
  rerunCode?: number
}) {
  const sb = sandbox()
  const run = {
    databaseId: 901,
    headSha: HEAD,
    status: 'completed',
    conclusion: 'failure',
    createdAt: '2026-12-04T10:00:00Z',
    url: '',
    ...(attempt ? { attempt } : {}),
  }
  const calls: Array<{ cmd: string; args: string[] }> = []
  const exec = (cmd: string, args: string[]) => {
    calls.push({ cmd, args })
    if (cmd === 'gh' && args[1] === 'list')
      return { code: 0, stdout: JSON.stringify([run]), stderr: '' }
    if (cmd === 'gh' && args[1] === 'view' && args.includes('--json'))
      return { code: 0, stdout: JSON.stringify(timeoutJobs), stderr: '' }
    if (cmd === 'gh' && args[1] === 'view' && args.includes('--log-failed'))
      return { code: 0, stdout: log, stderr: '' }
    if (cmd === 'gh' && args[1] === 'rerun') return { code: rerunCode, stdout: '', stderr: '' }
    if (cmd === 'git' && args.includes('log'))
      return { code: 0, stdout: `${HEAD}\tfeat: widget\n`, stderr: '' }
    return { code: 0, stdout: '', stderr: '' }
  }
  const go = (argv: string[]) => {
    const out: string[] = []
    const code = heal.main([...argv, '--json', '--root', sb.root], {
      exec: exec as Fn,
      env: sb.env,
      now: () => '2026-12-04T00:00:00Z',
      stdout: (s: string) => out.push(s),
    })
    return { code, json: JSON.parse(out.join('').trim().split('\n').pop()!) }
  }
  return { sb, calls, go }
}

describe('ci-auto-heal pure timeout rerun ladder', () => {
  it('attempt 1 pure timeout: reruns failed jobs once and never writes main-red.lock', () => {
    const { sb, calls, go } = scenario({ attempt: 1, log: timeoutLog })
    const r = go(['--heal'])
    assert.equal(r.code, 0)
    assert.equal(r.json.status, 'RERUN_TRANSIENT')
    assert.equal(r.json.reason, 'pure_timeout_flake')
    assert.equal(existsSync(sb.lockFile), false)
    assert.ok(
      calls.some(
        c =>
          c.cmd === 'gh' &&
          c.args[1] === 'rerun' &&
          c.args.includes('--failed') &&
          c.args.includes('901'),
      ),
    )
    assert.ok(!calls.some(c => c.cmd === 'node'), 'no Opus heal dispatch')
    assert.equal(JSON.parse(readFileSync(sb.stateFile, 'utf8')).runs['901'].rerunCount, 1)
    assert.ok(
      calls
        .find(c => c.args[1] === 'list')!
        .args.join(' ')
        .includes('attempt'),
    )
  })

  it('missing attempt field defaults to attempt 1; --check also defers the lock', () => {
    const { sb, calls, go } = scenario({ log: timeoutLog })
    const r = go(['--check'])
    assert.equal(r.json.status, 'FAILED')
    assert.equal(existsSync(sb.lockFile), false)
    assert.ok(!calls.some(c => c.args[1] === 'rerun'), '--check never reruns')
  })

  it('attempt 2 unverified test-only timeout: no green evidence, so it locks and heals at critical priority', () => {
    const { sb, calls, go } = scenario({ attempt: 2, log: timeoutLog })
    const r = go(['--heal', '--dry-run'])
    assert.equal(r.json.status, 'HEAL_OPUS')
    const dispatch: string[] = r.json.plan.dispatch
    assert.equal(dispatch[dispatch.indexOf('--merge-priority') + 1], 'critical')
    assert.ok(!calls.some(c => c.args[1] === 'rerun'))
    const live = scenario({ attempt: 2, log: timeoutLog })
    assert.equal(live.go(['--check']).json.status, 'FAILED')
    assert.ok(readFileSync(live.sb.lockFile, 'utf8').includes(`sha=${HEAD}`))
    assert.equal(existsSync(sb.lockFile), false, 'dry-run never writes the lock')
  })

  it('attempt 1 with an assertion failure alongside the timeout writes main-red.lock', () => {
    const { sb, calls, go } = scenario({
      attempt: 1,
      log: `${timeoutLog}\n${STEP}AssertionError: expected 1 to equal 2`,
    })
    const r = go(['--check'])
    assert.equal(r.json.status, 'FAILED')
    assert.equal(existsSync(sb.lockFile), true)
    assert.ok(!calls.some(c => c.args[1] === 'rerun'))
  })

  it('a failed rerun of a timeout flake locks main and escalates', () => {
    const { sb, go } = scenario({ attempt: 1, log: timeoutLog, rerunCode: 1 })
    const r = go(['--heal'])
    assert.equal(r.code, 2)
    assert.equal(r.json.status, 'COORDINATOR_ESCALATE')
    assert.equal(r.json.reason, 'rerun_failed')
    assert.equal(existsSync(sb.lockFile), true)
  })
})
