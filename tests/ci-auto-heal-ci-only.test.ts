/**
 * ci-auto-heal CI_ONLY rung: a failed main run whose failing test files pass 3 merge-gate re-runs on our workers, in
 * the toolchain the failing CI job attested, never locks main and dispatches a normal-priority repair; a reproduced,
 * inconclusive, unattested / mismatched-environment or non-test failure is no green evidence and locks.
 * Hermetic: an injected exec (unit) or a gh shim + sandbox repo with stub runner / dispatcher (real process).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
type Fn = (...args: any[]) => any
const mod = (await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')).href)) as {
  main: Fn
}
const ATTESTATION = join(REPO_ROOT, 'scripts', 'lib', 'gate-toolchain-attestation.mts')
const { formatToolchainAttestation } = (await import(
  pathToFileURL(ATTESTATION).href
)) as typeof import('../scripts/lib/gate-toolchain-attestation.mts')

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})

const HEAD = 'c'.repeat(40)
const FILE = 'tests/widget.test.ts'
const TS = '2026-12-13T00:00:00.0000000Z'
const TEST_JOB = 'fast-tests (1)'
const TEST_STEP = 'Run fast hermetic unit suites (shard 1/4, quarantine & orphan enforced)'
const AGGREGATOR = {
  name: 'verify',
  conclusion: 'failure',
  steps: [
    { name: 'Require every verification job and matrix shard to succeed', conclusion: 'failure' },
  ],
}

function failedRun(id = 900, head = HEAD) {
  const url = `https://github.com/kovo-sh/kovo/actions/runs/${id}`
  return {
    databaseId: id,
    headSha: head,
    status: 'completed',
    conclusion: 'failure',
    createdAt: '2026-12-13T00:00:00Z',
    url,
    attempt: 1,
  }
}

function jobsJson(nonTestJob = false) {
  const testJob = {
    name: TEST_JOB,
    conclusion: 'failure',
    steps: [{ name: TEST_STEP, conclusion: 'failure' }],
  }
  const typecheck = {
    name: 'static-and-typecheck',
    conclusion: 'failure',
    steps: [
      { name: 'Typecheck (incremental) and enforce tsc memory/time budget', conclusion: 'failure' },
    ],
  }
  return JSON.stringify({ jobs: [testJob, ...(nonTestJob ? [typecheck] : []), AGGREGATOR] })
}

type Toolchain = { node: string; ts: string }
/** The toolchain the failing CI job attested (and the matching worker re-runs report). */
const CI_TOOLCHAIN: Toolchain = { node: 'v26.14.0', ts: '5.9.3' }
const attested = (toolchain: Toolchain) => ({ kind: 'attested' as const, toolchain })

/** A real run-fast-tests failure tail as `gh run view --log-failed` prints it (null: a runner that never attested). */
function failedLog(summaryFailed = 1, ci: Toolchain | null = CI_TOOLCHAIN) {
  return [
    ...(ci ? [formatToolchainAttestation(attested(ci))] : []),
    `Fast-test summary (12.3s): 40/41 files passed, ${summaryFailed} failed (2/3 cases passed)`,
    'Failing test files (unlisted failures):',
    `  FAIL ${FILE} (1 unlisted / 3 cases, 120ms) — 1 failing case`,
    '    - [unlisted] widget renders',
    '      AssertionError [ERR_ASSERTION]: Expected values to be strictly equal',
  ]
    .map(msg => `${TEST_JOB}\t${TEST_STEP}\t${TS} ${msg}`)
    .join('\n')
}

/** run-fast-tests.sh --json report for one re-run, attesting `toolchain` (null: no `toolchain` field). */
function gateReport(kind: 'pass' | 'fail' | 'zero', toolchain: Toolchain | null = CI_TOOLCHAIN) {
  const file = {
    file: FILE,
    tests: kind === 'zero' ? 0 : 3,
    pass: kind === 'pass' ? 3 : 0,
    ok: kind !== 'fail',
  }
  const failedFiles = kind === 'fail' ? [{ file: FILE }] : []
  const tc = toolchain ? { toolchain: attested(toolchain) } : {}
  return JSON.stringify({ ok: kind !== 'fail', ...tc, files: [file], failedFiles })
}

function sandbox() {
  const dir = mkdtempSync(join(tmpdir(), 'ci-heal-ci-only-'))
  tmpRoots.push(dir)
  const root = join(dir, 'repo')
  mkdirSync(join(root, 'scripts'), { recursive: true })
  mkdirSync(join(root, 'tests'), { recursive: true })
  writeFileSync(
    join(root, 'scripts', 'kernel-manifest.json'),
    JSON.stringify({ version: 1, files: [] }),
  )
  writeFileSync(join(root, FILE), '')
  const env = {
    KOVO_CI_HEAL_STATE_DIR: join(dir, 'state'),
    KOVO_GATE_STATE_DIR: join(dir, 'state'),
    KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
    KOVO_GH_BIN: 'gh',
  }
  return { dir, root, env, lockFile: join(dir, 'state', 'main-red.lock') }
}

type Reply = { code: number; stdout: string; stderr?: string; timedOut?: boolean }

/** One ci-auto-heal tick through `main` with an injected exec; `gate(n)` answers the n-th merge-gate re-run. */
function tick(
  argv: string[],
  opts: {
    gate: (n: number) => Reply
    nonTestJob?: boolean
    summaryFailed?: number
    preLockSource?: string
    ciToolchain?: Toolchain | null
    cachedWorkerVerify?: object
  },
) {
  const sb = sandbox()
  if (opts.preLockSource) {
    mkdirSync(dirname(sb.lockFile), { recursive: true })
    const reason = 'reason=CI verify.yml run #900 concluded failure on main'
    writeFileSync(
      sb.lockFile,
      `locked_at=x\nbase=main\nsha=${HEAD}\n${reason}\nsource=${opts.preLockSource}\n`,
    )
  }
  if (opts.cachedWorkerVerify) {
    mkdirSync(sb.env.KOVO_CI_HEAL_STATE_DIR, { recursive: true })
    const rs = { headSha: HEAD, rerunCount: 0, attempts: [], workerVerify: opts.cachedWorkerVerify }
    const state = { version: 1, consecutive: 0, runs: { 900: rs } }
    writeFileSync(join(sb.env.KOVO_CI_HEAL_STATE_DIR, 'ci-heal-state.json'), JSON.stringify(state))
  }
  const calls: { cmd: string; args: string[] }[] = []
  let gateRuns = 0
  const exec = (cmd: string, args: string[]): Reply => {
    calls.push({ cmd, args })
    if (cmd === 'gh' && args[1] === 'list')
      return { code: 0, stdout: JSON.stringify([failedRun()]) }
    if (cmd === 'gh' && args.includes('jobs')) return { code: 0, stdout: jobsJson(opts.nonTestJob) }
    if (cmd === 'gh' && args.includes('--log-failed'))
      return {
        code: 0,
        stdout: failedLog(
          opts.summaryFailed,
          opts.ciToolchain === undefined ? CI_TOOLCHAIN : opts.ciToolchain,
        ),
      }
    if (cmd === 'bash' && args.includes('scripts/run-fast-tests.sh')) return opts.gate(++gateRuns)
    return { code: 0, stdout: '' }
  }
  const out: string[] = []
  const err: string[] = []
  const code = mod.main([...argv, '--json', '--root', sb.root], {
    exec,
    env: sb.env,
    now: () => '2026-12-13T00:00:00.000Z',
    stdout: (s: string) => out.push(s),
    stderr: (s: string) => err.push(s),
  })
  const dispatches = calls.filter(
    c => c.cmd === 'node' && c.args[0] === 'scripts/kovo-dispatch.mjs',
  )
  return {
    code,
    json: JSON.parse(out.join('').trim().split('\n').pop()!),
    locked: existsSync(sb.lockFile),
    gateRuns,
    gateArgs: calls.find(c => c.cmd === 'bash' && c.args.includes('scripts/run-fast-tests.sh'))
      ?.args,
    dispatches,
    stderr: err.join(''),
  }
}

const pass = () => ({ code: 0, stdout: gateReport('pass') })

describe('ci-auto-heal CI_ONLY: failing files green on 3 merge-gate re-runs', () => {
  it('--check: no lock, CI_ONLY_NO_LOCK logged, re-runs use the merge-gate runner 3 times on the pinned node', () => {
    const t = tick(['--check'], { gate: pass })
    assert.equal(t.code, 0)
    assert.equal(t.json.status, 'CI_ONLY_NO_LOCK')
    assert.equal(t.locked, false)
    assert.equal(t.gateRuns, 3)
    assert.deepEqual(t.gateArgs, [
      '-c',
      '. "$1" && prefer_mise_node && shift && exec "$@"',
      'ci-heal-pinned-node',
      join(REPO_ROOT, 'scripts', 'lib', 'prefer-mise-node.sh'),
      'bash',
      'scripts/run-fast-tests.sh',
      '--suites-only',
      '--quarantine',
      'tests/QUARANTINE.json',
      '--json',
      '--file',
      FILE,
    ])
    assert.ok(t.stderr.includes(`CI_ONLY_NO_LOCK run=900 files=${FILE}`), t.stderr)
    assert.equal(t.dispatches.length, 0, '--check never dispatches')
  })

  it('retires a CI lock stamped for this run; a manual lock is never touched', () => {
    assert.equal(tick(['--check'], { gate: pass, preLockSource: 'ci_check' }).locked, false)
    const manual = tick(['--check'], { gate: pass, preLockSource: 'manual' })
    assert.equal(manual.json.status, 'CI_ONLY_NO_LOCK')
    assert.equal(manual.locked, true)
  })

  it('--heal: no lock and the heal stream is dispatched at normal merge priority', () => {
    const t = tick(['--heal', '--max-attempts', '1'], { gate: pass })
    assert.equal(t.json.status, 'HEALED')
    assert.equal(t.locked, false)
    assert.equal(t.dispatches.length, 1)
    const args = t.dispatches[0].args
    assert.equal(args[args.indexOf('--merge-priority') + 1], 'normal')
  })
})

describe('ci-auto-heal CI_ONLY: anything short of 3 green re-runs keeps the lock', () => {
  it('a failure reproduced on the 2nd re-run locks and heals at critical priority', () => {
    const gate = (n: number) => (n === 2 ? { code: 1, stdout: gateReport('fail') } : pass())
    const checked = tick(['--check'], { gate })
    assert.equal(checked.json.status, 'FAILED')
    assert.equal(checked.locked, true)
    assert.equal(checked.gateRuns, 2)
    const healed = tick(['--heal', '--max-attempts', '1'], { gate })
    const args = healed.dispatches[0].args
    assert.equal(args[args.indexOf('--merge-priority') + 1], 'critical')
  })

  for (const [name, gate] of [
    ['zero-test exit 0', () => ({ code: 0, stdout: gateReport('zero') })],
    ['unparsed report', () => ({ code: 0, stdout: 'not json' })],
    ['infra-fault exit', () => ({ code: 75, stdout: '' })],
    ['wall-clock kill', () => ({ code: 1, stdout: '', timedOut: true })],
    [
      'file-less failure',
      () => ({ code: 1, stdout: JSON.stringify({ files: [], failedFiles: [] }) }),
    ],
  ] as const)
    it(`an inconclusive re-run (${name}) locks`, () => {
      const t = tick(['--check'], { gate: n => (n === 3 ? gate() : pass()) })
      assert.equal(t.json.status, 'FAILED')
      assert.equal(t.code, 1)
      assert.equal(t.locked, true)
    })

  it('a non-test job failure locks without any re-run', () => {
    const t = tick(['--check'], { gate: pass, nonTestJob: true })
    assert.equal(t.json.status, 'FAILED')
    assert.equal(t.locked, true)
    assert.equal(t.gateRuns, 0)
  })

  it('a failing-file count that disagrees with the runner summary locks without any re-run', () => {
    const t = tick(['--check'], { gate: pass, summaryFailed: 2 })
    assert.equal(t.locked, true)
    assert.equal(t.gateRuns, 0)
  })
})

describe('ci-auto-heal CI_ONLY: the re-runs must match the failing CI job environment', () => {
  const locks = (t: ReturnType<typeof tick>) => {
    assert.equal(t.json.status, 'FAILED')
    assert.equal(t.code, 1)
    assert.equal(t.locked, true)
  }

  it('a CI log that never attested its toolchain locks without any re-run (unknown environment)', () => {
    const t = tick(['--check'], { gate: pass, ciToolchain: null })
    locks(t)
    assert.equal(t.gateRuns, 0)
  })

  it('re-runs that never attest their toolchain lock (unknown local environment)', () => {
    locks(tick(['--check'], { gate: () => ({ code: 0, stdout: gateReport('pass', null) }) }))
  })

  for (const field of ['node', 'ts'] as const) {
    const other: Toolchain = { ...CI_TOOLCHAIN, [field]: 'v24.23.0' }
    it(`green re-runs in a different environment (${field}) lock`, () => {
      locks(tick(['--check'], { gate: () => ({ code: 0, stdout: gateReport('pass', other) }) }))
    })
  }

  it('a mismatch on the 3rd re-run still locks (every re-run must match)', () => {
    const other = { ...CI_TOOLCHAIN, node: 'v24.23.0' }
    const gate = (n: number) => (n === 3 ? { code: 0, stdout: gateReport('pass', other) } : pass())
    locks(tick(['--check'], { gate }))
  })

  it('a cached CI_ONLY without a proven environment is re-verified, never reused', () => {
    const stale = { verdict: 'ci_only', runAttempt: 1, headSha: HEAD, files: [FILE] }
    const t = tick(['--check'], { gate: pass, ciToolchain: null, cachedWorkerVerify: stale })
    locks(t)
    const proven = { ...stale, environment: CI_TOOLCHAIN }
    const reused = tick(['--check'], { gate: pass, ciToolchain: null, cachedWorkerVerify: proven })
    assert.equal(reused.json.status, 'CI_ONLY_NO_LOCK')
    assert.equal(reused.gateRuns, 0)
  })
})

describe('ci-auto-heal CI_ONLY (real process)', () => {
  it('spawned --heal: CI-only failure leaves main unlocked and dispatches a normal repair', () => {
    const sb = sandbox()
    const git = (...args: string[]) =>
      execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...args], {
        cwd: sb.root,
        encoding: 'utf8',
      }).trim()
    const calls = join(sb.dir, 'calls.log')
    const report = gateReport('pass').replace(/'/g, '')
    writeFileSync(
      join(sb.root, 'scripts', 'run-fast-tests.sh'),
      `echo "gate $*" >> '${calls}'\nprintf '%s' '${report}'\n`,
    )
    writeFileSync(
      join(sb.root, 'scripts', 'kovo-dispatch.mjs'),
      [
        "import { appendFileSync } from 'node:fs'",
        "import { execFileSync } from 'node:child_process'",
        `appendFileSync(${JSON.stringify(calls)}, 'dispatch ' + process.argv.slice(2).join(' ') + '\\n')`,
        "const stream = process.argv[process.argv.indexOf('--stream') + 1]",
        "execFileSync('git', ['branch', '-f', 'agents/' + stream])",
      ].join('\n'),
    )
    writeFileSync(join(sb.root, 'scripts', 'merge-stream.sh'), 'echo \'{"status":"MERGED"}\'\n')
    git('init', '-q', '-b', 'main')
    git('add', '-A')
    git('commit', '-q', '-m', 'base')
    const head = git('rev-parse', 'HEAD')
    execFileSync('git', ['init', '-q', '--bare', join(sb.dir, 'origin.git')])
    git('remote', 'add', 'origin', join(sb.dir, 'origin.git'))
    git('push', '-q', 'origin', 'main')
    const replies = {
      list: JSON.stringify([failedRun(901, head)]),
      jobs: jobsJson(),
      '--log-failed': failedLog(),
    }
    const gh = join(sb.dir, 'fake-gh')
    writeFileSync(
      gh,
      [
        `#!${process.execPath}`,
        `const replies = ${JSON.stringify(replies)}`,
        "const key = process.argv[3] === 'list' ? 'list' : process.argv.at(-1)",
        'process.stdout.write(replies[key])',
      ].join('\n'),
      { mode: 0o755 },
    )
    const r = spawnSync(
      process.execPath,
      [
        join(REPO_ROOT, 'scripts/ci-auto-heal.mjs'),
        '--root',
        sb.root,
        '--heal',
        '--max-attempts',
        '1',
        '--json',
      ],
      { env: { ...process.env, ...sb.env, KOVO_GH_BIN: gh }, encoding: 'utf8', timeout: 4_000 },
    )
    assert.equal(r.status, 0, r.stderr)
    assert.equal(JSON.parse(r.stdout.trim().split('\n').pop()!).status, 'HEALED')
    assert.equal(existsSync(sb.lockFile), false)
    assert.ok(r.stderr.includes(`CI_ONLY_NO_LOCK run=901 files=${FILE}`), r.stderr)
    const log = readFileSync(calls, 'utf8').trim().split('\n')
    assert.equal(log.filter(l => l.startsWith('gate ')).length, 3)
    const dispatch = log.find(l => l.startsWith('dispatch '))!
    assert.ok(dispatch.includes('--merge-priority normal'), dispatch)
    assert.ok(
      !existsSync(join(sb.root, 'tests', 'QUARANTINE.json')),
      'never writes QUARANTINE.json',
    )
  })
})

describe('merge-stream.sh ci_check skips its lock only on green worker evidence', () => {
  function mergeStream(classification: string) {
    const sb = sandbox()
    const git = (...args: string[]) =>
      execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', '-C', sb.root, ...args], {
        encoding: 'utf8',
      }).trim()
    git('init', '-q', '-b', 'main')
    git('add', '-A')
    git('commit', '-q', '-m', 'base')
    const head = git('rev-parse', 'HEAD')
    const stateDir = sb.env.KOVO_GATE_STATE_DIR
    mkdirSync(stateDir, { recursive: true })
    const runs = JSON.stringify([failedRun(902, head)])
    const gh = join(sb.dir, 'fake-gh')
    writeFileSync(gh, `#!/usr/bin/env bash\ncase "$*" in *list*) printf '%s' '${runs}';; esac\n`, {
      mode: 0o755,
    })
    const classified = { status: classification, runAttempt: 1, headSha: head }
    const state = { version: 1, consecutive: 0, runs: { 902: { classification: classified } } }
    writeFileSync(join(stateDir, 'ci-heal-state.json'), JSON.stringify(state))
    writeFileSync(
      sb.lockFile,
      `locked_at=x\nbase=main\nsha=${head}\nreason=CI verify.yml run #902 concluded failure on main\nsource=ci_check\n`,
    )
    const args = ['main', '--base', 'main', '--gate-cmd', 'true', '--dry-run', '--json']
    const res = spawnSync('bash', [join(REPO_ROOT, 'scripts', 'merge-stream.sh'), ...args], {
      cwd: sb.root,
      encoding: 'utf8',
      env: { ...process.env, ...sb.env, KOVO_GH_BIN: gh },
      timeout: 4_000,
    })
    const status = JSON.parse(res.stdout.trim().split('\n').pop()!).status as string
    return { locked: existsSync(sb.lockFile), status }
  }

  for (const status of ['CI_ONLY', 'LOCAL_GREEN_CI_TIMEOUT'])
    it(`${status} for this run attempt: the CI lock for the run is retired, main stays open`, () => {
      const r = mergeStream(status)
      assert.equal(r.locked, false)
      assert.notEqual(r.status, 'BLOCKED_RED_MAIN')
    })

  // CI_TEST_ONLY (an unreproduced but never green-verified test failure) is no green evidence (G4): it locks.
  for (const status of ['RED', 'CI_TEST_ONLY'])
    it(`${status} keeps main locked`, () => {
      const r = mergeStream(status)
      assert.equal(r.locked, true)
      assert.equal(r.status, 'BLOCKED_RED_MAIN')
    })
})
