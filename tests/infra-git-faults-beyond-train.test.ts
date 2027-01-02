/**
 * QA bug hunt b479f1c00: a git fault is never a verdict outside the merge train either. Each site runs real git over a
 * temp repo; a `git` PATH shim (wrapping the real binary) faults exactly one subcommand with exit 128, the code git
 * shares between "missing object" and a stale index.lock / ENOSPC / corrupt pack.
 *   1. ratchet-base-compare `enforceBaseRatchet`: a faulted base read or work-tree probe fails closed (exit 2), never
 *      "absent" / "not-a-checkout" (exit 0); a genuinely absent baseline and a non-git root still pass, a raise fails.
 *   2. post-merge-p0-stall `p0BranchProgress`: a faulted rev-parse / merge-base throws (the callers' fail-closed
 *      "progress unreadable" path), never `none`; a missing branch is still `none`.
 *   3. kernel-review-repro-gate `gateRepros`: a `worktree add` that registered the tree and then faulted leaves no registered
 *      worktree behind (shared temp-worktree helper); the finding stays P0 verified with the base unavailable.
 *   4. pre-enqueue-check `runPlacedPreEnqueueCheck`, through job-done's `preEnqueueCheckJob`: a remote tree exit 0 with no PRE_ENQUEUE_RESULT line defers (no
 *      verdict), never throws; a timing-only fast-test receipt (CPU-budget overrun) stays a refusal that only the dispatch
 *      flake recheck may defer (one owner: touched-test guard + saturated isolated retry), a mixed one refuses.
 *      Both remote paths (sharded fanout, unsharded tree) carry the train's recorded gate failures by test name.
 *      A slow test file the branch changes gets one warning line beside the result, and nothing else changes.
 */
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncReturns } from 'node:child_process'
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join } from 'node:path'
import { after, test, type TestContext } from 'node:test'

import { readBranchFailures } from '../scripts/lib/branch-failure-record.mts'
import { p0BranchProgress } from '../scripts/lib/post-merge-p0-stall.mts'
import { preEnqueueCheckJob } from '../scripts/lib/pre-enqueue-check.mts'
import {
  type FlakeRerunResult,
  preEnqueueFlakeRecheck,
} from '../scripts/lib/kovo-dispatch-auto-merge.mts'
import { preEnqueueDeferral } from '../scripts/lib/pre-enqueue-deferral.mts'
import { enforceBaseRatchet } from '../scripts/lib/ratchet-base-compare.ts'
import { gateRepros } from '../scripts/lib/kernel-review-repro-gate.mts'
import { parseVerdict } from '../scripts/lib/kernel-review-verdict.mts'
import { fakeTool } from './helpers/fake-tool.ts'
import { serveFromPool } from './helpers/pool-served-repo.ts'

const FAIL_ENV = 'KOVO_TEST_GIT_FAIL'
const FAIL_AFTER_ENV = 'KOVO_TEST_GIT_FAIL_AFTER'

function sandbox(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'infra-git-faults-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const realGit = spawnSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).stdout.trim()
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  // Faults the one subcommand named by $KOVO_TEST_GIT_FAIL (after running it when $KOVO_TEST_GIT_FAIL_AFTER=1).
  const shim = [
    `case "$*" in *"$${FAIL_ENV}"*) if [ -n "$${FAIL_ENV}" ]; then`,
    `  if [ "$${FAIL_AFTER_ENV}" = 1 ]; then "${realGit}" "$@" >/dev/null 2>&1; fi`,
    '  echo "fatal: injected fault" >&2; exit 128',
    'fi ;; esac',
    `exec "${realGit}" "$@"`,
    '',
  ].join('\n')
  fakeTool(join(bin, 'git'), shim)
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const git = (...args: string[]) => {
    const r = spawnSync(realGit, args, { cwd: repo, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '--template=', '-b', 'main')
  git('config', 'maintenance.auto', 'false')
  git('config', 'user.email', 't@example.com')
  git('config', 'user.name', 't')
  git('config', 'commit.gpgsign', 'false')
  const commit = (rel: string, text: string) => {
    writeFileSync(join(repo, rel), text)
    git('add', rel)
    git('commit', '-q', '-m', `edit ${rel}`)
    return git('rev-parse', 'HEAD')
  }
  const path = `${bin}${delimiter}${process.env.PATH ?? ''}`
  /** Run `fn` with the shim first on process PATH, faulting `fail` (restored afterwards). */
  const withFault = async <T>(
    fail: string,
    fn: () => T | Promise<T>,
    after = false,
  ): Promise<T> => {
    const saved = {
      PATH: process.env.PATH,
      f: process.env[FAIL_ENV],
      a: process.env[FAIL_AFTER_ENV],
    }
    process.env.PATH = path
    process.env[FAIL_ENV] = fail
    process.env[FAIL_AFTER_ENV] = after ? '1' : ''
    try {
      return await fn()
    } finally {
      process.env.PATH = saved.PATH
      for (const [k, v] of [
        [FAIL_ENV, saved.f],
        [FAIL_AFTER_ENV, saved.a],
      ] as const)
        if (v === undefined) delete process.env[k]
        else process.env[k] = v
    }
  }
  return { dir, repo, git, commit, path, withFault }
}

test('ratchet base read: a git fault fails closed (exit 2); absent / not-a-checkout / raise keep their verdicts', async t => {
  const s = sandbox(t)
  const base = s.commit('baseline.json', '{"n":1}\n')
  const gate = (root: string, rel = 'baseline.json') =>
    enforceBaseRatchet<{ n: number }>({
      root,
      baselineRel: rel,
      candidate: { n: 2 },
      parse: text => JSON.parse(text) as { n: number },
      compare: (b, c) => (c.n > b.n ? [`n ${b.n} -> ${c.n}`] : []),
      baseRef: base,
    })
  assert.equal(gate(s.repo).exitCode, 1, 'a raised allowance fails')
  assert.equal(gate(s.repo, 'missing.json').exitCode, 0, 'a baseline the base predates is absent')
  const plain = join(s.dir, 'not-a-repo')
  mkdirSync(plain)
  assert.equal(gate(plain).exitCode, 0, 'a non-git root has no base to compare')

  const lsFault = await s.withFault('ls-tree', () => gate(s.repo))
  assert.equal(lsFault.exitCode, 2, JSON.stringify(lsFault))
  assert.match(lsFault.messages.join('\n'), /injected fault/)
  const missingFault = await s.withFault('ls-tree', () => gate(s.repo, 'missing.json'))
  assert.equal(missingFault.exitCode, 2, 'a faulted listing is never "absent"')
  const probe = await s.withFault('--is-inside-work-tree', () => gate(s.repo))
  assert.equal(
    probe.exitCode,
    2,
    'a faulted work-tree probe inside a checkout is never "not-a-checkout"',
  )
  assert.match(probe.messages.join('\n'), /is-inside-work-tree failed/)
})

test('p0BranchProgress: a faulted rev-parse / merge-base throws; a missing branch is still none', async t => {
  const s = sandbox(t)
  s.commit('a.txt', 'a\n')
  s.git('checkout', '-q', '-b', 'agents/fix-p0-x')
  s.commit('b.txt', 'b\n')
  s.git('checkout', '-q', 'main')
  const env = { ...process.env, KOVO_STATE_DIR: join(s.dir, 'state') }
  assert.deepEqual(await p0BranchProgress(s.repo, 'fix-p0-x', env), {
    kind: 'unlanded',
    commits: 1,
    tip: s.git('rev-parse', 'agents/fix-p0-x').trim(),
  })
  assert.deepEqual(await p0BranchProgress(s.repo, 'fix-p0-nobranch', env), { kind: 'none' })
  for (const fail of ['merge-base', 'rev-parse --verify', 'rev-list'])
    await assert.rejects(
      s.withFault(fail, () => p0BranchProgress(s.repo, 'fix-p0-x', env)),
      /injected fault/,
      `${fail} fault`,
    )
})

test('gateRepros: a worktree add that registered and then faulted is removed; the P0 stays verified', async t => {
  const s = sandbox(t)
  const base = s.commit('oracle.ts', 'export const x = 1\n')
  s.commit('oracle.ts', 'export const x = 2\n')
  const tmp = join(s.dir, 'kovo-tmp')
  mkdirSync(tmp)
  const logDir = join(s.dir, 'logs')
  mkdirSync(logDir)
  const verdictFileText = JSON.stringify({
    verdict: 'REJECTED',
    findings: [
      {
        classification: 'blocking_fp_regression',
        file: 'oracle.ts',
        summary: 'pinned FP',
        reproScript: 'console.log(JSON.stringify({ confirmed: true }))\n',
      },
    ],
  })
  const parsed = parseVerdict({ verdictFileText })
  assert.ok(parsed)
  const runs: string[] = []
  const env = {
    ...process.env,
    PATH: s.path,
    KOVO_TMPDIR: tmp,
    [FAIL_ENV]: 'worktree add',
    [FAIL_AFTER_ENV]: '1',
  }
  const gate = await gateRepros(parsed, {
    run: async (command, args, opts) => {
      runs.push(`${command} ${opts.cwd}`)
      const stdout = '{"confirmed": true}\n'
      return { code: 0, output: stdout, stdout }
    },
    worktree: s.repo,
    base,
    logDir,
    round: 1,
    env,
    gitTimeoutMs: 60_000,
  })
  assert.equal(runs.length, 1, 'only HEAD ran: the base tree never became ready')
  const [f] = gate.verdict.findings
  assert.equal(f?.severity, 'P0')
  assert.equal(f?.provenance.kind, 'repro_verified')
  assert.match(JSON.stringify(f?.provenance), /base unavailable \(git worktree add/)
  const listed = s.git('worktree', 'list', '--porcelain')
  assert.equal(listed.split('\n').filter(l => l.startsWith('worktree ')).length, 1, listed)
  assert.deepEqual(
    readdirSync(tmp).filter(n => n.startsWith('kovo-redblue-base-')),
    [],
    'no partial base tree left on disk',
  )
})

const OWN_TEST = 'tests/infra-git-faults-fixture.test.ts'

const plainGitEnv = Object.fromEntries(
  Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_')),
)
const madeDirs: string[] = []
after(() => madeDirs.forEach(dir => rmSync(dir, { recursive: true, force: true })))

/** A repository the pool serves: main, and `agents/s1`, which adds one doc and one test file (`OWN_TEST`). Made once. */
const branchRepo = (() => {
  let made: { readonly repo: string; readonly tip: string } | null = null
  return () => {
    if (made) return made
    const repo = mkdtempSync(join(tmpdir(), 'infra-git-faults-repo-'))
    madeDirs.push(repo)
    const git = (...args: string[]) => {
      const as = ['-c', 'user.name=t', '-c', 'user.email=t@example.com']
      const r = spawnSync('git', [...as, ...args], {
        cwd: repo,
        encoding: 'utf8',
        env: plainGitEnv,
      })
      assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
      return r.stdout.trim()
    }
    const commit = (message: string, files: readonly string[]) => {
      for (const file of files) {
        mkdirSync(dirname(join(repo, file)), { recursive: true })
        writeFileSync(join(repo, file), 'infra git faults fixture\n')
      }
      git('add', '-A')
      git('commit', '-qm', message)
    }
    git('init', '-q', '--template=', '-b', 'main')
    git('config', 'maintenance.auto', 'false')
    serveFromPool(repo)
    commit('base', ['README.md'])
    git('checkout', '-q', '-b', 'agents/s1')
    commit('docs: fixture', ['docs/infra-git-faults-fixture.md', OWN_TEST])
    made = { repo, tip: git('rev-parse', 'HEAD') }
    git('checkout', '-q', 'main')
    return made
  }
})()

/** The placed pre-enqueue check of `agents/s1` whose pool node's tree check answers `remote()`. */
function placedCheck(
  t: TestContext,
  remote: () => SpawnSyncReturns<string>,
  extraEnv: Record<string, string> = {},
  ledger: unknown = null,
) {
  const dir = mkdtempSync(join(tmpdir(), 'infra-git-faults-placed-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const { repo: prepared, tip } = branchRepo()
  cpSync(prepared, repo, { recursive: true })

  const state = join(dir, 'state')
  mkdirSync(state)
  if (ledger) writeFileSync(join(state, 'merge-train-failure-classes.json'), JSON.stringify(ledger))
  const runEnv: Record<string, string | undefined> = {
    ...Object.fromEntries(Object.entries(plainGitEnv).filter(([k]) => !/^_?KOVO_/.test(k))),
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_PRE_ENQUEUE_RUN_TESTS: '0',
    ...extraEnv,
  }
  const remoteCalls: string[] = []
  const fanouts: string[] = []
  const spawn = (cmd: string, args: string[], opts: Record<string, unknown>) => {
    const sub = args[1]
    if (sub === 'pick')
      return reply(
        `${JSON.stringify({ action: 'place', node: 'node-a', host: 'node-a', leaseId: 'L1' })}\n`,
      )
    if (sub === 'pre-enqueue-fanout') {
      fanouts.push(String(opts.input))
      return reply('{"kind":"conclusive","value":null}\n') // no fanout: the unsharded check follows
    }
    if (sub === 'remote-gate') {
      remoteCalls.push(args.join(' '))
      return remote()
    }
    if (cmd === 'git' || cmd.endsWith('/git'))
      return spawnSync(cmd, args, { ...opts, encoding: 'utf8' })
    // The base-pinned trailer guards (`... bash -c <program>`) ran main() and passed: each prints its PASS report.
    const program = args[args.indexOf('bash') + 2] ?? ''
    if (program.includes('scripts/check-contract-change.ts'))
      return graded(
        'contract-change [main..HEAD]: PASS (no confirmation-kernel files changed; 1ms)\n',
      )
    if (program.includes('scripts/check-verdict-flip.ts'))
      return graded(
        'check-verdict-flip [main..HEAD]: PASS (no existing parity corpus pins touched)\n',
      )
    return reply('{}\n')
  }
  const said: string[] = []
  const gitPort = (cwd: string, args: string[]) => {
    const r = spawnSync('git', ['-C', cwd, ...args], {
      encoding: 'utf8',
      env: plainGitEnv,
      maxBuffer: 32 << 20,
    })
    return { code: r.status ?? 1, stdout: r.stdout.trim(), stderr: r.stderr.trim() }
  }
  const result = preEnqueueCheckJob(
    { stream: 's1', branch: 'agents/s1' },
    {
      repoRoot: repo,
      git: gitPort,
      say: l => said.push(l),
      env: runEnv,
      spawnSync: spawn,
      sha: tip,
    },
  )
  assert.equal(remoteCalls.length, 1, said.join('\n'))
  const rows = join(state, 'pre-enqueue-verdicts')
  const ledgered = readdirSync(rows).map(f => readFileSync(join(rows, f), 'utf8'))
  return { result, fanouts, remote: remoteCalls[0]!, said, ledgered, state }
}

/** A grader's own exit: its clock's report is on fd 3 (own-clock-run.mts). */
const graded = (stdout: string) => ({
  ...reply(stdout),
  output: [null, stdout, '', '{"clockMs":1,"stoppedBy":null}\n'],
})

const reply = (stdout: string, status = 0, stderr = '') =>
  ({ status, stdout, stderr, pid: 1, output: [], signal: null }) as SpawnSyncReturns<string>

test('runPlacedPreEnqueueCheck: a remote exit 0 without a PRE_ENQUEUE_RESULT line defers, never throws', t => {
  // The node's tree check printed no PRE_ENQUEUE_RESULT line.
  const { result } = placedCheck(t, () => reply(''))
  assert.match(
    preEnqueueDeferral(result) ?? '',
    /^no_verdict .*returned no verdict \(exit 0\)/,
    JSON.stringify(result),
  )
})

test('runPlacedPreEnqueueCheck: the fanout request and the tree command carry the recorded failures by name', t => {
  const failed = (branch: string, file: string) => ({
    branch,
    sha: 'a'.repeat(40),
    status: 'GATE_FAILED',
    at: new Date().toISOString(),
    logPath: null,
    classes: [{ key: file, label: 'any', files: [file], test: file }],
  })
  const observations = [
    failed('agents/s1-r2', 'tests/own.test.ts'),
    failed('agents/other', 'tests/other.test.ts'),
  ]
  const env = {
    KOVO_PRE_ENQUEUE_RUN_TESTS: '1',
    KOVO_COMPUTE_POOL: JSON.stringify({ nodes: [{ name: 'peer', host: 'peer.invalid' }] }),
  }
  const { fanouts, remote } = placedCheck(t, () => reply(''), env, { observations, filed: [] })
  const names = { overlap: [], recent: [], recentOnce: ['tests/other.test.ts'], unreadable: 0 }
  assert.equal(fanouts.length, 1)
  assert.deepEqual(JSON.parse(fanouts[0]!).gateFailures, { kind: 'sent', ...names })
  assert.ok(remote.includes(` '--gate-failures' '${JSON.stringify(names)}'`), remote)
  // An opted-out check selects no impacted suites: nothing to promote, nothing sent.
  const optedOut = placedCheck(t, () => reply(''), {}, { observations, filed: [] })
  assert.ok(!optedOut.remote.includes('--gate-failures'), optedOut.remote)
})

test('runPlacedPreEnqueueCheck: a forced full check tells the one worker that picks the tests', t => {
  const command = (extra: Record<string, string>) => placedCheck(t, () => reply(''), extra).remote
  for (const name of ['KOVO_GATE_FULL', 'KOVO_GATE_FORCE_FULL'])
    assert.match(command({ [name]: '1' }), /KOVO_GATE_FULL=1 .*pre-enqueue-check\.mts tree /)
  assert.doesNotMatch(command({}), /KOVO_GATE_FULL/)
})

test('only a check that came to its container suites is ledgered as whole', t => {
  const stats = { elapsedMs: 9, selected: 2, deferredBuild: 0, selection: 'scoped' }
  const pass = { ok: true, tsc: 'ok', ran: [OWN_TEST], ...stats }
  const isWhole = (runTests: '0' | '1') => {
    const env = { KOVO_PRE_ENQUEUE_RUN_TESTS: runTests }
    const remote = () => reply('', 0, `PRE_ENQUEUE_RESULT ${JSON.stringify(pass)}\n`)
    const { ledgered, said, state } = placedCheck(t, remote, env)
    const row = JSON.parse(ledgered[0]!) as Record<'branch' | 'sha', string> & {
      verdict: { kind: string }
    }
    assert.equal(row.verdict.kind, 'passed', said.join('\n'))
    return readBranchFailures(state, row.branch).wholePassAskedMs.has(row.sha)
  }
  assert.deepEqual([isWhole('1'), isWhole('0')], [true, false])
})

test('a slow test file the branch adds: one warning line under the result, and no other difference', t => {
  const receipt = (slowTests: object) => {
    const stats = { elapsedMs: 9, selected: 2, deferredBuild: 0, selection: 'scoped' }
    const ok = { ok: true, tsc: 'ok', ran: [OWN_TEST, QUIRK], ...stats, ...slowTests }
    return reply('', 0, `PRE_ENQUEUE_RESULT ${JSON.stringify(ok)}\n`)
  }
  const slow = (file: string, ms: number) => ({ file, ms, limitMs: 55_000, loadPerCore: 0.4167 })
  const with_ = placedCheck(t, () =>
    // Slow files another branch owns, and one at exactly half of its limit, get no line.
    receipt({ slowTests: [slow(OWN_TEST, 31_449), slow(QUIRK, 50_000)] }),
  )
  const without = placedCheck(t, () => receipt({ slowTests: [slow(OWN_TEST, 27_500)] }))
  const warnings = (said: readonly string[]) => said.filter(l => l.includes('SLOW_TEST'))
  assert.deepEqual(warnings(with_.said), [
    `[kovo-dispatch] PRE_ENQUEUE_SLOW_TEST job=s1 file=${OWN_TEST} took=31.4s limit=55s load_per_core=0.42 ` +
      '(warning only: over half of its limit; a load above 1 slows any test, else make it faster or split it)',
  ])
  assert.match(with_.said.at(-2) ?? '', /PRE_ENQUEUE_CHECK job=s1 ok=1 /)
  assert.deepEqual(warnings(without.said), [])
  const {
    slowTests,
    elapsedMs: _a,
    linuxLeaseMs: _l,
    phasesMs: _p,
    testedMain: _m,
    ...rest
  } = with_.result
  assert.deepEqual(slowTests, [slow(OWN_TEST, 31_449)])
  const { elapsedMs: _b, linuxLeaseMs: _k, phasesMs: _q, testedMain: _n, ...same } = without.result
  assert.deepEqual(rest, same, 'the verdict itself is the same')
  assert.equal(with_.ledgered.length, 1)
  assert.doesNotMatch(with_.ledgered[0]!, /slow/i, 'the train reads no word of it')
})

/**
 * Pre-enqueue timing failure class (2026-12-25, post-merge P0 pmr-f5cf71735228): a loaded node's shard CPU-budget
 * overrun is timing evidence, but pre-enqueue itself never defers it. The receipt stays an `ok:false` fast-test result so
 * the single owner, kovo-dispatch-auto-merge `preEnqueueFlakeRecheck`, decides: a branch-touched test goes to
 * AUTO_REPAIR, an untouched one gets an isolated retry, and only a saturated retry is a `load-flake` deferral.
 */
const QUIRK = 'tests/quirk-matrix-shard-authz.test.ts'
const CPU_FAIL =
  `  FAIL ${QUIRK} (1 unlisted / 6 cases, 21643ms) — quirk matrix shard authz > finishes inside its 8000ms CPU-… — ` +
  'cpu 18503ms > 17749ms budget (8000ms x2.22 calibration 97.6ms / 44ms ref over 13 slices; wall 20401ms, not asserted)'
const ASSERT_FAIL = [
  '  FAIL tests/other-suite.test.ts (1 unlisted / 4 cases, 210ms) — returns the row — Expected values to be equal',
  '    - [unlisted] returns the row (tests/other-suite.test.ts:12:3)',
  '      AssertionError [ERR_ASSERTION]: Expected values to be strictly equal:',
].join('\n')
const fastTestReceipt = (detail: string, failedFiles: string[]) => {
  const receipt = {
    ok: false,
    reason: 'fast-test',
    detail,
    failedFiles,
    firstError: detail.split('\n')[0],
    elapsedMs: 21_700,
    selected: failedFiles.length,
    deferredBuild: 0,
    selection: 'scoped',
  }
  return reply('', 1, `PRE_ENQUEUE_RESULT ${JSON.stringify(receipt)}\n`)
}

test('runPlacedPreEnqueueCheck: a CPU-budget-only failure refuses; only the flake recheck may defer it', t => {
  const detail = `${CPU_FAIL}\nFLAKE_RETRY_FAIL: ${QUIRK} — failed again in isolation (hard FAIL)`
  const { result } = placedCheck(t, () => fastTestReceipt(detail, [QUIRK]))
  assert.equal(result.ok, false, JSON.stringify(result))
  assert.equal(result.ok === false && result.reason, 'fast-test')
  assert.equal(preEnqueueDeferral(result), null)
  const saturated: FlakeRerunResult = { kind: 'no_capacity', detail: 'pick: pool_saturated' }
  const recheck = (touched: readonly string[]) =>
    preEnqueueFlakeRecheck('feat', result, {
      touched: () => touched,
      rerun: () => saturated,
      say: () => {},
    })
  // The branch's own test overrunning its budget is a branch defect: AUTO_REPAIR, never an unverified enqueue.
  assert.deepEqual(recheck([QUIRK]), { kind: 'ineligible', why: `touched-test files=${QUIRK}` })
  // An untouched test whose isolated retry found the pool saturated is the load-flake deferral.
  assert.equal(recheck(['src/server/app-a.ts']).kind, 'load-flake')
})

test('runPlacedPreEnqueueCheck: a CPU-budget miss beside an assertion failure still refuses', t => {
  const detail = `${CPU_FAIL}\n${ASSERT_FAIL}`
  const { result } = placedCheck(t, () =>
    fastTestReceipt(detail, [QUIRK, 'tests/other-suite.test.ts']),
  )
  assert.equal(result.ok, false, JSON.stringify(result))
  assert.equal(result.ok === false && result.reason, 'fast-test')
  assert.equal(preEnqueueDeferral(result), null)
})
