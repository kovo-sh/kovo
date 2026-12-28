/**
 * An infra read fault while building the lease-widen plan (kernel-manifest JSON, promptFile read) is a retryable
 * `p0_attempt_fault`, never a terminal `p0_needs_owner` (sibling of the decide-path fault class).
 *
 * Real process end to end: the attempt supervisor runs a fake `scripts/kovo-dispatch.mjs` in a throwaway git repo.
 * The first attempt asks LEASE_WIDEN with no commits, so widenPlanFor runs and hits the injected read fault.
 *
 * With no fault, the widened retry starts from what the first attempt left: its commits when only its gate failed. A
 * first attempt the kernel review rejected hands over the rejection too, quoted: the worker cannot read the host's file.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  closeSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { p0ClaimPaths, p0DispatchLogPath } from '../scripts/lib/post-merge-p0-dispatch.mts'
import {
  p0RetryBudgets,
  p0RetrySchedule,
  p0RetryStreaks,
  KERNEL_LANE_INFRA_FAULT_TOKEN,
} from '../scripts/lib/post-merge-p0-retry-schedule.mts'
import { appendLedger, ledgerPath, readLedger } from '../scripts/lib/post-merge-review-ledger.mts'

const { RESULT_MARKER } = (await import(
  new URL('../scripts/lib/kovo-dispatch-results.mjs', import.meta.url).href
)) as { RESULT_MARKER: string }
const SUPERVISOR = join(import.meta.dirname, '..', 'scripts/lib/post-merge-p0-widen.mts')
const ROOT = mkdtempSync(join(tmpdir(), 'p0-widen-plan-fault-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))

/** Fake dispatcher: stream from the `--dag` manifest; RESULT text + exit code per stream come from env. */
const FAKE = [
  "import { execFileSync } from 'node:child_process'",
  "import { readFileSync, writeFileSync } from 'node:fs'",
  "const dag = process.argv[process.argv.indexOf('--dag') + 1]",
  "const [{ stream }] = JSON.parse(readFileSync(dag, 'utf8'))",
  "const widened = stream.endsWith('-w')",
  "const git = (...a) => execFileSync('git', ['-c', 'user.email=t@example.invalid', '-c', 'user.name=t', ...a])",
  'if (widened && process.env.FAKE_COMMIT_W === "1") {',
  "  git('checkout', '-q', `agents/${stream}`)",
  "  git('commit', '-q', '--allow-empty', '-m', 'widened commit')",
  "  git('checkout', '-q', 'main')",
  '}',
  'const jobLog = `${process.env.FAKE_DIR}/${stream}.job.log`',
  'const text = widened ? process.env.FAKE_RESULT_W : process.env.FAKE_RESULT',
  'const code = Number(widened ? process.env.FAKE_EXIT_W : process.env.FAKE_EXIT)',
  "writeFileSync(jobLog, process.env.RESULT_MARKER + Buffer.from(text).toString('base64') + '\\n')",
  "process.stdout.write('[kovo-dispatch] start\\n')",
  'process.stdout.write(`${stream} | implement | opus | local | ${code} | done | ${jobLog}\\n`)',
  'if (widened) process.stdout.write(process.env.FAKE_LANE_W)',
  'process.stdout.write(`[kovo-dispatch] DAG_DONE exit=${code}\\n`)',
  'process.exitCode = code',
].join('\n')

const git = (cwd: string, ...args: string[]): string => {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

let seq = 0
function run(opts: {
  fault: 'kernel-manifest' | 'prompt-file' | 'none'
  /** Did the first attempt commit a fix on its branch (its gate then failed)? */
  firstCommitted?: boolean
  /** The saved kernel review rejection of the first attempt's branch. */
  rejection?: string
  /** Does the widened retry commit on its branch? */
  widenedCommits?: boolean
  /** Does the widened retry end on the kernel lane's infra fault? */
  laneFaultW?: boolean
  result: string
  exit: number
  resultW: string
  exitW: number
}) {
  seq += 1
  const id = `pmr-${String(seq).padStart(12, '0')}`
  const stream = `fix-p0-${id}`
  const dir = join(ROOT, `case-${seq}`)
  const repo = join(dir, 'repo')
  const stateDir = join(dir, 'state')
  mkdirSync(join(repo, 'scripts', 'lib'), { recursive: true })
  mkdirSync(join(stateDir, 'merge-logs'), { recursive: true })
  const env = { ...process.env, KOVO_STATE_DIR: stateDir, KOVO_POST_MERGE_P0_AUTODISPATCH: '1' }
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), FAKE)
  const manifest = opts.fault === 'kernel-manifest' ? '{ truncated' : '{"files":[]}\n'
  writeFileSync(join(repo, 'scripts', 'kernel-manifest.json'), manifest)
  writeFileSync(join(repo, 'scripts', 'lib', 'app-a.mts'), 'export {}\n')
  git(repo, 'init', '-q', '-b', 'main')
  git(repo, 'config', 'user.email', 't@example.invalid')
  git(repo, 'config', 'user.name', 't')
  git(repo, 'config', 'commit.gpgsign', 'false')
  git(repo, 'add', '.')
  git(repo, 'commit', '-q', '-m', 'base')
  if (opts.firstCommitted) {
    git(repo, 'checkout', '-q', '-b', `agents/${stream}`)
    git(repo, 'commit', '-q', '--allow-empty', '-m', 'first attempt fix')
    git(repo, 'checkout', '-q', 'main')
  }
  if (opts.rejection) {
    mkdirSync(join(stateDir, 'review-rejects'))
    writeFileSync(join(stateDir, 'review-rejects', `${stream}-0123456789ab.md`), opts.rejection)
  }
  const promptFile = join(dir, `${id}.prompt.md`)
  if (opts.fault !== 'prompt-file')
    writeFileSync(
      promptFile,
      '# Fix synthetic post-merge finding\n\nKeep the change in the lease.\n',
    )
  const dagFile = join(dir, `${id}.dag.json`)
  const node = {
    stream,
    promptFile,
    model: 'opus',
    mode: 'implement',
    lease: ['scripts/lib/app-a.mts'],
  }
  writeFileSync(dagFile, `${JSON.stringify([node])}\n`)
  const ledger = ledgerPath(stateDir)
  const ts = new Date().toISOString()
  appendLedger(ledger, [
    {
      kind: 'finding',
      id,
      reviewId: 'review-1',
      severity: 'P0',
      ruleId: 'R6',
      file: 'scripts/lib/app-a.mts',
      line: 1,
      edge: null,
      proof: 'synthetic',
      branch: null,
      blame: 'synthetic',
      landed: [],
      base: 'a',
      head: 'b',
      status: 'open',
      ts,
    },
    { kind: 'p0_claimed', id, stream, pid: process.pid, owner: null, reclaim: false, ts },
  ])
  const paths = p0ClaimPaths(stateDir, id)
  mkdirSync(paths.stateDir, { recursive: true })
  writeFileSync(paths.pidFile, `${process.pid}\n`) // the dispatching parent mid-handover: ours (widen doc)
  const fd = openSync(p0DispatchLogPath(stateDir, id), 'a')
  const child = spawnSync(
    process.execPath,
    [
      SUPERVISOR,
      '--id',
      id,
      '--state-dir',
      stateDir,
      '--',
      'scripts/kovo-dispatch.mjs',
      '--dag',
      dagFile,
    ],
    {
      cwd: repo,
      stdio: ['ignore', fd, fd],
      env: {
        ...env,
        RESULT_MARKER,
        FAKE_DIR: dir,
        FAKE_RESULT: opts.result,
        FAKE_EXIT: String(opts.exit),
        FAKE_RESULT_W: opts.resultW,
        FAKE_EXIT_W: String(opts.exitW),
        FAKE_COMMIT_W: opts.widenedCommits ? '1' : '0',
        FAKE_LANE_W: opts.laneFaultW
          ? `[kovo-dispatch] ${KERNEL_LANE_INFRA_FAULT_TOKEN} step=range-gate\n`
          : '',
      },
    },
  )
  closeSync(fd)
  const all = readLedger(ledger).records
  const records = all.filter(r => 'id' in r && r.id === id)
  const schedule = p0RetrySchedule(p0RetryStreaks(all).get(id), Date.now(), p0RetryBudgets(env))
  const subjects = (branch: string): string[] =>
    git(repo, 'log', '--format=%s', `main..${branch}`).split('\n').filter(Boolean)
  const brief = () => readFileSync(join(dir, `${id}-w.prompt.md`), 'utf8')
  return { id, stream, status: child.status, records, schedule, subjects, brief }
}

function assertRetryableFault(r: ReturnType<typeof run>, faultStream: string) {
  const kinds = r.records.map(x => x.kind)
  const owner = r.records.find(x => x.kind === 'p0_needs_owner')
  assert.ok(!owner, `infra fault ledgered as terminal p0_needs_owner: ${JSON.stringify(owner)}`)
  const faults = r.records.filter(x => x.kind === 'p0_attempt_fault')
  assert.equal(faults.length, 1, `expected one p0_attempt_fault, got ledger kinds ${kinds}`)
  assert.equal('stream' in faults[0]! ? faults[0].stream : null, faultStream)
  assert.ok(
    r.schedule.kind === 'due' || r.schedule.kind === 'backoff',
    `retry schedule went terminal: ${JSON.stringify(r.schedule)}`,
  )
}

for (const fault of ['kernel-manifest', 'prompt-file'] as const) {
  test(`widen plan: unreadable ${fault} is a retryable fault, not p0_needs_owner`, () => {
    const r = run({
      fault,
      result: 'needs one more file\nLEASE_WIDEN: scripts/lib/app-b.mts\n',
      exit: 1,
      resultW: '',
      exitW: 0,
    })
    const claims = r.records.filter(x => x.kind === 'p0_claimed')
    assert.equal(claims.length, 1, 'no widened retry may be dispatched on a plan read fault')
    assertRetryableFault(r, r.stream)
  })
}

const WIDEN = {
  fault: 'none',
  result: 'the gate needs one more file\nLEASE_WIDEN: scripts/lib/app-b.mts\n',
  exit: 1,
  resultW: 'done\n',
} as const

test('a first attempt that committed but failed its gate hands its commits to the widened retry', () => {
  const r = run({ ...WIDEN, firstCommitted: true, widenedCommits: true, exitW: 0 })
  assert.equal(r.status, 0)
  assert.deepEqual(r.subjects(`agents/${r.stream}-w`), ['widened commit', 'first attempt fix'])
  assert.deepEqual(
    r.subjects(`agents/${r.stream}`),
    ['first attempt fix'],
    'the first branch is untouched',
  )
  assert.match(r.brief(), /committed a fix, but its gate failed on files outside its lease/)
  assert.doesNotMatch(r.brief(), /stopped without commits/)
  assert.ok(!r.records.some(x => x.kind === 'p0_needs_owner' || x.kind === 'p0_attempt_failed'))
})

// 2026-12-28: the retry of a rejected kernel fix was told that its gate had failed on files outside its lease.
test('a first attempt the kernel review rejected hands its rejection to the widened retry', () => {
  const rejection = 'KERNEL_REVIEW_REJECT\nCounterexample A: a gross record confirms.'
  const r = run({ ...WIDEN, firstCommitted: true, widenedCommits: true, exitW: 0, rejection })
  const brief = r.brief()
  assert.match(brief, /committed a fix that the independent kernel review rejected/)
  assert.doesNotMatch(brief, /its gate failed on files outside its lease/)
  assert.match(brief, /Your commit must reject every quoted counterexample/)
  assert.match(brief, /^ {4}Counterexample A: a gross record confirms\.$/m)
})

test('a widened retry that adds nothing and asks for more files ends as needs-owner', () => {
  const r = run({
    ...WIDEN,
    firstCommitted: true,
    resultW: 'blocked\nLEASE_WIDEN: scripts/lib/app-c.mts\n',
    exitW: 1,
  })
  const owner = r.records.filter(x => x.kind === 'p0_needs_owner')
  assert.deepEqual(
    owner.map(x => ('files' in x ? x.files : null)),
    [['scripts/lib/app-c.mts']],
  )
  assert.ok(!r.records.some(x => x.kind === 'p0_attempt_failed'))
})

test('a first attempt with no commits starts the widened retry from main', () => {
  const r = run({ ...WIDEN, exitW: 1 })
  assert.match(r.brief(), /stopped without commits because the fix needed/)
  assert.equal(r.records.filter(x => x.kind === 'p0_needs_owner').length, 1)
})

test('a widened retry that adds nothing to a complete inherited fix is a failed attempt, never needs-owner', () => {
  const r = run({ ...WIDEN, firstCommitted: true, exitW: 1 })
  assert.deepEqual(
    r.records
      .filter(x => x.kind === 'p0_attempt_failed' || x.kind === 'p0_needs_owner')
      .map(x => [x.kind, 'stream' in x ? x.stream : null]),
    [['p0_attempt_failed', `${r.stream}-w`]],
  )
  assert.ok(['due', 'backoff'].includes(r.schedule.kind), JSON.stringify(r.schedule))
})

test('a kernel lane infra fault on inherited commits spends no attempt', () => {
  const r = run({ ...WIDEN, firstCommitted: true, exitW: 1, laneFaultW: true })
  const spent = r.records.map(x => x.kind).filter(k => /failed|needs_owner|fault/.test(k))
  assert.deepEqual(spent, [])
})

test('inherited commits whose gate passes on the widened retry are progress', () => {
  const r = run({ ...WIDEN, firstCommitted: true, exitW: 0 })
  assert.equal(r.status, 0)
  assert.ok(!r.records.some(x => x.kind === 'p0_needs_owner' || x.kind === 'p0_attempt_failed'))
})
