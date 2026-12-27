/**
 * An infra fault while reading branch progress is a retryable attempt fault, never a terminal `p0_needs_owner`
 * (post-merge-p0-widen.mts module doc: "Infra fault (retryable, never terminal)").
 *
 * Real process end to end: the attempt supervisor runs a fake `scripts/kovo-dispatch.mjs` inside a throwaway git repo
 * that prints its per-job summary row + a worker RESULT. The merge-train queue file holds unparsable bytes, so
 * `p0BranchProgress` (reached once `agents/<stream>` exists with zero commits past its fork point) throws.
 *
 *   (a) first attempt: branch at main tip, exits 1, no LEASE_WIDEN -> decideP0Widen throws (queue unreadable)
 *   (b) widened retry: first attempt asks LEASE_WIDEN (no branch), the `-w` retry exits 0 with its branch at main tip
 *       -> the post-retry p0BranchProgress throws (queue unreadable)
 * Both must ledger `p0_attempt_fault` and leave the retry schedule non-terminal; neither may ledger `p0_needs_owner`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { closeSync, mkdirSync, mkdtempSync, openSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { p0ClaimPaths, p0DispatchLogPath } from '../scripts/lib/post-merge-p0-dispatch.mts'
import {
  p0RetryBudgets,
  p0RetrySchedule,
  p0RetryStreaks,
} from '../scripts/lib/post-merge-p0-retry-schedule.mts'
import {
  appendLedger,
  ledgerPath,
  type LedgerRecord,
  readLedger,
} from '../scripts/lib/post-merge-review-ledger.mts'

const { RESULT_MARKER } = (await import(
  new URL('../scripts/lib/kovo-dispatch-results.mjs', import.meta.url).href
)) as { RESULT_MARKER: string }
const { queuePath } = (await import(
  new URL('../scripts/lib/merge-train-queue-store.mts', import.meta.url).href
)) as { queuePath(env: NodeJS.ProcessEnv): string }
const SUPERVISOR = join(import.meta.dirname, '..', 'scripts/lib/post-merge-p0-widen.mts')
const ROOT = mkdtempSync(join(tmpdir(), 'p0-widen-infra-fault-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))

/** Fake dispatcher: stream from the `--dag` manifest; RESULT text + exit code per stream come from env. */
const FAKE = [
  "import { readFileSync, writeFileSync } from 'node:fs'",
  "const dag = process.argv[process.argv.indexOf('--dag') + 1]",
  "const [{ stream }] = JSON.parse(readFileSync(dag, 'utf8'))",
  "const widened = stream.endsWith('-w')",
  'const jobLog = `${process.env.FAKE_DIR}/${stream}.job.log`',
  'const text = widened ? process.env.FAKE_RESULT_W : process.env.FAKE_RESULT',
  'const code = Number(widened ? process.env.FAKE_EXIT_W : process.env.FAKE_EXIT)',
  "writeFileSync(jobLog, process.env.RESULT_MARKER + Buffer.from(text).toString('base64') + '\\n')",
  "process.stdout.write('[kovo-dispatch] start\\n')",
  'process.stdout.write(`${stream} | implement | opus | local | ${code} | done | ${jobLog}\\n`)',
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
  branches: string[]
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
  writeFileSync(join(repo, 'scripts', 'kernel-manifest.json'), '{"files":[]}\n')
  writeFileSync(join(repo, 'scripts', 'lib', 'app-a.mts'), 'export {}\n')
  git(repo, 'init', '-q', '-b', 'main')
  git(repo, 'config', 'user.email', 't@example.invalid')
  git(repo, 'config', 'user.name', 't')
  git(repo, 'config', 'commit.gpgsign', 'false')
  git(repo, 'add', '.')
  git(repo, 'commit', '-q', '-m', 'base')
  for (const s of opts.branches) git(repo, 'branch', `agents/${s.replace('<id>', id)}`)
  // Transiently unreadable merge-train queue: readQueue's JSON.parse throws.
  const queue = queuePath(env)
  mkdirSync(join(queue, '..'), { recursive: true })
  writeFileSync(queue, '{ truncated')
  const promptFile = join(dir, `${id}.prompt.md`)
  writeFileSync(promptFile, '# Fix synthetic post-merge finding\n\nKeep the change in the lease.\n')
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
      },
    },
  )
  closeSync(fd)
  const all = readLedger(ledger).records
  const records = all.filter(r => 'id' in r && r.id === id)
  const schedule = p0RetrySchedule(p0RetryStreaks(all).get(id), Date.now(), p0RetryBudgets(env))
  return { id, stream, status: child.status, records, schedule }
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

test('first attempt: unreadable merge-train queue while reading branch progress is a retryable fault', () => {
  const r = run({
    branches: ['fix-p0-<id>'],
    result: 'stopped without commits\n',
    exit: 1,
    resultW: '',
    exitW: 0,
  })
  assertRetryableFault(r, r.stream)
})

test('widened retry: unreadable merge-train queue after the retry is a retryable fault', () => {
  const r = run({
    branches: ['fix-p0-<id>-w'],
    result: 'needs one more file\nLEASE_WIDEN: scripts/lib/app-b.mts\n',
    exit: 1,
    resultW: 'stopped without commits\n',
    exitW: 0,
  })
  const claims = r.records
    .filter(x => x.kind === 'p0_claimed')
    .map(x => ('stream' in x ? x.stream : ''))
  assert.deepEqual(
    claims,
    [r.stream, `${r.stream}-w`],
    'the widened retry must have been dispatched',
  )
  assertRetryableFault(r, `${r.stream}-w`)
})

test('a dispatcher that exits before its worker starts counts as one failed start, not two', () => {
  const id = 'pmr-refused'
  const stream = `fix-p0-${id}`
  const t0 = Date.parse('2026-12-26T01:23:00Z')
  // The ledger of a refused dispatch (exit 2): the supervisor's fault, then the starter's error, for one claim.
  const start = (n: number): LedgerRecord[] => {
    const ts = new Date(t0 + n * 60_000).toISOString()
    return [
      { kind: 'p0_claimed', id, stream, pid: n, owner: null, reclaim: n > 1, ts },
      { kind: 'p0_attempt_fault', id, stream, pid: n, fault: 'no-result', reason: 'no row', ts },
      { kind: 'p0_dispatch_error', id, stream, reason: 'dispatcher exit 2', ts },
    ]
  }
  const failuresAfter = (rows: readonly LedgerRecord[]) => p0RetryStreaks(rows).get(id)?.failures
  assert.equal(failuresAfter([1, 2, 3, 4].flatMap(start)), 4)
  // A start that failed with no supervisor fault, before or after, still counts on its own.
  const bare: LedgerRecord = {
    kind: 'p0_dispatch_error',
    id,
    stream,
    reason: 'brief lint',
    ts: new Date(t0).toISOString(),
  }
  assert.equal(failuresAfter([bare, bare, ...start(1), bare]), 4)
})
