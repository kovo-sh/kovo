/**
 * An infra read fault while building the lease-widen plan (kernel-manifest JSON, promptFile read) is a retryable
 * `p0_attempt_fault`, never a terminal `p0_needs_owner` (sibling of the decide-path fault class).
 *
 * Real process end to end: the attempt supervisor runs a fake `scripts/kovo-dispatch.mjs` in a throwaway git repo.
 * The first attempt asks LEASE_WIDEN with no commits, so widenPlanFor runs and hits the injected read fault.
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
import { appendLedger, ledgerPath, readLedger } from '../scripts/lib/post-merge-review-ledger.mts'

const { RESULT_MARKER } = (await import(
  new URL('../scripts/lib/kovo-dispatch-results.mjs', import.meta.url).href
)) as { RESULT_MARKER: string }
const SUPERVISOR = join(import.meta.dirname, '..', 'scripts/lib/post-merge-p0-widen.mts')
const ROOT = mkdtempSync(join(tmpdir(), 'p0-widen-plan-fault-'))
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
  fault: 'kernel-manifest' | 'prompt-file'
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
  const manifest = opts.fault === 'kernel-manifest' ? '{ truncated' : '{"files":[]}\n'
  writeFileSync(join(repo, 'scripts', 'kernel-manifest.json'), manifest)
  writeFileSync(join(repo, 'scripts', 'lib', 'app-a.mts'), 'export {}\n')
  git(repo, 'init', '-q', '-b', 'main')
  git(repo, 'config', 'user.email', 't@example.invalid')
  git(repo, 'config', 'user.name', 't')
  git(repo, 'config', 'commit.gpgsign', 'false')
  git(repo, 'add', '.')
  git(repo, 'commit', '-q', '-m', 'base')
  for (const s of opts.branches) git(repo, 'branch', `agents/${s.replace('<id>', id)}`)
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

for (const fault of ['kernel-manifest', 'prompt-file'] as const) {
  test(`widen plan: unreadable ${fault} is a retryable fault, not p0_needs_owner`, () => {
    const r = run({
      fault,
      branches: [],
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
