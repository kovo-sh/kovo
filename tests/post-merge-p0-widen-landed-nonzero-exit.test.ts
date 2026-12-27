/**
 * A landed P0 fix is terminal progress whatever the dispatcher exit (fix-p0-widen-landed-terminal).
 *
 * Real process end to end: the attempt supervisor (scripts/lib/post-merge-p0-widen.mts) runs a fake dispatcher that
 * prints its per-job summary row and a worker RESULT asking `LEASE_WIDEN`, then exits 1, inside a throwaway git repo.
 *
 *   (a) the train already landed `agents/fix-p0-<id>` (fast-forwarded into main, `landed` queue ticket at its tip):
 *       progressed: no `p0_attempt_failed`, no widened retry, no `p0_needs_owner`, no spent retry streak
 *   (b) the branch committed but did not land: the failed attempt is spent exactly as before (`p0_attempt_failed`)
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { closeSync, mkdirSync, mkdtempSync, openSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { p0ClaimPaths, p0DispatchLogPath } from '../scripts/lib/post-merge-p0-dispatch.mts'
import { p0RetryStreaks } from '../scripts/lib/post-merge-p0-retry-schedule.mts'
import { appendLedger, ledgerPath, readLedger } from '../scripts/lib/post-merge-review-ledger.mts'

const { RESULT_MARKER } = (await import(
  new URL('../scripts/lib/kovo-dispatch-results.mjs', import.meta.url).href
)) as { RESULT_MARKER: string }
const { enqueueBranch, markLanded, queuePath } = {
  ...(await import(new URL('../scripts/lib/merge-train-queue-store.mts', import.meta.url).href)),
  ...(await import(new URL('../scripts/lib/merge-train-settlement.mts', import.meta.url).href)),
} as {
  enqueueBranch(t: { branch: string; sha: string }, o: { file: string }): unknown
  markLanded(branch: string, sha: string, o: { file: string }): unknown
  queuePath(env: NodeJS.ProcessEnv): string
}
const SUPERVISOR = join(import.meta.dirname, '..', 'scripts/lib/post-merge-p0-widen.mts')
const ROOT = mkdtempSync(join(tmpdir(), 'p0-widen-landed-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))

const FAKE = join(ROOT, 'fake-dispatch.mjs')
writeFileSync(
  FAKE,
  [
    "import { writeFileSync } from 'node:fs'",
    'const { FAKE_JOB_LOG, FAKE_RESULT, FAKE_STREAM } = process.env',
    'writeFileSync(FAKE_JOB_LOG, FAKE_RESULT)',
    "process.stdout.write('[kovo-dispatch] start\\n')",
    'process.stdout.write(`${FAKE_STREAM} | implement | opus | local | 1 | failed | ${FAKE_JOB_LOG}\\n`)',
    "process.stdout.write('[kovo-dispatch] DAG_DONE exit=1\\n')",
    'process.exitCode = 1',
  ].join('\n'),
)

const git = (cwd: string, ...args: string[]): string => {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

let seq = 0
/** One open P0 whose `agents/fix-p0-<id>` branch committed; `landed` fast-forwards main and marks the ticket landed. */
function run(landed: boolean) {
  seq += 1
  const id = `pmr-${String(seq).padStart(12, '0')}`
  const stream = `fix-p0-${id}`
  const dir = join(ROOT, `case-${seq}`)
  const repo = join(dir, 'repo')
  const stateDir = join(dir, 'state')
  mkdirSync(repo, { recursive: true })
  mkdirSync(join(stateDir, 'merge-logs'), { recursive: true })
  const env = { ...process.env, KOVO_STATE_DIR: stateDir, KOVO_POST_MERGE_P0_AUTODISPATCH: '1' }
  git(repo, 'init', '-q', '-b', 'main')
  git(repo, 'config', 'user.email', 't@example.invalid')
  git(repo, 'config', 'user.name', 't')
  git(repo, 'config', 'commit.gpgsign', 'false')
  writeFileSync(join(repo, 'a.txt'), 'a\n')
  git(repo, 'add', '.')
  git(repo, 'commit', '-q', '-m', 'base')
  git(repo, 'checkout', '-q', '-b', `agents/${stream}`)
  writeFileSync(join(repo, 'a.txt'), 'fix\n')
  git(repo, 'commit', '-q', '-am', 'fix attempt')
  git(repo, 'checkout', '-q', 'main')
  if (landed) {
    git(repo, 'merge', '-q', '--ff-only', `agents/${stream}`)
    const tip = git(repo, 'rev-parse', `agents/${stream}`)
    const file = queuePath(env)
    enqueueBranch({ branch: `agents/${stream}`, sha: tip }, { file })
    markLanded(`agents/${stream}`, tip, { file })
  }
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
  const text = 'gate red after landing\nLEASE_WIDEN: scripts/lib/app-b.mts\n'
  const child = spawnSync(
    process.execPath,
    [SUPERVISOR, '--id', id, '--state-dir', stateDir, '--', FAKE],
    {
      cwd: repo,
      stdio: ['ignore', fd, fd],
      env: {
        ...env,
        FAKE_JOB_LOG: join(stateDir, 'job.log'),
        FAKE_RESULT: `${RESULT_MARKER}${Buffer.from(text).toString('base64')}\n`,
        FAKE_STREAM: stream,
      },
    },
  )
  closeSync(fd)
  const records = readLedger(ledger).records.filter(r => 'id' in r && r.id === id)
  return { id, stream, status: child.status, records, ledger }
}

test('a landed fix whose dispatcher exits 1 is progress: no failed attempt, widen, owner error or retry', () => {
  const r = run(true)
  assert.equal(r.status, 1)
  const kinds = r.records.map(x => x.kind)
  assert.ok(!kinds.includes('p0_attempt_failed'), `unexpected p0_attempt_failed: ${kinds}`)
  assert.ok(!kinds.includes('p0_needs_owner'), `unexpected p0_needs_owner: ${kinds}`)
  assert.ok(!kinds.includes('p0_attempt_fault'), `unexpected p0_attempt_fault: ${kinds}`)
  const claims = r.records.filter(x => x.kind === 'p0_claimed')
  assert.deepEqual(
    claims.map(x => ('stream' in x ? x.stream : null)),
    [r.stream],
  )
  assert.equal(p0RetryStreaks(readLedger(r.ledger).records).get(r.id)?.failures ?? 0, 0)
})

test('an unlanded commit whose dispatcher exits 1 still spends a failed attempt', () => {
  const r = run(false)
  assert.equal(r.status, 1)
  const failed = r.records.filter(x => x.kind === 'p0_attempt_failed')
  assert.equal(failed.length, 1)
  assert.equal(p0RetryStreaks(readLedger(r.ledger).records).get(r.id)?.failures, 1)
})
