/**
 * An orphan auto-repair is bound to the ticket generation it was dispatched for (merge-train-repair-binding.mts):
 * once an operator drops the ticket, the repair's enqueue (the `enqueue` CLI spawned with the dispatch env, and the
 * kovo-dispatch merge train) is refused and ledgered; a manual enqueue after the drop still re-arms the branch, and
 * a repair of a ticket that is merely still failed re-arms it as before.
 */
import { after, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LIB = join(REPO_ROOT, 'scripts', 'lib')
const QUEUE_CLI = join(LIB, 'merge-train-queue.mjs')
const q = await import(pathToFileURL(QUEUE_CLI).href)
const sweep = await import(pathToFileURL(join(LIB, 'merge-train-orphan-sweep.mts')).href)
const binding = await import(pathToFileURL(join(LIB, 'merge-train-repair-binding.mts')).href)
const ledger = await import(pathToFileURL(join(LIB, 'post-merge-review-ledger.mts')).href)

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
const tmp = (prefix: string) => {
  const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  roots.push(d)
  return d
}
const BRANCH = 'agents/drop-binding'

function git(repo: string, args: string[]): string {
  const env = {
    ...process.env,
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t.local',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
  }
  const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8', env })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout.trim()
}

/** A repo with `main` and BRANCH at a failed head `failed` plus the repair's commit `repaired`. */
function fixture() {
  const repo = tmp('kovo-repair-binding-repo-')
  const state = tmp('kovo-repair-binding-state-')
  git(repo, ['init', '-q', '-b', 'main'])
  git(repo, ['commit', '-q', '--allow-empty', '-m', 'base'])
  git(repo, ['checkout', '-q', '-b', BRANCH])
  // A real file change: the unleased ticket's repair lease is derived from the branch diff.
  writeFileSync(join(repo, 'work.txt'), 'work\n')
  git(repo, ['add', 'work.txt'])
  git(repo, ['commit', '-q', '-m', 'work'])
  const failed = git(repo, ['rev-parse', 'HEAD'])
  writeFileSync(join(repo, 'work.txt'), 'repaired\n')
  git(repo, ['commit', '-q', '-am', 'repair'])
  const repaired = git(repo, ['rev-parse', 'HEAD'])
  const env = {
    ...process.env,
    KOVO_STATE_DIR: seedThisHostTrainRecord(state),
    KOVO_GATE_STATE_DIR: state,
  }
  const file = q.queuePath(env)
  q.enqueueBranch({ branch: BRANCH, sha: failed }, { file })
  const reason = 'conflict'
  q.markFailed(BRANCH, failed, {
    file,
    status: 'CONFLICT_DEFERRED',
    reason,
    mainSha: 'c'.repeat(40),
  })
  return { repo, env, file, failed, repaired }
}

/** One real sweep dispatch (spawn injected): the launch env the repair job runs with. */
function dispatchRepair(f: ReturnType<typeof fixture>) {
  const launches: { env: Record<string, string | undefined> }[] = []
  const jobs = sweep.sweepOrphanRepairs({
    file: f.file,
    env: f.env,
    repo: f.repo,
    intervalMs: 60_000,
    say: () => {},
    processTable: () => [],
    acquireClaim: () => ({ release() {} }),
    kernelDiff: () => [],
    spawnDispatch: (l: { env: Record<string, string | undefined> }) => (launches.push(l), 4242),
  })
  assert.equal(jobs.length, 1)
  const ticket = q.readQueue(f.file).entries.find((e: { branch: string }) => e.branch === BRANCH)
  const bound = JSON.parse(String(launches[0].env[binding.ORPHAN_REPAIR_BINDING_ENV]))
  assert.deepEqual(bound, { branch: BRANCH, dispatchedAt: ticket.orphanRepairAt })
  return launches[0].env
}

const ticketOf = (file: string) =>
  q.readQueue(file).entries.find((e: { branch: string }) => e.branch === BRANCH)
const refusals = (env: NodeJS.ProcessEnv) => {
  const path = join(ledger.resolveStateDir(env), 'dispatch-rejections.jsonl')
  if (!existsSync(path)) return []
  return readFileSync(path, 'utf8')
    .split('\n')
    .filter(Boolean)
    .map(l => JSON.parse(l))
    .filter(r => r.reason === binding.REPAIR_ENQUEUE_REFUSED)
}
const cliEnqueue = (f: ReturnType<typeof fixture>, env: Record<string, string | undefined>) =>
  spawnSync(
    process.execPath,
    [
      QUEUE_CLI,
      'enqueue',
      '--branch',
      BRANCH,
      '--sha',
      f.repaired,
      '--skip-check',
      '--repo',
      f.repo,
    ],
    { encoding: 'utf8', env, timeout: 20_000 },
  )

test('a repair enqueue after an operator drop is refused and ledgered; a manual enqueue still re-arms', () => {
  const f = fixture()
  const repairEnv = dispatchRepair(f)
  assert.equal(q.dropBranch(BRANCH, 'superseded: keep main', f.file), 1)

  const refused = cliEnqueue(f, repairEnv)
  assert.equal(refused.status, 1, refused.stderr)
  assert.match(refused.stderr, /REPAIR_ENQUEUE_REFUSED branch=agents\/drop-binding/)
  const t = ticketOf(f.file)
  assert.deepEqual([t.state, t.status, t.sha], ['superseded', 'DROPPED', f.failed])
  const recs = refusals(f.env)
  assert.equal(recs.length, 1)
  assert.equal(recs[0].branch, BRANCH)
  assert.equal(recs[0].sha, f.repaired)
  assert.match(recs[0].message, /superseded\/DROPPED .* keep main/)

  const manual = cliEnqueue(f, f.env) // a human / room enqueue carries no binding
  assert.equal(manual.status, 0, manual.stderr)
  const re = ticketOf(f.file)
  assert.deepEqual([re.state, re.sha], ['queued', f.repaired])
  assert.equal(refusals(f.env).length, 1)
})

test('the kovo-dispatch merge train of a dropped repair settles DROPPED without enqueueing', async () => {
  const f = fixture()
  const repairEnv = dispatchRepair(f)
  q.dropBranch(BRANCH, 'superseded: keep main', f.file)
  const says: string[] = []
  const train = q.createDagMergeTrain({
    repo: f.repo,
    env: repairEnv,
    say: (l: string) => says.push(l),
    lockTimeoutMs: 1000,
    lockPollMs: 10,
  })
  const r = await train.enqueue(BRANCH, { stream: 'drop-binding' })
  assert.equal(r.status, 'DROPPED')
  assert.equal(r.exit, 1)
  assert.match(r.line, /repair enqueue refused/)
  assert.ok(!says.some(l => l.includes('MERGE_ENQUEUED')), says.join('\n'))
  assert.equal(ticketOf(f.file).state, 'superseded')
  assert.equal(refusals(f.env).length, 1)
})

test('a bound repair of a ticket that is still failed (never dropped) re-arms it', () => {
  const f = fixture()
  const repairEnv = dispatchRepair(f)
  const repairBinding = binding.repairBindingFor(repairEnv, BRANCH)
  const r = q.enqueueBranch({ branch: BRANCH, sha: f.repaired, repairBinding }, { file: f.file })
  assert.equal(r.enqueued, true)
  assert.equal(r.refused, undefined)
  assert.equal(binding.repairBindingFor(repairEnv, 'agents/other'), null) // bound to its own branch only
  assert.throws(
    () => binding.repairBindingFor({ [binding.ORPHAN_REPAIR_BINDING_ENV]: '{"branch":"x"}' }, 'x'),
    /malformed/,
  )
})
