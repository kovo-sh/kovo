/**
 * QA b6536c6c8 P2 (createDagMergeTrain.enqueueTip + the `enqueue` CLI): only a real refusal of an enqueue is a
 * REPAIR_ENQUEUE_REFUSED ledger row that settles the node DROPPED (merge-train-enqueue-refusal.mts). A first enqueue
 * whose SHA another branch's ticket already carries is no refusal: in flight, the waiter keeps and follows the live
 * ticket (no new ticket, no ledger row); landed, it settles NOOP. Control: an orphan repair's bound enqueue over an
 * operator drop is still ledgered and DROPPED. Hermetic: temp repo + queue state dir; the CLI case spawns the real
 * scripts/lib/merge-train-queue.mjs.
 */
import { after, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LIB = join(ROOT, 'scripts', 'lib')
const q = {
  ...(await import(pathToFileURL(join(LIB, 'merge-train-queue-store.mts')).href)),
  ...(await import(pathToFileURL(join(LIB, 'merge-train-dag-train.mts')).href)),
  ...(await import(pathToFileURL(join(LIB, 'merge-train-queue.mjs')).href)),
  ...(await import(pathToFileURL(join(LIB, 'merge-train-settlement.mts')).href)),
}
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
const BRANCH = 'agents/refusal-new'
const HOLDER = 'agents/refusal-holder'
const GIT_ENV = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t.local',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

function git(repo: string, args: string[]): string {
  const r = spawnSync('git', ['-C', repo, ...args], {
    encoding: 'utf8',
    env: { ...process.env, ...GIT_ENV },
  })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout.trim()
}

/** BRANCH and HOLDER both point at one work commit `sha` on top of main. */
function fixture() {
  const repo = tmp('kovo-refusal-ledger-repo-')
  const state = tmp('kovo-refusal-ledger-state-')
  git(repo, ['init', '-q', '-b', 'main'])
  git(repo, ['commit', '-q', '--allow-empty', '-m', 'base'])
  git(repo, ['checkout', '-q', '-b', BRANCH])
  writeFileSync(join(repo, 'work.txt'), 'work\n')
  git(repo, ['add', 'work.txt'])
  git(repo, ['commit', '-q', '-m', 'work'])
  const sha = git(repo, ['rev-parse', 'HEAD'])
  git(repo, ['branch', HOLDER, sha])
  const env: Record<string, string | undefined> = {
    ...process.env,
    KOVO_STATE_DIR: seedThisHostTrainRecord(state),
    KOVO_GATE_STATE_DIR: state,
  }
  delete env[binding.ORPHAN_REPAIR_BINDING_ENV]
  const file = q.queuePath(env)
  return { repo, state, env, file, sha }
}

type F = ReturnType<typeof fixture>
const ticketOf = (f: F, branch: string) =>
  q.readQueue(f.file).entries.find((e: { branch: string }) => e.branch === branch)
const refusals = (env: NodeJS.ProcessEnv) => {
  const path = join(ledger.resolveStateDir(env), 'dispatch-rejections.jsonl')
  if (!existsSync(path)) return []
  return readFileSync(path, 'utf8')
    .split('\n')
    .filter(Boolean)
    .map(l => JSON.parse(l))
    .filter(r => r.reason === binding.REPAIR_ENQUEUE_REFUSED)
}
const trainOf = (f: F, says: string[], env = f.env) =>
  q.createDagMergeTrain({
    repo: f.repo,
    env,
    say: (l: string) => says.push(l),
    lockTimeoutMs: 5000,
    lockPollMs: 10,
  })
const OPTS = { stream: 'refusal-new', preflightVerified: false, priority: 'normal' }

test('a first enqueue of a SHA in flight on another ticket keeps and follows the live ticket', async () => {
  const f = fixture()
  q.enqueueBranch({ branch: HOLDER, sha: f.sha, nonKernel: true }, { file: f.file })
  assert.deepEqual(
    q.dequeueReadyBatch({ file: f.file, soloSlots: 16 }).map((e: { branch: string }) => e.branch),
    [HOLDER],
  )
  // A red lock parks the waiter on polls (no sweep kick); the holder then lands.
  writeFileSync(join(f.state, 'main-red.lock'), `locked_at=2026-12-19T00:00:00Z\nsha=${f.sha}\n`)
  const says: string[] = []
  const pending = trainOf(f, says).enqueue(BRANCH, OPTS)
  setTimeout(() => q.markLanded(HOLDER, f.sha, { file: f.file, landedSha: f.sha }), 100)
  const r = await pending
  assert.deepEqual([r.status, r.exit], ['MERGED', 0], says.join('\n'))
  assert.ok(
    says.some(l => l.includes(`MERGE_SAME_SHA_LIVE`) && l.includes(HOLDER)),
    says.join('\n'),
  )
  assert.equal(ticketOf(f, BRANCH), undefined, 'no second ticket for the same commit')
  assert.equal(ticketOf(f, HOLDER).state, 'landed')
  assert.deepEqual(refusals(f.env), [])
})

test('a first enqueue of a SHA another ticket already landed settles NOOP, unledgered', async () => {
  const f = fixture()
  q.enqueueBranch({ branch: HOLDER, sha: f.sha, nonKernel: true }, { file: f.file })
  q.dequeueReadyBatch({ file: f.file, soloSlots: 16 })
  q.markLanded(HOLDER, f.sha, { file: f.file, landedSha: f.sha })
  const says: string[] = []
  const r = await trainOf(f, says).enqueue(BRANCH, OPTS)
  assert.deepEqual([r.status, r.exit], ['NOOP', 0], says.join('\n'))
  assert.match(r.line, new RegExp(`already landed via ${HOLDER}`))
  assert.deepEqual(refusals(f.env), [])
})

test('control: an orphan repair enqueue over an operator drop is still ledgered and DROPPED', async () => {
  const f = fixture()
  const dispatchedAt = new Date(Date.now() - 60_000).toISOString()
  q.enqueueBranch({ branch: BRANCH, sha: f.sha }, { file: f.file })
  assert.equal(q.dropBranch(BRANCH, 'operator: not wanted', f.file), 1)
  const env = binding.repairBindingEnv(f.env, { branch: BRANCH, dispatchedAt })
  const says: string[] = []
  const r = await trainOf(f, says, env).enqueue(BRANCH, OPTS)
  assert.deepEqual([r.status, r.exit], ['DROPPED', 1], says.join('\n'))
  const recs = refusals(f.env)
  assert.equal(recs.length, 1)
  assert.match(recs[0].message, /operator: not wanted/)
})

test('the enqueue CLI: a SHA already landed on another ticket exits 0 with no ledger row', () => {
  const f = fixture()
  q.enqueueBranch({ branch: HOLDER, sha: f.sha, nonKernel: true }, { file: f.file })
  q.dequeueReadyBatch({ file: f.file, soloSlots: 16 })
  q.markLanded(HOLDER, f.sha, { file: f.file, landedSha: f.sha })
  const cli = join(LIB, 'merge-train-queue.mjs')
  const args = [
    cli,
    'enqueue',
    '--branch',
    BRANCH,
    '--sha',
    f.sha,
    '--skip-check',
    '--repo',
    f.repo,
  ]
  const r = spawnSync(process.execPath, args, {
    cwd: f.repo,
    env: { ...f.env, ...GIT_ENV },
    encoding: 'utf8',
    timeout: 20_000,
  })
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  assert.match(r.stdout, /same_sha_landed/)
  assert.deepEqual(refusals(f.env), [])
})
