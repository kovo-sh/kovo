/**
 * QA f79484f9e P1 (createDagMergeTrain.reenqueue): a dispatcher's auto-repair remerge is bound to the ticket
 * generation its train enqueued (`remergeBinding`, the same under-the-lock park re-check an orphan repair's binding
 * gets, merge-train-repair-binding.mts). An operator drop landing while the repair ran is never revived: the remerge
 * settles DROPPED and is ledgered. Controls: a still-failed ticket re-arms and a park that predates the binding does
 * not refuse it. Hermetic: temp repo + queue state dir.
 */
import { after, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { branchLaneFacts } from '../scripts/lib/merge-train-git-facts.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const LIB = join(resolve(dirname(fileURLToPath(import.meta.url)), '..'), 'scripts', 'lib')
const q = {
  ...(await import(pathToFileURL(join(LIB, 'merge-train-queue-store.mts')).href)),
  ...(await import(pathToFileURL(join(LIB, 'merge-train-settlement.mts')).href)),
  ...(await import(pathToFileURL(join(LIB, 'merge-train-dag-train.mts')).href)),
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
const BRANCH = 'agents/remerge-drop'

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

/** BRANCH failed at `failed`; the dispatcher's auto-repair then committed `repaired` on it. */
function fixture() {
  const repo = tmp('kovo-remerge-drop-repo-')
  const state = tmp('kovo-remerge-drop-state-')
  git(repo, ['init', '-q', '-b', 'main'])
  git(repo, ['commit', '-q', '--allow-empty', '-m', 'base'])
  git(repo, ['checkout', '-q', '-b', BRANCH])
  writeFileSync(join(repo, 'work.txt'), 'work\n')
  git(repo, ['add', 'work.txt'])
  git(repo, ['commit', '-q', '-m', 'work'])
  const failed = git(repo, ['rev-parse', 'HEAD'])
  writeFileSync(join(repo, 'work.txt'), 'repaired\n')
  git(repo, ['commit', '-q', '-am', 'repair'])
  const repaired = git(repo, ['rev-parse', 'HEAD'])
  const env: Record<string, string | undefined> = {
    ...process.env,
    KOVO_STATE_DIR: seedThisHostTrainRecord(state),
    KOVO_GATE_STATE_DIR: state,
  }
  delete env[binding.ORPHAN_REPAIR_BINDING_ENV] // the dispatcher's own repair round: no orphan binding
  const file = q.queuePath(env)
  q.enqueueBranch({ branch: BRANCH, sha: failed }, { file })
  q.markFailed(BRANCH, failed, {
    file,
    status: 'GATE_FAILED',
    reason: 'red',
    mainSha: 'c'.repeat(40),
  })
  return { repo, env, file, failed, repaired }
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

test(
  'a remerge after an operator drop settles DROPPED and never revives the ticket',
  { timeout: 10_000 },
  async () => {
    const f = fixture()
    const says: string[] = []
    const train = q.createDagMergeTrain({
      repo: f.repo,
      env: f.env,
      say: (l: string) => says.push(l),
      lockTimeoutMs: 1000,
      lockPollMs: 10,
    })
    // The operator drops the failed ticket while the dispatcher's auto-repair runs.
    assert.equal(q.dropBranch(BRANCH, 'superseded: keep main', f.file), 1)
    const r = await train.remerge(BRANCH, null)
    assert.equal(r.status, 'DROPPED', says.join('\n'))
    assert.equal(r.exit, 1)
    assert.ok(!says.some(l => l.includes('MERGE_ENQUEUED')), says.join('\n'))
    const t = ticketOf(f.file)
    assert.deepEqual([t.state, t.status, t.sha], ['superseded', 'DROPPED', f.failed])
    const recs = refusals(f.env)
    assert.equal(recs.length, 1)
    assert.deepEqual([recs[0].branch, recs[0].sha], [BRANCH, f.repaired])
    assert.match(recs[0].message, /superseded\/DROPPED .* keep main/)
  },
)

test('a remerge binding re-arms a still-failed ticket; a park older than the binding never refuses it', () => {
  const f = fixture()
  const since = new Date().toISOString()
  const remergeBinding = { branch: BRANCH, dispatchedAt: since }
  const ok = q.enqueueBranch({ branch: BRANCH, sha: f.repaired, remergeBinding }, { file: f.file })
  assert.deepEqual([ok.enqueued, ok.refused], [true, undefined])
  // A drop the binding post-dates (parked before this train enqueued the generation) does not refuse it.
  const g = fixture()
  q.dropBranch(BRANCH, 'old drop', g.file)
  const later = { branch: BRANCH, dispatchedAt: new Date(Date.now() + 60_000).toISOString() }
  const r = q.enqueueBranch(
    { branch: BRANCH, sha: g.repaired, remergeBinding: later },
    { file: g.file },
  )
  assert.equal(r.enqueued, true)
  // Exclusive with the orphan repair binding.
  assert.throws(
    () =>
      q.enqueueBranch(
        { branch: BRANCH, sha: g.repaired, remergeBinding, repairBinding: remergeBinding },
        { file: g.file },
      ),
    /exclusive/,
  )
})

test('the ticket a dispatcher enqueues carries every lane fact of its head', async () => {
  const f = fixture()
  let ticket: Record<string, unknown> | null = null
  const train = q.createDagMergeTrain({
    repo: f.repo,
    env: f.env,
    say: (l: string) => {
      if (!l.includes('MERGE_ENQUEUED')) return
      ticket = ticketOf(f.file)
      q.dropBranch(BRANCH, 'seen', f.file) // ends the landing wait
    },
    lockTimeoutMs: 1000,
    lockPollMs: 10,
  })
  await train.remerge(BRANCH, null)
  const facts = branchLaneFacts(f.repo, 'main', f.repaired)
  assert.equal(facts.needsDocker, false)
  const unread = branchLaneFacts(f.repo, 'main', 'e'.repeat(40))
  assert.equal(unread.needsDocker, null, 'a diff git cannot read is unknown, never a guess')
  for (const [name, value] of Object.entries(facts).filter(([n]) => n !== 'trainTooling'))
    assert.deepEqual(ticket?.[name], value, name)
})
