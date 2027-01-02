/**
 * Same-SHA dedup over a reverted landing: `agents/x` landed, turned main red and was reverted, so red-revert re-opened
 * its ticket as failed / REVERTED_RED (`landedSha` kept). Its commit is still in main's history, so enqueueing that
 * commit under another branch name can only settle a NOOP: the reverted change must never be reported landed, and the
 * ticket that drives its repair must stay open.
 * Real git repo, queue file, enqueue CLI, red-revert re-open, merge-batch and settlement; no gate ever runs.
 * Control: a commit that only failed its gate (never landed) still moves to the new branch name.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { settleOwedReopen } from '../scripts/lib/merge-train-red-revert.mts'
import {
  RED_REVERT_RECORD_SCHEMA,
  writeRedRevertRecord,
} from '../scripts/lib/merge-train-red-revert-record.mts'
import { dropBranch, enqueueBranch, readQueue } from '../scripts/lib/merge-train-queue-store.mts'
import {
  applyBatchResults,
  markFailed,
  markLanded,
} from '../scripts/lib/merge-train-settlement.mts'

const script = (path: string) => new URL(`../scripts/${path}`, import.meta.url)
const { dequeueReadyBatch } = await import(script('lib/merge-train-queue.mjs').href)
const { runMergeBatch } = await import(script('merge-batch.mjs').href)
const FIRST = 'agents/x'
const RENAMED = 'agents/x-r2'

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-same-sha-reverted-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const stateDir = join(root, 'state')
  const file = join(stateDir, 'merge-train-queue.json')
  mkdirSync(repo)
  mkdirSync(stateDir)
  const host = { host: hostname(), ssh: 'train', repo }
  writeFileSync(join(stateDir, 'merge-train-host.json'), JSON.stringify(host))
  const env: Record<string, string | undefined> = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_)/.test(k)),
    ),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@example.test',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@example.test',
    KOVO_STATE_DIR: stateDir,
    KOVO_GATE_STATE_DIR: stateDir,
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'keep.txt'), 'keep\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  git('checkout', '-q', '-b', FIRST)
  writeFileSync(join(repo, 'feature.txt'), 'feature\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'feature')
  const sha = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  git('branch', RENAMED, sha)
  enqueueBranch({ branch: FIRST, sha }, { file, env })
  const ticket = (branch: string) => {
    const e = readQueue(file).entries.find(x => x.branch === branch)
    return e ? `${e.state}/${e.status}` : 'none'
  }
  return { repo, stateDir, file, env, git, sha, ticket }
}

/** `agents/x` lands, then main carries its revert and the red-revert re-opens its ticket. */
function landThenRevert(f: ReturnType<typeof fixture>) {
  const { git, sha, file, stateDir } = f
  git('merge', '-q', '--no-ff', '-m', `Merge ${FIRST}`, FIRST)
  const landing = git('rev-parse', 'HEAD')
  assert.ok(markLanded(FIRST, sha, { file, landedSha: landing }))
  git('revert', '--no-edit', '-m', '1', landing)
  const reverted = git('rev-parse', 'HEAD')
  const at = new Date().toISOString()
  writeRedRevertRecord(stateDir, {
    schema: RED_REVERT_RECORD_SCHEMA,
    lockKey: 'k',
    lockId: 'rl-1',
    source: 'merge_batch_main_red',
    redSha: landing,
    tests: ['tests/x.test.ts'],
    at,
    outcome: 'REVERTED',
    culprit: landing,
    revertBranch: 'agents/revert-x',
    revertSha: reverted,
    landedSha: reverted,
    ticket: { kind: 'owed', branch: FIRST, sha, reason: 'reverted' },
    ...{ joined: [], head: landing, searched: [], settled: [] },
  })
  const io = { repo: f.repo, base: 'main', push: false, stateDir, queueFile: file }
  assert.ok(settleOwedReopen({ ...io, now: () => at, log: () => {} }))
  const e = readQueue(file).entries.find(x => x.branch === FIRST)
  assert.deepEqual([e?.state, e?.status, e?.landedSha], ['failed', 'REVERTED_RED', landing])
}

/** One consumer turn over whatever is claimable: claim, real merge-batch at the claimed SHA, settle. */
async function consume(f: ReturnType<typeof fixture>): Promise<void> {
  const { repo, stateDir, file, env, git } = f
  const holdFacts = null
  const claimed = dequeueReadyBatch({ file, env, holdFacts }) as { branch: string; sha: string }[]
  if (!claimed.length) return
  const neverGated = async () => assert.fail('a head already in main history is never gated')
  const summary = await runMergeBatch(
    {
      ...{ repo, stateDir, base: 'main', remoteGate: 'off', push: false, opusReview: false },
      branches: claimed.map(c => c.branch),
      pins: Object.fromEntries(claimed.map(c => [c.branch, c.sha])),
    },
    { gate: neverGated, kernelReview: () => ({ ok: true }), skipSync: true },
  )
  applyBatchResults(claimed, summary.results, { file, mainSha: git('rev-parse', 'main') })
}

test('a reverted landing re-enqueued under a new branch name is never settled landed', async t => {
  const f = fixture(t)
  landThenRevert(f)
  const enqueue = (branch: string) => {
    const cli = fileURLToPath(script('lib/merge-train-queue.mjs'))
    const args = [cli, 'enqueue', '--repo', f.repo, '--branch', branch]
    const o = { cwd: f.repo, encoding: 'utf8', env: f.env, timeout: 30_000 } as const
    const r = spawnSync(process.execPath, args, o)
    t.diagnostic(`enqueue ${branch} exit=${r.status}\n${r.stderr}${r.stdout}`)
    assert.match(`${r.stderr}${r.stdout}`, new RegExp(f.sha.slice(0, 12)), 'the CLI ruled on it')
    assert.equal(r.status, 1, `${branch} is refused`)
    assert.match(r.stderr, /was reverted; .*push a new commit that re-applies the change/)
    assert.doesNotMatch(r.stderr, /under a new branch name/)
  }
  enqueue(FIRST) // the reverted head under its own name: refused
  assert.equal(f.ticket(FIRST), 'failed/REVERTED_RED')
  enqueue(RENAMED)
  await consume(f)

  assert.equal(f.git('ls-tree', '--name-only', 'main', 'feature.txt'), '', 'change is not on main')
  t.diagnostic(`${FIRST}=${f.ticket(FIRST)} ${RENAMED}=${f.ticket(RENAMED)}`)
  assert.deepEqual(
    { renamedLanded: f.ticket(RENAMED).startsWith('landed'), repairTicket: f.ticket(FIRST) },
    { renamedLanded: false, repairTicket: 'failed/REVERTED_RED' },
  )
})

test('a reverted landing whose ticket was dropped since still lands under no other name', t => {
  const f = fixture(t)
  landThenRevert(f)
  assert.equal(dropBranch(FIRST, 'not needed', f.file), 1)
  const r = enqueueBranch({ branch: RENAMED, sha: f.sha }, { file: f.file, env: f.env })
  assert.equal(r.enqueued, false)
  assert.match(String(r.refused), /landed as [0-9a-f]{12} \(agents\/x\) and was reverted/)
  assert.deepEqual([f.ticket(FIRST), f.ticket(RENAMED)], ['superseded/DROPPED', 'none'])
})

test('control: a commit that failed its gate and never landed moves to the new branch name', t => {
  const f = fixture(t)
  const mainSha = f.git('rev-parse', 'main')
  markFailed(FIRST, f.sha, { file: f.file, status: 'GATE_FAILED', reason: 'red', mainSha })
  const r = enqueueBranch({ branch: RENAMED, sha: f.sha, mainSha }, { file: f.file, env: f.env })
  assert.equal(r.enqueued, true)
  assert.deepEqual([f.ticket(FIRST), f.ticket(RENAMED)], ['superseded/DROPPED', 'queued/null'])
})
