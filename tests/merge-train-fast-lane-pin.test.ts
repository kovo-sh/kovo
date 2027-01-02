/**
 * infra-eb937ab9d9: the operator fast lane lands exactly the head that was checked. The docs-lane enqueue checked the
 * ticket SHA; merge-batch runs `--pin <branch>=<that sha>`, and a branch whose tip moved after the check (while the
 * fast lane waited out a busy flock) never lands: it is skipped STALE_HEAD and its ticket stays queued for the train.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import * as trainQueue from '../scripts/lib/merge-train-queue.mjs'
import { enqueueBranch, readQueue } from '../scripts/lib/merge-train-queue-store.mts'
import { type FastLaneDeps, runFastLane } from '../scripts/lib/merge-train-stall.mts'
import { branchAdmission } from '../scripts/lib/merge-train-operator.mts'

const DAEMON = fileURLToPath(new URL('../scripts/merge-queue-daemon.mjs', import.meta.url))
const BRANCH = 'agents/docs'
const CHECKED = 'a'.repeat(40)
const MOVED = 'd'.repeat(40)

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'fast-lane-pin-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'merge-train-queue.json')
  return { dir, file }
}

/** Fast-lane deps over a real queue file; `tip()` is the branch's live head, `landed` records merge-batch pins. */
function deps(file: string, tip: () => string, over: Partial<FastLaneDeps> = {}) {
  const landed: { branch: string; pin: string }[] = []
  const logs: string[] = []
  const d: FastLaneDeps = {
    acquireLock: () => ({ release: () => {} }),
    lockOwnerPid: () => null,
    lockWaitMs: 60_000,
    announceWait: () => {},
    endWait: () => {},
    redLocked: () => false,
    onBase: () => null,
    branchHead: tip,
    runMergeBatch: (branch, pin) => (landed.push({ branch, pin }), { status: 'MERGED', sha: pin }),
    admission: branch => branchAdmission(readQueue(file), branch),
    settleTicket: () => ({ kind: 'none' }),
    now: Date.now,
    sleep: async () => {},
    log: l => logs.push(l),
    persist: () => {},
    ...over,
  }
  return { d, landed, logs }
}

test('the fast lane runs merge-batch pinned to the checked ticket sha', async t => {
  const f = fixture(t)
  enqueueBranch(
    { branch: BRANCH, sha: CHECKED, docsOnly: true, gateLane: 'scoped' },
    { file: f.file },
  )
  const lane = deps(f.file, () => CHECKED)
  assert.equal(await runFastLane([BRANCH], lane.d), 0)
  assert.deepEqual(lane.landed, [{ branch: BRANCH, pin: CHECKED }])
})

test('a tip that moved while the fast lane waited for the flock never lands', async t => {
  const f = fixture(t)
  enqueueBranch(
    { branch: BRANCH, sha: CHECKED, docsOnly: true, gateLane: 'scoped' },
    { file: f.file },
  )
  let tip = CHECKED
  let probes = 0
  const lane = deps(f.file, () => tip, {
    acquireLock: () => (probes++ === 0 ? null : { release: () => {} }),
    sleep: async () => {
      tip = MOVED // a push lands on the branch during the wait
    },
  })
  assert.equal(await runFastLane([BRANCH], lane.d), 1)
  assert.deepEqual(lane.landed, [], lane.logs.join('\n'))
  assert.ok(
    lane.logs.some(l => l.includes(`branch=${BRANCH} status=STALE_HEAD`)),
    lane.logs.join('\n'),
  )
  assert.equal(readQueue(f.file).entries.find(e => e.branch === BRANCH)?.state, 'queued')
})

test('real daemon --fast-lane skips a branch whose tip moved past its ticket sha', t => {
  const f = fixture(t)
  const state = join(f.dir, 'state')
  const repo = join(f.dir, 'repo')
  mkdirSync(state)
  mkdirSync(repo)
  const env: NodeJS.ProcessEnv = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_)/.test(k)),
    ),
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(f.dir, 'tmp'),
    KOVO_MERGE_NO_PUSH: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@example.invalid',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@example.invalid',
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '.')
  git('commit', '-q', '-m', 'base')
  git('switch', '-q', '-c', BRANCH)
  writeFileSync(join(repo, 'README.md'), 'checked\n')
  git('commit', '-q', '-am', 'checked docs')
  const checked = git('rev-parse', 'HEAD')
  enqueueBranch(
    { branch: BRANCH, sha: checked, docsOnly: true, gateLane: 'scoped' },
    { file: join(state, 'merge-train-queue.json'), env },
  )
  writeFileSync(join(repo, 'README.md'), 'moved\n')
  git('commit', '-q', '-am', 'moved after the check')
  git('switch', '-q', 'main')
  const mainBefore = git('rev-parse', 'main')

  const r = spawnSync(
    process.execPath,
    [DAEMON, '--fast-lane', BRANCH, '--repo', repo, '--no-push'],
    {
      cwd: repo,
      env,
      encoding: 'utf8',
    },
  )
  const out = `${r.stdout}\n${r.stderr}`
  assert.equal(r.status, 1, out)
  assert.match(out, new RegExp(`FAST_LANE branch=${BRANCH} status=STALE_HEAD sha=${checked}`))
  assert.equal(git('rev-parse', 'main'), mainBefore, 'nothing landed on main')
  const ticket = readQueue(join(state, 'merge-train-queue.json')).entries.find(
    e => e.branch === BRANCH,
  )
  assert.equal(ticket?.state, 'queued', 'the ticket stays queued for the train')
})

const X = 'agents/x'
/** Read by the claim, absent from its JSDoc type. */
const SLOTS: object = { soloSlots: 4 }

/** The docs lane starts this same fast lane by itself. Real daemon, merge-batch and queue. */
test('a head whose fast-lane gate failed does not share the next group', t => {
  const dir = mkdtempSync(join(tmpdir(), 'rv-pilot-fast-lane-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [state, repo] = [join(dir, 'state'), join(dir, 'repo')]
  mkdirSync(state)
  mkdirSync(repo)
  const env: NodeJS.ProcessEnv = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_|NODE_TEST)/.test(k)),
    ),
    ...{ KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state, KOVO_TMPDIR: join(dir, 'tmp') },
    ...{ KOVO_MERGE_NO_PUSH: '1', KOVO_NO_OPUS_REVIEW: '1', KOVO_NO_REMOTE_SYNC: '1' },
    ...{ KOVO_MERGE_WARM_SLOTS: '0', KOVO_MERGE_BATCH_GATE_CMD: 'echo "not ok 1"; exit 1' },
    KOVO_COMPUTE_POOL: JSON.stringify({ nodes: ['local'] }),
    ...{ GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' },
    ...{ GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.invalid' },
    ...{ GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@example.invalid' },
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  mkdirSync(join(repo, 'scripts'))
  const manifest = '{"version":1,"files":["src/server/kernel/k.ts"]}\n'
  writeFileSync(join(repo, 'scripts/kernel-manifest.json'), manifest)
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '.')
  git('commit', '-q', '-m', 'base')
  git('switch', '-q', '-c', X)
  writeFileSync(join(repo, 'README.md'), 'changed\n')
  git('commit', '-q', '-am', 'docs')
  const sha = git('rev-parse', 'HEAD')
  git('switch', '-q', 'main')
  const file = join(state, 'merge-train-queue.json')
  enqueueBranch({ branch: X, sha, nonKernel: true }, { file, env })

  const args = [DAEMON, '--fast-lane', X, '--repo', repo, '--no-push', '--remote-gate', 'local']
  const r = spawnSync(process.execPath, args, { cwd: repo, env, encoding: 'utf8' })
  const out = `${r.stdout}\n${r.stderr}`
  assert.match(out, /FAST_LANE branch=agents\/x status=GATE_FAILED/, out)
  assert.equal(readQueue(file).entries[0]?.state, 'queued', 'control: the train claims it next')

  for (const [k, branch] of ['agents/v1', 'agents/v2'].entries())
    enqueueBranch({ branch, sha: String(k + 1).repeat(40), nonKernel: true }, { file, env })
  const claimed = (trainQueue.dequeueReadyBatch({ file, ...SLOTS }) as { branch: string }[]).map(
    c => c.branch,
  )
  assert.ok(!claimed.includes(X) || claimed.length === 1, `claimed together: ${claimed.join(', ')}`)
})
