/**
 * Dead and stale operator holds (scripts/lib/merge-train-hold-sweep.mts): each consumer tick (`dequeueReadyBatch`,
 * under the queue flock) releases a hold whose target or held branch already settled, expires a 72 h hold whose
 * target is dead, and never touches a hold whose target is still queued. `merge-queue-daemon --status` (real process)
 * reports a > 24 h dead-target hold as HOLD_STALE.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const q = {
  ...(await import(
    pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue-store.mts')).href
  )),
  ...(await import(
    pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue-store.mts')).href
  )),
  ...(await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href)),
  ...(await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-settlement.mts')).href)),
}
const hs = await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-hold-sweep.mts')).href
)
const DAEMON = join(ROOT, 'scripts', 'merge-queue-daemon.mjs')

const HOUR = 3_600_000
const X = 'agents/held-x'
const Y = 'agents/target-y'
type Entry = { branch: string; state: string; updatedAt?: string }
type Doc = { entries: Entry[]; holds?: { branch: string; at: string }[] }

function queueWithHold(t: TestContext, dir?: string): { file: string; at: number } {
  const root = dir ?? mkdtempSync(join(tmpdir(), 'kovo-mtq-stale-holds-'))
  if (!dir) t.after(() => rmSync(root, { recursive: true, force: true }))
  const file = join(root, 'merge-train-queue.json')
  q.enqueueBranch({ branch: X, sha: 'a'.repeat(40) }, { file })
  q.setHold(X, Y, 'waits on y', file)
  return { file, at: Date.parse(q.readQueue(file).holds[0].at) }
}
const facts = (nowMs: number, o: { onMain?: boolean; dispatcher?: boolean } = {}) => ({
  nowMs,
  tipOnMain: () => o.onMain ?? false,
  liveDispatcher: () => o.dispatcher ?? false,
})
const tick = (file: string, holdFacts: unknown) =>
  q.dequeueReadyBatch({ file, soloSlots: 4, holdFacts }).map((e: Entry) => e.branch)
const holds = (file: string) => (q.readQueue(file) as Doc).holds ?? []
const setState = (file: string, branch: string, state: string) =>
  q.withQueue(file, (d: Doc) => {
    d.entries.find(e => e.branch === branch)!.state = state
  })

test('(a) target landed: the hold is released on the next tick and the held ticket is claimed', t => {
  const { file, at } = queueWithHold(t)
  q.enqueueBranch({ branch: Y, sha: 'b'.repeat(40) }, { file })
  setState(file, Y, 'landed')
  assert.deepEqual(tick(file, facts(at)), [X])
  assert.deepEqual(holds(file), [])
})

test('(a) target tip already on main with no live ticket releases; a queued target tip never does', t => {
  const { file, at } = queueWithHold(t)
  assert.deepEqual(tick(file, facts(at, { onMain: true })), [X])
  assert.deepEqual(holds(file), [])
  const twin = queueWithHold(t)
  q.enqueueBranch({ branch: Y, sha: 'b'.repeat(40) }, { file: twin.file })
  assert.deepEqual(tick(twin.file, facts(twin.at, { onMain: true })), [Y]) // the queued target, never the held one
  assert.equal(holds(twin.file).length, 1)
})

test('(b) held branch landed or dropped: released; a pre-ticket hold is kept', t => {
  for (const [state, reason] of [
    ['landed', 'held_landed'],
    ['superseded', 'held_dropped'],
  ] as const) {
    const { file, at } = queueWithHold(t)
    setState(file, X, state)
    q.withQueue(file, (d: Doc) => {
      d.entries.find(e => e.branch === X)!.updatedAt = new Date(at + 1).toISOString() // settled after the hold
    })
    const v = hs.holdVerdict(holds(file)[0], q.readQueue(file).entries, facts(at))
    assert.deepEqual(v, { kind: 'release', reason })
    tick(file, facts(at))
    assert.deepEqual(holds(file), [], reason)
  }
  const { file, at } = queueWithHold(t)
  q.setHold('agents/never-enqueued', Y, '', file)
  assert.deepEqual(hs.sweepHolds(q.readQueue(file), facts(at)), [])
})

test('(c) a 30 h hold with a dead target is stale, not expired; at 73 h it expires', t => {
  const { file, at } = queueWithHold(t)
  assert.deepEqual(tick(file, facts(at + 30 * HOUR)), [])
  assert.equal(holds(file).length, 1)
  assert.deepEqual(hs.staleHoldLines(q.readQueue(file), facts(at + 30 * HOUR)), [
    `HOLD_STALE branch=${X} until-landed=${Y} age_h=30`,
  ])
  assert.deepEqual(hs.staleHoldLines(q.readQueue(file), facts(at + 23 * HOUR)), [])
  // Clean twin: a live dispatcher declaring the target keeps the hold neither stale nor expired.
  assert.deepEqual(tick(file, facts(at + 73 * HOUR, { dispatcher: true })), [])
  assert.equal(holds(file).length, 1)
  assert.deepEqual(hs.sweepHolds(q.readQueue(file), facts(at + 73 * HOUR)), [
    `HOLD_EXPIRED branch=${X} until-landed=${Y} age_h=73`,
  ])
  assert.deepEqual(tick(file, facts(at + 73 * HOUR)), [X])
  assert.deepEqual(holds(file), [])
})

test('(d) a 30 h (or 73 h) hold with a queued target is untouched', t => {
  const { file, at } = queueWithHold(t)
  q.enqueueBranch({ branch: Y, sha: 'b'.repeat(40) }, { file })
  for (const h of [30, 73]) {
    const claimed = q.dequeueReadyBatch({ file, soloSlots: 4, holdFacts: facts(at + h * HOUR) })
    assert.deepEqual(
      claimed.map((e: Entry) => e.branch),
      [Y],
      `${X} stays held at ${h} h`,
    )
    assert.equal(holds(file).length, 1)
    q.releaseClaims(claimed, { file }) // the target is queued again for the next tick
    assert.deepEqual(hs.staleHoldLines(q.readQueue(file), facts(at + h * HOUR)), [])
  }
})

function gitRepo(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-stale-holds-git-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const state = join(dir, 'state')
  mkdirSync(repo)
  mkdirSync(state)
  const env: NodeJS.ProcessEnv = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_)/.test(k)),
    ),
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    ...{
      GIT_AUTHOR_NAME: 't',
      GIT_AUTHOR_EMAIL: 't@t',
      GIT_COMMITTER_NAME: 't',
      GIT_COMMITTER_EMAIL: 't@t',
    },
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  }
  git('init', '-q', '-b', 'main')
  const commit = (m: string) => git('commit', '-q', '--allow-empty', '-m', m)
  commit('base')
  return { repo, state, env, git, commit }
}

test('gitTipOnMain: a merged tip is landed; a fresh cut at main or an unmerged / unknown tip is not', t => {
  const { repo, git, commit } = gitRepo(t)
  git('branch', 'agents/fresh')
  git('checkout', '-q', '-b', 'agents/landed')
  commit('work')
  git('checkout', '-q', '-b', 'agents/open')
  commit('open work')
  git('checkout', '-q', 'main')
  git('merge', '-q', '--no-ff', '-m', 'land', 'agents/landed')
  const onMain = hs.gitTipOnMain(repo)
  assert.equal(onMain('agents/landed'), true)
  assert.equal(onMain('agents/open'), false)
  assert.equal(onMain('agents/missing'), false)
  // Re-cut from main (a fresh ref, as wt-new.sh makes it): no commits yet, never a landing.
  git('branch', '-D', 'agents/fresh')
  git('branch', 'agents/fresh', 'main')
  assert.equal(onMain('agents/fresh'), false)
})

test('merge-queue-daemon --status (real process) prints HOLD_STALE for a 30 h dead-target hold only', t => {
  const { repo, state, env } = gitRepo(t)
  const { file } = queueWithHold(t, state)
  assert.equal(file, q.queuePath(env))
  q.setHold('agents/fresh-hold', Y, '', file)
  q.enqueueBranch({ branch: 'agents/fresh-hold', sha: 'c'.repeat(40) }, { file })
  q.withQueue(file, (d: Doc) => {
    d.holds!.find(h => h.branch === X)!.at = new Date(Date.now() - 30 * HOUR - 60_000).toISOString()
  })
  const r = spawnSync(process.execPath, [DAEMON, '--status', '--repo', repo], {
    cwd: repo,
    env,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  assert.match(r.stdout, new RegExp(`HOLD_STALE branch=${X} until-landed=${Y} age_h=30\\b`))
  assert.doesNotMatch(r.stdout, /HOLD_STALE branch=agents\/fresh-hold/)
})
