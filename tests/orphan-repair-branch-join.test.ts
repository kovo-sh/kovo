/**
 * The orphan repair of a branch that only conflicts with main (CONFLICT_DEFERRED): joining it with main is no new bugfix
 * of the files the branch already changed, so the repeat-patch tripwire admits it; a hot file beyond the join still
 * trips. A repair the dispatcher refuses at launch is written on the ticket once and never started again.
 * Real sweep, git repo and queue file; the real kovo-dispatch judges the manifest the sweep wrote.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { defaultBacklogPath, readBacklog } from '../scripts/lib/coord-backlog.mts'
import { dispatchEnd, launchRefusal } from '../scripts/lib/merge-train-orphan-dispatch-log.mts'
import type { DispatchLaunch } from '../scripts/lib/merge-train-orphan-dispatch.mts'
import { sweepOrphanRepairs } from '../scripts/lib/merge-train-orphan-sweep.mts'

const q = {
  ...(await import(new URL('../scripts/lib/merge-train-queue-store.mts', import.meta.url).href)),
  ...(await import(new URL('../scripts/lib/merge-train-settlement.mts', import.meta.url).href)),
}
const DISPATCH = new URL('../scripts/kovo-dispatch.mjs', import.meta.url).pathname
const STREAM = 'fix-app'
const BRANCH = `agents/${STREAM}`
const JOINED = 'src/server/api/joined.ts'
const OTHER = 'src/server/api/other.ts'

/** main bugfixed JOINED and OTHER twice each after BRANCH changed JOINED. */
function fixture(t: TestContext, status: string, globs: readonly string[]) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-branch-join-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  const file = join(state, 'merge-train-queue.json')
  const env: Record<string, string | undefined> = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(
        ([k]) => !/^(?:_?KOVO_|GIT_DIR|GIT_INDEX|NODE_TEST_CONTEXT)/.test(k),
      ),
    ),
    HOME: root,
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 'Join fixture',
    GIT_AUTHOR_EMAIL: 'join@example.test',
    GIT_COMMITTER_NAME: 'Join fixture',
    GIT_COMMITTER_EMAIL: 'join@example.test',
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
  }
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, ...args], { encoding: 'utf8', env }).trim()
  const write = (path: string, text: string) => writeFileSync(join(repo, path), text)
  const commit = (path: string, text: string, subject: string) => {
    write(path, text)
    git('add', '-A')
    git('commit', '-q', '-m', subject)
    return git('rev-parse', 'HEAD')
  }
  mkdirSync(join(repo, 'src/server/api'), { recursive: true })
  mkdirSync(join(repo, 'scripts'))
  git('init', '-q', '-b', 'main')
  writeFileSync(
    join(repo, 'scripts/kernel-manifest.json'),
    '{ "files": ["src/server/kernel/index.ts"] }\n',
  )
  writeFileSync(join(repo, OTHER), 'export const n = 0\n')
  commit(JOINED, 'export const n = 0\n', 'feat: base')
  git('checkout', '-q', '-b', BRANCH)
  const sha = commit(JOINED, 'export const n = 9\n', 'fix(api): branch')
  git('checkout', '-q', 'main')
  let mainSha = ''
  for (const path of [JOINED, OTHER])
    for (const n of [1, 2])
      mainSha = commit(path, `export const n = ${n}\n`, `fix(api): ${path} ${n}`)
  const lease = { kind: 'owner', globs, allowLedgers: false }
  q.enqueueBranch({ branch: BRANCH, sha, stream: STREAM, lease }, { file, env })
  q.markFailed(BRANCH, sha, { file, status, reason: 'merge conflict', mainSha })

  const launches: DispatchLaunch[] = []
  const says: string[] = []
  /** The real dispatcher, run to its end: `more` keeps an admitted job from starting a worker. */
  const dispatch = (args: readonly string[], ...more: string[]) =>
    spawnSync(process.execPath, [DISPATCH, ...more, ...args], { cwd: repo, env, encoding: 'utf8' })
  const sweep = () =>
    sweepOrphanRepairs({
      repo,
      intervalMs: 0,
      env,
      file,
      say: l => says.push(l),
      processTable: () => [],
      acquireClaim: () => ({ release: () => {}, handOff: spawn => spawn() }),
      kernelDiff: () => [],
      spawnDispatch: launch => {
        launches.push(launch)
        appendFileSync(launch.logFile, 'earlier\n')
        const logOffset = readFileSync(launch.logFile).length
        return { pid: 9000 + launches.length, logOffset }
      },
    }).length
  const ticket = () =>
    q.readQueue(file).entries.find((e: { branch: string }) => e.branch === BRANCH)
  const ledger = () =>
    readFileSync(join(state, 'dispatch-rejections.jsonl'), 'utf8')
      .split('\n')
      .filter(Boolean)
      .map(l => JSON.parse(l) as { reason: string; message: string })
  return { env, sha, sweep, dispatch, launches, says, ticket, ledger, git, write }
}

test('the join of a conflicting branch passes the repeat-patch rule', t => {
  const f = fixture(t, 'CONFLICT_DEFERRED', [JOINED])
  assert.equal(f.sweep(), 1, f.says.join('\n'))
  const { args } = f.launches[0]!
  const r = f.dispatch(args, '--validate')
  assert.equal(r.status, 0, r.stdout + r.stderr)

  // The claim is checked against git: once the branch has another head, the same manifest joins nothing.
  f.git('update-ref', `refs/heads/${BRANCH}`, 'main')
  const moved = f.dispatch(args, '--validate')
  assert.equal(moved.status, 2)
  assert.match(moved.stderr, /branchJoin [0-9a-f]{40} is not the head of agents\/fix-app/)
})

test('control: another failure of the same branch is no join and still trips', t => {
  const f = fixture(t, 'STATIC_COLLISION', [JOINED])
  assert.equal(f.sweep(), 1, f.says.join('\n'))
  const r = f.dispatch(f.launches[0]!.args, '--validate')
  assert.equal(r.status, 2)
  assert.match(r.stderr, /REPEAT_PATCH_TRIPWIRE_TRIGGERED/)
})

test('a hot file beyond the join is refused; the refusal is on the ticket and no second repair starts', t => {
  const f = fixture(t, 'CONFLICT_DEFERRED', [JOINED, OTHER])
  assert.equal(f.sweep(), 1, f.says.join('\n'))
  const { args, logFile } = f.launches[0]!
  const r = f.dispatch(args)
  assert.equal(r.status, 2, r.stderr)
  appendFileSync(logFile, r.stdout + r.stderr)
  for (let i = 0; i < 4; i++) assert.equal(f.sweep(), 0)
  assert.equal(f.launches.length, 1)

  const e = f.ticket()
  assert.equal(e.orphanRepairEscalation?.sha, f.sha)
  assert.equal(e.orphanRepairEscalation?.reason, 'repair_refused')
  const { detail } = e.orphanRepairEscalation
  assert.match(detail, /REPEAT_PATCH_TRIPWIRE_TRIGGERED: job fix-app: \S+other\.ts has 2 bugfixes/)
  assert.ok(!detail.includes(JOINED), detail)
  assert.equal(e.orphanRepairSha, undefined, 'no repair ran, so a new head keeps its own')
  const told = f.ledger().filter(l => l.reason === 'ORPHAN_REPAIR_ESCALATED:repair_refused')
  assert.deepEqual(
    told.map(l => l.message),
    [detail],
  )
  const rows = readBacklog(defaultBacklogPath(f.env)).filter(i => i.ref?.includes(BRANCH))
  assert.equal(rows.length, 1)
})

test('control: a launch check that could not read git or the manifest stays retryable', t => {
  const f = fixture(t, 'CONFLICT_DEFERRED', [JOINED])
  f.sweep()
  const { args, logFile } = f.launches[0]!
  const faulted = (error: RegExp) => {
    const at = readFileSync(logFile).length
    const r = f.dispatch(args)
    appendFileSync(logFile, r.stdout + r.stderr)
    assert.match(r.stderr, error)
    const end = dispatchEnd(logFile, at, () => true)
    assert.equal(end.kind === 'rejected' && end.reason, 'usage')
    assert.equal(launchRefusal(end), null)
  }
  f.write('scripts/kernel-manifest.json', '{}\n')
  faulted(/error: KERNEL_LEASE_NEEDS_FLAG: cannot read the kernel manifest/)
  f.git('update-ref', '-d', `refs/heads/${BRANCH}`)
  faulted(/error: REPEAT_PATCH_TRIPWIRE_TRIGGERED: cannot read the branch agents\/fix-app/)
})
