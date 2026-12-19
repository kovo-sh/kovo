/**
 * A pre-enqueue flake recheck whose isolated retry finds the pool saturated (`pick: pool_saturated`) waits for capacity
 * (post-job-capacity-wait.mts) instead of failing closed as `still-failing`: the retry runs once placed and decides
 * the verdict; only a retry that ran and failed is `still-failing`; a wait spent past the retry's own
 * FLAKE_RECHECK_TIMEOUT_MS budget is `capacity-timeout` with a `flake_recheck_capacity_timeout` row in
 * `<gate>/dispatch-rejections.jsonl`. Real git + a real `node --test` retry in a temp repo; only the placement
 * (scripted OffloadOutcomes) and the wait clock are faked. The temp repo borrows this checkout's object store
 * (alternates) so it holds POOL_REPO_GENESIS: the pool could serve it, so a capacity miss is a wait, not routing.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  FLAKE_RECHECK_TIMEOUT_MS,
  type FlakeRecheckOffload,
  recheckPreEnqueueFlake,
} from '../scripts/lib/kovo-dispatch-auto-merge.mts'
import { DISPATCH_REJECTIONS_FILE } from '../scripts/lib/dispatch-rejection-ledger.mts'
import type { PreEnqueueResult as Pre } from '../scripts/lib/pre-enqueue-check.mts'
import type { OffloadOutcome } from '../scripts/lib/post-job-remote-offload.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const BRANCH = 'agents/feat'
const FILE = 'tests/main.test.mjs'
const PASSING = "import { test } from 'node:test'\ntest('ok', () => {})\n"
const FAILING =
  "import { test } from 'node:test'\ntest('bug', () => { throw new Error('real-bug') })\n"
const GIT_ENV = {
  GIT_AUTHOR_NAME: 'flake-test',
  GIT_AUTHOR_EMAIL: 'flake@test.local',
  GIT_COMMITTER_NAME: 'flake-test',
  GIT_COMMITTER_EMAIL: 'flake@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const SATURATED: OffloadOutcome = {
  where: 'unplaced',
  cause: 'capacity',
  reason: 'pick: pool_saturated',
}

const fastFail = (failedFiles: string[]): Pre => ({
  elapsedMs: 1,
  selected: 1,
  deferredBuild: 0,
  selection: 'scoped',
  ok: false,
  reason: 'fast-test',
  detail: 'FAIL',
  failedFiles,
  firstError: '- [unlisted] <timeout> — TIMEOUT (>55s)',
})

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** The job-done `Git` port. */
const git = (cwd: string, args: string[]) => {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: { ...process.env, ...GIT_ENV } })
  return { code: r.status ?? 1, stdout: String(r.stdout ?? '').trim() }
}

/** main holds FILE (`body`); agents/feat touches only `src/a.mjs`. The object store borrows this checkout's. */
function setup(t: TestContext, body: string) {
  const repo = tmp(t, 'kovo-flake-cap-repo-')
  const run = (...args: string[]) => {
    const r = git(repo, args)
    assert.equal(r.code, 0, `git ${args.join(' ')}`)
    return r.stdout
  }
  const write = (rel: string, text: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  run('init', '-q', '-b', 'main')
  const common = git(ROOT, ['rev-parse', '--path-format=absolute', '--git-common-dir']).stdout
  writeFileSync(join(repo, '.git', 'objects', 'info', 'alternates'), `${join(common, 'objects')}\n`)
  write(FILE, body)
  run('add', '-A')
  run('commit', '-q', '-m', 'base')
  const base = run('rev-parse', 'HEAD')
  run('checkout', '-q', '-b', BRANCH)
  write('src/a.mjs', 'export const a = 1\n')
  run('add', '-A')
  run('commit', '-q', '-m', 'feat')
  const state = tmp(t, 'kovo-flake-cap-state-')
  const env = {
    ...process.env,
    ...GIT_ENV,
    KOVO_TMPDIR: tmp(t, 'kovo-flake-cap-scratch-'),
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
  }
  return { repo, base, state, env }
}

/**
 * Scripted placement: `saturated` pool_saturated picks, then (when `runs`) the retry placed on a stand-in remote that
 * runs the real `node --test` in the scratch worktree. A fake clock: every sleep advances it.
 */
function scriptedOffload(saturated: number, runs: boolean) {
  let now = 0
  const lines: string[] = []
  const sleeps: number[] = []
  let picks = 0
  let ran = 0
  const offload: FlakeRecheckOffload = {
    place: s => {
      picks++
      if (!runs || picks <= saturated) return SATURATED
      ran++
      return {
        where: 'remote',
        node: 'kovo-worker-1',
        host: 'w1',
        result: s.runLocal(s.argv, s.cwd),
      }
    },
    clock: { now: () => now, sleep: ms => void (sleeps.push(ms), (now += ms)) },
    say: l => void lines.push(l),
  }
  return { offload, lines, sleeps, counts: () => ({ picks, ran }) }
}

function recheck(s: ReturnType<typeof setup>, o: ReturnType<typeof scriptedOffload>) {
  const job = { stream: 'feat', branch: BRANCH, baseSha: s.base }
  const deps = { repoRoot: s.repo, git, env: s.env, say: o.offload.say }
  return recheckPreEnqueueFlake(job, fastFail([FILE]), deps, o.offload)
}

const ledger = (state: string) => join(state, DISPATCH_REJECTIONS_FILE)

test('no capacity, then capacity: the retry waits, runs once placed, passes -> recovered', t => {
  const s = setup(t, PASSING)
  const o = scriptedOffload(2, true)
  const v = recheck(s, o)
  assert.equal(v.kind, 'recovered', o.lines.join('\n'))
  assert.deepEqual(o.counts(), { picks: 3, ran: 1 })
  assert.equal(o.sleeps.length, 2)
  const log = o.lines.join('\n')
  assert.match(log, /POST_JOB_OFFLOAD_WAIT label=flake-recheck .*pool_saturated.* attempt=1 /)
  assert.match(log, /PRE_ENQUEUE_FLAKE_RECOVERED job=feat files=tests\/main\.test\.mjs/)
  assert.doesNotMatch(log, /still-failing|JOB_DONE_OFFLOAD_UNPLACED/)
  assert.equal(existsSync(ledger(s.state)), false)
})

test('the retry ran (after a capacity wait) and failed -> still-failing, no capacity ledger row', t => {
  const s = setup(t, FAILING)
  const o = scriptedOffload(1, true)
  const v = recheck(s, o)
  assert.equal(v.kind, 'still-failing', o.lines.join('\n'))
  assert.deepEqual(o.counts(), { picks: 2, ran: 1 })
  assert.ok(v.kind === 'still-failing' && /real-bug|not ok/.test(v.detail), JSON.stringify(v))
  assert.match(o.lines.join('\n'), /result=still-failing files=tests\/main\.test\.mjs/)
  assert.equal(existsSync(ledger(s.state)), false)
})

test('the capacity wait expired: capacity-timeout + a flake_recheck_capacity_timeout ledger row', t => {
  const s = setup(t, PASSING)
  const o = scriptedOffload(0, false)
  const v = recheck(s, o)
  assert.equal(v.kind, 'capacity-timeout', o.lines.join('\n'))
  assert.equal(o.counts().ran, 0)
  // The wait spends exactly the retry's own budget (no new cap), then stops picking.
  assert.equal(
    o.sleeps.reduce((a, b) => a + b, 0),
    FLAKE_RECHECK_TIMEOUT_MS,
  )
  const log = o.lines.join('\n')
  assert.match(log, /result=capacity-timeout files=tests\/main\.test\.mjs/)
  assert.match(log, /JOB_DONE_OFFLOAD_UNPLACED kind=flake-recheck .*capacity wait spent/)
  assert.doesNotMatch(log, /still-failing|PRE_ENQUEUE_FLAKE_RECOVERED/)
  const rows = readFileSync(ledger(s.state), 'utf8')
    .trim()
    .split('\n')
    .map(l => JSON.parse(l))
  assert.equal(rows.length, 1)
  assert.equal(rows[0].reason, 'flake_recheck_capacity_timeout')
  assert.equal(rows[0].stream, 'feat')
  assert.equal(rows[0].branch, BRANCH)
  assert.deepEqual(rows[0].files, [FILE])
  assert.match(rows[0].message, /pool_saturated.*capacity wait spent/)
  assert.ok(Number.isFinite(Date.parse(rows[0].ts)))
})
