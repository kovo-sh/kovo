/**
 * The red-revert lane over a real git repo and its real lock, proof and ledger: `main` red by one landed ticket (`rig`),
 * with the real proof (`lockRig`), and red by two (`twoRedRig`). The tree is the test: a test file fails on any host
 * wherever it says `broken`. Used by tests/merge-train-red-revert-*.test.ts.
 */
import './private-sources.ts'
import { execFileSync } from 'node:child_process'
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { clearProvenRedLock } from '../../scripts/lib/main-red-lock-proof.mts'
import { writeMainRedLock } from '../../scripts/lib/merge-batch-main-red.mts'
import { conclusive } from '../../scripts/lib/merge-infra-verdict.mts'
import { parseRedLock } from '../../scripts/lib/merge-train-red-lock.mts'
import type { RedRevertRecord } from '../../scripts/lib/merge-train-red-revert-record.mts'
import { attemptRedRevert, type RedRevertDeps } from '../../scripts/lib/merge-train-red-revert.mts'

const IDENTITY = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
export const TEST_FILE = 'tests/x.test.ts'
/** A second test, for locks that name two; green unless a case breaks it. */
export const OTHER = 'tests/other.test.ts'

const gitIn =
  (repo: string) =>
  (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8', env: { ...process.env, ...IDENTITY } })
      .toString()
      .trim()

interface RedTree {
  readonly green: string
  readonly red: string
}
interface TwoRedTree extends RedTree {
  readonly breaksOther: string
  readonly fixHead: string
}
const newRoot = () => realpathSync(mkdtempSync(join(tmpdir(), 'red-revert-')))
const prepared = new Map<string, { readonly root: string; readonly facts: RedTree }>()
process.once('exit', () => {
  for (const { root } of prepared.values()) rmSync(root, { recursive: true, force: true })
})

/** A case's own copy of the directory `build` makes. This process builds the directory of each `key` once. */
function copyOf<F extends RedTree>(t: TestContext, key: string, build: (root: string) => F) {
  let made = prepared.get(key)
  if (made === undefined) {
    const root = newRoot()
    made = { root, facts: build(root) }
    prepared.set(key, made)
  }
  const root = newRoot()
  t.after(() => rmSync(root, { recursive: true, force: true }))
  cpSync(made.root, root, { recursive: true, preserveTimestamps: true })
  gitIn(join(root, 'repo'))('update-index', '-q', '--refresh') // the copied files are new inodes
  return { root, facts: made.facts as F }
}

/** `<root>/repo` with `main` red by one landed ticket, its lock and its queue. */
function oneRed(root: string): RedTree {
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'tests'), { recursive: true })
  const git = gitIn(repo)
  git('init', '-q', '-b', 'main')
  git('config', 'maintenance.auto', 'false') // a dozen commits: a process per commit that finds nothing to do
  for (const f of [TEST_FILE, OTHER]) writeFileSync(join(repo, f), 'ok\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'green')
  const green = git('rev-parse', 'HEAD')
  git('checkout', '-q', '-b', 'agents/culprit')
  writeFileSync(join(repo, TEST_FILE), 'broken\n')
  git('commit', '-q', '-am', 'culprit change')
  const ticketHead = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  git('merge', '-q', '--no-ff', '-m', 'Merge agents/culprit', 'agents/culprit')
  const red = git('rev-parse', 'HEAD')
  const ticket = { branch: 'agents/culprit', sha: ticketHead, state: 'landed', landedSha: red }
  writeFileSync(
    join(root, 'queue.json'),
    JSON.stringify({ schema: 'kovo.merge-train-queue/v1', updatedAt: null, entries: [ticket] }),
  )
  writeFileSync(
    join(root, 'main-red.lock'),
    `source=merge_batch_main_red\nsha=${red}\nfailed_tests=${TEST_FILE}\nreason=red\n`,
  )
  mkdirSync(join(root, 'state'))
  return { green, red }
}

/** `main` red by one landed ticket, its lock, its queue, and a revert gate that lands (or, `spawnFails`, never runs). */
export function rig(t: TestContext, at?: { readonly root: string; readonly facts: RedTree }) {
  // The revert's own git calls (commit-tree) read process.env: give them the identity, never the host's git config.
  const saved = Object.fromEntries(Object.keys(IDENTITY).map(k => [k, process.env[k]]))
  Object.assign(process.env, IDENTITY)
  t.after(() => {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  })
  const { root, facts } = at ?? copyOf(t, 'one', oneRed)
  const { green, red } = facts
  const [repo, stateDir] = [join(root, 'repo'), join(root, 'state')]
  const [queueFile, lockFile] = [join(root, 'queue.json'), join(root, 'main-red.lock')]
  const git = gitIn(repo)

  const clock = { nowMs: Date.parse('2026-01-01T00:00:00.000Z') }
  const gate = { spawnFails: false, onLanded: () => {} }
  const gateCalls: string[] = []
  const lines: string[] = []
  const revertRef = 'refs/heads/agents/revert-' + red.slice(0, 8)
  const deps: RedRevertDeps = {
    repo,
    base: 'main',
    push: false,
    lockFile,
    stateDir,
    queueFile,
    greenBound: () => green,
    // The tree is the test: red wherever x.test.ts is broken, on any host (first and second-host confirmation).
    rerunOnBase: async req => {
      req.ranOn(req.scope.kind === 'any' ? 'h1' : 'h2')
      const red = req.files.filter(f => git('show', `${req.baseSha}:${f}`) === 'broken')
      return conclusive(Object.fromEntries(red.map(f => [f, ['case']])))
    },
    runMergeBatch: async branch => {
      gateCalls.push(branch)
      // Production (defaultRedRevertDeps): a spawn_error exit of the gate child is thrown as this message.
      if (gate.spawnFails) throw new Error('spawn merge-batch: spawn EAGAIN')
      const tip = git('rev-parse', `refs/heads/${branch}`)
      git('update-ref', 'refs/heads/main', tip, red)
      gate.onLanded()
      return { verdict: 'reported', status: 'MERGED', sha: tip, note: '', fault: null }
    },
    clearProvenLock: async () => false, // main is still red: `lockRig` runs the real proof
    landingWait: {
      budgetMs: 0,
      pollMs: 1,
      nowMs: () => clock.nowMs,
      sleep: async () => {},
      signal: new AbortController().signal,
    },
    acquireLock: () => ({ release() {} }),
    log: l => lines.push(l),
    now: () => new Date(clock.nowMs).toISOString(),
  }
  return { deps, git, red, stateDir, queueFile, lockFile, revertRef, lines, gateCalls, clock, gate }
}

/** `rig` with the real proof over the same tree-reading re-runs; `runs` counts every re-run of a test or check. */
export function lockRig(t: TestContext, at?: Parameters<typeof rig>[1]) {
  const r = rig(t, at)
  const count = { runs: 0 }
  const rerunOnBase: RedRevertDeps['rerunOnBase'] = req => {
    count.runs += 1
    return r.deps.rerunOnBase(req)
  }
  const broken = (sha: string) => r.git('show', `${sha}:${TEST_FILE}`) === 'broken'
  const { repo, lockFile, now, log } = r.deps
  const deps: RedRevertDeps = {
    ...r.deps,
    rerunOnBase,
    clearProvenLock: (owns, sha) =>
      clearProvenRedLock(
        {
          ...{ repo, lockFile, now, say: log, rerunOnBase: req => deps.rerunOnBase(req) },
          rerunChecksOnBase: async ({ baseSha, phases }) => {
            count.runs += 1
            return conclusive({ failing: new Map(phases.map(p => [p, broken(baseSha)])) })
          },
        },
        sha,
        owns,
      ),
  }
  /** A commit pushed straight to main: `body` is what the locked test (and check) sees there. */
  const push = (body: string) => {
    writeFileSync(join(repo, TEST_FILE), `${body}\n`)
    r.git('commit', '-q', '--allow-empty', '-am', `main is ${body}`)
    return r.git('rev-parse', 'HEAD')
  }
  /** Every later wake (one per hour: past any backoff). */
  const wake = async (d: RedRevertDeps = deps) => {
    r.clock.nowMs += 3_600_000
    return attemptRedRevert(d)
  }
  return { ...r, deps, count, push, wake, log: () => r.lines.join('\n') }
}
export type LockRig = ReturnType<typeof lockRig>

export const LOCK = (red: string, names = `failed_tests=${TEST_FILE}`) =>
  `source=merge_batch_main_red\nsha=${red}\n${names}\nreason=red\n`

/** `oneRed` whose main got a second landing that breaks OTHER, then a ticketed fix-forward writing `fixed`. */
function twoReds(root: string, fixed: readonly string[], origin: boolean): TwoRedTree {
  const first = oneRed(root)
  const [repo, queueFile] = [join(root, 'repo'), join(root, 'queue.json')]
  const git = gitIn(repo)
  const land = (branch: string, files: readonly string[], body: string) => {
    git('checkout', '-q', '-b', branch)
    for (const f of files) writeFileSync(join(repo, f), `${body}\n`)
    git('commit', '-q', '--allow-empty', '-am', `${branch}: ${files.join(' ')} ${body}`)
    const sha = git('rev-parse', 'HEAD')
    git('checkout', '-q', 'main')
    git('merge', '-q', '--no-ff', '-m', `Merge ${branch}`, branch)
    const landedSha = git('rev-parse', 'HEAD')
    const q = JSON.parse(readFileSync(queueFile, 'utf8')) as { entries: object[] }
    q.entries.push({ branch, sha, state: 'landed', landedSha })
    writeFileSync(queueFile, JSON.stringify(q))
    return landedSha
  }
  const breaksOther = land('agents/breaks-other', [OTHER], 'broken')
  const fixHead = land('agents/fix-forward', fixed, 'fixed')
  rmSync(join(root, 'main-red.lock'))
  if (origin) {
    git('init', '-q', '--bare', '-b', 'main', join(root, 'origin.git'))
    git('--git-dir', join(root, 'origin.git'), 'config', 'receive.autogc', 'false')
    git('remote', 'add', 'origin', join(root, 'origin.git'))
    git('push', '-q', 'origin', 'main')
  }
  return { ...first, breaksOther, fixHead }
}

/**
 * `lockRig` over `twoReds`, with `origin` (main pushed there) when asked for. The gate lands the revert on main and
 * proves the lock there, as merge-batch does (merge-batch-finish.mts).
 */
export function twoRedRig(t: TestContext, fixed: readonly string[], origin = false) {
  const at = copyOf(t, `two ${origin} ${fixed.join()}`, root => twoReds(root, fixed, origin))
  const { breaksOther, fixHead } = at.facts
  const originDir = join(at.root, 'origin.git')
  if (origin) gitIn(join(at.root, 'repo'))('remote', 'set-url', 'origin', originDir)
  const r = lockRig(t, at)
  const deps: RedRevertDeps = {
    ...r.deps,
    runMergeBatch: async (branch, sha, token) => {
      r.gateCalls.push(branch)
      r.git('merge', '-q', '--ff-only', branch)
      await r.deps.clearProvenLock(cur => cur.token === token, sha)
      return { verdict: 'reported', status: 'MERGED', sha, note: '', fault: null }
    },
  }
  const stamp = (baseSha: string, tests: readonly string[], checks: readonly string[] = []) =>
    writeMainRedLock(r.lockFile, { base: 'main', baseSha, tests, checks, at: deps.now() })
  const onMain = () => [TEST_FILE, OTHER].map(f => r.git('show', `main:${f}`))
  const named = () => {
    const { sha, failedTests, heldTests } = parseRedLock(readFileSync(r.lockFile, 'utf8'))
    return { sha, failedTests, heldTests }
  }
  const culpritOf = (rec: RedRevertRecord | null) =>
    rec?.outcome === 'REVERTED' ? rec.culprit : `${rec?.outcome}\n${r.log()}`
  /** `lock`: the deps the real proof reads its re-runs from. */
  const own = { deps, breaksOther, fixHead, originDir }
  return { ...r, lock: r.deps, ...own, stamp, onMain, named, culpritOf }
}
export type TwoReds = ReturnType<typeof twoRedRig>

/**
 * A revert gate that runs both tests, and settles as merge-batch does: a pass lands and proves the lock; a red whose every
 * test also fails on main is MAIN_RED and re-stamps the lock with those (merge-batch-main-red.mts `lockRedBase`); any other
 * red is GATE_FAILED. `alsoFails(tip)`: a test of its own that fails there and passes on main.
 */
export function gating(
  r: TwoReds,
  alsoFails: (tip: string) => boolean = () => false,
): RedRevertDeps {
  const failing = (rev: string) =>
    [TEST_FILE, OTHER].filter(f => r.git('show', `${rev}:${f}`) === 'broken')
  return {
    ...r.deps,
    runMergeBatch: async (branch, sha, token) => {
      const row = { verdict: 'reported', sha, note: '', fault: null } as const
      const red = failing(sha)
      if (!red.length && !alsoFails(sha)) return r.deps.runMergeBatch(branch, sha, token)
      r.gateCalls.push(branch)
      if (alsoFails(sha) || red.some(f => !failing('main').includes(f)))
        return { ...row, status: 'GATE_FAILED' }
      r.stamp(r.git('rev-parse', 'main'), red)
      return { ...row, status: 'MAIN_RED' }
    },
  }
}

export const tickets = (r: TwoReds) => {
  const q = JSON.parse(readFileSync(r.queueFile, 'utf8')) as {
    entries: { branch: string; state: string; status?: string }[]
  }
  return Object.fromEntries(q.entries.map(e => [e.branch, e.status ?? e.state]))
}
