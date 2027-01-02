/**
 * A real git repository and a real review ledger for `check-post-merge-review.mts`, run as its own process. Used by
 * tests/check-post-merge-review-*.test.ts.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  appendFileSync,
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, type TestContext } from 'node:test'
import type { FindingRecord, LedgerRecord } from '../../scripts/lib/post-merge-review-ledger.mts'
import { fakeTool } from './fake-tool.ts'

const CLI = resolve(import.meta.dirname, '../..', 'scripts/check-post-merge-review.mts')
export const TS = '2026-01-01T00:00:00.000Z'
export const ABSENT = 'f'.repeat(40)
export const ENV: NodeJS.ProcessEnv = {
  ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_'))),
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

/** git in `repo`, and the steps that read from its files what would else take a process of their own. */
function gitOf(repo: string) {
  const git = (...args: string[]): string =>
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t.local', ...args], {
      ...{ cwd: repo, env: ENV, encoding: 'utf8', stdio: 'pipe' },
    }).trim()
  const read = (rel: string) => readFileSync(join(repo, '.git', rel), 'utf8').trim()
  /** The full name of the branch that is checked out; null when none is. */
  const branch = () => /^ref: (.+)$/.exec(read('HEAD'))?.[1] ?? null
  const commit = (message: string): string => {
    git('commit', '-q', '--allow-empty', '-m', message)
    const on = branch()
    return read(on ?? 'HEAD') // the commit has just written that file
  }
  const checkout = (name: string): void => {
    if (branch() !== `refs/heads/${name}`) git('checkout', '-q', name)
  }
  return { git, commit, checkout }
}

type Main = [string, string, string, string, string]
let prepared: { readonly repo: string; readonly m: Main; readonly release: string } | null = null
after(() => {
  if (prepared) rmSync(prepared.repo, { recursive: true, force: true })
})
/** main is m0..m4; `release/v1` leaves it at m2 with one fix of its own. Made once in this process. */
function history() {
  if (prepared) return prepared
  const repo = mkdtempSync(join(tmpdir(), 'kovo-release-scope-repo-'))
  const { git, commit } = gitOf(repo)
  git('init', '-q', '--template=', '-b', 'main')
  // A handful of commits: no process per commit that finds nothing to tidy.
  git('config', 'maintenance.auto', 'false')
  const m = ['m0', 'm1', 'm2', 'm3', 'm4'].map(commit) as Main
  git('checkout', '-q', '-b', 'release/v1', m[2])
  const release = commit('fix')
  git('checkout', '-q', 'main')
  prepared = { repo, m, release }
  return prepared
}

/** A repository of its own with the history above, and an empty ledger. */
export function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-release-scope-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [repo, state] = [join(dir, 'repo'), join(dir, 'state')]
  const { repo: made, m, release } = history()
  cpSync(made, repo, { recursive: true })
  mkdirSync(state)
  writeFileSync(join(state, 'coord-backlog.jsonl'), '') // the check needs one
  const { git, commit, checkout } = gitOf(repo)
  const ledger = join(state, 'post-merge-reviews.jsonl')
  const spawnCheck = (over: NodeJS.ProcessEnv, root: string, ...args: string[]) => {
    const argv = [CLI, '--fail-on-open', '--root', root, '--state-dir', state, ...args]
    const env = { ...ENV, HOME: dir, KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state, ...over }
    return spawnSync(process.execPath, argv, { cwd: dir, env, encoding: 'utf8' })
  }
  const checkWith = (over: NodeJS.ProcessEnv, root: string, ...args: string[]) => {
    const done = spawnCheck(over, root, '--json', ...args)
    return { code: done.status, stderr: done.stderr, json: JSON.parse(done.stdout || 'null') }
  }
  const check = (root: string, ...args: string[]) => checkWith({}, root, ...args)
  /** Commits `file` with `body` on `branch`; returns the new tip. */
  const write = (branch: string, file: string, body: string, message: string): string => {
    checkout(branch)
    writeFileSync(join(repo, file), body)
    git('add', '-A')
    const tip = commit(message)
    checkout('main')
    return tip
  }
  /** Copies commits onto `release/v1` with `git cherry-pick -x`; returns its new tip. */
  const pick = (...args: string[]): string => {
    checkout('release/v1')
    git('cherry-pick', '-x', '--allow-empty', ...args)
    const tip = git('rev-parse', 'HEAD')
    checkout('main')
    return tip
  }
  return {
    ...{ dir, repo, m, release, ledger, git, commit, pick, write },
    file: (...records: LedgerRecord[]) =>
      appendFileSync(ledger, records.map(r => `${JSON.stringify(r)}\n`).join('')),
    check: (...args: string[]) => check(repo, ...args),
    checkText: (...args: string[]) => {
      const done = spawnCheck({}, repo, ...args)
      return { code: done.status, lines: done.stdout.trim().split('\n') }
    },
    checkIn: check,
    checkWith,
  }
}

export const p0 = (id: string, base: string, head: string, over: object = {}): FindingRecord => ({
  ...{ kind: 'finding', id, reviewId: `rv-${id}`, severity: 'P0', ruleId: 'R6', status: 'open' },
  ...{ file: 'src/a.ts', line: 1, edge: null, proof: 'p', branch: 'agents/a', blame: 'single' },
  ...{ landed: ['agents/a'], base, head, ts: TS },
  ...over,
})

export const closed = (id: string, by: string): LedgerRecord => ({
  ...{ kind: 'close', id, by, verdict: { kind: 'fix' }, ts: TS },
})
export const reasons = (json: {
  releaseScope: { blocking: Array<{ id: string; reason: string }> }
}) => json.releaseScope.blocking.map(b => [b.id, b.reason])

/** The reason each of `commits` is blocked for the only P0 of the ledger; null when it passes. */
export const why = (f: ReturnType<typeof fixture>, ...commits: string[]) =>
  commits.map(commit => {
    const { code, json } = f.check('--commit', commit)
    const [blocking] = json.releaseScope.blocking
    assert.equal(code, blocking ? 1 : 0)
    return blocking?.reason ?? null
  })

/** Runs the check of `commit` with every git process counted. */
export function spawnCounter(f: ReturnType<typeof fixture>, commit: string) {
  const real = execFileSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).trim()
  const [bin, log] = [join(f.dir, 'bin'), join(f.dir, 'git.log')]
  mkdirSync(bin)
  fakeTool(join(bin, 'git'), `echo x >> '${log}'\nexec '${real}' "$@"\n`)
  return () => {
    writeFileSync(log, '')
    const PATH = `${bin}:${process.env.PATH}`
    const { json } = f.checkWith({ PATH }, f.repo, '--commit', commit)
    return {
      git: readFileSync(log, 'utf8').length / 2,
      blocking: json.releaseScope.blocking.length,
    }
  }
}
