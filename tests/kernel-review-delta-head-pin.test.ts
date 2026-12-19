/**
 * QA-A0D3863D2-KERNEL-REVIEW-HEAD-PIN: a passed R3-05 reviewer session's host-custody `to`
 * (kernel-reviewer-sessions.jsonl) is the head the reviewer audited, never a head re-read after the gates.
 *   - a clean full pass records `to` = the audited head (the reviewer's own attested commit included);
 *   - a commit landing while the kernel gates run fails the pass closed and is never folded into `to`, so the next
 *     run's delta eligibility still sees no reviewed anchor (pass=full);
 *   - a commit after a recorded pass stays in the next `prior..HEAD` delta (an unreviewed kernel file).
 * Hermetic: temp git repos + temp KOVO_STATE_DIR; reviewer sessions are a spawn shim, gates are the real checker.
 */
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncOptions } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { kernelDeltaLineCount } from '../scripts/lib/kernel-review-memo.mts'
import {
  deltaReviewEligibility,
  readReviewerSessions,
  reviewChainGit,
} from '../scripts/lib/kernel-reviewer-sessions.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CHECKER = join(REPO_ROOT, 'scripts/check-kernel-review.ts')
const krv = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-kernel-review.mjs')).href
)) as { runKernelReviewChain: (job: object, deps: object) => { ok: boolean; reason?: string } }

const K1 = 'src/server/kernel/alpha.ts'
const K2 = 'src/server/kernel/beta.ts'
const MANIFEST = 'scripts/kernel-manifest.json'
const CASE_ID = 'fp-head-pin-case'
const BRANCH = 'agents/feat'

function cleanEnv(root: string): NodeJS.ProcessEnv {
  const {
    NODE_TEST_CONTEXT: _ctx,
    KOVO_STATE_DIR: _s,
    KOVO_GATE_STATE_DIR: _g,
    KOVO_DATA_DIR: _d,
    GIT_DIR: _gd,
    GIT_WORK_TREE: _gw,
    GIT_INDEX_FILE: _gi,
    ...rest
  } = process.env
  return {
    ...rest,
    KOVO_STATE_DIR: join(root, 'state'),
    KOVO_GATE_STATE_DIR: join(root, 'gate'),
    GIT_AUTHOR_NAME: 'head-pin-test',
    GIT_AUTHOR_EMAIL: 'head-pin@test.local',
    GIT_COMMITTER_NAME: 'head-pin-test',
    GIT_COMMITTER_EMAIL: 'head-pin@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
  }
}

/** main (manifest {K1,K2}) + agents/feat: a K1 change and an already-pinned bypass case (= `prior`). */
function setup(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-krpin-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const env = cleanEnv(root)
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (file: string, text: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), text)
  }
  const commit = (msg: string) => {
    git('add', '-A')
    git('commit', '-q', '--allow-empty', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  mkdirSync(repo)
  git('init', '-q', '-b', 'main')
  write(MANIFEST, JSON.stringify({ version: 1, files: [K1, K2] }))
  write(K1, "export const k1 = 'base'\n")
  write(K2, 'export const k2 = 0\n')
  const main = commit('base')
  git('checkout', '-q', '-b', BRANCH)
  write(K1, "export const k1 = 'feat'\n")
  const from = commit('feat: kernel change')
  write(
    `tests/parity/corpus/${CASE_ID}.json`,
    JSON.stringify({ id: CASE_ID, side: 'fp', expected: { confirmed: false } }),
  )
  write(
    `tests/parity/pin-signatures/${CASE_ID}.json`,
    JSON.stringify({ id: CASE_ID, signature: 's' }),
  )
  const prior = commit(
    `review: independent kernel review pin ${CASE_ID}\n\nReviewer verdict: pass.\n\n` +
      `Reviewed-by: claude-opus-5-5 ${CASE_ID}\nAuthor-model: claude-opus-5-5`,
  )
  /** A commit landing outside the reviewer's custody (no Author-model trailer). */
  const foreign = (n = 1) => {
    write(K2, `export const k2 = ${n}\n`)
    return commit(`worker: late kernel commit ${n}`)
  }
  return { root, repo, env, git, write, commit, main, from, prior, foreign }
}
type Repo = ReturnType<typeof setup>

type Hooks = { onReview?: (prompt: string) => void; onGate?: (n: number) => void }
/** The real chain; reviewer sessions are a shim (`onReview` may commit), every gate is the REAL checker. */
function runChain(s: Repo, hooks: Hooks = {}) {
  const say: string[] = []
  let gates = 0
  const spawn = (cmd: string, args: string[], opts: SpawnSyncOptions) => {
    const line = [cmd, ...args].join(' ')
    if (cmd === 'git') return spawnSync(cmd, args, { ...opts, env: s.env })
    if (line.includes('kernel-format-equivalence.ts')) return { status: 1, stdout: '', stderr: '' }
    if (line.includes('scripts/dispatch-worker.mjs')) {
      hooks.onReview?.(readFileSync(args[args.indexOf('--prompt-file') + 1]!, 'utf8'))
      return { status: 0, stdout: '', stderr: '' }
    }
    if (args[0] === 'scripts/check-kernel-review.ts') {
      hooks.onGate?.(++gates)
      const real = [CHECKER, '--root', String(opts.cwd), ...args.slice(1)]
      return spawnSync(process.execPath, real, { encoding: 'utf8', env: s.env, timeout: 60_000 })
    }
    return { status: 0, stdout: '', stderr: '' }
  }
  const job = {
    stream: 'feat',
    branch: BRANCH,
    localWorktree: s.repo,
    baseSha: s.main,
    reviewModel: 'opus',
  }
  const r = krv.runKernelReviewChain(job, {
    repoRoot: s.repo,
    env: s.env,
    say: (l: string) => say.push(l),
    spawnSync: spawn,
    exists: () => true,
  })
  return { r, log: say.join('\n') }
}

const ledgerPath = (s: Repo) => join(s.env.KOVO_STATE_DIR!, 'kernel-reviewer-sessions.jsonl')
const ledger = (s: Repo): Array<Record<string, unknown>> =>
  existsSync(ledgerPath(s))
    ? readFileSync(ledgerPath(s), 'utf8')
        .trim()
        .split('\n')
        .filter(Boolean)
        .map(l => JSON.parse(l))
    : []
const kernel = new Set([K1, K2])
const eligibility = (s: Repo) =>
  deltaReviewEligibility({
    git: reviewChainGit(s.repo),
    isKernel: p => kernel.has(p) || p === MANIFEST,
    kernelLines: (a, b) => kernelDeltaLineCount({ repoRoot: s.repo, spawnSync, kernel }, a, b),
    ledger: readReviewerSessions(s.env),
    branch: BRANCH,
    base: 'main',
    head: s.git('rev-parse', BRANCH),
  })

describe('R3-05 full pass binds `to` to the audited head', { concurrency: true }, () => {
  test('a clean full pass records to = the audited head (reviewer-attested commit included)', t => {
    const s = setup(t)
    let attested = ''
    const run = runChain(s, {
      onReview: prompt => {
        const model = /Author-model: ([^`\s]+)/.exec(prompt)?.[1]
        assert.ok(model, 'the brief names the reviewer Author-model')
        s.write('tests/parity/notes.txt', 'reviewer hardening\n')
        attested = s.commit(`review: hardening\n\nAuthor-model: ${model}`)
      },
    })
    assert.equal(run.r.ok, true, run.log)
    assert.deepEqual(ledger(s), [{ branch: BRANCH, from: s.prior, to: attested }])
  })

  test('a commit landing during the gates fails closed and is never folded into `to`', t => {
    const s = setup(t)
    let late = ''
    const run = runChain(s, { onGate: n => void (n === 1 && (late = s.foreign())) })
    assert.ok(late, 'the late commit landed mid-gates')
    assert.equal(run.r.ok, false, run.log)
    assert.match(run.r.reason ?? '', /branch moved during the review gates/)
    assert.equal(
      ledger(s).some(l => l.to === late),
      false,
      'the late head is not recorded reviewed',
    )
    const e = eligibility(s)
    assert.equal(e.pass, 'full', 'no reviewed anchor covers the late commit')
  })

  test('a commit after a recorded pass stays an unreviewed prior..HEAD delta', t => {
    const s = setup(t)
    const run = runChain(s)
    assert.equal(run.r.ok, true, run.log)
    assert.deepEqual(ledger(s), [{ branch: BRANCH, from: s.prior, to: s.prior }])
    s.foreign(7) // lands after the reviewer finished: outside the recorded audited range
    const e = eligibility(s)
    assert.equal(e.pass, 'delta', JSON.stringify(e))
    if (e.pass !== 'delta') return
    assert.equal(e.prior.to, s.prior, 'the delta anchors on the audited head only')
    assert.deepEqual(e.deltaFiles, [K2], 'the late kernel commit is an unreviewed delta file')
  })
})
