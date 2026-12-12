/**
 * R3-05 auto-revise contract (scripts/lib/kovo-dispatch-kernel-review.mjs `runKernelReviewChain`): a reviewer
 * session that completes cleanly with a structured `KERNEL_REVIEW_REJECT` counterexample gets exactly ONE author
 * revision round on the same branch, then a brand-new reviewer session; every other failure (timeout / signal,
 * quota handoff, unmarked gate failure, a revision without a commit, a second rejection) fails closed with no
 * further session. Hermetic: real git in a temp repo; a spawn shim scripts the dispatch-worker sessions (reviewer
 * vs author told apart by the real prompt file the chain wrote) and records the check-kernel-review gates.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncOptions } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
type Job = {
  stream: string
  branch: string
  localWorktree: string
  baseSha: string
  autoMerge?: boolean
  kernelLane?: boolean
  kernelReviewRevisionsUsed?: number
}
type ChainResult = { ok: boolean; detail?: string; reason?: string; head?: string | null }
type Spawned = { status: number | null; signal?: string | null; stdout?: string; stderr?: string }
type ChainDeps = {
  repoRoot: string
  env: NodeJS.ProcessEnv
  say: (l: string) => void
  spawnSync: (cmd: string, args: string[], opts: SpawnSyncOptions) => unknown
  exists: () => boolean
  maxKernelReviewRevisions?: number
}
const krv = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-kernel-review.mjs')).href
)) as {
  runKernelReviewChain: (job: Job, deps: ChainDeps) => ChainResult
  KERNEL_REVIEW_REJECT: string
  KERNEL_REVIEW_REJECT_EXCERPT_BYTES: number
}

const K1 = 'src/server/evidence-provenance.ts'
const MANIFEST = 'scripts/kernel-manifest.json'
const REJECT = `${krv.KERNEL_REVIEW_REJECT}\ncounterexample: anonymous control accepted as tenant witness in ${K1}`

function gitEnv(root: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'revise-test',
    GIT_AUTHOR_EMAIL: 'revise@test.local',
    GIT_COMMITTER_NAME: 'revise-test',
    GIT_COMMITTER_EMAIL: 'revise@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_GATE_STATE_DIR: join(root, 'state'),
    KOVO_POOL_OFF: '1',
  }
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE']) delete env[k]
  return env
}

function setup(t: TestContext, jobExtra: Partial<Job> = {}) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-krrevise-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const env = gitEnv(root)
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (file: string, body: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), body)
  }
  mkdirSync(repo)
  git('init', '-q', '-b', 'main')
  write(MANIFEST, JSON.stringify({ files: [K1] }))
  write(K1, 'export const k = 0\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  git('checkout', '-q', '-b', 'agents/feat')
  write(K1, 'export const k = 1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'feat: kernel change\n\nFixes: KERNEL-PARALLELISM-CD')
  const job: Job = {
    stream: 'feat',
    branch: 'agents/feat',
    localWorktree: repo,
    baseSha: '',
    ...jobExtra,
  }
  return { repo, env, git, write, job }
}
type Repo = ReturnType<typeof setup>

/** A session step: what the scripted reviewer / author does when spawned (may commit via real git). */
type Step = (s: Repo) => Spawned
const reject: Step = () => ({
  status: 0,
  stdout: `[dispatch-worker] DONE status=clean exit=0\n${REJECT}\n`,
})
const reviewPass: Step = s => {
  s.git(
    'commit',
    '-q',
    '--allow-empty',
    '-m',
    'review\n\nReviewed-by: claude-opus-5-5 fp-case\nAuthor-model: claude-opus-5-5',
  )
  return { status: 0, stdout: '[dispatch-worker] DONE status=clean exit=0\nreviewed\n' }
}
const authorFix: Step = s => {
  s.write(K1, 'export const k = 2\n')
  s.git('add', '-A')
  s.git('commit', '-q', '-m', 'fix: reject counterexample\n\nFixes: KERNEL-PARALLELISM-CD')
  return { status: 0, stdout: '[dispatch-worker] DONE status=clean exit=0\nfixed\n' }
}

/** Runs the chain; reviewer / author sessions consume their scripted steps in order (a missing step fails). */
function run(s: Repo, plan: { reviewer: Step[]; author?: Step[] }, extra: Partial<ChainDeps> = {}) {
  const reviewer = [...plan.reviewer]
  const author = [...(plan.author ?? [])]
  const sessions: { kind: 'reviewer' | 'author'; prompt: string }[] = []
  const gates: string[] = []
  const log: string[] = []
  const shim = (cmd: string, args: string[], opts: SpawnSyncOptions) => {
    const line = [cmd, ...args].join(' ')
    if (cmd === 'git') return spawnSync(cmd, args, { ...opts, env: s.env })
    if (line.includes('kernel-format-equivalence.ts')) return { status: 1, stdout: '', stderr: '' }
    if (line.includes('scripts/dispatch-worker.mjs')) {
      const prompt = readFileSync(args[args.indexOf('--prompt-file') + 1], 'utf8')
      const kind = prompt.startsWith('# Kernel review auto-revision') ? 'author' : 'reviewer'
      sessions.push({ kind, prompt })
      const step = (kind === 'author' ? author : reviewer).shift()
      assert.ok(step, `unexpected ${kind} session #${sessions.length}`)
      return step(s)
    }
    if (line.includes('scripts/check-kernel-review.ts')) {
      gates.push(line)
      const reviewed = s.git('log', '--format=%B', 'main..agents/feat').includes('Reviewed-by:')
      return { status: reviewed ? 0 : 1, stdout: '', stderr: reviewed ? '' : 'no Reviewed-by' }
    }
    return { status: 0, stdout: '', stderr: '' }
  }
  const r = krv.runKernelReviewChain(s.job, {
    repoRoot: s.repo,
    env: s.env,
    say: l => log.push(l),
    spawnSync: shim,
    exists: () => true,
    ...extra,
  })
  return { r, sessions, gates, log: log.join('\n'), kinds: sessions.map(x => x.kind) }
}

describe('kernel review auto-revise (max 1 author revision + brand-new review)', () => {
  test('(a) structured rejection -> one author revision -> fresh review pass succeeds', t => {
    const s = setup(t, { autoMerge: true, kernelLane: true })
    const res = run(s, { reviewer: [reject, reviewPass], author: [authorFix] })
    assert.equal(res.r.ok, true, res.log)
    assert.deepEqual(res.kinds, ['reviewer', 'author', 'reviewer'])
    assert.match(res.log, /KERNEL_REVIEW_AUTO_REVISE job=feat attempt=1\/1/)
    assert.match(
      res.log,
      /KERNEL_REVIEW_REVISED job=feat head=[0-9a-f]{12} \(memo bypassed; fresh reviewer\)/,
    )
    assert.match(res.log, /pass=fresh-after-revision/)
    assert.match(res.log, /KERNEL_REVIEW_PASS job=feat/)
    // The author brief carries the counterexample + the pin / manifest duties, never the Reviewed-by trailer.
    const brief = res.sessions[1].prompt
    assert.ok(brief.includes('anonymous control accepted as tenant witness'))
    assert.match(brief, /gen-kernel-manifest\.ts --write/)
    assert.match(brief, /"side": "fp"/)
    assert.match(brief, /Do NOT add a `Reviewed-by:` trailer/)
    assert.match(brief, /`Fixes: KERNEL-PARALLELISM-CD`/)
    // Overlap attestation: the passing head is the fresh reviewer's commit on top of the author's commit.
    assert.equal(res.r.head, s.git('rev-parse', 'agents/feat'))
    assert.equal(s.job.kernelReviewRevisionsUsed, 1)
  })

  test('(b) second rejection fails closed after 1 revision; a re-run never revises again', t => {
    const s = setup(t)
    const res = run(s, { reviewer: [reject, reject], author: [authorFix] })
    assert.equal(res.r.ok, false)
    assert.equal(res.r.detail, 'kernel-review-failed')
    assert.match(
      res.r.reason ?? '',
      /^fresh re-review after auto-revise: reviewer rejected: KERNEL_REVIEW_REJECT/,
    )
    assert.deepEqual(res.kinds, ['reviewer', 'author', 'reviewer'])
    // The overlap's serial re-run calls the chain again on the same job: the spent round is never refilled.
    const again = run(s, { reviewer: [reject] })
    assert.equal(again.r.ok, false)
    assert.deepEqual(again.kinds, ['reviewer'])
    assert.match(again.r.reason ?? '', /auto-revise spent 1\/1/)
    assert.doesNotMatch(again.log, /KERNEL_REVIEW_AUTO_REVISE/)
  })

  test('(c) timeout / quota handoff / unmarked gate failure never trigger auto-revise', t => {
    const s = setup(t)
    const handoff: Step = () => ({ status: 42, stdout: REJECT })
    // An exit-42 handoff takes its one opus-cyber hop (kovo-dispatch-kernel-review-cyber-hop.test.ts), then fails.
    const infra: [string, Step[]][] = [
      ['timeout (SIGTERM)', [() => ({ status: null, signal: 'SIGTERM', stdout: REJECT })]],
      ['quota handoff exit 42 (+ cyber hop)', [handoff, handoff]],
      ['crash exit 1', [() => ({ status: 1, stdout: REJECT })]],
      ['clean exit, no marker, gates fail', [() => ({ status: 0, stdout: 'done\n' })]],
    ]
    for (const [label, steps] of infra) {
      const res = run(s, { reviewer: steps })
      assert.equal(res.r.ok, false, label)
      assert.deepEqual(
        res.kinds,
        steps.map(() => 'reviewer'),
        label,
      )
      assert.doesNotMatch(res.log, /KERNEL_REVIEW_AUTO_REVISE/, label)
    }
    assert.equal(s.job.kernelReviewRevisionsUsed, undefined)
  })

  test('author revision without a new commit fails closed with no second review', t => {
    const s = setup(t)
    const idle: Step = () => ({ status: 0, stdout: 'nothing to change\n' })
    const res = run(s, { reviewer: [reject], author: [idle] })
    assert.equal(res.r.ok, false)
    assert.match(res.r.reason ?? '', /auto-revise: author revision made no new commit/)
    assert.deepEqual(res.kinds, ['reviewer', 'author'])
  })

  test('maxKernelReviewRevisions=0 disables the round; other values are rejected', t => {
    const s = setup(t)
    const res = run(s, { reviewer: [reject] }, { maxKernelReviewRevisions: 0 })
    assert.equal(res.r.ok, false)
    assert.deepEqual(res.kinds, ['reviewer'])
    assert.match(res.r.reason ?? '', /auto-revise spent 0\/0/)
    assert.throws(() => run(s, { reviewer: [] }, { maxKernelReviewRevisions: 2 }), /must be 0 or 1/)
  })

  test('an oversized counterexample is bounded to the excerpt budget with truncation telemetry', t => {
    const s = setup(t)
    const long: Step = () => ({ status: 0, stdout: `${REJECT}\n${'x'.repeat(5000)}\n` })
    const res = run(s, { reviewer: [long, reviewPass], author: [authorFix] })
    assert.equal(res.r.ok, true, res.log)
    assert.match(res.log, /KERNEL_REVIEW_REJECT_EXCERPT_TRUNCATED job=feat bytes=\d+ kept=2048/)
    const brief = res.sessions[1].prompt
    const excerpt = brief.split('```text\n')[1].split('\n```')[0]
    assert.ok(Buffer.byteLength(excerpt) <= krv.KERNEL_REVIEW_REJECT_EXCERPT_BYTES)
    assert.ok(excerpt.startsWith(krv.KERNEL_REVIEW_REJECT))
  })
})
