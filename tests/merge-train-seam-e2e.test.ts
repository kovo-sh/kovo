import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { readBacklog } from '../scripts/lib/coord-backlog.mts'
import { ENQUEUE_AUTOFIX_AUTHOR } from '../scripts/lib/dispatch-lease-rules.mts'
import { runEnqueueAutofix } from '../scripts/lib/enqueue-autofix.mts'
import { runPostMergeKernelLane } from '../scripts/lib/kernel-async-post-review.mts'
import { resolveManifestConflictDetached } from '../scripts/lib/merge-train-manifest-conflict.mts'
import { DISPATCH_STREAM_RE } from '../scripts/lib/merge-train-stream-key.mts'
import { p0ClaimPaths } from '../scripts/lib/post-merge-p0-dispatch.mts'
import { parseP0Id } from '../scripts/lib/post-merge-p0-id.mts'
import { p0Stream } from '../scripts/lib/post-merge-p0-superseded.mts'
import { decideP0Widen } from '../scripts/lib/post-merge-p0-widen.mts'
import { writeP0DagManifest } from '../scripts/lib/post-merge-review-p0.mts'
import { appendLedger, ledgerPath, readLedger } from '../scripts/lib/post-merge-review-ledger.mts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const ROOT = join(import.meta.dirname, '..')
const CHECKER = join(ROOT, 'scripts/check-kernel-review.ts')
const { runPreMergeChain, preMergeSeamResult, PREMERGE_HEAD_UNATTESTED } = await import(
  new URL('../scripts/lib/kovo-dispatch-preflight-review.mjs', import.meta.url).href
)
const { RESULT_MARKER } = (await import(
  new URL('../scripts/lib/kovo-dispatch-results.mjs', import.meta.url).href
)) as { RESULT_MARKER: string }

const STREAM = 'pgt4-vobm-parent-tenant-swap-solo-long-running-r305-contract'
const BRANCH = `agents/${STREAM}`
const MANIFEST = 'scripts/kernel-manifest.json'
const TIMINGS = 'scripts/fast-test-timings.json'
const ORACLES = 'src/server/kernel/oracles'
const ALPHA = `${ORACLES}/alpha-oracle.ts`
const BETA = `${ORACLES}/beta-oracle.ts`
const GAMMA = `${ORACLES}/gamma-oracle.ts`
const FUZZ = 'tests/kernel-property-fn-fp-fuzzer.test.ts'
const FMT_PROBE = 'scripts/fmt-probe.mts'
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/

function write(file: string, contents: string) {
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, contents)
}

const manifest = (files: string[]) => `${JSON.stringify({ version: 1, files })}\n`

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-r305-seam-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  const wt = join(root, 'branch')
  const env: NodeJS.ProcessEnv = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(KOVO_|GIT_|NODE_TEST_CONTEXT$)/.test(k)),
    ),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(root, 'scratch'),
    KOVO_POOL_OFF: '1',
    KOVO_R305_POOL_SCHEDULER_BIN: join(ROOT, 'tests/helpers/fake-pool-scheduler.mts'),
    PATH: [join(root, 'bin'), process.env.PATH].join(delimiter),
    R305_TEST_NODE: process.execPath,
  }
  // The scheduler fixture launches the real fuzz command, with the workstation's test-concurrency limit.
  const nodeShim = join(root, 'bin', 'node')
  write(
    nodeShim,
    '#!/bin/sh\nif [ "$1" = --test ]; then\n  shift\n  set -- --test --test-concurrency=4 "$@"\nfi\nexec "$R305_TEST_NODE" "$@"\n',
  )
  chmodSync(nodeShim, 0o700)
  // A tiny generator/checker for the fixture tree. Conflict resolution still runs the real R3-05 range checker.
  const generator = join(root, 'manifest-tool.mjs')
  write(
    generator,
    `
import { readdirSync, readFileSync, writeFileSync } from 'node:fs'
import assert from 'node:assert/strict'
const files = readdirSync('${ORACLES}').sort().map(file => '${ORACLES}/' + file)
const generated = JSON.stringify({ version: 1, files }) + '\\n'
if (process.argv[2] === '--write') writeFileSync('${MANIFEST}', generated)
else assert.equal(readFileSync('${MANIFEST}', 'utf8'), generated)
`,
  )
  env.KOVO_MANIFEST_REGEN_CMD = JSON.stringify([process.execPath, generator, '--write'])
  env.KOVO_MANIFEST_CHECK_CMD = JSON.stringify([process.execPath, generator, '--check'])
  const run = (cmd: string, args: string[], cwd: string, childEnv = env) => {
    const r = spawnSync(cmd, args, { cwd, env: childEnv, encoding: 'utf8', timeout: 4500 })
    assert.ifError(r.error)
    assert.equal(r.signal, null, r.stderr)
    return r
  }
  const gitPort = (cwd: string, args: string[]) => {
    const r = run('git', args, cwd)
    return { code: r.status ?? 1, stdout: r.stdout.trim(), stderr: r.stderr }
  }
  const git = (cwd: string, ...args: string[]) => {
    const result = gitPort(cwd, args)
    assert.equal(result.code, 0, `git ${args.join(' ')}: ${result.stderr}`)
    return result.stdout.trim()
  }
  const commit = (cwd: string, files: Record<string, string>, msg: string) => {
    for (const [file, body] of Object.entries(files)) write(join(cwd, file), body)
    git(cwd, 'add', '-A')
    git(cwd, 'commit', '-qm', msg)
    return git(cwd, 'rev-parse', 'HEAD')
  }
  mkdirSync(repo)
  git(repo, 'init', '-q', '-b', 'main')
  git(repo, 'config', 'user.name', 'r305-seam')
  git(repo, 'config', 'user.email', 'r305-seam@example.invalid')
  const base = commit(
    repo,
    {
      [MANIFEST]: manifest([ALPHA]),
      [TIMINGS]: '{"version":1,"files":{}}\n',
      [ALPHA]: 'export const alpha = 1\n',
      'scripts/check-kernel-review.ts': `
import { main } from ${JSON.stringify(CHECKER)}
process.exitCode = main(['--root', process.cwd(), ...process.argv.slice(2)])
`,
    },
    'fixture base',
  )
  return { repo, state, wt, env, run, gitPort, git, commit, base }
}

function review(
  s: ReturnType<typeof fixture>,
  id: string,
  pending: string,
  base: string,
  head: string,
) {
  return s.run(
    process.execPath,
    [
      join(ROOT, 'scripts/lib/kernel-post-merge-review.mts'),
      'run',
      '--review-id',
      id,
      '--pending-sha',
      pending,
      '--base',
      base,
      '--head',
      head,
      '--repo-dir',
      s.repo,
      '--state-dir',
      s.state,
    ],
    s.repo,
  )
}

test('async R3-05 attestation survives autofix, manifest conflict resolution, and a bounded P0 handoff', async t => {
  const started = performance.now()
  const s = fixture(t)
  s.git(s.repo, 'worktree', 'add', '-qb', BRANCH, s.wt, s.base)
  s.commit(
    s.wt,
    {
      [ALPHA]: 'export const alpha = 2\n',
      [BETA]: 'export const beta = 1\n',
      [MANIFEST]: manifest([ALPHA, BETA]),
      [FUZZ]:
        "import { test } from 'node:test'\nimport assert from 'node:assert/strict'\n" +
        "test('fixture oracle clean twin', () => assert.equal(1, 2))\n",
      // oxfmt drift: the one fix the enqueue autofix still commits (generated JSON is the train's alone).
      [FMT_PROBE]: 'export const probe = {a:1}\n',
    },
    'fixture kernel change',
  )

  const lines: string[] = []
  const say = (line: string) => void lines.push(line)
  const job = {
    stream: STREAM,
    branch: BRANCH,
    localWorktree: s.wt,
    baseSha: s.base,
    kernelLane: true,
    kernelReviewMode: 'post-merge' as const,
    preflightReview: true,
  }
  const deps = { repoRoot: s.repo, env: s.env, say }
  const attestations: string[] = []
  let reviewId = ''
  const kernel = () => {
    const result = runPostMergeKernelLane(job, deps)
    assert.ok(result.ok, lines.join('\n'))
    attestations.push(result.head)
    if (result.postReviewId) reviewId = result.postReviewId
    return result
  }
  const preflight = () => {
    const result = runEnqueueAutofix({ ...deps, branch: BRANCH, sha: null, git: s.gitPort })
    assert.equal(result.kind, 'committed', JSON.stringify(result))
    if (result.kind === 'committed') assert.deepEqual(result.files, [FMT_PROBE])
    return { ok: true, head: result.sha }
  }
  const outcome = runPreMergeChain(job, deps, { kernel, preflight })
  const tip = s.git(s.repo, 'rev-parse', BRANCH)
  const pending = s.git(s.repo, 'rev-parse', `${tip}^`)
  assert.equal(reviewId.length, 64, 'exercise the full review ID budget')
  assert.deepEqual(attestations, [pending, tip], lines.join('\n'))
  assert.match(lines.join('\n'), /ENQUEUE_AUTOFIX .*result=committed/)
  assert.equal(s.git(s.repo, 'log', '-1', '--format=%an', tip), ENQUEUE_AUTOFIX_AUTHOR.name)
  assert.deepEqual(preMergeSeamResult(outcome), { ok: true, head: tip })
  const stale = runPreMergeChain(job, deps, { kernel: () => ({ ok: true, head: pending }) })
  assert.equal(preMergeSeamResult(stale).detail, PREMERGE_HEAD_UNATTESTED)

  const unrelated = 'r305-unrelated'
  const main = s.commit(
    s.repo,
    {
      [GAMMA]: 'export const gamma = 1\n',
      [MANIFEST]: manifest([ALPHA, GAMMA]),
    },
    `unrelated optimistic landing\n\nPost-review: pending ${unrelated}`,
  )
  const merged = resolveManifestConflictDetached({
    repo: s.repo,
    head: main,
    branch: { name: BRANCH, sha: tip },
    message: `Merge ${BRANCH} (merge batch)`,
    env: s.env,
  })
  assert.ok(merged.ok, JSON.stringify(merged))
  assert.equal(
    s.git(s.repo, 'show', `${merged.sha}:${MANIFEST}`),
    manifest([ALPHA, BETA, GAMMA]).trim(),
  )
  assert.equal(s.git(s.repo, 'rev-parse', `${merged.sha}^2`), tip)
  s.git(s.repo, 'merge', '--ff-only', merged.sha)
  const release = s.run(
    process.execPath,
    [CHECKER, '--root', s.repo, '--fail-on-pending', '--json'],
    s.repo,
  )
  assert.equal(release.status, 1, release.stderr)
  assert.deepEqual(
    JSON.parse(release.stdout)
      .open.map((row: { reviewId: string }) => row.reviewId)
      .sort(),
    [reviewId, unrelated].sort(),
  )

  const rejected = review(s, reviewId, pending, main, merged.sha)
  assert.equal(rejected.status, 1, rejected.stderr)
  assert.match(rejected.stderr, /R305_POST_MERGE_REJECTED/)
  const rows = readBacklog(join(s.state, 'coord-backlog.jsonl'))
  assert.equal(rows.length, 1)
  assert.match(rows[0].id, ID_RE)
  assert.match(rows[0].id, /^r305-pm-/)
  const ledger = ledgerPath(s.state)
  const findings = readLedger(ledger).records.filter(row => row.kind === 'finding')
  assert.equal(findings.length, 1)
  const { id } = findings[0]
  assert.match(id, ID_RE)
  assert.deepEqual(parseP0Id(id), { kind: 'kernel', id })

  const stream = p0Stream(id)
  const claim = p0ClaimPaths(s.state, id)
  write(claim.pidFile, `${process.pid}\n`)
  appendLedger(ledger, [
    {
      kind: 'p0_claimed',
      id,
      stream,
      pid: process.pid,
      reclaim: false,
      ts: new Date().toISOString(),
    },
  ])
  const promptFile = join(claim.stateDir, 'first.md')
  const dagFile = join(claim.stateDir, 'first.json')
  const jobLog = join(claim.stateDir, 'job.log')
  write(promptFile, '# Task\nUpdate the fixture.\n')
  writeP0DagManifest(dagFile, { stream, promptFile, lease: [FUZZ], closesPostReviews: [] })
  write(jobLog, `${RESULT_MARKER}${Buffer.from(`LEASE_WIDEN: ${ALPHA}`).toString('base64')}\n`)
  const widened = await decideP0Widen(
    { repo: s.repo, stateDir: s.state, id, argv: ['--dag', dagFile], env: s.env },
    `${stream} | job | opus | pool | 1 | no-commits | ${jobLog}`,
    { pid: process.pid, parentPid: process.ppid },
  )
  assert.ok(widened.kind === 'widen', JSON.stringify(widened))
  const [retry] = JSON.parse(readFileSync(widened.dagFile, 'utf8'))
  assert.match(retry.stream, DISPATCH_STREAM_RE)
  assert.ok(retry.stream.endsWith('-w'))
  assert.deepEqual(widened.plan.added, [ALPHA])
  assert.ok(widened.plan.kernel)
  assert.deepEqual(retry.lease, widened.plan.lease)
  checkPerfBudget({
    file: import.meta.filename,
    name: 'r305-train-seam',
    ms: performance.now() - started,
    budgetMs: 5000,
  })
})

test('a typed CPU-budget overrun records an infra fault without a P0 finding or fix-forward row', t => {
  const s = fixture(t)
  const lib = join(ROOT, 'scripts/lib/fuzz-failure-verdict.mts')
  const sha = s.commit(
    s.repo,
    {
      [FUZZ]: `import { test } from 'node:test'
import { TestBudgetOverrunError } from ${JSON.stringify(lib)}
test('fixture clean twin', () => {})
test('fixture CPU budget', () => { throw new TestBudgetOverrunError('cpu', 3834, 3500, 'fixture') })
`,
    },
    'fixture fuzz budget',
  )
  const reviewId = 'r305-cpu-budget-overrun'
  const result = review(s, reviewId, sha, s.base, sha)
  assert.equal(result.status, 1, result.stderr)
  assert.match(result.stderr, /R305_POST_MERGE_FUZZ_INFRA .*timeout/)
  const rows = readLedger(ledgerPath(s.state)).records
  assert.deepEqual(
    rows.map(row => row.kind),
    ['review_error'],
  )
  const [error] = rows
  assert.ok(error.kind === 'review_error')
  assert.match(error.reason, /^pool fuzz infra fault .*red only on timeouts/)
  assert.deepEqual(readBacklog(join(s.state, 'coord-backlog.jsonl')), [])
  assert.equal(parseP0Id(error.reviewId), null)
})
