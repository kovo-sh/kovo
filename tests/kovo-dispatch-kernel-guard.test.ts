/**
 * scripts/lib/kovo-dispatch-kernel-guard.mjs — fail-fast kernel-manifest guard on kovo-dispatch implement jobs.
 * A job that commits a confirmation-kernel file (scripts/kernel-manifest.json ∪ src/server/kernel/**) without
 * `allowKernel` / `kernelReview` fails KERNEL_MANIFEST_VIOLATION from the real job-done hook before any merge,
 * with the branch preserved. Hermetic: temp git repos only.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = (rel: string) => import(pathToFileURL(join(REPO_ROOT, rel)).href)
const kg = await load('scripts/lib/kovo-dispatch-kernel-guard.mjs')
const kd = await load('scripts/kovo-dispatch.mjs')
const krv = await load('scripts/lib/kovo-dispatch-kernel-review.mjs')
const fmtEq = await load('scripts/lib/kernel-format-equivalence.ts')

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'kg-test',
  GIT_AUTHOR_EMAIL: 'kg@test.local',
  GIT_COMMITTER_NAME: 'kg-test',
  GIT_COMMITTER_EMAIL: 'kg@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const KERNEL_FILE = 'src/server/evidence-provenance.ts'

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** main (with a kernel manifest) + agents/<stream> one commit ahead touching `files`. */
function setup(t: TestContext, files: string[], { manifest = true } = {}) {
  const repo = tmp(t, 'kovo-kg-repo-')
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (file: string, body: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), body)
  }
  git('init', '-q', '-b', 'main')
  write('README.md', 'base\n')
  if (manifest) write('scripts/kernel-manifest.json', JSON.stringify({ files: [KERNEL_FILE] }))
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const base = git('rev-parse', 'HEAD')
  git('checkout', '-q', '-b', 'agents/feat')
  for (const f of files) write(f, `export const v = ${JSON.stringify(f)}\n`)
  git('add', '-A')
  git('commit', '-q', '-m', 'feat')
  const tip = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  const job = {
    stream: 'feat',
    mode: 'implement',
    branch: 'agents/feat',
    baseSha: base,
    localWorktree: join(repo, 'absent'),
  }
  return { repo, git, base, tip, job }
}

/** Drive the real job-done hook (`runJobDoneWithResume`) with a plan-shaped ctx job. */
async function jobDone(
  t: TestContext,
  s: ReturnType<typeof setup>,
  planJob: Record<string, unknown>,
  landing: { autoMerge: boolean; deferMerge: boolean } = { autoMerge: true, deferMerge: true },
) {
  const dir = tmp(t, 'kovo-kg-ctx-')
  const resultsDir = join(dir, 'results')
  mkdirSync(resultsDir)
  const ctxJob = {
    ...s.job,
    out: null,
    ...landing, // deferMerge: a merge would only be queued: proves the guard stops the job before it
    ...kg.kernelGuardJobCtx(
      { mode: 'implement', ...planJob },
      { kernelReview: false, kernelLane: false },
    ),
  }
  const ctxFile = join(dir, 'ctx.json')
  writeFileSync(ctxFile, JSON.stringify({ repoRoot: s.repo, resultsDir, jobs: { feat: ctxJob } }))
  const err: string[] = []
  const preGate: string[] = []
  const code = await kd.runJobDoneWithResume(['--ctx', ctxFile], {
    env: { ...GIT_ENV, JOB_NAME: 'feat', JOB_EXIT: '0' },
    stderr: { write: (l: string) => err.push(l) },
    preGateOxfmt: (j: { stream: string }) => preGate.push(j.stream),
  })
  assert.equal(code, 0)
  const result = JSON.parse(readFileSync(join(resultsDir, 'feat.json'), 'utf8'))
  return { result, err: err.join(''), preGate }
}

describe('kovo-dispatch kernel-manifest guard (job-done)', () => {
  test('(a) a non-kernel job touching a kernel-manifest file fails KERNEL_MANIFEST_VIOLATION, branch preserved', async t => {
    const s = setup(t, [KERNEL_FILE, 'scripts/feature.mjs'])
    const { result, err, preGate } = await jobDone(t, s, {})
    assert.equal(result.exit, 1)
    assert.equal(result.detail, `KERNEL_MANIFEST_VIOLATION files=${KERNEL_FILE}`)
    assert.equal(result.mergePending, undefined, 'never queued for merge')
    assert.deepEqual(preGate, [], 'pre-gate oxfmt never runs')
    assert.match(
      err,
      /KERNEL_MANIFEST_VIOLATION job=feat branch=agents\/feat \(preserved\) files=src\/server\/evidence-provenance\.ts/,
    )
    assert.equal(s.git('rev-parse', 'agents/feat'), s.tip, 'branch preserved for inspection')
  })

  test('(a) src/server/kernel/** counts even when absent from the manifest; every offending file is listed', async t => {
    const s = setup(t, ['src/server/kernel/new-oracle.ts', KERNEL_FILE, 'scripts/feature.mjs'])
    const { result } = await jobDone(t, s, {})
    assert.equal(result.exit, 1)
    assert.equal(
      result.detail,
      `KERNEL_MANIFEST_VIOLATION files=${KERNEL_FILE},src/server/kernel/new-oracle.ts`,
    )
  })

  test('(a) a diff touching only scripts/kernel-manifest.json is a kernel-lane violation', async t => {
    const s = setup(t, ['scripts/kernel-manifest.json'])
    const { result, preGate } = await jobDone(t, s, {})
    assert.equal(result.exit, 1)
    assert.equal(result.detail, 'KERNEL_MANIFEST_VIOLATION files=scripts/kernel-manifest.json')
    assert.deepEqual(preGate, [], 'pre-gate oxfmt never runs')
  })

  test('(b) "allowKernel": true on a held (--hold) job lets the kernel diff through cleanly', async t => {
    const s = setup(t, [KERNEL_FILE])
    const held = { autoMerge: false, deferMerge: false }
    const { result, err, preGate } = await jobDone(t, s, { allowKernel: true }, held)
    assert.equal(result.exit, 0, err)
    assert.equal(result.detail, null)
    assert.equal(result.mergePending, undefined, 'held: never queued')
    assert.deepEqual(preGate, [])
    assert.match(err, /KERNEL_MANIFEST_ALLOWED job=feat files=1 via=allowKernel/)
  })

  test('(b) "allowKernel": true on an auto-merge job without --kernel-review fails KERNEL_REVIEW_REQUIRED', async t => {
    const s = setup(t, [KERNEL_FILE])
    const { result, err, preGate } = await jobDone(t, s, { allowKernel: true })
    assert.equal(result.exit, 1)
    assert.equal(result.detail, `KERNEL_REVIEW_REQUIRED files=${KERNEL_FILE}`)
    assert.equal(result.mergePending, undefined, 'never enqueued')
    assert.deepEqual(preGate, [])
    assert.match(
      err,
      /KERNEL_REVIEW_REQUIRED files=\S+ job=feat branch=agents\/feat \(preserved; not enqueued\)/,
    )
    assert.equal(s.git('rev-parse', 'agents/feat'), s.tip, 'branch preserved')
  })

  test('(b) the R3-05 lane ("kernelReview": true) allows the kernel diff and still runs the chain', t => {
    const s = setup(t, [KERNEL_FILE])
    const ctx = kg.kernelGuardJobCtx(
      { mode: 'implement', kernelReview: true },
      { kernelReview: true, kernelLane: true },
    )
    assert.equal(ctx.allowKernel, true)
    const lines: string[] = []
    const chained: string[] = []
    const r = kg.runKernelGuardedPreMerge(
      { ...s.job, ...ctx, allowKernel: false },
      { repoRoot: s.repo, say: (l: string) => lines.push(l) },
      (j: { stream: string }) => {
        chained.push(j.stream)
        return { ok: true }
      },
    )
    assert.deepEqual(r, { ok: true })
    assert.deepEqual(chained, ['feat'])
    assert.match(lines.join('\n'), /via=kernelReview/)
  })

  test('(c) a non-kernel job touching only normal files passes', async t => {
    const s = setup(t, ['scripts/feature.mjs', 'scripts/lib/feature-helper.mjs'])
    const { result, err, preGate } = await jobDone(t, s, {})
    assert.equal(result.exit, 0, err)
    assert.equal(result.mergePending, true)
    assert.deepEqual(preGate, ['feat'])
    assert.doesNotMatch(err, /KERNEL_MANIFEST/)
  })

  test('fails closed (never reports clean) when the manifest is missing', async t => {
    const s = setup(t, ['scripts/feature.mjs'], { manifest: false })
    const { result } = await jobDone(t, s, {})
    assert.equal(result.exit, 1)
    assert.match(result.detail, /^KERNEL_MANIFEST_GUARD_FAILED manifest: /)
  })

  test('a failing guard short-circuits the pre-merge chain', t => {
    const s = setup(t, [KERNEL_FILE])
    let chained = false
    const r = kg.runKernelGuardedPreMerge(
      { ...s.job, allowKernel: false },
      { repoRoot: s.repo },
      () => {
        chained = true
        return { ok: true }
      },
    )
    assert.equal(r.ok, false)
    assert.deepEqual(r.kernelFiles, [KERNEL_FILE])
    assert.equal(chained, false)
  })

  test('ctx: the pre-merge trigger is on for every implement job; read-only jobs are untouched', () => {
    const off = { kernelReview: false, kernelLane: false }
    assert.deepEqual(kg.kernelGuardJobCtx({ mode: 'implement' }, off), {
      kernelReview: true,
      kernelLane: false,
      allowKernel: false,
      lease: null,
    })
    assert.deepEqual(kg.kernelGuardJobCtx({ mode: 'research', allowKernel: true }, off), {
      ...off,
      allowKernel: false,
      lease: null,
    })
  })

  test('ctx: the DAG lease reaches job-done so the R3-05 counterexample repair has a scope', () => {
    const lease = ['src/server/kernel/oracles/**']
    const ctx = kg.kernelGuardJobCtx(
      { mode: 'implement', kernelReview: true, lease },
      { kernelLane: true },
    )
    assert.deepEqual(JSON.parse(JSON.stringify(ctx)).lease, lease)
  })
})

/** Worker branch with own non-kernel work; main then lands a kernel commit after the dispatch base. */
function mainMovedSetup(t: TestContext) {
  const s = setup(t, ['scripts/feature.mjs'])
  writeFileSync(
    join(s.repo, 'scripts/kernel-manifest.json'),
    JSON.stringify({ files: [KERNEL_FILE] }),
  )
  mkdirSync(join(s.repo, 'src/server'), { recursive: true })
  writeFileSync(join(s.repo, KERNEL_FILE), 'export const k = 1\n')
  s.git('add', '-A')
  s.git('commit', '-q', '-m', 'main lands a kernel change')
  s.git('checkout', '-q', 'agents/feat')
  return s
}

function guard(s: ReturnType<typeof setup>) {
  return kg.runKernelGuardedPreMerge(
    { ...s.job, allowKernel: false },
    { repoRoot: s.repo },
    () => ({
      ok: true,
    }),
  )
}

describe("kernel guard attributes only the branch's own changes (main moved past the dispatch base)", () => {
  test('(a) merging a main that gained a kernel commit after the base passes', t => {
    const s = mainMovedSetup(t)
    s.git('merge', '-q', '--no-edit', 'main')
    assert.deepEqual(guard(s), { ok: true })
  })

  test("(b) the worker's own kernel commit after merging main still fails", t => {
    const s = mainMovedSetup(t)
    s.git('merge', '-q', '--no-edit', 'main')
    writeFileSync(join(s.repo, KERNEL_FILE), 'export const k = 2\n')
    s.git('commit', '-q', '-am', 'worker edits kernel')
    const r = guard(s)
    assert.equal(r.ok, false)
    assert.equal(r.detail, `KERNEL_MANIFEST_VIOLATION files=${KERNEL_FILE}`)
  })

  test('(c) a merge commit with a hand-edited kernel resolution fails', t => {
    const s = mainMovedSetup(t)
    s.git('merge', '-q', '--no-commit', 'main')
    writeFileSync(join(s.repo, KERNEL_FILE), 'export const k = 99\n')
    s.git('add', '-A')
    s.git('commit', '-q', '-m', 'merge main (edited)')
    const r = guard(s)
    assert.equal(r.ok, false)
    assert.deepEqual(r.kernelFiles, [KERNEL_FILE])
  })

  test('an unreadable branch fails closed KERNEL_MANIFEST_GUARD_FAILED', t => {
    const s = setup(t, ['scripts/feature.mjs'])
    const r = kg.runKernelGuardedPreMerge(
      { ...s.job, branch: 'agents/missing', allowKernel: false },
      { repoRoot: s.repo },
      () => ({ ok: true }),
    )
    assert.equal(r.ok, false)
    assert.match(r.detail, /^KERNEL_MANIFEST_GUARD_FAILED cannot read own changes /)
  })
})

describe('kovo-dispatch --allow-kernel / "allowKernel" parsing and plan', () => {
  const prompt = (p: string) => (p.endsWith('.md') ? 'do the thing\n' : '')
  const readFile = (p: string) =>
    p.endsWith('jobs.json')
      ? JSON.stringify([
          { stream: 'a', promptFile: 'a.md', allowKernel: true },
          { stream: 'b', promptFile: 'b.md' },
        ])
      : prompt(p)

  test('--allow-kernel sets the run default; per-job "allowKernel" is validated', () => {
    const opts = kd.parseDispatchArgs(
      ['--stream', 's', '--prompt-file', 'p.md', '--allow-kernel'],
      { readFile },
    )
    assert.equal(opts.allowKernel, true)
    assert.equal(
      kd.parseDispatchArgs(['--stream', 's', '--prompt-file', 'p.md'], { readFile }).allowKernel,
      false,
    )
    const batch = kd.parseDispatchArgs(['--dag', 'jobs.json'], { readFile, cwd: '/x' })
    assert.equal(batch.jobs[0].allowKernel, true)
    assert.equal('allowKernel' in batch.jobs[1], false)
    assert.throws(
      () => kd.normalizeJob({ stream: 'a', promptFile: 'a.md', allowKernel: 'yes' }),
      /allowKernel must be a boolean/,
    )
  })

  test('buildJobPlan: allowKernel only applies to implement jobs (per-job value wins over the run default)', () => {
    const ctx = {
      repoRoot: '/r',
      headSha: 'a'.repeat(40),
      worktreeByBranch: new Map(),
      worktreesDir: '/w',
      localBranches: new Set(),
    }
    const plan = (job: Record<string, unknown>, allowKernel: boolean) =>
      kd.buildJobPlan(
        { stream: 's', promptFile: '/p.md', model: 'opus', mode: 'implement', ...job },
        ctx,
        { prompt: 'x', pool: 'local', allowKernel },
      )
    assert.equal(plan({}, true).allowKernel, true)
    assert.equal(plan({ allowKernel: false }, true).allowKernel, false)
    assert.equal(plan({ allowKernel: true }, false).allowKernel, true)
    assert.equal(plan({ mode: 'research' }, true).allowKernel, false)
  })
})

describe('R3-05 lane: format-equivalence pre-check + oxfmt before review', () => {
  const NON_CANONICAL = "export function gate(a: any) { return (a?.b) === 'x'; }\n"

  /** main pins the real oxfmt + config; agents/feat rewrites the kernel file with exactly oxfmt(base). */
  function fmtRepo(t: TestContext, head: (formatted: string) => string) {
    const pin = JSON.parse(readFileSync(join(REPO_ROOT, 'package.json'), 'utf8')).devDependencies
      .oxfmt
    const s = setup(t, ['docs/note.md'])
    const write = (file: string, body: string) => {
      mkdirSync(dirname(join(s.repo, file)), { recursive: true })
      writeFileSync(join(s.repo, file), body)
    }
    s.git('checkout', '-q', 'main')
    write('package.json', JSON.stringify({ name: 'fx', devDependencies: { oxfmt: pin } }))
    write('.oxfmtrc.json', readFileSync(join(REPO_ROOT, '.oxfmtrc.json'), 'utf8'))
    write('.gitignore', 'node_modules\nscripts/lib/\n')
    write(KERNEL_FILE, NON_CANONICAL)
    s.git('add', '-A')
    s.git('commit', '-q', '-m', 'kernel base')
    s.git('checkout', '-q', 'agents/feat')
    s.git('rebase', '-q', 'main')
    const formatted = fmtEq.formatWithPinnedOxfmt(REPO_ROOT, [
      { path: KERNEL_FILE, content: NON_CANONICAL },
    ])
    assert.ok(formatted.ok)
    write(KERNEL_FILE, head(formatted.value[0]))
    s.git('commit', '-q', '-am', 'style: oxfmt kernel file')
    symlinkSync(join(REPO_ROOT, 'node_modules'), join(s.repo, 'node_modules'))
    mkdirSync(join(s.repo, 'scripts/lib'), { recursive: true })
    const cli = 'scripts/lib/kernel-format-equivalence.ts'
    symlinkSync(join(REPO_ROOT, cli), join(s.repo, cli))
    return { ...s, job: { ...s.job, localWorktree: s.repo } }
  }

  /** Real spawnSync for git / the format-equivalence CLI; records (never runs) reviewer + gate spawns. */
  function guardedSpawn() {
    const blocked: string[] = []
    const spawn = (cmd: string, args: string[], opts: object) => {
      const line = [cmd, ...args].join(' ')
      if (cmd === 'git' || line.includes('kernel-format-equivalence.ts'))
        return spawnSync(cmd, args, opts)
      blocked.push(line)
      return { status: 0, stdout: '', stderr: '' }
    }
    return { blocked, spawn }
  }

  test('real process: an all-format-equivalent kernel branch spawns NO Opus reviewer', t => {
    const s = fmtRepo(t, formatted => formatted)
    const g = guardedSpawn()
    const lines: string[] = []
    const r = krv.runKernelReviewChain(s.job, {
      repoRoot: s.repo,
      env: GIT_ENV,
      say: (l: string) => lines.push(l),
      spawnSync: g.spawn,
    })
    assert.deepEqual([r.ok, r.skipped, r.kernelFiles], [true, true, [KERNEL_FILE]])
    assert.deepEqual(g.blocked, [], 'no reviewer / gate spawned')
    assert.match(
      lines.join('\n'),
      /KERNEL_REVIEW_SKIP job=feat \(1 kernel file\(s\) format-equivalent/,
    )
  })

  test('real process: a behavioral edit hidden in a reformat still spawns the pinned reviewer + node gates', t => {
    const s = fmtRepo(t, formatted => formatted.replace("'x'", "'y'"))
    const g = guardedSpawn()
    const r = krv.runKernelReviewChain(s.job, {
      repoRoot: s.repo,
      env: GIT_ENV,
      spawnSync: g.spawn,
    })
    assert.equal(r.ok, true)
    assert.equal(r.skipped, undefined)
    assert.ok(
      g.blocked.some(l => l.includes('scripts/dispatch-worker.mjs')),
      g.blocked.join('\n'),
    )
    const gates = g.blocked.filter(l => l.includes('scripts/check-kernel-review.ts'))
    assert.deepEqual(gates, [
      `${process.execPath} scripts/check-kernel-review.ts --base main`,
      `${process.execPath} scripts/check-kernel-review.ts --fail-on-pending --base main --range-only`,
    ])
  })

  async function order(t: TestContext, lane: { kernelLane: boolean }) {
    const s = setup(t, [KERNEL_FILE])
    const dir = tmp(t, 'kovo-kg-order-')
    const resultsDir = join(dir, 'results')
    mkdirSync(resultsDir)
    const ctxJob = {
      ...s.job,
      out: null,
      autoMerge: true,
      deferMerge: true,
      kernelReview: true,
      allowKernel: true,
      ...lane,
    }
    writeFileSync(
      join(dir, 'ctx.json'),
      JSON.stringify({ repoRoot: s.repo, resultsDir, jobs: { feat: ctxJob } }),
    )
    const seen: string[] = []
    const code = await kd.runJobDoneWithResume(['--ctx', join(dir, 'ctx.json')], {
      env: { ...GIT_ENV, JOB_NAME: 'feat', JOB_EXIT: '0' },
      stderr: { write: () => {} },
      preGateOxfmt: () => seen.push('oxfmt'),
      runKernelReview: () => (seen.push('review'), { ok: true }),
    })
    assert.equal(code, 0)
    return seen
  }

  test('kernel lane: PRE_GATE_OXFMT runs BEFORE the R3-05 review (reviewed bytes === merged bytes)', async t => {
    assert.deepEqual(await order(t, { kernelLane: true }), ['oxfmt', 'review'])
    assert.deepEqual(await order(t, { kernelLane: false }), ['review', 'oxfmt'])
  })
})
