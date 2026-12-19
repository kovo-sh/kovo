/**
 * R3-05 full kernel-lane review prompt + pre-enqueue merge-train parity
 * (scripts/lib/kovo-dispatch-kernel-review.mjs). Real git temp repos; the parity gate is the module's real
 * `train-parity` child running the merge train's own `trainKernelReview()`, and the post-review gates are the
 * real `check-kernel-review.ts`. Only the Opus reviewer session is stubbed (a scripted Reviewed-by commit).
 */
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncOptions } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = (rel: string) => import(pathToFileURL(join(REPO_ROOT, rel)).href)
const krv = await load('scripts/lib/kovo-dispatch-kernel-review.mjs')
const kd = await load('scripts/kovo-dispatch.mjs')
const CHECKER = join(REPO_ROOT, 'scripts/check-kernel-review.ts')

const IMPL = 'src/server/kernel/oracles/alpha-oracle.ts'
const PEER = 'src/server/kernel/oracles/beta-oracle.ts'
const SEAM = 'src/server/kernel/support/oracle-port.ts'
const CASE_ID = 'fp-r305-parity-case'
const fn = (name: string, op: string) =>
  `export function ${name}(n: number): boolean {\n  return n ${op} 0\n}\n`

type Res = { status: number | null; stdout?: string; stderr?: string }
type Repo = ReturnType<typeof setup>

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** main (manifest {IMPL, PEER}; SEAM lives under src/server/kernel/ only) + agents/feat editing `edits`. */
function setup(t: TestContext, edits: Record<string, string>) {
  const repo = tmp(t, 'kovo-r305-parity-')
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'r305-test',
    GIT_AUTHOR_EMAIL: 'r305@test.local',
    GIT_COMMITTER_NAME: 'r305-test',
    GIT_COMMITTER_EMAIL: 'r305@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_GATE_STATE_DIR: tmp(t, 'kovo-r305-state-'),
  }
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE']) delete env[k]
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (file: string, body: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), body)
  }
  git('init', '-q', '-b', 'main')
  write('tsconfig.json', readFileSync(join(REPO_ROOT, 'tsconfig.json'), 'utf8'))
  write('scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: [IMPL, PEER] }))
  write(IMPL, fn('alpha', '>'))
  write(PEER, fn('beta', '>'))
  write(SEAM, 'export interface OraclePort {\n  id: string\n}\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  git('checkout', '-q', '-b', 'agents/feat')
  for (const [file, body] of Object.entries(edits)) write(file, body)
  git('add', '-A')
  git('commit', '-q', '-m', 'feat: kernel change')
  const job = { stream: 'feat', mode: 'implement', branch: 'agents/feat', localWorktree: repo }
  return { repo, env, git, write, job }
}

/** The stubbed reviewer session: pins a rejecting FP corpus case and commits the R3-05 trailers. */
function reviewerCommits(s: Repo) {
  s.write(
    `tests/parity/corpus/${CASE_ID}.json`,
    JSON.stringify({ id: CASE_ID, side: 'fp', expected: { confirmed: false } }),
  )
  s.git('add', '-A')
  const trailers = `Reviewed-by: claude-opus-5-5 ${CASE_ID}\nAuthor-model: claude-opus-5-5`
  s.git('commit', '-q', '-m', `review: pin ${CASE_ID}\n\n${trailers}`)
}

/** A checker that certifies only IMPL (PEER left outside the review), as both CLI and widened module. */
function partialChecker(t: TestContext) {
  const script = join(tmp(t, 'kovo-r305-checker-'), 'check-kernel-review.mjs')
  const verdict = {
    ok: true,
    kernelFilesTouched: [IMPL],
    formatEquivalentFiles: [],
    violations: [],
  }
  writeFileSync(
    script,
    `import { fileURLToPath } from 'node:url'
export function loadConfirmationKernelManifest() { return { files: [] } }
export function checkKernelReviewRepo() { return ${JSON.stringify(verdict)} }
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  process.stdout.write(JSON.stringify(checkKernelReviewRepo()))
}
`,
  )
  return script
}

/**
 * Real git, real check-kernel-review gates (rebased onto the repo's checker with --root), real train-parity
 * child (optionally on a fake checker); the reviewer is `reviewer(n, prompt)`; pool scheduling stays local.
 */
function harness(s: Repo, reviewer: (n: number, prompt: string) => number, checker?: string) {
  const prompts: string[] = []
  const order: string[] = []
  const spawn = (cmd: string, args: string[], opts: SpawnSyncOptions): Res => {
    const line = [cmd, ...args].join(' ')
    const real = (c: string, a: string[]) =>
      spawnSync(c, a, { ...opts, env: s.env, encoding: 'utf8' })
    if (cmd === 'git') return real(cmd, args)
    if (line.includes('kernel-format-equivalence.ts')) return { status: 1, stdout: '', stderr: '' }
    if (line.includes('scripts/dispatch-worker.mjs')) {
      order.push('reviewer')
      const prompt = readFileSync(args[args.indexOf('--prompt-file') + 1], 'utf8')
      prompts.push(prompt)
      return { status: reviewer(prompts.length, prompt), stdout: '', stderr: '' }
    }
    if (args[0] === 'scripts/check-kernel-review.ts') {
      order.push('gate')
      return real(cmd, [CHECKER, ...args.slice(1), '--root', s.repo])
    }
    if (args.includes('train-parity')) {
      order.push('parity')
      return real(cmd, checker ? [...args, '--script', checker] : args)
    }
    return { status: 0, stdout: '', stderr: '' }
  }
  const lines: string[] = []
  const deps = {
    repoRoot: s.repo,
    env: s.env,
    say: (l: string) => lines.push(l),
    spawnSync: spawn,
    exists: () => true,
  }
  return { spawn, deps, prompts, order, lines }
}

describe('R3-05 reviewer prompt lists every kernel-lane file', () => {
  test('(a) implementation + type-only seam files (manifest ∪ src/server/kernel/**) are all numbered', t => {
    const s = setup(t, {
      [IMPL]: fn('alpha', '>='),
      [SEAM]: 'export interface OraclePort {\n  id: string\n  label: string\n}\n',
      'scripts/feature.mjs': 'export {}\n',
    })
    const h = harness(s, () => 1) // reviewer refuses: only the prompt is under test
    const r = krv.runKernelReviewChain(s.job, h.deps)
    assert.equal(r.ok, false)
    const [prompt] = h.prompts
    assert.ok(prompt.includes(`1. \`${IMPL}\``), prompt)
    assert.ok(prompt.includes(`2. \`${SEAM}\``), prompt)
    assert.ok(!prompt.includes('scripts/feature.mjs'), 'non-kernel paths stay out of the list')
    assert.match(prompt, /You MUST audit EVERY one of these 2 files/)
    assert.match(prompt, /seam-port-adts\.md/)
    assert.match(prompt, /must cover ALL 2 listed files/)
    assert.deepEqual(h.order, ['reviewer'], 'a refused review never reaches the gates or parity')
  })

  test('no truncation: a wide kernel diff lists every file', () => {
    const files = Array.from({ length: 64 }, (_, i) => `src/server/kernel/oracles/o${i}.ts`)
    const prompt = krv.buildKernelReviewPrompt({
      stream: 's',
      branch: 'agents/s',
      kernelFiles: files,
      fixesTrailers: [],
    })
    for (const [i, f] of files.entries()) assert.ok(prompt.includes(`${i + 1}. \`${f}\``), f)
  })
})

describe('pre-enqueue merge-train parity (trainKernelReview)', () => {
  test('(b) 2-file kernel branch with 1 file covered: COVERAGE_GAP, 1 follow-up, fail closed, no pre-enqueue', async t => {
    const s = setup(t, { [IMPL]: fn('alpha', '>='), [PEER]: fn('beta', '>=') })
    const h = harness(s, n => (n === 1 && reviewerCommits(s), 0), partialChecker(t))
    const dir = tmp(t, 'kovo-r305-ctx-')
    const resultsDir = join(dir, 'results')
    mkdirSync(resultsDir)
    const ctxJob = {
      ...s.job,
      out: null,
      autoMerge: true,
      deferMerge: true,
      kernelReview: true,
      kernelLane: true,
      allowKernel: true,
    }
    writeFileSync(
      join(dir, 'ctx.json'),
      JSON.stringify({ repoRoot: s.repo, resultsDir, jobs: { feat: ctxJob } }),
    )
    const err: string[] = []
    const code = await kd.runJobDoneWithResume(['--ctx', join(dir, 'ctx.json')], {
      env: { ...s.env, JOB_NAME: 'feat', JOB_EXIT: '0' },
      stderr: { write: (l: string) => err.push(l) },
      preGateOxfmt: () => h.order.push('oxfmt'),
      runKernelReview: (job: object, gateDeps: object) =>
        krv.runKernelReviewChain(job, { ...gateDeps, say: h.deps.say, spawnSync: h.spawn }),
    })
    assert.equal(code, 0)
    const result = JSON.parse(readFileSync(join(resultsDir, 'feat.json'), 'utf8'))
    const log = h.lines.join('\n')
    assert.equal(result.exit, 1, log)
    assert.equal(result.detail, krv.KERNEL_REVIEW_FAILED)
    assert.equal(result.merge ?? null, null, 'pre-enqueue-check never ran')
    assert.ok(!result.mergePending, 'never queued for the merge train')
    assert.match(log, new RegExp(`KERNEL_REVIEW_COVERAGE_GAP job=feat missing=${PEER}\\n`))
    assert.doesNotMatch(log, /KERNEL_REVIEW_PASS/)
    assert.doesNotMatch(err.join(''), /PRE_ENQUEUE/)
    assert.match(
      log,
      /KERNEL_REVIEW_FAILED job=feat KERNEL_REVIEW_COVERAGE_GAP missing=.*after the follow-up review/,
    )
    assert.deepEqual(h.order, [
      'oxfmt',
      'reviewer',
      'gate',
      'gate',
      'parity',
      'reviewer',
      'gate',
      'gate',
      'parity',
    ])
    assert.equal(h.prompts.length, 2, 'exactly one focused follow-up review')
    assert.match(h.prompts[1], /## Coverage gap \(focused follow-up pass\)/)
    assert.ok(h.prompts[1].includes(`1. \`${PEER}\``), h.prompts[1])
    assert.ok(h.prompts[1].includes(`kernel-lane paths outside the R3-05 review: ${PEER}`))
  })

  test('(c) both files covered by the real checker: parity passes cleanly, then KERNEL_REVIEW_PASS', t => {
    const s = setup(t, { [IMPL]: fn('alpha', '>='), [PEER]: fn('beta', '>=') })
    const h = harness(s, () => (reviewerCommits(s), 0))
    const r = krv.runKernelReviewChain(s.job, h.deps)
    const log = h.lines.join('\n')
    assert.equal(r.ok, true, log)
    assert.deepEqual(r.kernelFiles, [IMPL, PEER])
    assert.deepEqual(h.order, ['reviewer', 'gate', 'gate', 'parity'])
    assert.doesNotMatch(log, /COVERAGE_GAP/)
    const pass = log.indexOf('KERNEL_REVIEW_PASS job=feat files=2')
    assert.ok(pass >= 0, log)
    assert.ok(pass < log.indexOf('KERNEL_REVIEW_MEMO_RECORDED'), 'memo recorded only after parity')
  })

  test('train-parity CLI: real child, usage error is exit 2, exact verdict JSON on stdout', t => {
    const self = join(REPO_ROOT, 'scripts/lib/kovo-dispatch-kernel-review.mjs')
    const bad = spawnSync(process.execPath, [self, 'train-parity'], { encoding: 'utf8' })
    assert.equal(bad.status, 2)
    assert.match(bad.stderr, /usage: train-parity/)
    const s = setup(t, { [IMPL]: fn('alpha', '>='), [PEER]: fn('beta', '>=') })
    const argv = krv.buildTrainParityArgv({ worktree: s.repo, special: [IMPL, PEER] })
    const gap = spawnSync(process.execPath, [...argv, '--script', partialChecker(t)], {
      encoding: 'utf8',
      env: s.env,
    })
    assert.equal(gap.status, 1, gap.stderr)
    assert.deepEqual(JSON.parse(gap.stdout), {
      ok: false,
      note: `kernel-lane paths outside the R3-05 review: ${PEER}`,
      special: [IMPL, PEER],
    })
  })

  test('the train special predicate: manifest JSON + src/server/kernel/** only', () => {
    assert.equal(krv.isTrainSpecialPath('scripts/kernel-manifest.json'), true)
    assert.equal(krv.isTrainSpecialPath(SEAM), true)
    assert.equal(krv.isTrainSpecialPath('src/server/oracle-spec.ts'), false)
    const lane = krv.kernelLaneFilesTouched(
      ['README.md', 'scripts/kernel-manifest.json', 'src/server/codec.ts', SEAM],
      new Set(['src/server/codec.ts']),
    )
    assert.deepEqual(lane, ['scripts/kernel-manifest.json', 'src/server/codec.ts', SEAM])
  })
})
