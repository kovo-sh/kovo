// Rung-1: the worker-side pre-enqueue fast check (incremental tsc + directly touched tests) catches a broken
// implement branch in its warm worktree BEFORE it enters the shared merge train, and routes the failure to
// --auto-repair. Real tsc (repo typescript) + real `node --test` + a real-process
// `node scripts/kovo-dispatch.mjs job-done` against throwaway git repos.
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const pre = await load('scripts/lib/pre-enqueue-check.mts')
const results = await load('scripts/lib/kovo-dispatch-results.mjs')
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')

const dirs: string[] = []
after(() => dirs.forEach(d => rmSync(d, { recursive: true, force: true })))
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@localhost', ...args], {
    encoding: 'utf8',
  }).trim()

const TSCONFIG = {
  compilerOptions: { strict: true, noEmit: true, target: 'es2022', module: 'esnext' },
  include: ['src'],
}
Object.assign(TSCONFIG.compilerOptions, { moduleResolution: 'bundler', types: [], lib: ['es2022'] })
const PASSING_TEST = "import test from 'node:test'\ntest('ok', () => {})\n"
const FAILING_TEST =
  "import test from 'node:test'\ntest('boom', () => { throw new Error('pre-enqueue boom') })\n"

/** Repo on `main` + `agents/<stream>` checked out with `files` committed; warm .kovo buildinfo + typescript. */
function fixture(stream: string, files: Record<string, string>) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-pre-enqueue-'))
  dirs.push(root)
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'src'), { recursive: true })
  mkdirSync(join(repo, 'node_modules'))
  mkdirSync(join(repo, '.kovo'))
  symlinkSync(
    join(REPO_ROOT, 'node_modules', 'typescript'),
    join(repo, 'node_modules', 'typescript'),
  )
  writeFileSync(join(repo, '.kovo', 'tsc.tsbuildinfo'), '{}')
  writeFileSync(join(repo, '.gitignore'), 'node_modules\n.kovo/\n')
  writeFileSync(join(repo, 'tsconfig.json'), JSON.stringify(TSCONFIG))
  writeFileSync(join(repo, 'src', 'a.ts'), 'export const a: number = 1\n')
  git(repo, 'init', '-q', '-b', 'main')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'init')
  const base = git(repo, 'rev-parse', 'HEAD')
  const branch = `agents/${stream}`
  git(repo, 'checkout', '-q', '-b', branch)
  for (const [p, body] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, p)), { recursive: true })
    writeFileSync(join(repo, p), body)
  }
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'work')
  return { root, repo, base, branch, changedFiles: Object.keys(files) }
}

const check = (fx: ReturnType<typeof fixture>, extra: Rec = {}) =>
  pre.runPreEnqueueCheck({
    worktreeDir: fx.repo,
    baseRef: fx.base,
    changedFiles: fx.changedFiles,
    ...extra,
  })

describe('runPreEnqueueCheck', () => {
  it('passes a clean TS + touched-test change (tsc and the test both ran)', () => {
    const fx = fixture('clean', {
      'src/b.ts': 'export const b: string = "b"\n',
      'tests/b.test.ts': PASSING_TEST,
    })
    const r = check(fx)
    assert.equal(r.ok, true, JSON.stringify(r))
    assert.equal(r.skipped, undefined)
    assert.equal(r.tests, 1)
    assert.equal(typeof r.elapsedMs, 'number')
  })

  it('fails fast with reason tsc on a type error (exact compiler line in detail)', () => {
    const fx = fixture('tsc', {
      'src/b.ts': 'export const b: number = "nope"\n',
      'tests/b.test.ts': FAILING_TEST,
    })
    const r = check(fx)
    assert.equal(r.ok, false)
    assert.equal(r.reason, 'tsc')
    assert.match(r.detail, /src\/b\.ts\(1,14\): error TS2322/)
  })

  it('fails fast with reason fast-test on a failing touched test', () => {
    const fx = fixture('test', {
      'src/b.ts': 'export const b = 1\n',
      'tests/b.test.ts': FAILING_TEST,
    })
    const r = check(fx)
    assert.equal(r.ok, false)
    assert.equal(r.reason, 'fast-test')
    assert.match(r.detail, /pre-enqueue boom/)
  })

  it('skips cleanly on a markdown-only diff and on --no-pre-enqueue-check (no child process)', () => {
    const fx = fixture('docs', { 'docs/x.md': '# x\n' })
    const spawnSync = () => assert.fail('no tsc / test run for a docs-only diff')
    assert.equal(
      pre.runPreEnqueueCheck(
        { worktreeDir: fx.repo, baseRef: fx.base, changedFiles: fx.changedFiles },
        { spawnSync },
      ).skipped,
      'no-code-changes',
    )
    const off = pre.runPreEnqueueCheck(
      { worktreeDir: fx.repo, baseRef: fx.base, changedFiles: ['src/a.ts'], skip: true },
      { spawnSync },
    )
    assert.deepEqual([off.ok, off.skipped], [true, 'disabled'])
  })

  it('bounds touched tests to the file limit and reports the truncation', () => {
    const many = Array.from(
      { length: pre.PRE_ENQUEUE_TEST_FILE_LIMIT + 2 },
      (_, i) => `tests/t${i}.test.ts`,
    )
    assert.deepEqual(
      pre.touchedTestFiles(['src/a.ts', 'tests/x.test.ts', 'tests/fixtures/y.json']),
      ['tests/x.test.ts'],
    )
    const fx = fixture('many', Object.fromEntries(many.map(f => [f, PASSING_TEST])))
    const r = check(fx)
    assert.deepEqual([r.ok, r.tests, r.truncatedTests], [true, pre.PRE_ENQUEUE_TEST_FILE_LIMIT, 2])
  })
})

/** Real-process job-done hook on `fx` with auto-merge on; returns the JobDoneResultV1 file + stderr. */
function runHook(fx: ReturnType<typeof fixture>, stream: string, job: Rec = {}) {
  const resultsDir = join(fx.root, 'results')
  mkdirSync(resultsDir, { recursive: true })
  const log = join(fx.root, 'job.log')
  writeFileSync(log, '')
  const ctxFile = join(fx.root, 'ctx.json')
  const full = {
    stream,
    mode: 'implement',
    branch: fx.branch,
    baseSha: fx.base,
    localWorktree: fx.repo,
    out: null,
    autoMerge: true,
    deferMerge: true,
    ...job,
  }
  writeFileSync(
    ctxFile,
    JSON.stringify({ repoRoot: fx.repo, resultsDir, jobs: { [stream]: full } }),
  )
  const env = { ...process.env, JOB_NAME: stream, JOB_EXIT: '0', JOB_LOG: log, JOB_NODE: 'local' }
  const r = spawnSync(process.execPath, [SCRIPT, 'job-done', '--ctx', ctxFile], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    env,
    timeout: 15000,
  })
  assert.equal(r.status, 0, `job-done hook crashed: ${r.stderr}`)
  return {
    res: JSON.parse(readFileSync(join(resultsDir, `${stream}.json`), 'utf8')),
    stderr: r.stderr,
  }
}

describe('kovo-dispatch job-done: pre-enqueue check gates the merge train', () => {
  it('a tsc failure never enqueues: merge-failed row classified tsc, no MERGE_DEFERRED / MERGE_START', () => {
    const fx = fixture('bad', { 'src/b.ts': 'export const b: number = "nope"\n' })
    const { res, stderr } = runHook(fx, 'bad')
    assert.match(stderr, /\[kovo-dispatch\] PRE_ENQUEUE_FAIL job=bad reason=tsc elapsed_ms=\d+/)
    assert.doesNotMatch(stderr, /MERGE_DEFERRED|MERGE_START/)
    assert.equal(res.exit, 1)
    assert.equal(res.detail, results.MERGE_FAILED)
    assert.notEqual(res.mergePending, true)
    assert.match(res.merge.summary, /error TS2322/)
    assert.deepEqual(results.classifyMergeFailure(res.merge.summary), {
      repairable: true,
      reason: 'tsc',
    })
  })

  it('a green branch logs PRE_ENQUEUE_CHECK ok=1 and is enqueued (clean twin); the flag skips the check', () => {
    const fx = fixture('good', {
      'src/b.ts': 'export const b: number = 2\n',
      'tests/b.test.ts': PASSING_TEST,
    })
    const { res, stderr } = runHook(fx, 'good')
    assert.match(stderr, /\[kovo-dispatch\] PRE_ENQUEUE_CHECK job=good ok=1 elapsed_ms=\d+ tests=1/)
    assert.match(stderr, /MERGE_DEFERRED job=good/)
    assert.deepEqual([res.exit, res.mergePending], [0, true])
    const bad = fixture('off', { 'src/b.ts': 'export const b: number = "nope"\n' })
    const off = runHook(bad, 'off', { noPreEnqueueCheck: true })
    assert.match(off.stderr, /PRE_ENQUEUE_CHECK job=off ok=1 elapsed_ms=\d+ skipped=disabled/)
    assert.equal(off.res.mergePending, true)
  })

  it('the failed row feeds AUTO_REPAIR with the exact tsc tail and is re-merged only after repair', async () => {
    const fx = fixture('fix', { 'src/b.ts': 'export const b: number = "nope"\n' })
    const { res } = runHook(fx, 'fix')
    const row = {
      stream: 'fix',
      branch: fx.branch,
      mode: 'implement',
      exit: res.exit,
      detail: res.detail,
      merge: res.merge,
    }
    const said: string[] = []
    const prompts: string[] = []
    const out = await dag.runAutoRepair(row, {
      attempts: 1,
      say: (l: string) => said.push(l),
      rebase: async () => ({ ok: true, note: 'rebased' }),
      remerge: async () => assert.fail('a tsc bounce is never a rebase-only re-merge'),
      reformat: async () => assert.fail('a tsc bounce is never the oxfmt path'),
      redispatch: async (_r: Rec, prompt: string) => {
        prompts.push(prompt)
        return { exit: 0, detail: null, merge: { exit: 0, line: 'merged' } }
      },
    })
    assert.ok(
      said.some(l => /AUTO_REPAIR job=fix attempt=1\/1 reason=tsc/.test(l)),
      said.join('\n'),
    )
    assert.equal(prompts.length, 1)
    assert.match(prompts[0], /src\/b\.ts\(1,14\): error TS2322/)
    assert.deepEqual([out.exit, out.repaired], [0, 1])
  })
})
