/**
 * JOB_DONE_HOOK_FAILED safety net fails closed: a hook-less recovered tip (JOB_DONE_HOOK_RECOVERED_ENQUEUE) skipped
 * every job-done gate, so it passes the same kernel-manifest guard the hook runs before it reaches the merge train.
 * A job without allowKernel whose branch edits a kernel-manifest file is refused with the hook's own typed detail
 * (KERNEL_MANIFEST_VIOLATION) and never enqueued; an unreadable manifest is KERNEL_MANIFEST_GUARD_FAILED; a clean
 * (non-kernel) tip still enqueues. Real git repo + the real runKovoDispatch settle path; batch and train are fakes.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const cli = (await import(pathToFileURL(join(REPO_ROOT, 'scripts/kovo-dispatch.mjs')).href)) as Rec
const KERNEL_FILE = 'src/server/kernel/oracle.ts'

function fixtureRepo(t: TestContext, manifest: boolean) {
  const root = mkdtempSync(join(tmpdir(), 'hookless-kernel-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  mkdirSync(join(repo, dirname(KERNEL_FILE)), { recursive: true })
  const g = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.email=t@t', '-c', 'user.name=t', ...a], {
      encoding: 'utf8',
    }).trim()
  g('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  if (manifest)
    writeFileSync(
      join(repo, 'scripts', 'kernel-manifest.json'),
      JSON.stringify({ files: [KERNEL_FILE] }),
    )
  writeFileSync(join(repo, KERNEL_FILE), 'export const verdict = 0\n')
  g('add', '-A')
  g('commit', '-q', '-m', 'init')
  g('branch', 'agents/rec')
  return { root, repo, g }
}

/** The worker's commit on agents/rec (pulled back after the job): `file` gets new content. */
function workerCommit(fx: ReturnType<typeof fixtureRepo>, file: string) {
  fx.g('checkout', '-q', 'agents/rec')
  mkdirSync(join(fx.repo, dirname(file)), { recursive: true })
  writeFileSync(join(fx.repo, file), 'export const verdict = 1 // worker edit\n')
  fx.g('add', '-A')
  fx.g('commit', '-q', '-m', 'worker edit')
  fx.g('checkout', '-q', 'main')
}

async function dispatchHookless(fx: ReturnType<typeof fixtureRepo>, file: string) {
  const brief = join(fx.root, 'brief.md')
  writeFileSync(brief, 'do the thing\n')
  const state = join(fx.root, 'state')
  const env = {
    ...process.env,
    KOVO_POOL_OFF: '',
    CI: '',
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
  }
  const enqueued: string[] = []
  let err = ''
  const args = ['--stream', 'rec', '--prompt-file', brief, '--auto-merge', '--pool', 'local']
  const code = await cli.runKovoDispatch(args, {
    cwd: fx.repo,
    env,
    loadPoolConfig: () => [],
    // The job exits 0 after its commit lands on agents/rec; its job-done hook left no result file.
    runBatch: async (opts: Rec) => {
      workerCommit(fx, file)
      return {
        jobs: opts.jobs.map((j: Rec) => ({
          name: j.name,
          exit: 0,
          node: 'kovo-worker-3',
          logPath: join(fx.root, 'none.log'),
          endedAt: 1,
        })),
      }
    },
    mergeTrain: {
      enqueue: async (branch: string) => (
        enqueued.push(branch),
        { exit: 0, status: 'MERGED', line: `merge-train: MERGED ${branch}` }
      ),
      resume: () => null,
    },
    stdout: { write: () => true },
    stderr: { write: (c: string) => ((err += c), true) },
  })
  return { code, err, enqueued }
}

test('a hook-less kernel edit without allowKernel is refused KERNEL_MANIFEST_VIOLATION, never enqueued', async t => {
  const fx = fixtureRepo(t, true)
  const r = await dispatchHookless(fx, KERNEL_FILE)
  assert.match(r.err, /JOB_DONE_HOOK_RECOVERED_ENQUEUE job=rec/)
  const refused =
    /JOB_DONE_HOOK_RECOVERY_REFUSED job=rec branch=agents\/rec detail=KERNEL_MANIFEST_VIOLATION/
  assert.match(r.err, new RegExp(`${refused.source} files=src/server/kernel/oracle\\.ts`))
  assert.deepEqual(r.enqueued, [], r.err)
  assert.equal(r.code, 1)
})

test('an unreadable kernel manifest fails the recovery closed (KERNEL_MANIFEST_GUARD_FAILED)', async t => {
  const fx = fixtureRepo(t, false)
  const r = await dispatchHookless(fx, 'docs/notes.md')
  assert.match(
    r.err,
    /JOB_DONE_HOOK_RECOVERY_REFUSED job=rec branch=agents\/rec detail=KERNEL_MANIFEST_GUARD_FAILED/,
  )
  assert.deepEqual(r.enqueued, [])
  assert.equal(r.code, 1)
})

test('a hook-less non-kernel tip still reaches the merge train', async t => {
  const fx = fixtureRepo(t, true)
  const r = await dispatchHookless(fx, 'docs/notes.md')
  assert.deepEqual(r.enqueued, ['agents/rec'], r.err)
  assert.equal(r.code, 0, r.err)
})
