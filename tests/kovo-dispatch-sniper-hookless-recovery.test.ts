/**
 * The JOB_DONE_HOOK_FAILED safety net never lands an unconfirmed sniperVerify tip: the warm-farm verdict exists only
 * inside the job-done hook, so a hook-less recovered tip of a `--sniper-verify` job is refused with
 * SNIPER_VERIFY_UNVERIFIED and never reaches the merge train, even though its (non-kernel) diff passes the
 * recovered kernel-manifest guard. The same hook-less tip without sniperVerify still enqueues. Real git repo + the real runKovoDispatch settle path;
 * run-batch and the merge train are fakes.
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

function fixtureRepo(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'hookless-sniper-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  const g = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.email=t@t', '-c', 'user.name=t', ...a], {
      encoding: 'utf8',
    }).trim()
  g('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  writeFileSync(
    join(repo, 'scripts', 'kernel-manifest.json'),
    JSON.stringify({ files: ['src/server/kernel/oracle.ts'] }),
  )
  g('add', '-A')
  g('commit', '-q', '-m', 'init')
  g('branch', 'agents/rec')
  return { root, repo, g }
}

async function dispatchHookless(t: TestContext, extra: string[]) {
  const fx = fixtureRepo(t)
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
  const args = [
    '--stream',
    'rec',
    '--prompt-file',
    brief,
    '--auto-merge',
    '--pool',
    'local',
    ...extra,
  ]
  const code = await cli.runKovoDispatch(args, {
    cwd: fx.repo,
    env,
    loadPoolConfig: () => [],
    // The job exits 0 after its commit lands on agents/rec; its job-done hook was reaped and left no result file.
    runBatch: async (opts: Rec) => {
      fx.g('checkout', '-q', 'agents/rec')
      mkdirSync(join(fx.repo, 'docs'), { recursive: true })
      writeFileSync(join(fx.repo, 'docs', 'notes.md'), 'worker edit\n')
      fx.g('add', '-A')
      fx.g('commit', '-q', '-m', 'worker edit')
      fx.g('checkout', '-q', 'main')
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

test('a hook-less sniperVerify tip is refused SNIPER_VERIFY_UNVERIFIED, never enqueued', async t => {
  const r = await dispatchHookless(t, ['--sniper-verify', 'demo-app:case-1'])
  assert.ok(/JOB_DONE_HOOK_FAILED job=rec/.test(r.err), r.err)
  const refused =
    /JOB_DONE_HOOK_RECOVERY_REFUSED job=rec branch=agents\/rec detail=SNIPER_VERIFY_UNVERIFIED/
  assert.ok(refused.test(r.err), r.err)
  assert.deepEqual(r.enqueued, [], r.err)
  assert.equal(r.code, 1)
})

test('the same hook-less tip without sniperVerify still reaches the merge train', async t => {
  const r = await dispatchHookless(t, [])
  assert.deepEqual(r.enqueued, ['agents/rec'], r.err)
  assert.equal(r.code, 0, r.err)
})
