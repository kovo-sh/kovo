/**
 * --dag: after DAG_ABORT nothing new starts. A merge bounce that settles after the stop signal used to start an
 * auto-repair worker, and that worker never heard the signal: the run had already passed it on.
 * The real dispatcher `main` runs over a scratch repo; only the worker batch and the merge train's answer are scripted.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
// @ts-expect-error untyped script module
import { main as dispatchMain } from '../scripts/kovo-dispatch.mjs'
import { JOB_DONE_RESULT_SCHEMA } from '../scripts/lib/harness-contracts.mts'
import { makeFixtureRepo } from './helpers/git-fixture-template.ts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

type Rec = Record<string, any>
const main = dispatchMain as (argv: readonly string[], host: Rec) => Promise<number>
const STREAM = 'stopped-fix'
const BRANCH = `agents/${STREAM}`
/** A branch-local type error: auto-repair rebases it and sends a worker. */
const BOUNCE = {
  exit: 1,
  line: 'pre-enqueue: FAIL reason=tsc',
  summary: "a.ts(1,1): error TS2304: Cannot find name 'x'.",
}

type StopAt = 'never' | 'bounce' | 'rebase' | 'repair-setup'

async function run(t: TestContext, stopAt: StopAt, kernel = false) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-dag-abort-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(repo)
  makeFixtureRepo('empty-main', { repo })
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args])
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  if (kernel)
    writeFileSync(
      join(repo, 'scripts', 'kernel-manifest.json'),
      JSON.stringify({ files: ['a.ts'] }),
    )
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  git('checkout', '-q', '-b', BRANCH)
  writeFileSync(join(repo, 'a.ts'), 'x\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'work')
  git('checkout', '-q', 'main')
  writeFileSync(join(root, 'brief.md'), 'Fix the helper.\n')
  const manifest = join(root, 'jobs.json')
  const job = {
    stream: STREAM,
    promptFile: join(root, 'brief.md'),
    model: 'opus',
    mode: 'implement',
    ...(kernel ? { lease: ['a.ts'], allowKernel: true } : {}),
  }
  writeFileSync(manifest, JSON.stringify({ jobs: [job] }))

  const env = hermeticHostEnv(join(root, 'host'))
  // Not due: no detached housekeeping child.
  writeFileSync(join(env.KOVO_STATE_DIR, 'housekeeping.last-run'), `${new Date().toISOString()}\n`)
  const signalTarget = new EventEmitter()
  const stop = (at: StopAt) => at === stopAt && signalTarget.emit('SIGTERM')
  const workers: string[] = []
  const landings: string[] = []
  let err = ''
  const code = await main(
    ['--dag', manifest, '--auto-merge', '--auto-repair', '2', '--pool', 'local'],
    {
      env,
      cwd: repo,
      stdout: { write: (s: string) => ((err += s), true) },
      stderr: { write: (s: string) => ((err += s), true) },
      signalTarget,
      poolNodes: [{ name: 'local', local: true }],
      rebaseStream: async () => (
        stop('rebase'),
        { ok: true, conflict: false, note: 'rebased', head: null }
      ),
      // Runs between the start of a worker's plan and the start of its batch.
      syncProofGtCassettes: async () => void (workers.length && stop('repair-setup')),
      runBatch: async (o: Rec) => {
        workers.push(o.jobs[0].name)
        const ctx = /--ctx '?([^' ]+)/.exec(String(o.onJobDone))?.[1]
        assert.ok(ctx, String(o.onJobDone))
        const result = {
          schema: JOB_DONE_RESULT_SCHEMA,
          stream: STREAM,
          node: 'local',
          exit: 0,
          detail: null,
          out: null,
          merge: null,
          worktree: null,
          handoffPath: null,
          mergePending: true,
        }
        writeFileSync(join(ctx, '..', 'results', `${STREAM}.json`), JSON.stringify(result))
        return {
          exitCode: 0,
          jobs: [{ name: STREAM, exit: 0, node: null, logPath: null, tail: '' }],
        }
      },
      mergeTrain: {
        jobStarted: () => {},
        enqueue: async () => (landings.push('enqueue'), stop('bounce'), { ...BOUNCE }),
        remerge: async () => (landings.push('remerge'), { ...BOUNCE }),
        flakeRetry: async () => (landings.push('flake'), { ...BOUNCE }),
      },
    },
  )
  return { code, workers, landings, err }
}

test('without a stop the bounced branch gets its repair worker', async t => {
  const r = await run(t, 'never')
  assert.ok(r.workers.length > 1, r.err)
})

test('the bounced branch of a kernel job gets its repair worker too: the launch check never refuses it', async t => {
  const r = await run(t, 'never', true)
  assert.ok(r.workers.length > 1, r.err)
  assert.doesNotMatch(r.err, /KERNEL_LEASE_NEEDS_FLAG/)
})

for (const at of ['bounce', 'rebase', 'repair-setup'] as const)
  test(`stopped at ${at}: no repair worker starts`, async t => {
    const r = await run(t, at)
    assert.match(r.err, /DAG_ABORT signal=SIGTERM/)
    assert.deepEqual(r.workers, [STREAM], r.err)
    assert.deepEqual(r.landings, ['enqueue'], r.err)
    assert.notEqual(r.code, 0)
  })
