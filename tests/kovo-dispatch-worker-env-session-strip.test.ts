/**
 * QA bug hunt d0fc1d6d8 (P2): worker-exec handed its whole env to the worker, so the dispatcher-only session lines of
 * THIS job (`KOVO_JOB_SESSION`, `KOVO_JOB_RESUME_TIP`; formerly `KOVO_WORKER_SESSION` / `KOVO_RESUME_TIP`) leaked
 * into every nested dispatch the worker ran: a held nested job inherited `--resume <this session>`. They are per-job
 * `KOVO_JOB_*` vars: dispatch-worker reads them in-process and every worker child spawn drops the prefix
 * (scripts/lib/dispatch-job-env.mts `withoutJobEnv`; the real spawn is proven in tests/dispatch-env-strip.test.ts).
 */
import { it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { withoutJobEnv } from '../scripts/lib/dispatch-job-env.mts'

const KOVO_DISPATCH = new URL('../scripts/kovo-dispatch.mjs', import.meta.url).href
const kd = (await import(KOVO_DISPATCH)) as {
  runWorkerExec(argv: string[], deps: Record<string, unknown>): Promise<number>
}

it('worker-exec strips this job session env lines from the worker child env', async t => {
  const repo = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-worker-env-')))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
    })
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const base = git('rev-parse', 'HEAD').trim()
  let dispatchEnv: Record<string, string | undefined> = {}
  const sink = { write: () => true }
  const code = await kd.runWorkerExec(
    [
      '--stream',
      'wx',
      '--mode',
      'research',
      '--model',
      'opus',
      '--base',
      base,
      '--prompt-b64',
      'eA==',
    ],
    {
      cwd: repo,
      env: {
        ...process.env,
        KOVO_JOB_SESSION: 'resume:0b1c2d3e-4f50-4617-8899-aabbccddeeff',
        KOVO_JOB_RESUME_TIP: base,
        KOVO_WORKER_ENV_PROBE: 'kept',
      },
      stdout: sink,
      stderr: sink,
      runDispatch: async (_argv: string[], d: { env: Record<string, string | undefined> }) => {
        dispatchEnv = d.env
        return { exitCode: 0, text: 'ok' }
      },
      registerWorkerStart: () => null,
      registerWorkerExit: () => {},
    },
  )
  assert.equal(code, 0)
  // dispatch-worker reads the job stream in-process; the worker child gets its env minus every KOVO_JOB_* var.
  assert.equal(dispatchEnv.KOVO_JOB_STREAM, 'wx')
  const childEnv = withoutJobEnv(dispatchEnv)
  assert.equal(childEnv.KOVO_JOB_SESSION, undefined, 'a nested dispatch would inherit --resume')
  assert.equal(
    childEnv.KOVO_JOB_RESUME_TIP,
    undefined,
    'a nested dispatch would inherit the resume tip',
  )
  assert.equal(childEnv.KOVO_WORKER_ENV_PROBE, 'kept', 'every other var still reaches the worker')
  assert.equal(
    childEnv.KOVO_JOB_STREAM,
    undefined,
    'the job stream stays in the dispatch host process',
  )
})
