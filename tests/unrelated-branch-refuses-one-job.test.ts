/**
 * A job whose existing branch shares no history with main (left from before a history rewrite) is refused by name, and
 * the other jobs of its file still run; a job that waits for it ends skipped. Such a branch used to abort the whole file.
 * The real dispatcher `main` runs over a scratch repo; only the worker batch is scripted. The single job is the real CLI.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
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
const DISPATCH = join(import.meta.dirname, '..', 'scripts', 'kovo-dispatch.mjs')
const REFUSAL = 'branch agents/old-work shares no history with main'

function rig(t: TestContext) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-unrelated-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(repo)
  makeFixtureRepo('empty-main', { repo })
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      encoding: 'utf8',
    }).trim()
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  git('branch', 'agents/old-work', git('commit-tree', 'HEAD^{tree}', '-m', 'another root'))
  const brief = join(root, 'brief.md')
  writeFileSync(brief, 'Fix the helper.\n')
  const env = hermeticHostEnv(join(root, 'host'))
  // Not due: no detached housekeeping child.
  writeFileSync(join(env.KOVO_STATE_DIR, 'housekeeping.last-run'), `${new Date().toISOString()}\n`)
  return { root, repo, brief, env }
}

async function runFile(t: TestContext, jobs: readonly Rec[]) {
  const { root, repo, brief, env } = rig(t)
  const manifest = join(root, 'jobs.json')
  const common = { promptFile: brief, model: 'opus', mode: 'implement' }
  writeFileSync(manifest, JSON.stringify({ jobs: jobs.map(j => ({ ...common, ...j })) }))
  const workers: string[] = []
  let log = ''
  const sink = { write: (s: string) => ((log += s), true) }
  const argv = ['--dag', manifest, '--hold', '--pool', 'local', '--append-window-sec', '0']
  const code = await main(argv, {
    env,
    cwd: repo,
    stdout: sink,
    stderr: sink,
    signalTarget: new EventEmitter(),
    poolNodes: [{ name: 'local', local: true }],
    runBatch: async (o: Rec) => {
      const stream: string = o.jobs[0].name
      workers.push(stream)
      const ctx = /--ctx '?([^' ]+)/.exec(String(o.onJobDone))![1]!
      const empty = { detail: null, out: null, merge: null, worktree: null, handoffPath: null }
      const done = { schema: JOB_DONE_RESULT_SCHEMA, stream, node: 'local', exit: 0, ...empty }
      writeFileSync(join(ctx, '..', 'results', `${stream}.json`), JSON.stringify(done))
      const row = { name: stream, exit: 0, node: null, logPath: null, tail: '' }
      return { exitCode: 0, jobs: [row] }
    },
  })
  return { code, workers, log }
}

test('one unrelated branch in a file of three jobs: it is refused, its dependent skipped, the third runs', async t => {
  const r = await runFile(t, [
    { stream: 'old-work' },
    { stream: 'waits-for-it', dependsOn: ['old-work'] },
    { stream: 'on-its-own' },
  ])
  assert.deepEqual(r.workers, ['on-its-own'], r.log)
  assert.ok(r.log.includes(`[kovo-dispatch] error: ${REFUSAL}`), r.log)
  assert.match(r.log, new RegExp(`^old-work \\| .*failed \\| 1 \\| .*${REFUSAL}`, 'm'))
  assert.match(r.log, /^waits-for-it \| .*skipped-upstream-failed \| .*old-work/m)
  assert.match(r.log, /^on-its-own \| .*\| ok \| 0 /m)
  assert.notEqual(r.code, 0)
})

test('a file whose only job is on the unrelated branch fails without a worker', async t => {
  const r = await runFile(t, [{ stream: 'old-work' }])
  assert.deepEqual(r.workers, [], r.log)
  assert.ok(r.log.includes(REFUSAL), r.log)
  assert.notEqual(r.code, 0)
})

test('a single job on the unrelated branch: the real CLI exits 2 with the same sentence', t => {
  const { repo, brief, env } = rig(t)
  const argv = ['--stream', 'old-work', '--prompt-file', brief, '--mode', 'implement']
  const r = spawnSync(process.execPath, [DISPATCH, ...argv, '--pool', 'local'], {
    cwd: repo,
    env,
    encoding: 'utf8',
  })
  assert.equal(r.status, 2, r.stderr)
  assert.ok(r.stderr.includes(`[kovo-dispatch] error: ${REFUSAL}`), r.stderr)
})
