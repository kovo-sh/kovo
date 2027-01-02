/**
 * What the recorded gate failures add to a worker's self-check. A suite this change already failed always runs there,
 * however far it ranks past the wall-clock budget. One that only failed two or more OTHER branches is left to the check
 * before queueing, which runs it by the same rule (pre-enqueue-test-scope.mts `recordedFailures`).
 *
 * Every step is the real one: the ledger on the coordinator -> `buildDispatchPlan`'s job command -> a real
 * `kovo-dispatch.mjs worker-exec` process (a `claude` PATH shim records the worker's env) -> the real
 * worker-self-check.sh with the real selector, over a git checkout holding real `node --test` files.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { forwardToRepo, SELF_CHECK_RUN, SELF_CHECK_SELECT } from './helpers/self-check-checkout.ts'

const ROOT = resolve(import.meta.dirname, '..')
const DISPATCH = join(ROOT, 'scripts/kovo-dispatch.mjs')
const LEDGER = 'merge-train-failure-classes.json'
const STREAM = 'recent-failures-fixture'
const BRANCH = `agents/${STREAM}`
const VAR = 'KOVO_WORKER_GATE_FAILURES'
const CHANGED = 'scripts/lib/a.mts'
/** Two hops from the change: past the budget the NEAR suites fill. */
const ESCAPE = 'tests/far-escape.test.ts'
const FAR = Array.from({ length: 20 }, (_, i) => `tests/far-${i}.test.ts`)
const NEAR = ['tests/near-0.test.ts', 'tests/near-1.test.ts']
const suite = (from: string, body = '') =>
  `import '../scripts/lib/${from}'\nimport test from 'node:test'\ntest('t', () => {${body}})\n`

const failed = (branch: string, tests: readonly string[]) => ({
  branch,
  sha: 'a'.repeat(40),
  status: 'GATE_FAILED',
  at: new Date(Date.now() - 60_000).toISOString(),
  logPath: null,
  classes: tests.map(file => ({ key: file, label: 'any', files: [file], test: file })),
})

interface DispatchPlan {
  readonly jobs: readonly { readonly runBatchJob: { readonly cmd: string } }[]
}
const dispatch = (await import(pathToFileURL(DISPATCH).href)) as {
  parseDispatchArgs(argv: readonly string[]): object
  resolveRepoContext(cwd: string, o: { env: NodeJS.ProcessEnv }): object
  buildDispatchPlan(opts: object, ctx: object): DispatchPlan
}
// After the dispatcher, as in production: its module graph has cycles that only resolve from its own entry.
const { jobGateFailureLines } = await import('../scripts/lib/worker-gate-failures-env.mts')

describe('the worker self-check and the recorded gate failures', () => {
  let dir = ''
  let env: Record<string, string> = {}
  let wt = ''
  let n = 0
  const put = (root: string, rel: string, body: string) => {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), body)
  }
  const git = (cwd: string, ...args: string[]) =>
    execFileSync('git', args, { cwd, env, encoding: 'utf8' }).trim()
  /** A coordinator state dir whose failure ledger holds `observations`. */
  const train = (...observations: readonly unknown[]): string => {
    const state = join(dir, `state-${n++}`)
    put(state, LEDGER, JSON.stringify({ observations, filed: [] }))
    return state
  }

  before(() => {
    dir = realpathSync(mkdtempSync(join(tmpdir(), 'self-check-recent-')))
    env = hermeticHostEnv(dir, {
      KOVO_FAST_TEST_JOBS: '1',
      KOVO_FAST_TEST_TIMINGS: 'off',
      // Untimed suites are estimated at 1 s each: the budget holds the NEAR suites and nothing farther.
      KOVO_SELF_CHECK_TEST_BUDGET_MS: String(NEAR.length * 1000),
    })
    wt = join(dir, 'wt')
    const script = 'scripts/worker-self-check.sh'
    put(wt, script, '')
    copyFileSync(join(ROOT, script), join(wt, script))
    // The real selector and runner over this checkout; the steps this test is not about pass.
    for (const rel of [SELF_CHECK_SELECT, SELF_CHECK_RUN]) put(wt, rel, forwardToRepo(rel))
    put(wt, 'scripts/lib/prefer-mise-node.sh', 'prefer_mise_node() { :; }\n')
    put(wt, 'scripts/self-check-kernel-parity.sh', 'exit 0\n')
    put(wt, 'scripts/kernel-manifest.json', JSON.stringify({ files: [] }))
    for (const rel of [
      'scripts/check-oxfmt-changed.mjs',
      'scripts/lib/pre-enqueue-static-ratchets.mts',
      'scripts/lib/stale-revert-guard.mts',
      'scripts/check-zero-contention-registries.ts',
      'node_modules/typescript/bin/tsc',
    ])
      put(wt, rel, '')
    put(wt, '.gitignore', 'node_modules/\n.kovo/\n')
    put(wt, CHANGED, 'export const a = 1\n')
    put(wt, 'scripts/lib/b.mts', "import { a } from './a.mts'\nexport const b = a\n")
    for (const t of NEAR) put(wt, t, suite('a.mts'))
    for (const t of FAR) put(wt, t, suite('b.mts'))
    put(wt, ESCAPE, suite('b.mts', " throw new Error('broken by the change') "))
    git(wt, 'init', '-q', '-b', 'main')
    git(wt, 'add', '-A')
    git(wt, 'commit', '-qm', 'base')
    git(wt, 'switch', '-qc', BRANCH)
    put(wt, CHANGED, 'export const a = 2\n')
    git(wt, 'commit', '-qam', 'change')
  })
  after(() => rmSync(dir, { recursive: true, force: true }))

  const selfCheck = (history: Record<string, string>) =>
    spawnSync('bash', ['scripts/worker-self-check.sh', '--base', 'main'], {
      cwd: wt,
      env: { ...env, ...history },
      encoding: 'utf8',
    })

  /** The env a worker gets when `state`'s coordinator dispatches it: plan command -> worker-exec -> claude. */
  const dispatchedWorkerEnv = (state: string): Record<string, string> => {
    const brief = join(dir, 'brief.md')
    writeFileSync(brief, 'Change one file.\n')
    const argv = ['--stream', STREAM, '--mode', 'implement', '--model', 'opus', '--pool', 'local']
    const opts = dispatch.parseDispatchArgs([...argv, '--prompt-file', brief])
    const ctx = dispatch.resolveRepoContext(ROOT, { env: { ...env, KOVO_STATE_DIR: state } })
    const { cmd } = dispatch.buildDispatchPlan(opts, ctx).jobs[0]!.runBatchJob
    const lines = cmd.split('\n').filter(l => l.startsWith('KOVO_JOB_GATE_FAILURES='))
    // The command's own export line, evaluated by the shell that runs it.
    const print = `${lines.join('\n')}\nprintf %s "\${KOVO_JOB_GATE_FAILURES:-}"`
    const sent = execFileSync('bash', ['-c', print], { env, encoding: 'utf8' })

    const seen = join(dir, `worker-env-${n++}.json`)
    const shim = join(dir, 'bin', 'claude')
    put(
      dir,
      'bin/claude',
      `#!/usr/bin/env node\n` +
        `require('node:fs').writeFileSync(${JSON.stringify(seen)}, JSON.stringify(process.env))\n` +
        `console.log(JSON.stringify({ type: 'result', subtype: 'success', is_error: false, result: 'done' }))\n`,
    )
    chmodSync(shim, 0o755)
    const node = join(dir, 'tmp', `kovo-remote-job${n++}`, 'wt')
    mkdirSync(node, { recursive: true })
    git(node, 'init', '-q', '-b', BRANCH)
    git(node, 'commit', '-q', '--allow-empty', '-m', 'base')
    const prompt = Buffer.from('brief').toString('base64')
    const base = git(node, 'rev-parse', 'HEAD')
    const exec = ['--base', base, '--local-worktree', node, '--prompt-b64', prompt]
    const r = spawnSync(process.execPath, [DISPATCH, 'worker-exec', ...argv.slice(0, 6), ...exec], {
      cwd: node,
      encoding: 'utf8',
      env: {
        ...env,
        KOVO_DISPATCH_CLAUDE_BIN: shim,
        KOVO_POOL_REMOTE: '1',
        KOVO_POOL_NODE: 'node-b',
        ...(sent ? { KOVO_JOB_GATE_FAILURES: sent } : {}),
      },
    })
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    const worker = JSON.parse(readFileSync(seen, 'utf8')) as Record<string, string>
    assert.equal(worker.KOVO_JOB_GATE_FAILURES, undefined, 'a nested dispatch never inherits it')
    return worker[VAR] === undefined ? {} : { [VAR]: worker[VAR] }
  }

  test('the escape: with no history the self-check passes and never ran the broken suite', () => {
    const history = dispatchedWorkerEnv(train())
    assert.deepEqual(history, {})
    const r = selfCheck(history)
    assert.equal(r.status, 0, r.stdout + r.stderr)
    assert.match(r.stdout, /^running 2 impacted fast test file\(s\)$/m)
    assert.match(r.stdout + r.stderr, /21 deferred to the merge gate/)
  })

  test('a suite that only failed two other branches is left to the check before queueing', () => {
    const history = dispatchedWorkerEnv(
      train(failed('agents/other', [ESCAPE]), failed('agents/another', [ESCAPE])),
    )
    assert.deepEqual(JSON.parse(history[VAR] ?? '{}').recent, [ESCAPE], 'the worker was told of it')
    const r = selfCheck(history)
    assert.equal(r.status, 0, r.stdout + r.stderr)
    assert.match(r.stdout, /^running 2 impacted fast test file\(s\)$/m)
    assert.match(r.stdout + r.stderr, /21 deferred to the merge gate/)
  })

  test('a suite this change already failed runs, and fails its self-check', () => {
    const r = selfCheck({ [VAR]: JSON.stringify({ overlap: [ESCAPE], recent: [], unreadable: 0 }) })
    assert.equal(r.status, 1, r.stdout + r.stderr)
    // One suite more, never the other 20 suites the pool runs.
    assert.match(r.stdout, /^running 3 impacted fast test file\(s\)$/m)
    assert.match(r.stdout, /FAILED_TEST_FILES=1\n {3}- tests\/far-escape\.test\.ts$/m)
  })

  test("the branch's own failures are no other branch's; an open one is sent when the branch overlaps it", () => {
    const gitOf = (cwd: string, args: string[]) => {
      const r = spawnSync('git', args, { cwd, env, encoding: 'utf8' })
      return { code: r.status ?? 1, stdout: r.stdout.trim() }
    }
    const [main, tip] = [git(wt, 'rev-parse', 'main'), git(wt, 'rev-parse', BRANCH)]
    const state = train(failed(BRANCH, [ESCAPE]), failed(`${BRANCH}-r2`, [ESCAPE]))
    const at = { repoRoot: wt, env: { ...env, KOVO_STATE_DIR: state }, branch: BRANCH, main }
    assert.deepEqual(jobGateFailureLines({ ...at, tip, git: gitOf }), {
      kind: 'lines',
      lines: [],
    })
    const failure = {
      status: 'GATE_FAILED',
      failedTests: [ESCAPE],
      sha: tip,
      failedMainSha: main,
    }
    const ticket = { branch: BRANCH, stream: STREAM, state: 'failed', failure }
    put(state, 'merge-train-queue.json', JSON.stringify({ entries: [ticket] }))
    const sent = jobGateFailureLines({ ...at, tip, git: gitOf })
    assert.ok(sent.kind === 'lines')
    assert.match(sent.lines[0] ?? '', /"overlap":\["tests\/far-escape\.test\.ts"\]/)
  })

  test('a malformed history fails the self-check: never read as an empty one', () => {
    for (const bad of ['{', '{"recent":[]}', '{"overlap":["../x"],"recent":[],"unreadable":0}']) {
      const r = selfCheck({ [VAR]: bad })
      assert.equal(r.status, 1, r.stdout + r.stderr)
      assert.match(r.stdout, /FAILED: worker-self-check-select/)
    }
  })
})
