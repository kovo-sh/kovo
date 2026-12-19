/**
 * The pool-node planning CLI (`node scripts/lib/pre-enqueue-remote-plan.mts --main <sha> --tip <sha>`) run as a real
 * process against an isolated Git fixture: usage exit, below-threshold `null`, a sharded plan, the docs lane (via a
 * `scripts/worker-gate.sh --print-plan` shim in the fixture), and the real CLI output consumed by `fanoutPlanner`.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncReturns } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseShardTestList } from '../scripts/lib/gate-batch-dispatch.mts'
import { fanoutPlanner, type Git } from '../scripts/lib/pre-enqueue-remote-plan.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT_REL = 'scripts/lib/pre-enqueue-remote-plan.mts'
/** GATE-CPU-PRIORITY: the remote plan runs through the advisory lane helper, like the remote tree check. */
const ADVISORY_LANE = 'bash scripts/lib/gate-priority-lane.sh advisory'
const SCRIPT = join(ROOT, SCRIPT_REL)
const MARKER = 'PRE_ENQUEUE_PLAN '
const MANY = 201 // one past the shard threshold

function hermeticEnv(root: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'plan-test',
    GIT_AUTHOR_EMAIL: 'plan@test.invalid',
    GIT_COMMITTER_NAME: 'plan-test',
    GIT_COMMITTER_EMAIL: 'plan@test.invalid',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_STATE_DIR: join(root, 'state'),
    KOVO_TMPDIR: join(root, 'tmp'),
    NODE_TEST_CONTEXT: undefined,
  }
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'KOVO_GATE_BASE_REF'])
    delete env[k]
  delete env.KOVO_PRE_ENQUEUE_NO_SHARD
  // CI runners export CI=true, which run-batch reads as `--pool off`: keep the remote path under test.
  delete env.CI
  delete env.KOVO_POOL_OFF
  mkdirSync(join(root, 'state'), { recursive: true })
  mkdirSync(join(root, 'tmp'), { recursive: true })
  return env
}

function write(base: string, rel: string, body: string): void {
  mkdirSync(dirname(join(base, rel)), { recursive: true })
  writeFileSync(join(base, rel), body)
}

/** main: one source; tip (branched from main): `tests` new test files plus an optional gate-plan shim. */
function fixture(t: TestContext, tests: number, gateMode?: string) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-remote-plan-cli-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const env = hermeticEnv(root)
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  write(repo, 'src/a.ts', 'export const a = 1\n')
  git('add', '-A')
  git('commit', '-qm', 'main')
  const main = git('rev-parse', 'HEAD')
  git('checkout', '-qb', 'agents/feat')
  for (let i = 0; i < tests; i++)
    write(repo, `tests/t${i}.test.ts`, "import test from 'node:test'\ntest('t', () => {})\n")
  if (gateMode !== undefined) {
    const plan = JSON.stringify({ mode: gateMode, reason: 'fixture' })
    write(repo, 'scripts/worker-gate.sh', `printf '%s\\n' '${plan}'\n`)
  }
  git('add', '-A')
  git('commit', '-qm', 'tip')
  return { repo, env, main, tip: git('rev-parse', 'HEAD') }
}

function runCli(args: readonly string[], cwd: string, env: NodeJS.ProcessEnv) {
  return spawnSync(process.execPath, [SCRIPT, ...args], {
    cwd,
    env,
    encoding: 'utf8',
    timeout: 20_000,
  })
}

function planOf(r: SpawnSyncReturns<string>): unknown {
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  const lines = r.stdout.split('\n').filter(l => l.startsWith(MARKER))
  assert.equal(lines.length, 1, r.stdout)
  return JSON.parse(lines[0]!.slice(MARKER.length))
}

describe('pre-enqueue-remote-plan CLI (real process)', () => {
  test('rejects a missing or non-SHA --main/--tip with exit 2 and no plan line', t => {
    const s = fixture(t, 1)
    for (const args of [[], ['--main', s.main], ['--main', 'HEAD', '--tip', s.tip]]) {
      const r = runCli(args, s.repo, s.env)
      assert.equal(r.status, 2, `${args.join(' ')}: ${r.stdout}${r.stderr}`)
      assert.match(
        r.stdout,
        /^usage: scripts\/lib\/pre-enqueue-remote-plan\.mts --main <sha> --tip <sha>/,
      )
      assert.ok(!r.stdout.includes(MARKER), r.stdout)
    }
  })

  test('below the shard threshold the merged checkout prints a null plan', t => {
    const s = fixture(t, 1)
    assert.equal(planOf(runCli(['--main', s.main, '--tip', s.tip], s.repo, s.env)), null)
  })

  test('past the threshold it prints an on-contract shard plan of the branch tests', t => {
    const s = fixture(t, MANY, 'full')
    const plan = planOf(runCli(['--main', s.main, '--tip', s.tip], s.repo, s.env)) as Record<
      string,
      unknown
    >
    const tests = parseShardTestList(JSON.stringify(plan.tests))
    assert.ok(tests, JSON.stringify(plan))
    assert.equal(tests.length, MANY)
    assert.ok(tests.includes('tests/t0.test.ts'))
    assert.equal(plan.deferred, undefined, 'no build-consumer deferral')
    assert.equal(typeof plan.selection, 'string')
  })

  test('the docs lane never shards', t => {
    const s = fixture(t, MANY, 'docs-only')
    assert.equal(planOf(runCli(['--main', s.main, '--tip', s.tip], s.repo, s.env)), null)
  })

  test('KOVO_PRE_ENQUEUE_NO_SHARD=1 on the node never shards', t => {
    const s = fixture(t, MANY, 'full')
    const env = { ...s.env, KOVO_PRE_ENQUEUE_NO_SHARD: '1' }
    assert.equal(planOf(runCli(['--main', s.main, '--tip', s.tip], s.repo, env)), null)
  })

  test('an unknown fork point fails non-zero without a plan line', t => {
    const s = fixture(t, 1)
    const r = runCli(['--main', 'f'.repeat(40), '--tip', s.tip], s.repo, s.env)
    assert.notEqual(r.status, 0)
    assert.ok(!r.stdout.includes(MARKER), r.stdout)
  })
})

describe('fanoutPlanner remote path consumes the real CLI output', () => {
  /** `remote-gate` boundary: runs the shipped `--gate-cmd` (this repo's CLI) in the merged checkout. */
  function remoteGateRunsCli(repo: string, env: NodeJS.ProcessEnv, gateCmds: string[]) {
    return ((cmd: string, args: string[], opts: Record<string, unknown>) => {
      if (args[1] !== 'remote-gate') return spawnSync(cmd, args, { ...opts, encoding: 'utf8' })
      const gateCmd = args[args.indexOf('--gate-cmd') + 1]!
      gateCmds.push(gateCmd)
      const [bash, helper, lane, node, script, ...rest] = gateCmd.split(' ')
      assert.equal(`${bash} ${helper} ${lane}`, ADVISORY_LANE, 'the plan runs in the advisory lane')
      assert.equal(`${node} ${script}`, `node ${SCRIPT_REL}`)
      return runCli(rest, repo, env)
    }) as never
  }

  function plan(t: TestContext, tests: number) {
    const s = fixture(t, tests, 'full')
    const env = {
      ...s.env,
      KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'local', disabled: true }, 'n1']),
    }
    const gateCmds: string[] = []
    const said: string[] = []
    const git: Git = () => assert.fail('the remote path never plans in a local scratch checkout')
    const thunk = fanoutPlanner({
      repo: s.repo,
      main: s.main,
      tip: s.tip,
      merged: s.tip,
      changedFiles: [],
      mainChangedFiles: [],
      primary: { where: 'remote', node: 'n1', host: 'n1', leaseId: 'lease-1' },
      step: ((_budget: unknown, run: () => unknown) => run()) as never,
      post: { repoRoot: s.repo, env },
      env,
      git,
      spawn: remoteGateRunsCli(s.repo, s.env, gateCmds),
      say: l => said.push(l),
    })
    return { result: thunk(), gateCmds, said, s }
  }

  test('a sharded CLI plan round-trips into the ShardPlan', t => {
    const { result, gateCmds, s } = plan(t, MANY)
    assert.deepEqual(gateCmds, [
      `${ADVISORY_LANE} node ${SCRIPT_REL} --main ${s.main} --tip ${s.tip}`,
    ])
    assert.ok(result, 'the real plan line parses back into a ShardPlan')
    assert.equal(result.tests.length, MANY)
  })

  test('a null CLI plan is "no fanout" without an off-contract report', t => {
    const { result, said } = plan(t, 1)
    assert.equal(result, null)
    assert.deepEqual(said, [])
  })
})
