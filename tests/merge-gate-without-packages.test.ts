/**
 * A merge gate on a host whose checkout has no node_modules. The missing folder never chooses the local gate: the
 * default asks the pool, and without a pool node the landing ends GATE_UNAVAILABLE (exit 75), which blames no branch.
 * Real processes: the real merge-stream.sh and merge-batch's default gate on a throwaway repo whose worker-gate.sh only
 * records that it ran. Clean twins: with the folder, or with a custom gate command, the same landing gates here.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import {
  gateSaw,
  makeMergeLockRepo,
  mergeStatus,
  REPO_ROOT,
  runChild,
} from './helpers/merge-stream-lock-fixture.ts'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'

const LOCAL_ONLY = JSON.stringify({ nodes: ['local'] })
const WITH_NODE = JSON.stringify({ nodes: ['local', { name: 'w1', host: 'w1.invalid' }] })

function fixture(t: TestContext, { packages = false } = {}) {
  const fx = makeMergeLockRepo(t)
  const dir = join(fx.repo, '..')
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', fx.repo, ...args], { encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  // The branch's own default gate: it records that it ran.
  git('checkout', '-q', 'feat/x')
  mkdirSync(join(fx.repo, 'scripts'))
  writeFileSync(
    join(fx.repo, 'scripts/worker-gate.sh'),
    `[ "\${1:-}" = --print-plan ] || printf ran > '${fx.gateMark}'\n`,
  )
  git('add', '.')
  git('commit', '-q', '-m', 'gate')
  git('checkout', '-q', '--detach', 'main')
  if (packages) mkdirSync(join(fx.repo, 'node_modules'))
  const calls = join(dir, 'ssh-calls')
  const ssh = join(dir, 'ssh')
  writeFileSync(ssh, `#!/bin/sh\necho ssh >> '${calls}'\nexit 255\n`, { mode: 0o755 })
  Object.assign(fx.env, {
    KOVO_MERGE_STREAM_DIRECT: '1',
    KOVO_COMPUTE_POOL: LOCAL_ONLY,
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_POOL_DAEMON_PORT: '0',
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ local: IDLE_PROBE, w1: IDLE_PROBE }),
    KOVO_MERGE_GATE_PLACE_WAIT_SEC: '0',
    KOVO_SSH_BIN: ssh,
    KOVO_SCP_BIN: ssh,
    KOVO_POOL_OFF: undefined,
    KOVO_POOL_REMOTE: undefined,
    KOVO_MERGE_REMOTE_GATE: undefined,
    KOVO_MERGE_BATCH_GATE_CMD: undefined,
    NODE_TEST_CONTEXT: undefined,
  })
  const argv = fx.argv.slice(0, fx.argv.indexOf('--gate-cmd')) // the default gate command
  const run = (extra: string[] = [], env: NodeJS.ProcessEnv = {}) =>
    runChild(t, fx, 'bash', [...argv, ...extra], env)
  return { fx, run, askedPool: () => existsSync(calls), git }
}

describe('merge-stream.sh without node_modules', { concurrency: true }, () => {
  test('the default mode asks the pool, and an unreachable node is GATE_UNAVAILABLE', async t => {
    const { fx, run, askedPool } = fixture(t)
    const r = await run([], { KOVO_COMPUTE_POOL: WITH_NODE })
    assert.equal(mergeStatus(r.stdout), 'GATE_UNAVAILABLE', r.stderr)
    assert.equal(r.code, 75, r.stderr)
    assert.equal(askedPool(), true, r.stderr)
    assert.equal(gateSaw(fx), null, 'no gate ran on this host')
    assert.equal(fx.mainSha(), fx.baseSha)
  })

  for (const [name, extra, env] of [
    ['--remote-gate local', ['--remote-gate', 'local'], {}],
    ['KOVO_POOL_OFF=1', [], { KOVO_POOL_OFF: '1' }],
  ] as const)
    test(`${name} never runs the default gate without its packages`, async t => {
      const { fx, run, askedPool } = fixture(t)
      const r = await run([...extra], env)
      assert.equal(mergeStatus(r.stdout), 'GATE_UNAVAILABLE', r.stderr)
      assert.match(r.stdout, /node_modules missing and no remote gate ran/)
      assert.deepEqual([r.code, gateSaw(fx), askedPool()], [75, null, false], r.stderr)
    })

  test('a train ends without a verdict and ejects nobody', async t => {
    const { fx, run } = fixture(t)
    const r = await run(['--train', '--remote-gate', 'local'])
    assert.equal(gateSaw(fx), null, r.stderr)
    assert.match(r.stderr, /TRAIN_GATE UNAVAILABLE .*node_modules missing/)
    assert.doesNotMatch(r.stderr, /TRAIN_EJECT_FAILED/)
  })

  test('clean twins: with node_modules, or a custom gate command, the gate runs here', async t => {
    const withPackages = fixture(t, { packages: true })
    const r = await withPackages.run([], { KOVO_POOL_OFF: '1' })
    assert.equal(mergeStatus(r.stdout), 'PASS', r.stderr)
    assert.equal(gateSaw(withPackages.fx), 'ran')
    const custom = fixture(t)
    const c = await custom.run(['--gate-cmd', `printf own > '${custom.fx.gateMark}'`])
    assert.equal(mergeStatus(c.stdout), 'PASS', c.stderr)
    assert.equal(gateSaw(custom.fx), 'own')
  })
})

describe('merge-batch default gate without node_modules', { concurrency: true }, () => {
  const gate = async (t: TestContext, packages: boolean, env: NodeJS.ProcessEnv = {}) => {
    const { fx, git } = fixture(t, { packages })
    const mark = join(fx.repo, '..', 'local-gate')
    const lib = pathToFileURL(join(REPO_ROOT, 'scripts/lib/merge-batch-default-gate.mts')).href
    const opts = { repo: fx.repo, base: 'main', stateDir: join(fx.repo, '../state') }
    const req = {
      baseSha: fx.baseSha,
      tipSha: git('rev-parse', 'feat/x'),
      label: 'feat/x',
      shardRequest: { kind: 'default' },
      priorityLane: 'landing',
    }
    const body = [
      `const { writeFileSync } = await import('node:fs')`,
      `const { makeDefaultGate } = await import(${JSON.stringify(lib)})`,
      `const runLogged = async cmd => (writeFileSync(${JSON.stringify(mark)}, cmd), 0)`,
      `const opts = { ...${JSON.stringify(opts)}, remoteGate: 'auto', dryRun: true }`,
      `const r = await makeDefaultGate(opts, { runLogged })(${JSON.stringify(req)})`,
      `console.log(JSON.stringify(r))`,
    ].join('\n')
    const run = await runChild(t, fx, process.execPath, ['--input-type=module', '-e', body], env)
    assert.equal(run.code, 0, run.stderr)
    const result = JSON.parse(run.stdout.trim().split('\n').at(-1)!) as Record<string, unknown>
    return { result, ran: existsSync(mark) ? readFileSync(mark, 'utf8') : null }
  }

  test('no placeable node: unavailable, naming the missing packages', async t => {
    const { result, ran } = await gate(t, false)
    assert.deepEqual([result.ok, result.unavailable, ran], [false, true, null])
    assert.match(String(result.fault), /node_modules missing/)
  })

  test('clean twins: with node_modules, or a custom gate command, the gate runs here', async t => {
    for (const twin of [
      await gate(t, true),
      await gate(t, false, { KOVO_MERGE_BATCH_GATE_CMD: 'true' }),
    ])
      assert.deepEqual([twin.result.ok, twin.result.host, twin.ran], [true, 'local', 'bash'])
  })
})
