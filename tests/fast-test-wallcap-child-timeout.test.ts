/**
 * A file killed at its wall cap is a TEST_TIMEOUT even when a case failed first (GATE-P90-7 a), end to end through
 * the REAL full runner (scripts/run-fast-tests.sh) on an overloaded node, the sharded gate's cross-host retry, and the
 * merge-train same-head refusal. The incident: under load 58 on 32 cores a test's `spawnSync` child died by signal,
 * the FAIL line carried only its assertion (`null !== 0`), the same-node retry hard-failed again, and the head was
 * refused as deterministic. Hermetic, < 5s: a coreutils `timeout` PATH shim shrinks the runner's own wall cap to 1s
 * and an `os.loadavg` preload stands in for the overloaded host; the scoped runner (`--files`) is pinned beside it.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import { sameHeadRefusal } from '../scripts/lib/merge-train-head-refusal.mts'
import {
  defaultShardedGateDeps,
  runShardedRemoteGate,
  type Shard,
  type ShardNode,
  type ShardedGateDeps,
  type ShardedGateRequest,
} from '../scripts/lib/remote-sharded-gate.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const F = 'tests/subject.test.ts'
const OTHER = 'tests/other.test.ts'
const SHA = 'c'.repeat(40)

// A starved run: a case fails (its child died under load: `null !== 0`), then the suite hangs past the wall cap.
const SUBJECT = (runs: string) => `
import assert from 'node:assert/strict'
import { appendFileSync } from 'node:fs'
import { test } from 'node:test'
appendFileSync(${JSON.stringify(runs)}, 'x')
test('spawns a child', () => assert.equal(null, 0))
test('waits on it', () => new Promise(r => setTimeout(r, 60_000)))
`

// The overloaded pool node: the real run-fast-tests.sh under its wall-cap shim + load preload stands in for
// worker-gate.sh there, as a shard child (KOVO_GATE_SHARD_CHILD=1, remote-sharded-gate.mts shardGateCmd) (argv: files, dir).
const OVERLOADED_GATE_JS = `
const { spawnSync } = require('node:child_process')
const [files, dir] = process.argv.slice(1)
const root = dir + '/root'
const env = { ...process.env, KOVO_GATE_SHARD_CHILD: '1', PATH: dir + '/bin:' + process.env.PATH, KOVO_FAST_TEST_TIMINGS: '0',
  KOVO_CACHE_DIR: dir + '/cache', KOVO_STATE_DIR: dir + '/state', KOVO_NO_FLAKE_RETRY: '',
  KOVO_FLAKE_LEDGER: dir + '/ledger.jsonl', NODE_OPTIONS: '--import=' + dir + '/overloaded.mjs' }
const args = [root + '/scripts/run-fast-tests.sh', '--suites-only', '--jobs', '1', '--tests-dir', root + '/tests',
  '--quarantine', dir + '/QUARANTINE.json', ...files.split(',').flatMap(f => ['--file', f])]
const t0 = Date.now()
const r = spawnSync('bash', args, { cwd: root, env, encoding: 'utf8' })
process.stdout.write(r.stdout + r.stderr)
console.log('worker-gate: ' + (r.status === 0 ? 'PASS' : 'FAIL') + ' (' + Math.round((Date.now() - t0) / 1000) + 's)')
process.exit(r.status === 0 ? 0 : 1)
`
// Any other (idle) pool node: every file it is handed passes (argv: files).
const PASS_JS = `const ms = Object.fromEntries(process.argv[1].split(',').map(f => [f, 5]))
console.log('GATE_FILE_MS ' + JSON.stringify(ms)); console.log('worker-gate: PASS (0s)')`

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-wallcap-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = join(dir, 'root')
  mkdirSync(join(root, 'tests'), { recursive: true })
  symlinkSync(join(REPO_ROOT, 'scripts'), join(root, 'scripts'), 'dir')
  symlinkSync(join(REPO_ROOT, 'node_modules'), join(root, 'node_modules'), 'dir')
  const runs = join(dir, 'runs')
  writeFileSync(join(root, F), SUBJECT(runs))
  writeFileSync(join(root, OTHER), "import { test } from 'node:test'\ntest('ok', () => {})\n")
  writeFileSync(join(dir, 'QUARANTINE.json'), '{"version":2,"maxQuarantinedCases":0,"entries":[]}')
  // The runner's own wall clock is `timeout --signal=TERM --kill-after=K <cap> node ...`: run it with a 1s cap.
  mkdirSync(join(dir, 'bin'))
  const realTimeout = spawnSync('sh', ['-c', 'command -v timeout'], {
    encoding: 'utf8',
  }).stdout.trim()
  assert.ok(realTimeout, 'coreutils timeout on PATH')
  const shim = join(dir, 'bin', 'timeout')
  writeFileSync(shim, `#!/bin/sh\na=$1; b=$2; shift 3\nexec ${realTimeout} "$a" "$b" 1s "$@"\n`)
  chmodSync(shim, 0o755)
  // The incident node: 1-minute load 58 on 32 cores, scaled to this host's cores.
  writeFileSync(
    join(dir, 'overloaded.mjs'),
    "import os from 'node:os'\nimport { syncBuiltinESMExports } from 'node:module'\n" +
      'const n = os.availableParallelism()\nos.loadavg = () => [(n * 58) / 32, n, n]\nsyncBuiltinESMExports()\n',
  )
  return { dir, root, runs: () => readFileSync(runs, 'utf8').length }
}

const nodeOf = (i: number): ShardNode => ({
  name: `kovo-worker-${i}`,
  host: `w${i}`,
  leaseId: `L${i}`,
  capacity: 8,
})

describe('wall-cap kill after a failed case', { concurrency: 2 }, () => {
  test('overloaded node: wall-cap kill after a failed case is TEST_TIMEOUT, re-run elsewhere, head admitted', async t => {
    const fx = fixture(t)
    const runs: Array<{ node: string; files: readonly string[] }> = []
    const lists = { '1/2': [F], '2/2': [OTHER] }
    const deps: ShardedGateDeps = {
      ...defaultShardedGateDeps(),
      placeNodes: async () => ({ nodes: [nodeOf(1), nodeOf(2)], unplaced: [], demand: false }),
      attachNode: async () => ({ node: null, demand: false }),
      attachPollMs: async () => 20,
      clearDemand: () => {},
      release: () => {},
      heartbeat: () => () => {},
      selectFiles: async () => ({
        kind: 'selected',
        lane: 'graph',
        reason: 'graph',
        files: [F, OTHER],
        total: 2,
      }),
      planShards: async () => ({
        kind: 'planned',
        lane: 'graph',
        reason: 'graph',
        files: 2,
        total: 2,
        lists,
        batches: [],
      }),
      shardArgv: (_req: ShardedGateRequest, shard: Shard) => {
        runs.push({ node: shard.node.name, files: shard.files })
        if (shard.node.name !== 'kovo-worker-1')
          return [process.execPath, '-e', PASS_JS, shard.files.join(',')]
        return [process.execPath, '-e', OVERLOADED_GATE_JS, shard.files.join(','), fx.dir]
      },
      log: () => {},
    }
    const req: ShardedGateRequest = {
      repo: fx.dir,
      baseSha: 'a'.repeat(40),
      tipSha: SHA,
      baseRef: 'main',
      label: 'batch',
      logPath: join(fx.dir, 'gate.log'),
      gateCmd: 'bash scripts/worker-gate.sh',
      timingsPath: join(fx.dir, 'gate-test-timings.json'),
      priorityLane: 'landing',
      shardRequest: DEFAULT_SHARD_REQUEST,
      placeFirst: async () => assert.fail('shard 1 is leased at start'),
    }
    const r = await runShardedRemoteGate(req, deps)
    // The cross-host retry decides the handed-off file: it passed elsewhere, so the gate is unblamed (inconclusive).
    assert.deepEqual([r?.ok, r?.unavailable], [false, true])
    const log = readFileSync(req.logPath, 'utf8')
    assert.match(
      log,
      /^\[sharded-gate\] INCONCLUSIVE \(host_timeout\): shard 1\/2 @ kovo-worker-1 /m,
    )

    // 1. The killed file's FAIL line names the timeout, not only the assertion that failed before the kill.
    const failLine = log.split('\n').find(l => /^\s*FAIL tests\/subject\.test\.ts \(/.test(l)) ?? ''
    assert.match(
      failLine,
      /— <timeout> — TIMEOUT \(>\d+s\) TEST_TIMEOUT tests\/subject\.test\.ts: suite still running at the \d+s wall cap \(killed\); 1 case\(s\) failed before the kill: spawns a child$/,
      log,
    )
    // 2. The overloaded node never re-ran it (one execution there); the pool's other node did, and it passed.
    assert.match(
      log,
      /CONTENDED_RETRY_CROSS_HOST file=tests\/subject\.test\.ts host=\S+ load_per_core=1\.81 overload_per_core=1 /,
    )
    assert.doesNotMatch(log, /CONTENTION_FLAKE_(?:CLEARED|RETRY_FAIL)/)
    assert.deepEqual(runs.at(-1), { node: 'kovo-worker-2', files: [F] })
    assert.equal(fx.runs(), 1)
    assert.match(
      log,
      /GATE_CROSS_HOST_RETRY shard=1\/2 from=kovo-worker-1 to=kovo-worker-2 exit=0 files=1 passed=1 failed_again=0 overloaded=1 timed_out=[01] decides=host_cleared/,
    )
    // 3. The same-head refusal admits the head (a timing verdict); the assertion-only FAIL line alone is refused.
    const ticket = (logPath: string) => ({
      branch: 'agents/x',
      sha: SHA,
      state: 'failed',
      failure: { sha: SHA, logPath, failedMainSha: null },
    })
    const io = (text: string) => ({ readLog: () => text, mainTouched: () => false })
    assert.deepEqual(sameHeadRefusal(ticket(req.logPath), SHA, io(log)), { kind: 'admitted' })
    const assertionOnly = `  FAIL ${F} (1 unlisted / 2 cases, 9ms) — spawns a child — null !== 0\n`
    assert.equal(sameHeadRefusal(ticket('x.log'), SHA, io(assertionOnly)).kind, 'refused')
  })

  test('scoped runner (--files): the same kill is TEST_TIMEOUT naming the case that failed first', t => {
    const fx = fixture(t)
    const res = spawnSync(
      'bash',
      [join(fx.root, 'scripts/run-fast-tests.sh'), '--files', F, '--file-timeout-sec', '1'],
      { cwd: fx.root, encoding: 'utf8', timeout: 20_000 },
    )
    assert.equal(res.status, 1, res.stderr)
    assert.match(
      res.stdout,
      /^TEST_TIMEOUT tests\/subject\.test\.ts: suite still running at the 1s wall cap \(killed\); 1 case\(s\) failed before the kill: spawns a child$/m,
    )
  })
})
