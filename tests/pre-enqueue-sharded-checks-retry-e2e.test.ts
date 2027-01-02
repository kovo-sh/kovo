/**
 * Real-process E2E of the pre-enqueue fanout's checks-role retry (`dispatchPreEnqueue` in
 * `scripts/lib/pre-enqueue-sharded.mts`), end to end over its real subprocess tree:
 *
 *   real fanout CLI -> real `pool-scheduler.mjs remote-gate` per shard -> PATH-shim `ssh` / `scp` (KOVO_SSH_BIN /
 *   KOVO_SCP_BIN) that run the "remote" side on this host -> the scratch checkout's loopback stand-ins for the node-side
 *   `pre-enqueue-remote-plan.mts --checks` and `pre-enqueue-check.mts tree ...` children.
 *
 * Placement reads a fixed probe fixture (KOVO_POOL_PROBE_FIXTURE) and a scratch lease ledger; the streamed test shards
 * pull their tail batches through the real side-ssh delivery (WANT / DONE / END markers).
 *
 * Regression (pmr-12345e6f3923): the checks-role spawn (`tree --checks-only`), the retry's placement behind the stream
 * and its `settleTree` primary-check override were only covered by stubbed seams. Here shard 1's plan + checks run on
 * the primary prints its plan line and then dies with no receipt (exit 75), so the only way to a conclusive pass is
 * the real cross-node `tree --checks-only` retry on a peer, whose receipt (the real checks-only producer,
 * `checkMergedTree` with its compiler faked at the spawn seam) must become the fanout's `tsc` and phases. A second
 * inconclusive checks run defers, and a conclusive checks failure from the retry refuses the branch.
 */
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncReturns } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { type TestContext, test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { TSC_BIN } from '../scripts/lib/incremental-tsc.mts'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import { formatPlanLine, PLAN_SCRIPT } from '../scripts/lib/pre-enqueue-plan-overlap.mts'
import { JUDGE_CPU_FLAG, noCpuLimit } from '../scripts/lib/pre-enqueue-test-cpu.mts'
import { checkMergedTree } from '../scripts/lib/pre-enqueue-tree-check.mts'
import { RESULT_MARKER } from '../scripts/lib/pre-enqueue-tree-result.mts'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'

const CLI = fileURLToPath(new URL('../scripts/lib/pre-enqueue-sharded.mts', import.meta.url))
const TESTS = ['tests/a.test.ts', 'tests/b.test.ts', 'tests/c.test.ts', 'tests/d.test.ts']
const PRIMARY = 'kovo-e2e-p'
const PEERS = ['kovo-e2e-q', 'kovo-e2e-r']
const stats = (selected: number, deferredBuild: number, selection: string) => ({
  elapsedMs: 1,
  selected,
  deferredBuild,
  selection,
})

/** The real checks-only producer's receipt (compiler faked at the spawn seam); `fail` = a tsc error. */
function realChecksReceipt(main: string, fail: boolean): PreEnqueueResult {
  const wt = mkdtempSync(join(tmpdir(), 'kovo-checks-retry-tsc-'))
  try {
    writeFileSync(join(wt, 'tsconfig.json'), '{}\n')
    const bin = join(wt, TSC_BIN)
    mkdirSync(dirname(bin), { recursive: true })
    writeFileSync(bin, '')
    writeFileSync(join(dirname(bin), '..', 'package.json'), JSON.stringify({ version: '5.9.0' }))
    const tsc = (): SpawnSyncReturns<string> => ({
      pid: 1,
      output: [],
      stdout: fail
        ? "src/x.ts(1,7): error TS2322: Type 'string' is not assignable to type 'number'.\n"
        : 'Files: 10\nLines: 2828601\nMemory used: 1000000K\nTotal time: 3s\n',
      stderr: '',
      status: fail ? 2 : 0,
      signal: null,
    })
    const r = checkMergedTree(wt, { main, changedFiles: [] }, stats, {
      git: () => ({ code: 0, stdout: '', stderr: '' }),
      spawnSync: tsc,
      env: { ...process.env, KOVO_NO_TSC_CACHE: '1' },
      tests: [],
      cpuLimitOf: noCpuLimit,
      shard: { kind: 'tsc-and-tests', checksPassed: () => undefined },
    })
    assert.equal(r.kind, 'conclusive', JSON.stringify(r))
    assert.ok(r.kind === 'conclusive' && r.value.ok === !fail, JSON.stringify(r))
    return r.value
  } finally {
    rmSync(wt, { recursive: true, force: true })
  }
}

/** Node-side `pre-enqueue-remote-plan.mts --checks` stand-in: the plan line, then no receipt (a lost run, exit 75).
 * It reads its arguments exactly as a checkout cut before `--gate-failures` does (only the flags it knows, exit 2 on a
 * bad range), so the fanout below also proves that such a checkout still completes its plan. */
const PLAN_STUB = (log: string, planLine: string) => `
import { appendFileSync } from 'node:fs'
const argv = process.argv.slice(2)
const flag = f => (argv.includes(f) ? (argv[argv.indexOf(f) + 1] ?? '') : '')
if (![flag('--main'), flag('--tip')].every(s => /^[0-9a-f]{40}$/.test(s)) || !argv.includes('--checks')) process.exit(2)
appendFileSync(${JSON.stringify(log)}, JSON.stringify({ role: 'plan-checks', node: process.env.KOVO_POOL_NODE, argv: process.argv.slice(2) }) + '\\n')
process.stdout.write(${JSON.stringify(planLine)} + '\\n')
process.exit(75)
`

/**
 * Node-side `pre-enqueue-check.mts tree` stand-in. `--checks-only` answers from \`checks\` in order (a receipt line +
 * its exit, or null = a lost run, exit 75); a test-only shard runs its head, then pulls batches over the real WANT /
 * DONE / END protocol from its inbox, and attests head + every batch.
 */
const TREE_STUB = (log: string, checks: readonly (PreEnqueueResult | null)[]) => `
import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs'
const argv = process.argv.slice(2)
const flag = name => argv[argv.indexOf(name) + 1]
const say = line => process.stdout.write(line + '\\n')
const record = role => appendFileSync(${JSON.stringify(log)}, JSON.stringify({ role, node: process.env.KOVO_POOL_NODE, argv }) + '\\n')
const receipt = r => say(${JSON.stringify(RESULT_MARKER)} + JSON.stringify(r))
if (argv.includes('--checks-only')) {
  record('checks')
  const n = readFileSync(${JSON.stringify(log)}, 'utf8').split('\\n').filter(l => l.includes('"role":"checks"')).length
  const answer = ${JSON.stringify(checks)}[n - 1]
  if (!answer) process.exit(75)
  receipt(answer)
  process.exit(answer.ok ? 0 : 1)
}
record('tests')
const ran = JSON.parse(flag('--files'))
const token = argv.includes('--files-stream') ? flag('--files-stream') : null
if (token) {
  const inbox = process.cwd() + '/.kovo/gate-batches/' + token
  mkdirSync(inbox, { recursive: true }) // as the real runner does before its first WANT
  for (let n = 1; ; n++) {
    say('[gate-batch] WANT ' + token + ' ' + n + ' ' + inbox)
    const path = inbox + '/' + n
    const t0 = Date.now()
    while (!existsSync(path)) {
      if (Date.now() - t0 > 20000) { say('no batch ' + n); process.exit(75) }
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20)
    }
    const files = readFileSync(path, 'utf8').split('\\n').filter(Boolean)
    if (files[0] === 'END') break
    ran.push(...files)
    say('[gate-batch] DONE ' + token + ' ' + n)
  }
}
const slowTests = ran.filter(f => f !== 'tests/a.test.ts').map(file => ({ file, ms: 40000, limitMs: 55000, loadPerCore: 1.5, ...(file === 'tests/b.test.ts' ? { unjudged: 'no time' } : {}) }))
receipt({ ok: true, tsc: 'skipped:shard', ran, elapsedMs: 1, selected: ran.length, deferredBuild: 0, selection: 'sharded', slowTests })
`

type Run = { role: string; node: string; argv: string[] }

/** A scratch repo + per-node remote clones, ssh / scp PATH shims, and the fanout CLI's environment. */
function sandbox(t: TestContext, checks: readonly (PreEnqueueResult | null)[]) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-checks-retry-e2e-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (msg: string) => {
    git(local, 'add', '-A')
    git(local, '-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', msg)
    return git(local, 'rev-parse', 'HEAD')
  }
  const runs = join(dir, 'runs.jsonl')
  writeFileSync(runs, '')
  const local = join(dir, 'local')
  mkdirSync(join(local, 'scripts/lib'), { recursive: true })
  git(local, 'init', '-q', '-b', 'main')
  writeFileSync(join(local, 'README.md'), 'base\n')
  const main = commit('base')
  // The node-side children resolve from the merged checkout, exactly as on a pool node.
  writeFileSync(join(local, 'scripts/lib/gate-priority-lane.sh'), 'shift\nexec "$@"\n')
  const plan = formatPlanLine({ plan: { tests: TESTS, selection: 'graph' }, planMs: 4 })
  writeFileSync(join(local, PLAN_SCRIPT), PLAN_STUB(runs, plan))
  writeFileSync(join(local, 'scripts/lib/pre-enqueue-check.mts'), TREE_STUB(runs, checks))
  const tip = commit('candidate')
  const nodes = [PRIMARY, ...PEERS].map(name => {
    const repoDir = join(dir, `remote-${name}`)
    git(dir, 'clone', '-q', '--branch', 'main', local, repoDir)
    git(repoDir, 'reset', '-q', '--hard', main)
    return { name, repoDir }
  })
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const ssh = join(bin, 'ssh')
  writeFileSync(ssh, '#!/bin/sh\nwhile [ "$1" != -- ]; do shift; done\nshift 2\nexec sh -c "$*"\n')
  const scp = join(bin, 'scp')
  writeFileSync(
    scp,
    '#!/bin/sh\nwhile [ "$1" != -- ]; do shift; done\nshift\nsrc=${1#*:}; dst=${2#*:}\nexec cp "$src" "$dst"\n',
  )
  chmodSync(ssh, 0o755)
  chmodSync(scp, 0o755)
  const {
    NODE_TEST_CONTEXT: _ctx,
    KOVO_PRE_ENQUEUE_NO_SHARD: _o,
    KOVO_POOL_LEASES_OFF: _l,
    KOVO_POOL_NODE: _n,
    ...base
  } = process.env
  const env: NodeJS.ProcessEnv = {
    ...base,
    HOME: dir,
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_GATE_STATE_DIR: join(dir, 'gate'),
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(dir, 'leases.json'),
    KOVO_COMPUTE_POOL: JSON.stringify({ nodes: [{ name: 'local', disabled: true }, ...nodes] }),
    KOVO_POOL_PROBE_FIXTURE: probeFixture(
      Object.fromEntries([PRIMARY, ...PEERS].map(n => [n, IDLE_PROBE])),
    ),
    KOVO_SSH_BIN: ssh,
    KOVO_SCP_BIN: scp,
  }
  mkdirSync(join(dir, 'tmp'))
  const primary = { node: PRIMARY, host: PRIMARY }
  const gateFailures = { kind: 'sent', overlap: [TESTS[0]], recent: [TESTS[1]], unreadable: 1 }
  const request = { repo: local, main, tip, merged: tip, primary, gateFailures }
  const fanout = () =>
    spawnSync(process.execPath, [CLI, 'pre-enqueue-fanout'], {
      cwd: local,
      env,
      input: JSON.stringify(request),
      encoding: 'utf8',
    })
  /** Every tail batch reached its shard: no run got its verdict through a lost shard's retry instead. */
  const delivered = (stderr: string) => assert.doesNotMatch(stderr, /delivery of batch|no batch/)
  const recorded = (): Run[] =>
    readFileSync(runs, 'utf8')
      .split('\n')
      .filter(Boolean)
      .map(l => JSON.parse(l) as Run)
  return { fanout, recorded, delivered }
}

test('real process: a lost shard-1 plan + checks run is retried cross-node as tree --checks-only; its receipt is the verdict', t => {
  const main = 'a'.repeat(40)
  const green = realChecksReceipt(main, false)
  assert.ok(green.ok && green.phasesMs, 'the real producer attests its phases')
  const s = sandbox(t, [green])
  const r = s.fanout()
  assert.equal(r.status, 0, r.stderr)
  s.delivered(r.stderr)
  const out = JSON.parse(r.stdout) as {
    kind: string
    value: { plan: unknown; result: PreEnqueueResult }
  }
  assert.equal(out.kind, 'conclusive', r.stdout + r.stderr)
  const result = out.value.result
  assert.ok(result.ok, JSON.stringify(result))
  // settleTree's primary-check override: the retried checks receipt, not the lost run, carries tsc + phases.
  assert.equal(result.tsc, green.tsc)
  assert.equal(result.phasesMs?.tsc, green.phasesMs?.tsc)
  assert.equal(result.phasesMs?.static, green.phasesMs?.static)
  assert.deepEqual([...(result.ran ?? [])].sort(), TESTS)
  // Every shard's slow files, whichever shard ran them.
  assert.deepEqual(result.slowTests?.map(s => s.file).sort(), TESTS.slice(1))
  assert.deepEqual(
    result.slowTests?.flatMap(s => (s.unjudged ? [[s.file, s.unjudged]] : [])),
    [[TESTS[1], 'no time']],
  )
  const runs = s.recorded()
  const testRuns = runs.filter(x => x.role === 'tests')
  assert.ok(testRuns.length > 0)
  assert.ok(
    testRuns.every(x => x.argv.includes(JUDGE_CPU_FLAG)),
    'every shard refuses slow files',
  )
  const planRuns = runs.filter(x => x.role === 'plan-checks')
  assert.deepEqual(
    planRuns.map(x => x.node),
    [PRIMARY],
    'shard 1 plan + checks ran on the primary',
  )
  // The coordinator's recorded failures reach the plan through the real remote-gate shell, and only the plan.
  const { argv } = planRuns[0]
  assert.deepEqual(JSON.parse(argv[argv.indexOf('--gate-failures') + 1]), {
    overlap: [TESTS[0]],
    recent: [TESTS[1]],
    unreadable: 1,
  })
  assert.ok(runs.every(x => x.role === 'plan-checks' || !x.argv.includes('--gate-failures')))
  const checkRuns = runs.filter(x => x.role === 'checks')
  assert.equal(checkRuns.length, 1, 'exactly one checks retry')
  assert.ok(PEERS.includes(checkRuns[0].node), `checks retried on a peer: ${checkRuns[0].node}`)
  assert.deepEqual(checkRuns[0].argv.slice(0, 1), ['tree'])
  assert.ok(checkRuns[0].argv.includes('--checks-only') && !checkRuns[0].argv.includes('--files'))
  assert.match(r.stderr, /pre-enqueue retry shard 1 checks attempt 1\/1 on kovo-e2e-[qr]/)
})

test('real process: a second inconclusive checks run defers; a conclusive retry failure refuses', t => {
  const lost = sandbox(t, [null])
  const deferred = lost.fanout()
  assert.equal(deferred.status, 0, deferred.stderr)
  lost.delivered(deferred.stderr)
  const d = JSON.parse(deferred.stdout) as { kind: string; detail: string }
  assert.equal(d.kind, 'inconclusive', deferred.stdout)
  assert.equal(lost.recorded().filter(x => x.role === 'checks').length, 1, 'one retry only')

  const red = realChecksReceipt('a'.repeat(40), true)
  const failing = sandbox(t, [red])
  const refused = failing.fanout()
  assert.equal(refused.status, 0, refused.stderr)
  failing.delivered(refused.stderr)
  const f = JSON.parse(refused.stdout) as { kind: string; value: { result: PreEnqueueResult } }
  assert.equal(f.kind, 'conclusive', refused.stdout + refused.stderr)
  assert.ok(!f.value.result.ok && f.value.result.reason === 'tsc', JSON.stringify(f.value))
})
