/**
 * AUTO-QUARANTINE a (merge-batch FLAKY_UNREACHABLE): a failed gate whose only failing test has an open FLAKY ledger
 * record AND no member's import-graph closure reaches it lands (one `FLAKY_UNREACHABLE test=… batch=…` line, a
 * never-quarantined ledger hit, the de-flake owner dispatched); the same failure reaching a member, or a test with no
 * open record, keeps today's blame (GATE_FAILED). Hermetic: real temp git repo + queue file, injected gate / base
 * re-run / dispatcher spawn; reach is the real test-impact graph of the temp repo.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { appendFlakyRows, readFlakyRows } from '../scripts/lib/flaky-test-ledger.mts'
import {
  FLAKY_UNREACHABLE_QUARANTINE,
  attributeGateFailure,
  type FlakeAttributionIo,
} from '../scripts/lib/merge-batch-flake-attribution.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(ROOT, 'scripts', 'merge-batch.mjs')).href)
const queue = await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href
)
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t.local',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const X = 'tests/sometimes-red.test.ts'
const CASE = 'settles the async queue'
const FAIL_LINES = `  FAIL ${X} (1 unlisted / 3 cases, 12ms) — boom\n    - [unlisted] ${CASE} (${X}:9:3)\n      expected 1\n`
const FAST_PHASE = 'fast behavioral suites / quarantine / orphan check'
/** One gate run's output (worker-gate.sh + run-fast-tests shapes): every fast run started is summarised. */
function gateRun(fastRuns: readonly string[], o: { split?: boolean } = {}): string {
  return (
    `== gate scope\nmode=graph (test)\n${o.split ? '\n== fast-suite split (background prebuild)\n' : ''}` +
    fastRuns.join('\n-- build-consumer suites (after background prebuild)\n') +
    `\n== phase summary\n  PASS        3.1s  typecheck\n  FAIL        9.0s  ${FAST_PHASE}\n` +
    `worker-gate: FAILED_PHASES=${FAST_PHASE}\n\nworker-gate: FAIL (42s)\n`
  )
}
const START =
  'Scoped fast-test run: 2/2 file(s) selected (skipped full 9-suite corpus; concurrency=2)\n'
const RED_RUN = `${START}${FAIL_LINES}Fast-test summary (3s): 1/2 files passed, 1 failed\n`
const GREEN_RUN = `${START}Fast-test summary (2s): 2/2 files passed, 0 failed\n`
const EMPTY_Q = `${JSON.stringify({ version: 2, maxQuarantinedCases: 0, entries: [] }, null, 2)}\n`

function setup(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-flake-attr-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-flake-attr-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>, msg: string) => {
    for (const [f, c] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), c)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
  }
  git('init', '-q', '-b', 'main')
  commit(
    {
      'README.md': 'base\n',
      'tests/QUARANTINE.json': EMPTY_Q,
      'scripts/kernel-manifest.json': `${JSON.stringify({ files: ['src/server/kernel/k.ts'] })}\n`,
      'scripts/tool.mts': 'export const a = 1\n',
      'tests/tool.test.ts': "import { a } from '../scripts/tool.mts'\nconsole.log(a)\n",
      [X]: 'export {}\n',
    },
    'base',
  )
  const branch = (name: string, files: Record<string, string>) => {
    git('checkout', '-q', '-b', name, 'main')
    commit(files, `work on ${name}`)
    git('checkout', '-q', 'main')
  }
  const gateLog = () => {
    const p = join(stateDir, `gate-${Math.random().toString(36).slice(2)}.log`)
    writeFileSync(p, gateRun([RED_RUN]))
    return p
  }
  return { repo, stateDir, git, branch, gateLog }
}
type Env = ReturnType<typeof setup>

function openFlakyRow(baseSha: string) {
  return {
    kind: 'flaky_test',
    origin: 'gate_rerun',
    id: `flaky-prior-${baseSha.slice(0, 8)}`,
    test: X,
    cases: [CASE],
    baseSha,
    fails: 1,
    runs: 3,
    log: '',
    quarantine: 'not-landed',
    ts: new Date().toISOString(),
  } as const
}

function fakeDispatcher() {
  const spawned: string[][] = []
  const spawn = (_cmd: string, argv: string[]) => {
    spawned.push(argv)
    const child = Object.assign(new EventEmitter(), { pid: 4242, unref() {} })
    setImmediate(() => child.emit('exit', 0, null))
    return child
  }
  const deps = {
    spawn,
    env: {},
    isAlive: () => true,
    headroom: async (wanted: number) => ({ slots: wanted, reason: '' }),
  }
  return { spawned, deps }
}

/** One queued merge-batch run of `names`; the gate always fails on X, the base never reproduces it (0/3). */
async function runQueued(env: Env, names: string[]) {
  const file = join(env.stateDir, 'merge-train-queue.json')
  for (const n of names) queue.enqueueBranch({ branch: n, sha: env.git('rev-parse', n) }, { file })
  const d = fakeDispatcher()
  const lines: string[] = []
  const write = process.stderr.write.bind(process.stderr)
  process.stderr.write = ((chunk: string | Uint8Array) => {
    lines.push(String(chunk))
    return true
  }) as typeof process.stderr.write
  let s: { results: { branch: string; status: string; note: string }[] }
  try {
    s = await mb.runQueuedBatch(
      {
        repo: env.repo,
        base: 'main',
        remoteGate: 'off',
        stateDir: env.stateDir,
        opusReview: false,
      },
      {
        gate: async () => ({ ok: false, host: 'stub', logPath: env.gateLog() }),
        rerunOnBase: async () => ({ kind: 'conclusive' as const, value: {} }),
        flakyDispatch: d.deps,
        kernelReview: () => ({ ok: true }),
        skipSync: true,
      },
      { file },
    )
  } finally {
    process.stderr.write = write
  }
  const row = (n: string) => s.results.find(r => r.branch === n)
  return { row, log: lines.join(''), spawned: d.spawned }
}

test('a ledger-FLAKY failing test no member reaches does not fail the batch: it lands with FLAKY_UNREACHABLE', async t => {
  const env = setup(t)
  env.branch('b1', { 'scripts/tool.mts': 'export const a = 2\n' }) // closure: tests/tool.test.ts only
  appendFlakyRows(env.stateDir, [openFlakyRow('c'.repeat(40))])
  const r = await runQueued(env, ['b1'])
  assert.equal(r.row('b1')?.status, 'MERGED', r.log)
  assert.match(r.row('b1')?.note ?? '', /FLAKY_UNREACHABLE tests\/sometimes-red\.test\.ts/)
  assert.match(r.log, new RegExp(`^FLAKY_UNREACHABLE test=${X} batch=b1$`, 'm'))
  assert.equal(
    env.git('rev-parse', 'main'),
    env.git('rev-parse', 'b1'),
    'main fast-forwarded to b1',
  )
  const hit = readFlakyRows(env.stateDir)
    .filter(x => x.kind === 'flaky_test')
    .at(-1)
  assert.equal(
    hit?.kind === 'flaky_test' && hit.quarantine,
    FLAKY_UNREACHABLE_QUARANTINE,
    'never auto-quarantined',
  )
  assert.equal(r.spawned.length, 1, 'the de-flake owner gets the failure')
})

test('the same failing test reachable from a member still fails the batch', async t => {
  const env = setup(t)
  env.branch('b1', { [X]: 'export const touched = 1\n' }) // its diff touches the failing file
  appendFlakyRows(env.stateDir, [openFlakyRow('c'.repeat(40))])
  const base = env.git('rev-parse', 'main')
  const r = await runQueued(env, ['b1'])
  assert.equal(r.row('b1')?.status, 'GATE_FAILED')
  assert.doesNotMatch(r.log, /FLAKY_UNREACHABLE test=/)
  assert.equal(env.git('rev-parse', 'main'), base)
})

test('an unreachable failing test with no open FLAKY record keeps the blame', async t => {
  const env = setup(t)
  env.branch('b1', { 'scripts/tool.mts': 'export const a = 2\n' })
  const r = await runQueued(env, ['b1'])
  assert.equal(r.row('b1')?.status, 'GATE_FAILED')
  assert.doesNotMatch(r.log, /FLAKY_UNREACHABLE test=/)
})

test('attributeGateFailure: a non-test phase, a kernel test, a kernel-lane or unreadable diff keep the blame', () => {
  const log = gateRun([RED_RUN])
  const io = (o: Partial<FlakeAttributionIo> = {}): FlakeAttributionIo => ({
    openFlakyTests: () => new Set([X]),
    isKernelTest: () => false,
    kernelLane: () => [],
    diff: () => ({ kind: 'changed', files: ['scripts/tool.mts'] }),
    reach: () => ({ kind: 'closure', tests: new Set(['tests/tool.test.ts']) }),
    ...o,
  })
  const m = [{ name: 'b1', sha: 'a'.repeat(40) }]
  assert.deepEqual(attributeGateFailure(log, m, io()), {
    kind: 'attributed',
    tests: [{ test: X, cases: [CASE] }],
  })
  const typecheck = log.replace(`FAILED_PHASES=${FAST_PHASE}`, 'FAILED_PHASES=typecheck')
  assert.match(
    String((attributeGateFailure(typecheck, m, io()) as { reason: string }).reason),
    /FAIL typecheck/,
  )
  const keep = (o: Partial<FlakeAttributionIo>) => attributeGateFailure(log, m, io(o)).kind
  assert.equal(keep({ isKernelTest: () => true }), 'keep')
  assert.equal(keep({ kernelLane: c => [...c] }), 'keep')
  assert.equal(keep({ diff: () => ({ kind: 'unreadable', reason: 'gone' }) }), 'keep')
  assert.equal(keep({ reach: () => ({ kind: 'full', reason: 'unknown' }) }), 'keep')
  assert.equal(
    keep({
      openFlakyTests: () => {
        throw new Error('torn ledger')
      },
    }),
    'keep',
  )
})

const unreachableIo: FlakeAttributionIo = {
  openFlakyTests: () => new Set([X]),
  isKernelTest: () => false,
  kernelLane: () => [],
  diff: () => ({ kind: 'changed', files: ['scripts/tool.mts'] }),
  reach: () => ({ kind: 'closure', tests: new Set(['tests/tool.test.ts']) }),
}
const M = [{ name: 'b1', sha: 'a'.repeat(40) }]
const verdict = (log: string) => attributeGateFailure(log, M, unreachableIo)
const reasonOf = (log: string) => {
  const v = verdict(log)
  assert.equal(v.kind, 'keep', 'an incompletely covered FAIL gate never lands')
  return (v as { reason: string }).reason
}

test('attributeGateFailure: a single-node FAIL whose other fast run died without a verdict keeps the blame', () => {
  // Positive control: both prebuild-split runs summarised (the green one covered its files).
  assert.equal(verdict(gateRun([GREEN_RUN, RED_RUN], { split: true })).kind, 'attributed')
  assert.notEqual(verdict(gateRun([START, RED_RUN], { split: true })).kind, 'attributed')
  // The early run crashed after its banner (no rc: CRASHED folded into the late run's FAIL): its files never ran.
  assert.match(
    reasonOf(gateRun([START, RED_RUN], { split: true })),
    /2 fast run\(s\) started, 1 summarised/,
  )
  // The early run died before printing anything: the split still promises two summaries.
  assert.match(
    reasonOf(gateRun([RED_RUN], { split: true })),
    /prebuild split ran 2 fast runs, 1 summarised/,
  )
  // The build-consumer run never ran (prebuild killed by fail-fast): a STOPPED phase row.
  const stopped = gateRun([RED_RUN]).replace(
    '== phase summary\n',
    '== phase summary\n  STOPPED        -s  prebuild (background bundle; killed by fail-fast)\n',
  )
  assert.match(reasonOf(stopped), /phase stopped before its end: prebuild/)
  // A truncated log (no final verdict line), and a bare FAIL excerpt with no run framing at all.
  assert.match(reasonOf(gateRun([RED_RUN]).replace(/worker-gate: FAIL \(42s\)\n$/, '')), /no final/)
  assert.match(reasonOf(FAIL_LINES), /no final/)
})

interface ShardSection {
  readonly spec: string
  readonly exit: string
  readonly head: number
  readonly body: string
}
/** sharded-gate-run.mts FAIL log: GATE_TIMING, the FAIL head, then one section per shard (failing shard first). */
function shardedLog(sections: readonly ShardSection[], batches = '2/2'): string {
  const section = (s: ShardSection) =>
    `\n==== shard ${s.spec} @ n-${s.spec[0]} (exit ${s.exit})\n` +
    `[sharded-gate] shard ${s.spec}: head=${s.head} batches=${s.head ? '1' : '-'} deliver_ms=-\n${s.body}\n`
  return (
    `GATE_TIMING phases=- selected=4/9 shards=- K=3 weights=- walls_ms=1,2 spread_ms=1 batches=${batches}\n` +
    `[sharded-gate] FAIL: shard ${sections[0].spec} @ n-1 exited 1; siblings cancelled\n  FAIL ${X}\n` +
    sections.map(section).join('')
  )
}

test('attributeGateFailure: a sharded FAIL with a cancelled sibling or undispatched tail batches keeps the blame', () => {
  const red: ShardSection = { spec: '1/2', exit: '1', head: 2, body: gateRun([RED_RUN]) }
  const checks: ShardSection = {
    spec: '0/2',
    exit: '0',
    head: 0,
    body: '== phase summary\n  PASS        1.0s  typecheck\n\nworker-gate: PASS (9s)\n',
  }
  const green: ShardSection = {
    spec: '2/2',
    exit: '0',
    head: 2,
    body: gateRun([GREEN_RUN]).replace('FAIL (42s)', 'PASS (40s)'),
  }
  // Positive control: the check shard (head=0, no fast run) and the other test shard finished: it lands.
  assert.equal(verdict(shardedLog([red, checks, green])).kind, 'attributed')
  assert.notEqual(verdict(shardedLog([red, checks, green], '1/2')).kind, 'attributed')
  // A fail-fast-cancelled sibling exits via its TERM trap: no FAILED_PHASES line, no final line.
  const cancelled: ShardSection = {
    spec: '0/2',
    exit: '143, cancelled',
    head: 0,
    body: '== gate scope\nmode=full\n',
  }
  assert.match(
    reasonOf(shardedLog([red, cancelled, green])),
    /shard 0\/2 cancelled before its verdict/,
  )
  // A sibling section that never reached its final line (no `cancelled` tag) still fails closed.
  assert.match(
    reasonOf(shardedLog([red, checks, { ...green, body: START }])),
    /shard 2\/2: no final/,
  )
  // Tail batches the fail-fast never dispatched.
  assert.match(reasonOf(shardedLog([red, checks, green], '1/2')), /1\/2 tail batches done/)
})
