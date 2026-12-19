/**
 * Contended-timeout retry (scripts/lib/contended-timeout-retry.mts) and the merge-train BATCH_ADAPT hold on infra
 * faults (scripts/lib/merge-train-batch-size.mts batchOutcome). Pins: a timed-out file under host load that passes
 * its one concurrency=1 retry clears and is ledgered; a retry that fails or times out again fails closed; a genuine
 * assertion failure is never retried; infra-fault batches never halve N. End to end through scripts/run-fast-tests.sh.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  contendedLoadShare,
  type HostLoad,
  retryContendedTimeouts,
} from '../scripts/lib/contended-timeout-retry.mts'
import { type FlakeRowHost, flakeLedgerPath } from '../scripts/lib/flake-ledger-sink.mts'
import { batchOutcome, recordBatchOutcome } from '../scripts/lib/merge-train-batch-size.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

interface R {
  readonly file: string
  readonly ok: boolean
  readonly ms: number
  readonly unlistedFailures: readonly { readonly failureType: string }[]
  readonly host: FlakeRowHost
}
const HOST: FlakeRowHost = {
  name: 'h1',
  cores: 32,
  load1: 30,
  slotWaitMs: 0,
  slotsHeld: 4,
  slotsTotal: 25,
}
const timedOut = (file: string): R => ({
  file,
  ok: false,
  ms: 55_000,
  unlistedFailures: [{ failureType: 'timeout' }],
  host: HOST,
})
const passed = (file: string): R => ({ file, ok: true, ms: 900, unlistedFailures: [], host: HOST })
const asserted = (file: string): R => ({
  file,
  ok: false,
  ms: 400,
  unlistedFailures: [{ failureType: 'testCodeFailure' }],
  host: HOST,
})

const LOADED: HostLoad = { host: 'h1', loadavg1m: 30, cores: 32, slotWaitMs: 0, loadShare: 0.75 }
const IDLE: HostLoad = { host: 'h1', loadavg1m: 2, cores: 32, slotWaitMs: 0, loadShare: 0.75 }

function tempDir(t: { after: (fn: () => void) => void }, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function deps(
  t: { after: (fn: () => void) => void },
  rerun: (file: string) => Promise<R>,
  { load = LOADED, isolated = new Set<R>() }: { load?: HostLoad; isolated?: Set<R> } = {},
) {
  const ledgerPath = join(tempDir(t, 'kovo-contended-'), 'state', 'flake-ledger.jsonl')
  const lines: string[] = []
  const reruns: string[] = []
  let clock = 1000
  return {
    lines,
    reruns,
    ledgerPath,
    ledger: () =>
      existsSync(ledgerPath)
        ? readFileSync(ledgerPath, 'utf8')
            .trim()
            .split('\n')
            .map(l => JSON.parse(l))
        : [],
    d: {
      enabled: true,
      isolated,
      load,
      rerun: async (file: string) => {
        reruns.push(file)
        clock += 1200
        return rerun(file)
      },
      nowMs: () => clock,
      nowIso: () => '2026-12-16T00:00:00.000Z',
      ledger: { kind: 'file' as const, path: ledgerPath },
      write: (l: string) => lines.push(l),
    },
  }
}

describe('contended-timeout retry', () => {
  test('timed-out file under high load that passes at concurrency=1 clears and appends a ledger row', async t => {
    const first = timedOut('tests/a.test.ts')
    const h = deps(t, async f => passed(f))
    const out = await retryContendedTimeouts([passed('tests/ok.test.ts'), first], h.d)
    assert.equal(out.kind, 'cleared')
    assert.equal(out.ok, true)
    assert.deepEqual(h.reruns, ['tests/a.test.ts'])
    assert.deepEqual(h.ledger(), [
      {
        timestamp: '2026-12-16T00:00:00.000Z',
        file: 'tests/a.test.ts',
        initialDurationMs: 55_000,
        retryDurationMs: 1200,
        host: HOST,
        kind: 'contention_flake',
      },
    ])
    assert.ok(
      h.lines.includes('CONTENTION_FLAKE_CLEARED file=tests/a.test.ts retryMs=1200'),
      h.lines.join('\n'),
    )
  })

  test('a slot wait >= 5s counts as contention even at low loadavg; per-case timeouts + cascades qualify', async t => {
    const caseTimeout: R = {
      file: 'tests/b.test.ts',
      ok: false,
      ms: 26_000,
      unlistedFailures: [
        { failureType: 'testTimeoutFailure' },
        { failureType: 'cancelledByParent' },
      ],
      host: HOST,
    }
    const h = deps(t, async f => passed(f), { load: { ...IDLE, slotWaitMs: 5000 } })
    assert.equal((await retryContendedTimeouts([caseTimeout], h.d)).kind, 'cleared')
  })

  test('a retry that fails or times out again fails closed, stops the pass, writes no ledger row', async t => {
    for (const again of [asserted, timedOut]) {
      const h = deps(t, async f => again(f))
      const out = await retryContendedTimeouts(
        [timedOut('tests/a.test.ts'), timedOut('tests/b.test.ts')],
        h.d,
      )
      assert.equal(out.kind, 'failed_again')
      assert.equal(out.ok, false)
      assert.deepEqual(h.reruns, ['tests/a.test.ts'], 'first failed retry stops the pass')
      assert.deepEqual(h.ledger(), [])
      assert.ok(h.lines.some(l => l.startsWith('CONTENTION_FLAKE_RETRY_FAIL file=tests/a.test.ts')))
    }
    const h = deps(t, async () => {
      throw new Error('spawn failed')
    })
    const out = await retryContendedTimeouts([timedOut('tests/a.test.ts')], h.d)
    assert.equal(out.kind === 'failed_again' && out.ok, false)
  })

  test('a genuine assertion failure is never retried and fails closed, even beside a timeout', async t => {
    for (const failed of [
      [asserted('tests/a.test.ts')],
      [timedOut('tests/t.test.ts'), asserted('tests/a.test.ts')],
    ]) {
      const h = deps(t, async f => passed(f))
      const out = await retryContendedTimeouts(failed, h.d)
      assert.deepEqual(out, { kind: 'skipped', reason: 'non_timeout', ok: false })
      assert.deepEqual(h.reruns, [])
    }
  })

  test('a wall-cap kill is a timeout even when a case failed before the kill', async t => {
    const killed: R = {
      file: 'tests/k.test.ts',
      ok: false,
      ms: 55_000,
      unlistedFailures: [{ failureType: 'timeout' }, { failureType: 'testCodeFailure' }],
      host: HOST,
    }
    const h = deps(t, async f => passed(f))
    assert.equal((await retryContendedTimeouts([killed], h.d)).kind, 'cleared')
    assert.deepEqual(h.reruns, ['tests/k.test.ts'])
  })

  test('an overloaded shard host (load 58 on 32 cores) never re-runs on the same node: cross_host hand-off', async t => {
    // A merge-batch shard child (remote-sharded-gate.mts shardGateCmd): its coordinator owns the cross-host retry.
    const prior = process.env.KOVO_GATE_SHARD_CHILD
    process.env.KOVO_GATE_SHARD_CHILD = '1'
    t.after(() => {
      if (prior === undefined) delete process.env.KOVO_GATE_SHARD_CHILD
      else process.env.KOVO_GATE_SHARD_CHILD = prior
    })
    const overloaded: HostLoad = { ...LOADED, loadavg1m: 58 }
    const h = deps(t, async f => passed(f), { load: overloaded })
    const out = await retryContendedTimeouts(
      [timedOut('tests/a.test.ts'), timedOut('tests/b.test.ts')],
      h.d,
    )
    assert.deepEqual(out, {
      kind: 'cross_host',
      ok: false,
      files: ['tests/a.test.ts', 'tests/b.test.ts'],
      loadPerCore: 58 / 32,
    })
    assert.deepEqual(h.reruns, [])
    assert.deepEqual(h.ledger(), [])
    assert.deepEqual(
      h.lines.map(l => l.split(' (')[0]),
      ['a', 'b'].map(
        n =>
          `CONTENDED_RETRY_CROSS_HOST file=tests/${n}.test.ts host=h1 load_per_core=1.81 overload_per_core=1`,
      ),
    )
    // Exactly one runnable task per core is not overloaded: the same-node contended retry still runs there.
    const full = deps(t, async f => passed(f), { load: { ...LOADED, loadavg1m: 32 } })
    assert.equal(
      (await retryContendedTimeouts([timedOut('tests/a.test.ts')], full.d)).kind,
      'cleared',
    )
  })

  test('idle host, > 3 timeouts, an already-isolated failure, or disabled retry nothing and fail closed', async t => {
    const cases: [readonly R[], Parameters<typeof deps>[2], boolean, string][] = [
      [[timedOut('tests/a.test.ts')], { load: IDLE }, true, 'host_idle'],
      [['a', 'b', 'c', 'd'].map(n => timedOut(`tests/${n}.test.ts`)), {}, true, 'too_many'],
      [[timedOut('tests/a.test.ts')], {}, false, 'disabled'],
    ]
    const iso = timedOut('tests/i.test.ts')
    cases.push([[iso], { isolated: new Set([iso]) }, true, 'already_isolated'])
    for (const [failed, opts, enabled, reason] of cases) {
      const h = deps(t, async f => passed(f), opts)
      const out = await retryContendedTimeouts(failed, { ...h.d, enabled })
      assert.deepEqual(out, { kind: 'skipped', reason, ok: false })
      assert.deepEqual(h.reruns, [])
    }
    const h = deps(t, async f => passed(f))
    assert.deepEqual(await retryContendedTimeouts([passed('tests/a.test.ts')], h.d), {
      kind: 'skipped',
      reason: 'no_failures',
      ok: true,
    })
  })

  test('load share and ledger path env parsing fails closed on malformed shares', () => {
    assert.equal(contendedLoadShare({}), 0.75)
    assert.equal(contendedLoadShare({ KOVO_CONTENDED_LOAD_SHARE: '0.5' }), 0.5)
    assert.throws(() => contendedLoadShare({ KOVO_CONTENDED_LOAD_SHARE: 'high' }), /illegal/)
    assert.throws(() => contendedLoadShare({ KOVO_CONTENDED_LOAD_SHARE: '-1' }), /illegal/)
    assert.equal(
      flakeLedgerPath({ KOVO_FLAKE_LEDGER: '/x/l.jsonl', KOVO_STATE_DIR: '/s' }),
      '/x/l.jsonl',
    )
    assert.equal(flakeLedgerPath({ KOVO_STATE_DIR: '/s' }), '/s/flake-ledger.jsonl')
    assert.equal(flakeLedgerPath({ HOME: '/h' }), '/h/.config/kovo/flake-ledger.jsonl')
  })
})

describe('BATCH_ADAPT holds N on classified infra faults', () => {
  const sha = (n: number) => n.toString(16).padStart(40, '0')
  const claimed = [
    { branch: 'agents/a', nonKernel: true },
    { branch: 'agents/b', nonKernel: true },
  ]

  test('infra-fault rows never halve; a real gate failure still does', () => {
    const infra = [
      { branch: 'agents/a', status: 'GATE_UNAVAILABLE', sha: sha(1), outcome: 'infra_fault' },
      { branch: 'agents/b', status: 'GATE_UNAVAILABLE', sha: sha(2), outcome: 'infra_fault' },
    ]
    assert.deepEqual(batchOutcome(infra), { kind: 'none' })
    const q: { batchSize?: unknown; batchCeiling?: unknown } = { batchSize: 8, batchCeiling: 16 }
    assert.equal(
      recordBatchOutcome(q, claimed, infra),
      'BATCH_ADAPT outcome=none adaptive=8->8 lane=rest',
    )
    // A landing fault that isolated members onto separate tips is still infra, not a split.
    const spread = [
      { branch: 'agents/a', status: 'MERGED', sha: sha(1), outcome: 'pass' },
      { branch: 'agents/b', status: 'MERGED', sha: sha(2), outcome: 'pass' },
      { branch: 'agents/c', status: 'FF_FAILED', sha: sha(3), outcome: 'infra_fault' },
    ]
    assert.deepEqual(batchOutcome(spread), { kind: 'none' })
    const red = [
      { branch: 'agents/a', status: 'GATE_FAILED', sha: sha(1), outcome: 'violation' },
      infra[1]!,
    ]
    assert.equal(
      recordBatchOutcome(q, claimed, red),
      'BATCH_ADAPT outcome=split adaptive=8->4 lane=rest cause=single_red',
    )
  })
})

describe('run-fast-tests.sh: contended-timeout retry end to end', () => {
  const HDR = ['@', 'isolated'].join('')
  // Times out (per-case 300ms budget) on its first execution and passes on any later run.
  const TIMES_OUT_ONCE = [
    `// ${HDR}: deliberately run-order-dependent fixture`,
    "import { existsSync, writeFileSync } from 'node:fs'",
    "import { setTimeout as sleep } from 'node:timers/promises'",
    "import { test } from 'node:test'",
    "test('slow on first run', { timeout: 300 }, async () => {",
    '  const seen = existsSync(__MARKER__)',
    "  writeFileSync(__MARKER__, 'x')",
    '  if (!seen) await sleep(1500)',
    '})',
  ].join('\n')
  const ALWAYS_TIMES_OUT = TIMES_OUT_ONCE.replace(
    'if (!seen) await sleep(1500)',
    'await sleep(1500)',
  )

  function run(t: { after: (fn: () => void) => void }, fixture: string, loadShare: string) {
    const dir = tempDir(t, 'kovo-contended-e2e-')
    const root = join(dir, 'shadow-root')
    const testsDir = join(root, 'tests')
    mkdirSync(testsDir, { recursive: true })
    symlinkSync(join(REPO_ROOT, 'scripts'), join(root, 'scripts'), 'dir')
    symlinkSync(join(REPO_ROOT, 'node_modules'), join(root, 'node_modules'), 'dir')
    writeFileSync(
      join(testsDir, 'subject.test.ts'),
      `${fixture.replaceAll('__MARKER__', JSON.stringify(join(dir, 'ran')))}\n`,
    )
    const qPath = join(dir, 'QUARANTINE.json')
    writeFileSync(qPath, JSON.stringify({ version: 2, maxQuarantinedCases: 0, entries: [] }))
    const ledgerPath = join(dir, 'ledger', 'flake-ledger.jsonl')
    // Pin the runner's host load to idle: an overloaded test host hands timeouts off cross-host (not under test here).
    const idleLoad = join(dir, 'idle-load.mjs')
    writeFileSync(
      idleLoad,
      "import os from 'node:os'\nimport { syncBuiltinESMExports } from 'node:module'\n" +
        'os.loadavg = () => [0, 0, 0]\nsyncBuiltinESMExports()\n',
    )
    const res = spawnSync(
      'bash',
      [
        join(root, 'scripts/run-fast-tests.sh'),
        '--suites-only',
        '--json',
        '--jobs',
        '1',
        '--tests-dir',
        testsDir,
        '--quarantine',
        qPath,
      ],
      {
        cwd: root,
        env: {
          ...process.env,
          KOVO_FAST_TEST_TIMINGS: '0',
          KOVO_STATE_DIR: join(dir, 'state'),
          KOVO_FLAKE_LEDGER: ledgerPath,
          KOVO_GATE_SHARD_CHILD: '', // the unsharded file sink (a shard child writes rows into its gate log)
          KOVO_CONTENDED_LOAD_SHARE: loadShare,
          KOVO_NO_FLAKE_RETRY: '',
          NODE_OPTIONS: `--import=${idleLoad}`,
        },
        encoding: 'utf8',
        timeout: 90_000,
      },
    )
    const parsed = JSON.parse(res.stdout) as {
      ok: boolean
      files: { file: string; mode: string; ok: boolean }[]
    }
    const ledger = existsSync(ledgerPath)
      ? readFileSync(ledgerPath, 'utf8')
          .trim()
          .split('\n')
          .map(l => JSON.parse(l) as Record<string, unknown>)
      : []
    return { status: res.status, stderr: res.stderr, parsed, ledger }
  }

  test('serial timeout on a contended host passes its concurrency=1 retry -> exit 0 + contention_flake row', t => {
    const r = run(t, TIMES_OUT_ONCE, '0')
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.parsed.ok, true)
    assert.equal(r.parsed.files[0]?.mode, 'contended-retry')
    assert.ok(
      /^CONTENTION_FLAKE_CLEARED file=tests\/subject\.test\.ts retryMs=\d+$/m.test(r.stderr),
      r.stderr,
    )
    assert.equal(r.ledger.length, 1)
    assert.equal(r.ledger[0]!.kind, 'contention_flake')
    assert.equal(r.ledger[0]!.file, 'tests/subject.test.ts')
    const host = r.ledger[0]!.host as FlakeRowHost
    assert.deepEqual(Object.keys(host).sort(), [
      'cores',
      'load1',
      'name',
      'slotWaitMs',
      'slotsHeld',
      'slotsTotal',
    ])
    assert.equal(host.name, hostname())
    assert.ok(host.slotsTotal >= 1 && host.slotsHeld >= 1, JSON.stringify(host))
  })

  // Idle-host and assertion-failure skips are pinned by the unit cases above (no extra 4s runner spawns).
  test('timing out again at concurrency=1 stays a hard FAIL with no ledger row', t => {
    const r = run(t, ALWAYS_TIMES_OUT, '0')
    assert.equal(r.status, 1, r.stderr)
    assert.equal(r.parsed.ok, false)
    assert.deepEqual(r.ledger, [])
    assert.ok(
      /^CONTENTION_FLAKE_RETRY_FAIL file=tests\/subject\.test\.ts timed out again/m.test(r.stderr),
      r.stderr,
    )
  })
})
