/**
 * AUTO-QUARANTINE: b — pure-tooling auto-quarantine (scripts/lib/flaky-auto-quarantine.mts planner, the
 * scripts/lib/test-execution-tiers.mts `isPureToolingTest` classifier, the scripts/test-tiers.ts gate rules and the
 * scripts/auto-quarantine-tooling-tests.mts CLI) over a tiny synthetic tree: one positive control and fail-closed
 * negative controls (product, worker, kernel, opaque, same-base retries, stale evidence, full cap, expired entries).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, before, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  AUTO_QUARANTINE_TTL_MS,
  type CrossBranchFlakyHit,
  planAutoQuarantine,
  type QuarantineDoc,
  type QuarantineEntry,
  TOOLING_QUARANTINE_MAX_CASES,
} from '../scripts/lib/flaky-auto-quarantine.mts'
import { isPureToolingTest } from '../scripts/lib/test-execution-tiers.mts'
import { importGraphSession } from '../scripts/lib/test-impact.ts'
import { checkQuarantineManifest, discoverTestFiles } from '../scripts/test-tiers.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO_ROOT, 'scripts', 'auto-quarantine-tooling-tests.mts')
const NOW = Date.parse('2026-12-18T12:00:00.000Z')
const H = 60 * 60 * 1000
const iso = (ms: number) => new Date(ms).toISOString()
const sha = (c: string) => c.repeat(40)

let root = ''
const prevCache = process.env.KOVO_CACHE_DIR

/** Synthetic tree: policy docs + kernel manifest, a scripts/ tool, product / worker / kernel modules, and suites. */
function writeTree(dir: string): void {
  const put = (rel: string, text: string) => {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), text)
  }
  put('AGENTS.md', '# agents\n')
  put('.agents/rules/r3-05-kernel-review.md', '# r3-05\n')
  put('scripts/kernel-manifest.json', '{"files":["src/server/kernel/verdict.ts"]}\n')
  put('scripts/tool.mts', 'export const tool = 1\n')
  put('scripts/bridge.mts', "import { app } from '../src/app.ts'\nexport const bridged = app\n")
  put('src/app.ts', 'export const app = 1\n')
  put('src/server/kernel/verdict.ts', 'export const verdict = 1\n')
  put('worker/w.ts', 'export const w = 1\n')
  const suite = (name: string, imports: string) =>
    put(
      `tests/${name}.test.ts`,
      `import test from 'node:test'\n${imports}\ntest('case one', () => {})\n`,
    )
  for (let i = 0; i < 12; i += 1) suite(`tool-${i}`, "import { tool } from '../scripts/tool.mts'")
  suite(
    'product',
    "import { tool } from '../scripts/tool.mts'\nimport { app } from '../src/app.ts'",
  )
  suite(
    'worker-dep',
    "import { tool } from '../scripts/tool.mts'\nimport { w } from '../worker/w.ts'",
  )
  suite('bridged', "import { bridged } from '../scripts/bridge.mts'")
  suite(
    'kernel-dep',
    "import { tool } from '../scripts/tool.mts'\nimport { verdict } from '../src/server/kernel/verdict.ts'",
  )
  suite('sample-oracle', "import { tool } from '../scripts/tool.mts'")
  suite(
    'opaque',
    "import { tool } from '../scripts/tool.mts'\nawait import(process.env.SOME_MODULE ?? '')",
  )
  put(
    'tests/QUARANTINE.json',
    `${JSON.stringify({ version: 2, maxQuarantinedCases: 10, maxKernelVerdictQuarantinedCases: 0, entries: [] })}\n`,
  )
}

before(() => {
  root = mkdtempSync(join(tmpdir(), 'kovo-aq-tooling-'))
  writeTree(root)
  // The repo-guard scan caches per host: keep this fixture's entries out of the shared cache.
  process.env.KOVO_CACHE_DIR = join(root, '.cache')
})
after(() => {
  if (prevCache === undefined) delete process.env.KOVO_CACHE_DIR
  else process.env.KOVO_CACHE_DIR = prevCache
  rmSync(root, { recursive: true, force: true })
})

const hit = (name: string, failures: [string, number][]): CrossBranchFlakyHit => ({
  kind: 'cross-branch',
  test: `tests/${name}.test.ts`,
  cases: ['case one'],
  ownerStream: `fix-flaky-${name}`,
  ledgerRef: `flaky-tests.jsonl#${name}`,
  failures: failures.map(([base, agoMs]) => ({ baseSha: sha(base), at: iso(NOW - agoMs) })),
})
const emptyDoc = (): QuarantineDoc => ({ version: 2, maxQuarantinedCases: 10, entries: [] })
const ctx = () => {
  const graphs = importGraphSession()
  return {
    nowMs: NOW,
    isKernelTest: (f: string) => f.includes('oracle'),
    isPureToolingTest: (f: string) => isPureToolingTest(f, { root, graphs }),
  }
}

test('isPureToolingTest: only scripts/-only closures qualify; product, worker, kernel, bridged and opaque fail closed', () => {
  const graphs = importGraphSession()
  const pure = (name: string) => isPureToolingTest(`tests/${name}.test.ts`, { root, graphs })
  assert.equal(pure('tool-0'), true)
  for (const name of [
    'product',
    'worker-dep',
    'bridged',
    'kernel-dep',
    'sample-oracle',
    'opaque',
    'missing',
  ])
    assert.equal(pure(name), false, `${name} must not be pure tooling`)
  // Absent policy facts (no AGENTS.md / kernel manifest at the root) fail closed.
  assert.equal(
    isPureToolingTest('tests/tool-0.test.ts', { root: join(root, 'tests'), graphs }),
    false,
  )
})

test('planner: pure tooling flaking on 2 distinct bases within 24h is quarantined <= 48h; every negative control refused', () => {
  const plan = planAutoQuarantine(
    emptyDoc(),
    [
      hit('tool-0', [
        ['a', 2 * H],
        ['b', 20 * H],
      ]),
      hit('product', [
        ['a', H],
        ['b', H],
        ['c', H],
        ['d', H],
        ['e', H],
      ]),
      hit('worker-dep', [
        ['a', H],
        ['b', H],
        ['c', H],
        ['d', H],
        ['e', H],
      ]),
      hit('kernel-dep', [
        ['a', H],
        ['b', H],
        ['c', H],
        ['d', H],
        ['e', H],
      ]),
      hit('sample-oracle', [
        ['a', H],
        ['b', H],
        ['c', H],
        ['d', H],
        ['e', H],
      ]),
      hit('opaque', [
        ['a', H],
        ['b', H],
      ]),
      hit('tool-1', [
        ['a', H],
        ['a', 2 * H],
        ['a', 3 * H],
      ]),
      hit('tool-2', [
        ['a', H],
        ['b', 27 * H],
      ]),
    ],
    ctx(),
  )
  assert.deepEqual(
    plan.added.map(e => e.file),
    ['tests/tool-0.test.ts'],
  )
  const meta = plan.added[0].autoQuarantine!
  assert.ok(Date.parse(meta.expiresAt) - Date.parse(meta.quarantinedAt) <= AUTO_QUARANTINE_TTL_MS)
  assert.equal(AUTO_QUARANTINE_TTL_MS, 48 * H)
  assert.deepEqual(
    Object.fromEntries(
      plan.skipped.map(s => [s.test.replace(/^tests\/|\.test\.ts$/g, ''), s.reason]),
    ),
    {
      product: 'not-pure-tooling',
      'worker-dep': 'not-pure-tooling',
      'kernel-dep': 'not-pure-tooling',
      'sample-oracle': 'kernel-exempt',
      opaque: 'not-pure-tooling',
      'tool-1': 'insufficient-evidence',
      'tool-2': 'insufficient-evidence',
    },
  )
  // A merge-batch single-base FLAKY verdict never qualifies on its own.
  const single = planAutoQuarantine(
    emptyDoc(),
    [
      {
        test: 'tests/tool-3.test.ts',
        cases: ['case one'],
        baseSha: sha('a'),
        fails: 2,
        runs: 3,
        ownerStream: 's',
        ledgerRef: 'r',
      },
    ],
    { nowMs: NOW, isKernelTest: () => false },
  )
  assert.deepEqual([single.added, single.skipped[0].reason], [[], 'single-base-evidence'])
})

test('planner: the 11th tooling case is refused once maxQuarantinedCases (10) is full; expired auto entries are pruned', () => {
  assert.equal(TOOLING_QUARANTINE_MAX_CASES, 10)
  const two = (i: number) =>
    hit(`tool-${i}`, [
      ['a', H],
      ['b', 2 * H],
    ])
  const full = planAutoQuarantine(
    emptyDoc(),
    Array.from({ length: 11 }, (_, i) => two(i)),
    ctx(),
  )
  assert.equal(full.added.length, 10)
  assert.deepEqual(full.skipped, [{ test: 'tests/tool-10.test.ts', reason: 'cap-full' }])
  const stale: QuarantineEntry = {
    ...full.added[0],
    expires: iso(NOW - H).slice(0, 10),
    autoQuarantine: {
      kind: 'flaky',
      quarantinedAt: iso(NOW - 49 * H),
      expiresAt: iso(NOW - H),
      ledgerRef: 'r',
    },
  }
  const pruned = planAutoQuarantine(
    { ...full.doc, entries: [stale, ...full.doc.entries.slice(1)] },
    [two(10)],
    ctx(),
  )
  assert.deepEqual(pruned.pruned, [stale])
  assert.deepEqual(
    pruned.added.map(e => e.file),
    ['tests/tool-10.test.ts'],
    'the pruned slot is reusable',
  )
})

test('gate: checkQuarantineManifest rejects product / kernel entries, > 48h TTL, expired auto entries and cap overflow', () => {
  const plan = planAutoQuarantine(
    emptyDoc(),
    [
      hit('tool-0', [
        ['a', H],
        ['b', 2 * H],
      ]),
    ],
    ctx(),
  )
  const good = plan.added[0]
  const entry = (file: string, atMs: number, ttlMs: number): QuarantineEntry => ({
    ...good,
    file,
    expires: iso(atMs + ttlMs).slice(0, 10),
    autoQuarantine: {
      kind: 'flaky',
      quarantinedAt: iso(atMs),
      expiresAt: iso(atMs + ttlMs),
      ledgerRef: 'r',
    },
  })
  const check = (entries: QuarantineEntry[], cap = 10) => {
    const q = join(root, `Q-${Math.random().toString(36).slice(2)}.json`)
    writeFileSync(
      q,
      JSON.stringify({
        version: 2,
        maxQuarantinedCases: cap,
        maxKernelVerdictQuarantinedCases: 0,
        entries,
      }),
    )
    return checkQuarantineManifest({
      repoRoot: root,
      quarantinePath: q,
      testsDir: { kind: 'custom', arg: join(root, 'tests'), abs: join(root, 'tests') },
      backlog: { kind: 'off' },
      baseline: { kind: 'none' },
      forbidKernelVerdicts: true,
      today: iso(NOW).slice(0, 10),
      nowMs: NOW,
      excluded: new Map(),
      discovered: new Set(discoverTestFiles(join(root, 'tests'))),
    }).errors.join('\n')
  }
  assert.equal(check([good]), '')
  for (const name of ['product', 'worker-dep', 'kernel-dep', 'opaque'])
    assert.match(
      check([entry(`tests/${name}.test.ts`, NOW - H, 48 * H)]),
      /is not a pure tooling test/,
    )
  assert.match(
    check([entry('tests/sample-oracle.test.ts', NOW - H, 48 * H)]),
    /kernel\/critical suites are never auto-quarantined/,
  )
  assert.match(check([entry('tests/tool-1.test.ts', NOW - H, 49 * H)]), /TTL must be within 48h/)
  assert.match(
    check([entry('tests/tool-1.test.ts', NOW - 50 * H, 48 * H)]),
    /expired auto-quarantine/,
  )
  assert.match(check([good], 0), /quarantine cap exceeded \(1 entries > maxQuarantinedCases=0\)/)
  assert.match(check([], 11), /exceeds the pure-tooling ceiling 10/)
})

test('CLI (real process): quarantines the pure tooling flake, refuses the controls, prunes the expired entry, queues one de-flake', () => {
  const state = join(root, 'state')
  mkdirSync(state, { recursive: true })
  const ledger = join(state, 'flaky-tests.jsonl')
  const row = (name: string, base: string, agoMs: number) => ({
    kind: 'flaky_test',
    origin: 'gate_rerun',
    id: `flaky-${name}-${base}-${agoMs}`,
    test: `tests/${name}.test.ts`,
    cases: ['case one'],
    baseSha: sha(base),
    fails: 1,
    runs: 3,
    log: '/dev/null',
    quarantine: 'skipped:single-base-evidence',
    ts: iso(NOW - agoMs),
  })
  const rows = [
    row('tool-0', 'a', 3 * H),
    row('tool-0', 'b', 2 * H),
    ...['a', 'b', 'c', 'd', 'e'].flatMap(b => [
      row('product', b, H),
      row('kernel-dep', b, H),
      row('sample-oracle', b, H),
    ]),
    row('opaque', 'a', H),
    row('opaque', 'b', H),
    ...['a', 'a', 'a'].map((b, i) => row('tool-1', b, (i + 1) * H)),
    row('tool-2', 'a', H),
    row('tool-2', 'b', 27 * H),
  ]
  writeFileSync(ledger, rows.map(r => `${JSON.stringify(r)}\n`).join(''))
  const q = join(root, 'tests', 'QUARANTINE.json')
  const expired: QuarantineEntry = {
    file: 'tests/tool-5.test.ts',
    testName: 'case one',
    ownerStream: 'fix-flaky-tool-5',
    reason: 'auto-quarantine',
    expires: iso(NOW - H).slice(0, 10),
    autoQuarantine: {
      kind: 'flaky',
      quarantinedAt: iso(NOW - 49 * H),
      expiresAt: iso(NOW - H),
      ledgerRef: 'r',
    },
  }
  writeFileSync(
    q,
    JSON.stringify({
      version: 2,
      maxQuarantinedCases: 10,
      maxKernelVerdictQuarantinedCases: 0,
      entries: [expired],
    }),
  )
  const run = (...extra: string[]) =>
    spawnSync(
      process.execPath,
      [CLI, '--root', root, '--ledger', ledger, '--now', iso(NOW), ...extra],
      {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        timeout: 60_000,
        env: { ...process.env, KOVO_CACHE_DIR: join(root, '.cache'), KOVO_STATE_DIR: state },
      },
    )
  const dry = run('--dry-run')
  assert.equal(dry.status, 0, dry.stderr)
  assert.equal(JSON.parse(readFileSync(q, 'utf8')).entries.length, 1, '--dry-run writes nothing')

  const res = run()
  assert.equal(res.status, 0, res.stderr)
  const out = JSON.parse(res.stdout) as {
    quarantined: { file: string; expiresAt: string }[]
    rejected: { test: string; reason: string }[]
    expiredPruned: { file: string }[]
    dispatchQueued: { test: string; stream: string; status: string }[]
  }
  assert.deepEqual(
    out.quarantined.map(e => e.file),
    ['tests/tool-0.test.ts'],
  )
  assert.ok(Date.parse(out.quarantined[0].expiresAt) <= NOW + 48 * H)
  assert.deepEqual(Object.fromEntries(out.rejected.map(s => [s.test, s.reason])), {
    'tests/kernel-dep.test.ts': 'not-pure-tooling',
    'tests/opaque.test.ts': 'not-pure-tooling',
    'tests/product.test.ts': 'not-pure-tooling',
    'tests/sample-oracle.test.ts': 'kernel-exempt',
    'tests/tool-1.test.ts': 'insufficient-evidence',
    'tests/tool-2.test.ts': 'insufficient-evidence',
  })
  assert.deepEqual(
    out.expiredPruned.map(e => e.file),
    ['tests/tool-5.test.ts'],
  )
  assert.deepEqual(out.dispatchQueued, [
    { test: 'tests/tool-0.test.ts', stream: 'fix-flaky-tool-0', status: 'queued' },
  ])
  const manifest = JSON.parse(readFileSync(q, 'utf8')) as QuarantineDoc
  assert.deepEqual(
    manifest.entries.map(e => e.file),
    ['tests/tool-0.test.ts'],
  )
  const deferred = readFileSync(ledger, 'utf8')
    .trim()
    .split('\n')
    .map(l => JSON.parse(l))
    .filter(r => r.kind === 'flaky_deferred')
  assert.deepEqual(
    deferred.map(r => [r.test, r.stream]),
    [['tests/tool-0.test.ts', 'fix-flaky-tool-0']],
  )

  const again = JSON.parse(run().stdout) as {
    quarantined: unknown[]
    rejected: { test: string; reason: string }[]
  }
  assert.deepEqual(again.quarantined, [], 'idempotent re-run')
  assert.ok(
    again.rejected.some(
      s => s.test === 'tests/tool-0.test.ts' && s.reason === 'already-quarantined',
    ),
  )
  assert.equal(
    run('--ledger', join(state, 'other.jsonl')).status,
    2,
    'a non-ledger path is a usage error',
  )
})
