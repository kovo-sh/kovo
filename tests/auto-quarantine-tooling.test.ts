/**
 * AUTO-QUARANTINE: b — pure-tooling auto-quarantine (scripts/lib/flaky-auto-quarantine.mts planner, the
 * scripts/lib/test-execution-tiers.mts `isPureToolingTest` classifier, the scripts/test-tiers.ts gate rules and the
 * scripts/auto-quarantine-tooling-tests.mts CLI) over a tiny synthetic tree: one positive control and fail-closed
 * negative controls (product, worker, kernel, opaque, same-base retries, stale evidence, full cap, expired entries).
 * SYSTEMATIC-HATCHET: c — a second strike (a case qualifying again after a prior `flaky_quarantined` row) is cut by the
 * real scripts/test-hatchet.mts, never re-quarantined or re-dispatched; product / kernel suites are never cut.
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
  flakyCandidates,
  planAutoQuarantine,
  type QuarantineDoc,
  type QuarantineEntry,
  TOOLING_QUARANTINE_MAX_CASES,
} from '../scripts/lib/flaky-auto-quarantine.mts'
import {
  type FlakyRow,
  type FlakyTestRow,
  foldFlakyLedger,
  readFlakyRows,
} from '../scripts/lib/flaky-test-ledger.mts'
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
  const toolBefore = readFileSync(join(root, 'tests', 'tool-0.test.ts'), 'utf8')
  const dry = run('--dry-run')
  assert.equal(dry.status, 0, dry.stderr)
  assert.equal(JSON.parse(readFileSync(q, 'utf8')).entries.length, 1, '--dry-run writes nothing')

  const res = run()
  assert.equal(res.status, 0, res.stderr)
  const out = JSON.parse(res.stdout) as {
    quarantined: { file: string; expiresAt: string }[]
    hatcheted: unknown[]
    rejected: { test: string; reason: string }[]
    expiredPruned: { file: string }[]
    dispatchQueued: { test: string; stream: string; status: string }[]
  }
  assert.deepEqual(
    out.quarantined.map(e => e.file),
    ['tests/tool-0.test.ts'],
  )
  assert.ok(Date.parse(out.quarantined[0].expiresAt) <= NOW + 48 * H)
  // First strike (0 prior quarantines): quarantined, never cut.
  assert.deepEqual(out.hatcheted, [])
  assert.equal(readFileSync(join(root, 'tests', 'tool-0.test.ts'), 'utf8'), toolBefore)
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
  const ledgered = readFlakyRows(state)
  assert.deepEqual(
    ledgered.flatMap(r => (r.kind === 'flaky_deferred' ? [[r.test, r.stream]] : [])),
    [['tests/tool-0.test.ts', 'fix-flaky-tool-0']],
  )
  assert.deepEqual(
    ledgered.flatMap(r => (r.kind === 'flaky_quarantined' ? [[r.test, r.cases]] : [])),
    [['tests/tool-0.test.ts', ['case one']]],
    'the first strike is ledgered per case',
  )
  assert.equal(
    ledgered.some(r => r.kind === 'flaky_hatcheted'),
    false,
  )

  const again = JSON.parse(run().stdout) as {
    quarantined: unknown[]
    hatcheted: unknown[]
    rejected: { test: string; reason: string }[]
  }
  assert.deepEqual([again.quarantined, again.hatcheted], [[], []], 'idempotent re-run')
  // Its evidence predates its quarantine: the re-run is not a second strike.
  assert.ok(
    again.rejected.some(
      s => s.test === 'tests/tool-0.test.ts' && s.reason === 'insufficient-evidence',
    ),
  )
  assert.equal(
    run('--ledger', join(state, 'other.jsonl')).status,
    2,
    'a non-ledger path is a usage error',
  )
})

const ledgerRow = (
  name: string,
  base: string,
  agoMs: number,
  cases: readonly string[] = ['case one'],
): FlakyTestRow => ({
  kind: 'flaky_test',
  origin: 'gate_rerun',
  id: `flaky-${name}-${base}-${agoMs}`,
  test: `tests/${name}.test.ts`,
  cases,
  baseSha: sha(base),
  fails: 1,
  runs: 3,
  log: '/dev/null',
  quarantine: 'skipped:single-base-evidence',
  ts: iso(NOW - agoMs),
})
const quarantinedRow = (name: string, agoMs: number, cases = ['case one']): FlakyRow => ({
  kind: 'flaky_quarantined',
  test: `tests/${name}.test.ts`,
  cases,
  expiresAt: iso(NOW - agoMs + 48 * H),
  ts: iso(NOW - agoMs),
})

test('second strike: flakyCandidates counts prior quarantines per case; the planner cuts, never re-quarantines', () => {
  const naming = {
    nowMs: NOW,
    ownerStream: (t: string) => `fix-${t}`,
    ledgerRef: (r: FlakyTestRow) => r.id,
  }
  const rows: FlakyRow[] = [
    // tool-0: quarantined 10h ago; two fresh failures after it on 2 bases -> second strike.
    ledgerRow('tool-0', 'a', 12 * H),
    ledgerRow('tool-0', 'b', 11 * H),
    quarantinedRow('tool-0', 10 * H),
    ledgerRow('tool-0', 'c', 3 * H),
    ledgerRow('tool-0', 'd', 2 * H),
    // tool-1: quarantined 1h ago on evidence that all predates it -> no second strike yet.
    ledgerRow('tool-1', 'a', 3 * H),
    ledgerRow('tool-1', 'b', 2 * H),
    quarantinedRow('tool-1', H),
    // product / sample-oracle: two prior quarantines and fresh failures -> still refused.
    ...['product', 'sample-oracle'].flatMap(n => [
      quarantinedRow(n, 20 * H),
      quarantinedRow(n, 10 * H),
      ledgerRow(n, 'a', 2 * H),
      ledgerRow(n, 'b', H),
    ]),
    // tool-2: its case was already cut -> never a candidate again.
    ledgerRow('tool-2', 'a', 3 * H),
    ledgerRow('tool-2', 'b', 2 * H),
    {
      kind: 'flaky_hatcheted',
      test: 'tests/tool-2.test.ts',
      cases: ['case one'],
      policy: 'SYSTEMATIC-HATCHET: c',
      ts: iso(NOW - H),
    },
  ]
  const candidates = flakyCandidates(rows, naming)
  assert.deepEqual(
    candidates.map(c => [c.kind, c.test.replace(/^tests\/|\.test\.ts$/g, '')]),
    [
      ['second-strike', 'product'],
      ['second-strike', 'sample-oracle'],
      ['second-strike', 'tool-0'],
      ['second-strike', 'tool-1'],
    ],
  )
  const tool0 = candidates.find(c => c.test === 'tests/tool-0.test.ts')!
  assert.equal(tool0.kind === 'second-strike' && tool0.priorQuarantines, 1)
  assert.deepEqual(
    tool0.failures.map(f => f.baseSha[0]),
    ['c', 'd'],
    'only failures after the quarantine count',
  )
  const plan = planAutoQuarantine(emptyDoc(), candidates, ctx())
  assert.deepEqual(plan.added, [], 'a second strike never adds a quarantine entry')
  assert.deepEqual(plan.hatchet, [
    {
      action: 'hatchet_delete',
      file: 'tests/tool-0.test.ts',
      cases: ['case one'],
      ledgerRefs: ['flaky-tool-0-d-7200000'],
    },
  ])
  assert.deepEqual(
    Object.fromEntries(
      plan.skipped.map(s => [s.test.replace(/^tests\/|\.test\.ts$/g, ''), s.reason]),
    ),
    {
      product: 'not-pure-tooling',
      'sample-oracle': 'kernel-exempt',
      'tool-1': 'insufficient-evidence',
    },
  )
  // A hatchet row clears the test's pending de-flake intent (never re-dispatched).
  const fold = foldFlakyLedger([
    {
      kind: 'flaky_deferred',
      test: 'tests/tool-2.test.ts',
      stream: 's',
      reason: 'r',
      ts: iso(NOW - 2 * H),
    },
    ...rows,
  ])
  assert.equal(fold.get('tests/tool-2.test.ts')?.deferred, null)
})

const REGISTRY = `static_check() {
  local label="$1"; shift
  local IFS=$'\\t'
  STATIC_SPECS+=("\${label}"$'\\t'"$*")
}
static_check "x check" node scripts/check-x.ts
`
const FLAKY_SUITE = `import { test } from 'node:test'
import assert from 'node:assert/strict'
import { tool } from '../scripts/tool.mts'

test('flaky case', () => {
  assert.equal(tool, 1)
})

test('kept case', () => {
  assert.equal(1, 1)
})
`
const FLAKY_SUITE_CUT = `import { test } from 'node:test'
import assert from 'node:assert/strict'

test('kept case', () => {
  assert.equal(1, 1)
})
`

test('CLI (real process): a second strike runs the real test-hatchet cut; product / kernel refused; --dry-run is inert', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-aq-hatchet-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const put = (rel: string, text: string) => {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), text)
  }
  put('AGENTS.md', '# agents\n')
  put('.agents/rules/r3-05-kernel-review.md', '# r3-05\n')
  put('scripts/kernel-manifest.json', '{"files":["src/server/kernel/verdict.ts"]}\n')
  put('scripts/worker-gate.sh', REGISTRY)
  put('scripts/check-x.ts', 'export const x = 1\n')
  put('scripts/tool.mts', 'export const tool = 1\n')
  put('src/app.ts', 'export const app = 1\n')
  put('src/server/kernel/verdict.ts', 'export const verdict = 1\n')
  put('tests/flaky.test.ts', FLAKY_SUITE)
  const twoCases = (imports: string) =>
    FLAKY_SUITE.replace("from '../scripts/tool.mts'\n", `from '../scripts/tool.mts'\n${imports}\n`)
  put('tests/product.test.ts', twoCases("import { app } from '../src/app.ts'"))
  put(
    'tests/kernel-dep.test.ts',
    twoCases("import { verdict } from '../src/server/kernel/verdict.ts'"),
  )
  put('tests/sample-oracle.test.ts', FLAKY_SUITE)
  const emptyManifest = {
    version: 2,
    maxQuarantinedCases: 10,
    maxKernelVerdictQuarantinedCases: 0,
    entries: [],
  }
  const quarantine = `${JSON.stringify(emptyManifest, null, 2)}\n`
  put('tests/QUARANTINE.json', quarantine)
  const state = join(dir, 'state')
  const ledger = join(state, 'flaky-tests.jsonl')
  // `priors` earlier quarantines of 'flaky case', each followed by a de-flake intent, then 2 fresh failures (2 bases).
  const strikes = (n: string, priors: number): FlakyRow[] => [
    ledgerRow(n, 'a', 30 * H, ['flaky case']),
    ...Array.from({ length: priors }, (_, i) =>
      quarantinedRow(n, (26 - 6 * i) * H, ['flaky case']),
    ),
    {
      kind: 'flaky_deferred',
      test: `tests/${n}.test.ts`,
      stream: `fix-flaky-${n}`,
      reason: 'r',
      ts: iso(NOW - 19 * H),
    },
    ledgerRow(n, 'b', 2 * H, ['flaky case']),
    ledgerRow(n, 'c', H, ['flaky case']),
  ]
  const rows = [
    ...strikes('flaky', 1),
    ...['product', 'kernel-dep', 'sample-oracle'].flatMap(n => strikes(n, 2)),
  ]
  put('state/flaky-tests.jsonl', rows.map(r => `${JSON.stringify(r)}\n`).join(''))
  const snapshot = () =>
    [
      'tests/flaky.test.ts',
      'tests/product.test.ts',
      'tests/kernel-dep.test.ts',
      'tests/sample-oracle.test.ts',
      'tests/QUARANTINE.json',
      'state/flaky-tests.jsonl',
    ].map(f => readFileSync(join(dir, f), 'utf8'))
  const run = (...extra: string[]) =>
    spawnSync(
      process.execPath,
      [CLI, '--root', dir, '--ledger', ledger, '--now', iso(NOW), ...extra],
      {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        timeout: 60_000,
        env: { ...process.env, KOVO_CACHE_DIR: join(dir, '.cache'), KOVO_STATE_DIR: state },
      },
    )
  type Out = {
    ok: boolean
    quarantined: unknown[]
    hatcheted: { file: string; cases: string[]; status: { kind: string; deleted?: string[] } }[]
    rejected: { test: string; reason: string }[]
    dispatchQueued: unknown[]
  }
  const before = snapshot()
  const dry = run('--dry-run')
  assert.equal(dry.status, 0, dry.stderr)
  const planned = JSON.parse(dry.stdout) as Out
  assert.deepEqual(
    planned.hatcheted.map(h => [h.file, h.cases, h.status.kind]),
    [['tests/flaky.test.ts', ['flaky case'], 'would-cut']],
  )
  assert.deepEqual(snapshot(), before, '--dry-run mutates neither the fixture files nor the ledger')

  const res = run()
  assert.equal(res.status, 0, res.stderr)
  const out = JSON.parse(res.stdout) as Out
  assert.equal(out.ok, true)
  assert.deepEqual(
    out.hatcheted.map(h => [h.file, h.status]),
    [['tests/flaky.test.ts', { kind: 'cut', deleted: ['flaky case', 'tool'] }]],
  )
  assert.equal(readFileSync(join(dir, 'tests/flaky.test.ts'), 'utf8'), FLAKY_SUITE_CUT)
  assert.deepEqual(
    [out.quarantined, out.dispatchQueued],
    [[], []],
    'no re-quarantine, no de-flake dispatch',
  )
  assert.equal(readFileSync(join(dir, 'tests/QUARANTINE.json'), 'utf8'), quarantine)
  assert.deepEqual(Object.fromEntries(out.rejected.map(s => [s.test, s.reason])), {
    'tests/kernel-dep.test.ts': 'not-pure-tooling',
    'tests/product.test.ts': 'not-pure-tooling',
    'tests/sample-oracle.test.ts': 'kernel-exempt',
  })
  assert.deepEqual(
    snapshot().slice(1, 4),
    before.slice(1, 4),
    'product / kernel suites are never cut',
  )
  const ledgered = readFlakyRows(state)
  const added = ledgered.slice(rows.length)
  assert.deepEqual(
    added.map(r => (r.kind === 'flaky_hatcheted' ? [r.kind, r.test, r.cases, r.policy] : [r.kind])),
    [['flaky_hatcheted', 'tests/flaky.test.ts', ['flaky case'], 'SYSTEMATIC-HATCHET: c']],
  )
  assert.equal(foldFlakyLedger(ledgered).get('tests/flaky.test.ts')?.deferred, null)

  const again = JSON.parse(run().stdout) as Out
  assert.deepEqual(again.hatcheted, [], 'a cut case is never processed again')
  assert.equal(readFlakyRows(state).length, ledgered.length)
})
