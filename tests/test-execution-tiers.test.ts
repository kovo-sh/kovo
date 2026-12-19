/**
 * Conditional fast-test execution tiers (Test-Suite 10x W3C, `scripts/lib/test-execution-tiers.mts`).
 *
 * Pins: (1) every `ops-scripts` / `bench-harness` suite runs on sweeps and on any `scripts/**` / `.github/**` diff,
 * and on a product diff whenever the graph selector reaches it; (2) the sim / kernel-prop / chaos suites,
 * `kernel-parity-pin`, kernel/critical, tagged and safety-core suites are never claimed by a conditional tier;
 * (3) the real runner reports the plan, keeps `EXCLUDE_SPECS` / orphan accounting untouched and QUARANTINE at 0.
 */
import assert from 'node:assert/strict'
import { execFile, execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { promisify } from 'node:util'
import { after, before, describe, it } from 'node:test'
import {
  formatTierPlan,
  planExecutionTiers,
  readChangeSet,
  type ChangeSet,
  type TierPlan,
} from '../scripts/lib/test-execution-tiers.mts'
import {
  isKernelOrCriticalTestFile,
  isProductFastPinnedTestFile,
  readTestFileTags,
} from '../scripts/test-tiers.ts'

const REPO = resolve(import.meta.dirname, '..')
const ARENA_BENCH_SUITES = [
  'tests/arena-data-dir-isolation.test.ts',
  'tests/arena-race-arms-and-role-cost.test.ts',
  'tests/arena-race-cassette.test.ts',
]

const FIXTURE: Readonly<Record<string, string>> = {
  '.gitignore': '.cache/\n',
  'AGENTS.md': 'Gate: [`check-gate`](scripts/check-gate.mts).\n',
  '.agents/rules/r3-05-kernel-review.md': 'Review tooling: `scripts/kernel-review.mts`.\n',
  'scripts/kernel-manifest.json': '{"files":["src/server/kernel/k.ts"]}\n',
  'scripts/ops-tool.mts': 'export const ops = 1\n',
  'scripts/harness.mts': 'export const harness = 1\n',
  'scripts/check-gate.mts': 'export const gate = 1\n',
  'src/server/store.ts': 'export const store = 1\n',
  'src/server/other.ts': 'export const other = 1\n',
  'src/server/kernel/k.ts': 'export const k = 1\n',
  'tests/helpers/ops-helper.ts': "export { ops } from '../../scripts/ops-tool.mts'\n",
  'tests/w3c-ops.test.ts': "import { ops } from './helpers/ops-helper.ts'\nvoid ops\n",
  'tests/w3c-harness.test.ts':
    "import { harness } from '../scripts/harness.mts'\nimport { store } from '../src/server/store.ts'\nvoid [harness, store]\n",
  'tests/w3c-product.test.ts': "import { other } from '../src/server/other.ts'\nvoid other\n",
  'tests/kernel-parity-pin.test.ts': "import { ops } from '../scripts/ops-tool.mts'\nvoid ops\n",
  'tests/sim/w3c-sim.test.ts': "import { ops } from '../../scripts/ops-tool.mts'\nvoid ops\n",
  'tests/kernel-prop/w3c-prop.test.ts':
    "import { ops } from '../../scripts/ops-tool.mts'\nvoid ops\n",
  'tests/chaos/w3c-chaos.test.ts': "import { ops } from '../../scripts/ops-tool.mts'\nvoid ops\n",
  'tests/w3c-gate-subject.test.ts': "import { gate } from '../scripts/check-gate.mts'\nvoid gate\n",
  'tests/w3c-fixes-tagged.test.ts':
    "// @fixes W3C-PIN\nimport { ops } from '../scripts/ops-tool.mts'\nvoid ops\n",
  'tests/w3c-r3-05-review.test.ts': "import { ops } from '../scripts/ops-tool.mts'\nvoid ops\n",
  'tests/w3c-k-observer.test.ts':
    "import { ops } from '../scripts/ops-tool.mts'\nimport { k } from '../src/server/kernel/k.ts'\nvoid [ops, k]\n",
}
const FIXTURE_TESTS = Object.keys(FIXTURE).filter(f => f.endsWith('.test.ts'))
const PINNED_FIXTURE_TESTS = [
  'tests/kernel-parity-pin.test.ts',
  'tests/sim/w3c-sim.test.ts',
  'tests/kernel-prop/w3c-prop.test.ts',
  'tests/chaos/w3c-chaos.test.ts',
  'tests/w3c-gate-subject.test.ts',
  'tests/w3c-fixes-tagged.test.ts',
  'tests/w3c-r3-05-review.test.ts',
  'tests/w3c-k-observer.test.ts',
]

const git = (cwd: string, ...args: string[]): string =>
  execFileSync(
    'git',
    [
      '-c',
      'user.name=w3c',
      '-c',
      'user.email=w3c@example.invalid',
      '-c',
      'commit.gpgsign=false',
      ...args,
    ],
    {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      // `git log -n 200 --name-only` on the real repo exceeds the 1 MiB default (ENOBUFS).
      maxBuffer: 64 * 1024 * 1024,
    },
  )

const diff = (files: readonly string[]): ChangeSet => ({ kind: 'diff', base: 'main', files })
const graphPlan = (plan: TierPlan): Extract<TierPlan, { kind: 'graph-triggered' }> => {
  assert.equal(plan.kind, 'graph-triggered', formatTierPlan(plan))
  return plan as Extract<TierPlan, { kind: 'graph-triggered' }>
}

// Sequential cases: the real-repo graph cases are synchronous CPU (import graph + repo-guard scan, ~40s on a cold
// host cache). Run concurrently, they hold the event loop while the async runner case awaits its ~1s child, so the
// runner's case timer fires first and charges it their CPU time.
describe('execution tiers', () => {
  let fixture = ''
  before(() => {
    fixture = mkdtempSync(join(tmpdir(), 'kovo-w3c-tiers-'))
    for (const [rel, text] of Object.entries(FIXTURE)) {
      mkdirSync(dirname(join(fixture, rel)), { recursive: true })
      writeFileSync(join(fixture, rel), text)
    }
    git(fixture, 'init', '-q', '-b', 'main')
    git(fixture, 'add', '-A')
    git(fixture, 'commit', '-q', '-m', 'fixture')
  })
  after(() => rmSync(fixture, { recursive: true, force: true }))
  /** The repo-guard scan caches per host (`KOVO_CACHE_DIR`): fixture plans keep their entries out of the real cache. */
  const inFixtureCache = <T>(root: string, fn: () => T): T => {
    const prior = process.env.KOVO_CACHE_DIR
    process.env.KOVO_CACHE_DIR = join(root, '.cache')
    try {
      return fn()
    } finally {
      if (prior === undefined) delete process.env.KOVO_CACHE_DIR
      else process.env.KOVO_CACHE_DIR = prior
    }
  }
  const plan = (change: ChangeSet): TierPlan =>
    inFixtureCache(fixture, () =>
      planExecutionTiers({ root: fixture, candidates: FIXTURE_TESTS, change, env: {} }),
    )

  it('real runner: a forced sweep runs every tier with untouched EXCLUDE_SPECS, orphan accounting and QUARANTINE', async () => {
    const { stdout, stderr } = await promisify(execFile)(
      'bash',
      [
        'scripts/run-fast-tests.sh',
        '--check-only',
        '--json',
        '--quarantine',
        'tests/QUARANTINE.json',
      ],
      {
        cwd: REPO,
        env: { ...process.env, KOVO_GATE_FORCE_FULL: '1' },
        maxBuffer: 64 * 1024 * 1024,
        timeout: 60_000,
      },
    )
    const inv = JSON.parse(stdout) as {
      ok: boolean
      fast: number
      excluded: number
      orphans: string[]
      quarantinedCases: number
      selectedFiles: string[]
      executionTiers: { plan: string; reason: string; skipped: string[] }
    }
    assert.equal(inv.ok, true)
    assert.match(stderr, /execution-tiers: all tiers run \(forced full sweep/)
    assert.deepEqual(inv.executionTiers.plan, 'all-tiers')
    assert.deepEqual(inv.executionTiers.skipped, [])
    assert.equal(inv.selectedFiles.length, inv.fast)
    for (const f of ARENA_BENCH_SUITES) assert.ok(inv.selectedFiles.includes(f), f)
    assert.deepEqual(inv.orphans, [])
    assert.equal(inv.quarantinedCases, 0)
    const runner = readFileSync(join(REPO, 'scripts/run-fast-tests.sh'), 'utf8')
    const specs = runner.slice(
      runner.indexOf('EXCLUDE_SPECS=('),
      runner.indexOf('\n)\n', runner.indexOf('EXCLUDE_SPECS=(')),
    )
    const specTiers = new Set([...specs.matchAll(/^\s*"([a-z-]+)\|/gm)].map(m => m[1]))
    assert.deepEqual([...specTiers].sort(), ['docker-live', 'ui-broken'])
    assert.equal(inv.excluded, [...specs.matchAll(/^\s*"[a-z-]+\|tests\//gm)].length)
  })

  it('membership: scripts-only suites are ops-scripts, scripts+src harnesses bench-harness, pins never claimed', () => {
    const p = graphPlan(plan(diff(['src/server/other.ts'])))
    assert.deepEqual([...p.members].sort(), [
      ['tests/w3c-harness.test.ts', 'bench-harness'],
      ['tests/w3c-ops.test.ts', 'ops-scripts'],
    ])
    for (const pinned of PINNED_FIXTURE_TESTS) assert.equal(p.members.has(pinned), false, pinned)
    assert.equal(p.members.has('tests/w3c-product.test.ts'), false)
    // Neither conditional suite reaches src/server/other.ts: the product-only diff skips both.
    assert.deepEqual([...p.skipped.keys()].sort(), [
      'tests/w3c-harness.test.ts',
      'tests/w3c-ops.test.ts',
    ])
  })

  it('a product diff a bench-harness suite imports runs it via graph dependencies', () => {
    const p = graphPlan(plan(diff(['src/server/store.ts'])))
    assert.equal(p.members.get('tests/w3c-harness.test.ts'), 'bench-harness')
    assert.equal(p.skipped.has('tests/w3c-harness.test.ts'), false)
    assert.equal(p.skipped.get('tests/w3c-ops.test.ts'), 'ops-scripts')
  })

  it('a test-helper diff reaching an ops-scripts suite runs it', () => {
    const p = graphPlan(plan(diff(['tests/helpers/ops-helper.ts'])))
    assert.equal(p.skipped.has('tests/w3c-ops.test.ts'), false)
    assert.equal(p.skipped.get('tests/w3c-harness.test.ts'), 'bench-harness')
  })

  it('a kernel diff keeps every pinned suite and skips only unreached conditional suites', () => {
    const p = graphPlan(plan(diff(['src/server/kernel/k.ts'])))
    for (const pinned of PINNED_FIXTURE_TESTS) assert.equal(p.skipped.has(pinned), false, pinned)
    assert.equal(p.skipped.get('tests/w3c-ops.test.ts'), 'ops-scripts')
  })

  it('scripts/** and .github/** diffs, sweeps and missing policy facts run every tier', () => {
    for (const files of [
      ['scripts/ops-tool.mts'],
      ['.github/workflows/verify.yml'],
      ['src/server/other.ts', 'scripts/x.sh'],
    ])
      assert.equal(plan(diff(files)).kind, 'all-tiers', files.join(','))
    assert.equal(plan({ kind: 'sweep', reason: 'scheduled' }).kind, 'all-tiers')
    const bare = mkdtempSync(join(tmpdir(), 'kovo-w3c-bare-'))
    try {
      for (const rel of FIXTURE_TESTS) {
        mkdirSync(dirname(join(bare, rel)), { recursive: true })
        writeFileSync(join(bare, rel), FIXTURE[rel]!)
      }
      const change = diff(['src/server/other.ts'])
      const p = inFixtureCache(bare, () =>
        planExecutionTiers({ root: bare, candidates: FIXTURE_TESTS, change, env: {} }),
      )
      assert.deepEqual(p, {
        kind: 'all-tiers',
        reason: 'tier policy facts unavailable (docs or kernel manifest)',
      })
    } finally {
      rmSync(bare, { recursive: true, force: true })
    }
  })

  it('readChangeSet: forced / seed runs, clean trees and unreadable diffs are sweeps; a dirty tree is a diff', () => {
    assert.equal(readChangeSet(fixture, 'main', { KOVO_GATE_FULL: '1' }).kind, 'sweep')
    assert.equal(readChangeSet(fixture, 'main', { KOVO_GATE_FORCE_FULL: '1' }).kind, 'sweep')
    assert.equal(
      readChangeSet(fixture, 'main', { FAST_TEST_UPDATE_TIMINGS_SEED: '1' }).kind,
      'sweep',
    )
    assert.deepEqual(readChangeSet(fixture, 'main', {}), {
      kind: 'sweep',
      reason: 'empty diff vs main (tree sweep)',
    })
    const missing = readChangeSet(fixture, 'no-such-ref', {})
    assert.equal(missing.kind, 'sweep')
    writeFileSync(join(fixture, 'src/server/untracked.ts'), 'export const u = 1\n')
    try {
      assert.deepEqual(readChangeSet(fixture, 'main', {}), {
        kind: 'diff',
        base: 'main',
        files: ['src/server/untracked.ts'],
      })
    } finally {
      rmSync(join(fixture, 'src/server/untracked.ts'))
    }
  })

  it('historical diff replay: every recent commit touching scripts/** or .github/** runs every tier', () => {
    const log = git(
      REPO,
      'log',
      '-n',
      '200',
      '--first-parent',
      // A parentless root commit lists every tracked file (one-root history rewrite): not a change, and its
      // whole-repo file list overflows the spawn buffer in a merge-gate checkout.
      '--min-parents=1',
      '-m',
      '--name-only',
      '--format=%x00%H',
    )
    const commits = log
      .split('\0')
      .map(block => block.trim().split('\n'))
      .filter(lines => lines[0])
      .map(([sha, ...files]) => ({ sha: sha!, files: files.filter(Boolean) }))
    const ops = commits.filter(c => c.files.some(f => /^(?:scripts|\.github)\//.test(f)))
    assert.ok(ops.length > 0, 'history must replay at least one scripts/** or .github/** commit')
    for (const c of ops) {
      const p = planExecutionTiers({ root: REPO, candidates: [], change: diff(c.files), env: {} })
      assert.equal(p.kind, 'all-tiers', `${c.sha}: ${formatTierPlan(p)}`)
    }
  })

  it('real repo: sim / kernel-prop / chaos / parity-pin / kernel / tagged suites are pinned to product-fast', () => {
    const dirs = ['sim', 'kernel-prop', 'chaos']
    const nested = dirs.flatMap(d =>
      readdirSync(join(REPO, 'tests', d)).map(n => `tests/${d}/${n}`),
    )
    const top = readdirSync(join(REPO, 'tests'))
      .map(n => `tests/${n}`)
      .filter(f => f.endsWith('.test.ts'))
    const mustPin = [
      ...nested.filter(f => f.endsWith('.test.ts')),
      'tests/kernel-parity-pin.test.ts',
      ...top.filter(f => isKernelOrCriticalTestFile(f)),
      ...top.filter(f => {
        const tags = readTestFileTags(f, REPO)
        return tags.kernel || tags.fixes.length > 0
      }),
    ]
    assert.ok(mustPin.length > 50, `expected a real pinned corpus, got ${mustPin.length}`)
    for (const f of mustPin)
      assert.equal(isProductFastPinnedTestFile(f, readTestFileTags(f, REPO)), true, f)
  })

  it('real repo graph: the src-importing arena suites are bench-harness; no pinned suite is a conditional member', () => {
    const candidates = readdirSync(join(REPO, 'tests'))
      .filter(n => n.endsWith('.test.ts'))
      .map(n => `tests/${n}`)
    const p = graphPlan(
      planExecutionTiers({ root: REPO, candidates, change: diff(['README.md']), env: {} }),
    )
    for (const f of ARENA_BENCH_SUITES) assert.equal(p.members.get(f), 'bench-harness', f)
    assert.ok([...p.members.values()].includes('ops-scripts'))
    for (const [f] of p.members)
      assert.equal(isProductFastPinnedTestFile(f, readTestFileTags(f, REPO)), false, f)
    for (const [f, tier] of p.skipped) assert.equal(p.members.get(f), tier, f)
  })
})
