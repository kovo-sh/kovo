/**
 * Precision routing of the closure lanes (merge-gate graph lane + pre-enqueue) in `scripts/lib/test-impact.ts`:
 *
 *  1. A closure above the 40% ratio runs the exact closure instead of jumping to the FULL inventory (the default
 *     CLI lane keeps its ratio fallback).
 *  2. A data file with no path referrer or a nested build input fails closed to FULL, and true global inputs
 *     (`package-lock.json`) stay FULL.
 *  3. Deleted files are ghost graph nodes: a suite still naming one is selected instead of the FULL inventory, and
 *     a stale import makes only its own file opaque (its suite is always selected), never the FULL inventory.
 *  4. Repo-wide guard tests (`test-impact-repo-guards.mts`, GUARD-SET: a) are always on in every scoped selection
 *     (merge-gate graph lane and pre-enqueue alike), named as `repo-guards: N`.
 *  5. The pre-enqueue check selects with the worker-preflight selector: hop-0 tests, mandatory pins, then the concrete
 *     closure within the wall-clock budget. Opaque loaders and over-budget closure suites stay the merge gate's, and
 *     the label is always `scoped:`.
 *  6. On the REAL repo, the merge-gate graph lane (`selectGraphTests`) runs the DJ-PROVE cross-oracle parity shards
 *     (`tests/dj-prove-cross-oracle-parity-shard-<k>.test.ts`, ~200 CPU-s) only when their static import closure or
 *     `tests/parity/corpus/**` changes, never for an unrelated scripts / test-file diff (each shard used to list
 *     `tests/`, a directory edge every test-file change hit); an added or modified corpus case (PARITY-PIN-SCOPE) runs
 *     only its owning shard, a deleted case / pin-signature edit / kernel co-change keeps every shard.
 *  7. A changed TP scenario record (`tests/parity/tp-scenarios/<file>.json`) keeps its scoped floor route AND seeds
 *     every walker of the scenario directory from the graph's directory references (no hand-written list): the
 *     clean-twin fuzzer CLI's suite and the recall-stack suites; a scripts-only change selects none of them.
 * Cases 1-5 and 7 run on hermetic fixture repos (see `guardFixture`, `tpScenarioFixture`).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, before, describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  NO_GATE_FAILURE_HISTORY,
  readGateFailureHistory,
  type GateFailureHistory,
} from '../scripts/lib/gate-failure-history.mts'
import { selectGraphTests } from '../scripts/lib/gate-graph-select.mts'
import type { ChangeBase } from '../scripts/lib/test-impact-barrel-symbols.mts'
import { unversionedDirs } from '../scripts/lib/test-impact-guard-rules.mts'
import { parityShardOf } from '../scripts/lib/test-impact-parity-routes.ts'
import {
  preEnqueueFloorSuites,
  selectPreEnqueueScope,
} from '../scripts/lib/pre-enqueue-test-scope.mts'
import {
  selectGatePreflightTests,
  selectPreEnqueueTests,
} from '../scripts/lib/preflight-test-select.ts'
import {
  computeImpactedTests,
  importGraphSession,
  listFastTests,
  type ImpactResult,
  type ImportGraphSession,
} from '../scripts/lib/test-impact.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const SELECTOR = join(REPO_ROOT, 'scripts/lib/test-impact.ts')
const PREFLIGHT = join(REPO_ROOT, 'scripts/lib/preflight-test-select.ts')

function write(root: string, rel: string, content: string): void {
  const abs = join(root, rel)
  mkdirSync(dirname(abs), { recursive: true })
  writeFileSync(abs, content)
}

const T = (body: string): string =>
  `import { test } from 'node:test'\n${body}\ntest('x', () => {})\n`

/** Mini-repo: a hub imported by 6 of 12 suites (50% closure), data files with every referrer kind. */
function fixture(t: { after: (fn: () => void) => void }): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-ti-precision-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  write(root, 'src/pr-hub.ts', 'export const hub = 1\n')
  write(root, 'src/pr-view.ts', "export const css = new URL('./pr-view.css', import.meta.url)\n")
  write(root, 'src/pr-view.css', 'body { color: red }\n')
  write(
    root,
    'src/pr-loader.ts',
    "import { readdirSync } from 'node:fs'\nexport const list = () => readdirSync('src/pr-tpl')\n",
  )
  write(root, 'src/pr-tpl/a.yaml', 'id: a\n')
  write(root, 'src/pr-orphan.txt', 'nobody reads me\n')
  write(root, 'worker/pr-sub/package.json', '{}\n')
  write(root, 'tests/fixtures/pr-walk/data.txt', 'walked\n')
  write(root, 'tests/fixtures/pr-shell/named.txt', 'named\n')
  write(root, 'tests/pr-run.sh', '#!/usr/bin/env bash\ncat tests/fixtures/pr-shell/named.txt\n')
  write(root, 'tests/pr-runner.test.ts', T("export const sh = 'tests/pr-run.sh'"))
  for (let i = 0; i < 6; i++)
    write(root, `tests/hub-${i}.test.ts`, T("import { hub } from '../src/pr-hub.ts'\nvoid hub"))
  for (let i = 0; i < 3; i++) write(root, `tests/filler-${i}.test.ts`, T(''))
  write(root, 'tests/view.test.ts', T("import { css } from '../src/pr-view.ts'\nvoid css"))
  write(root, 'tests/loader.test.ts', T("import { list } from '../src/pr-loader.ts'\nvoid list"))
  write(
    root,
    'tests/walk.test.ts',
    T(
      "import { readdirSync } from 'node:fs'\nexport const w = readdirSync('tests/fixtures/pr-walk')",
    ),
  )
  // Names a file the diff deletes: only a ghost node gives it an edge.
  write(
    root,
    'tests/gone-ref.test.ts',
    T("import { existsSync } from 'node:fs'\nexport const g = existsSync('src/pr-gone.ts')"),
  )
  return root
}

const closure = (root: string, changed: string[]): ImpactResult =>
  computeImpactedTests(root, changed, { env: {}, kernelScope: 'pre-enqueue-closure' })

function assertScoped(
  r: ImpactResult,
  mustSelect: string[],
  mustSkip: string[] = ['tests/filler-0.test.ts'],
): void {
  assert.equal(r.mode, 'scoped', r.reason)
  for (const t of mustSelect)
    assert.ok(r.selectedTests.includes(t), `${t} selected: ${r.selectedTests.join(',')}`)
  for (const t of mustSkip) assert.ok(!r.selectedTests.includes(t), `${t} not selected`)
}

/**
 * One derive worker for a mini-repo's few suites: without a runner script of its own it falls back to eight, and each
 * loads the TypeScript parser. The CLI cases below keep that default and a width of two.
 */
function oneDeriveLane(): void {
  let prior: string | undefined
  before(() => {
    prior = process.env.KOVO_FAST_TEST_JOBS
    process.env.KOVO_FAST_TEST_JOBS = '1'
  })
  after(() => {
    if (prior === undefined) delete process.env.KOVO_FAST_TEST_JOBS
    else process.env.KOVO_FAST_TEST_JOBS = prior
  })
}

describe('closure-lane precision routing (fixture repo)', () => {
  oneDeriveLane()
  test('a closure above 40% runs the exact closure; the default CLI lane keeps its ratio fallback', t => {
    const root = fixture(t)
    const r = closure(root, ['src/pr-hub.ts'])
    assertScoped(
      r,
      [0, 1, 2, 3, 4, 5].map(i => `tests/hub-${i}.test.ts`),
    )
    assert.ok(
      r.closureTests.length / r.fastTestCount > 0.4,
      `${r.closureTests.length}/${r.fastTestCount}`,
    )
    const dflt = computeImpactedTests(root, ['src/pr-hub.ts'], { env: {} })
    assert.equal(dflt.mode, 'full')
    assert.ok(/exceeds 40% of fast tests$/.test(dflt.reason), dflt.reason)
  })

  test('unreferenced and build-input data files plus package-lock.json fail closed to FULL', t => {
    const root = fixture(t)
    for (const [changed, why] of [
      [
        'src/pr-orphan.txt',
        /has no path referrer or ancestor directory reference: src\/pr-orphan\.txt$/,
      ],
      ['worker/pr-sub/package.json', /non-code file under worker\/ is not graph-traceable/],
      ['package-lock.json', /package manifest/],
    ] as const) {
      const r = closure(root, [changed, 'src/pr-view.css'])
      assert.equal(r.mode, 'full', `${changed}: ${r.reason}`)
      assert.ok(why.test(r.reason), r.reason)
    }
  })

  test('CLI and viewer code runs its importing and directory-loading suites; an unobserved file stays FULL', t => {
    const root = fixture(t)
    write(root, 'packages/pr-cli/src/run.mjs', 'export const run = 1\n')
    write(root, 'packages/pr-cli/assets/entry.mjs', 'process.exit(0)\n')
    write(
      root,
      'packages/pr-cli/src/layer.mjs',
      "export const ASSETS = new URL('../assets/', import.meta.url)\n",
    )
    write(root, 'packages/pr-lone/x.mjs', 'export const x = 1\n')
    write(root, 'tools/pr-view/copy.ts', 'export const copy = 1\n')
    for (const [name, spec] of [
      ['cli', '../packages/pr-cli/src/run.mjs'],
      ['layer', '../packages/pr-cli/src/layer.mjs'],
      ['copy', '../tools/pr-view/copy.ts'],
    ])
      write(root, `tests/pr-${name}.test.ts`, T(`import * as m from '${spec}'\nvoid m`))
    assertScoped(
      closure(root, ['packages/pr-cli/src/run.mjs']),
      ['tests/pr-cli.test.ts'],
      ['tests/pr-copy.test.ts'],
    )
    assertScoped(
      closure(root, ['tools/pr-view/copy.ts']),
      ['tests/pr-copy.test.ts'],
      ['tests/pr-cli.test.ts'],
    )
    // Nothing imports the entry file: the module that copies its directory carries the change to its suite.
    assertScoped(
      closure(root, ['packages/pr-cli/assets/entry.mjs']),
      ['tests/pr-layer.test.ts'],
      ['tests/pr-cli.test.ts'],
    )
    const lone = closure(root, ['packages/pr-lone/x.mjs'])
    assert.equal(lone.mode, 'full')
    assert.match(lone.reason, /^shipped file under packages\/ has no path referrer/)
  })

  test('a deleted file is a ghost node: suites still naming it are selected, not the FULL inventory', t => {
    const root = fixture(t)
    assertScoped(closure(root, ['src/pr-gone.ts']), ['tests/gone-ref.test.ts'])
    assert.equal(computeImpactedTests(root, ['src/pr-gone.ts'], { env: {} }).mode, 'full')
  })

  test('preflight CLI (real process) ranks the suite naming a deleted file at hop 1', t => {
    const root = fixture(t)
    const cli = spawnSync(
      process.execPath,
      [
        PREFLIGHT,
        '--root',
        root,
        '--changed',
        'src/pr-gone.ts,src/pr-tpl/a.yaml',
        '--jobs',
        '1',
        '--budget-ms',
        '600000',
      ],
      { encoding: 'utf8', env: { ...process.env, KOVO_FAST_TEST_TIMINGS: 'off' }, timeout: 20_000 },
    )
    assert.equal(cli.status, 0, cli.stderr)
    const out = JSON.parse(cli.stdout) as { mode: string; hopsByTest: Record<string, number> }
    assert.equal(out.mode, 'scoped')
    assert.equal(out.hopsByTest['tests/gone-ref.test.ts'], 1)
    assert.equal(
      out.hopsByTest['tests/loader.test.ts'],
      2,
      'runtime loader at hop 1, its importer at hop 2',
    )
  })

  test('test-impact CLI (real process): a stale import makes only its file opaque, its suite always selected', t => {
    const root = fixture(t)
    write(root, 'tests/stale.test.ts', T("import { nope } from '../src/pr-missing.ts'\nvoid nope"))
    const cli = spawnSync(
      process.execPath,
      [SELECTOR, '--root', root, '--changed', 'src/pr-hub.ts', '--max-ratio', '1'],
      {
        encoding: 'utf8',
        env: { ...process.env, KOVO_GATE_FULL: '0', KOVO_FAST_TEST_JOBS: undefined },
        timeout: 20_000,
      },
    )
    assert.equal(cli.status, 0, cli.stderr)
    const out = JSON.parse(cli.stdout) as ImpactResult
    assert.equal(out.mode, 'scoped', out.reason)
    assert.ok(out.opaqueTests.includes('tests/stale.test.ts'), out.reason)
    assert.ok(!cli.stderr.includes('graph resolution error'), cli.stderr)
  })
})

test('test-impact CLI (real process): cold and warm repo-guard caches give a byte-identical selection; traffic on stderr', t => {
  const root = fixture(t)
  const cacheDir = mkdtempSync(join(tmpdir(), 'kovo-ti-guard-cache-'))
  t.after(() => rmSync(cacheDir, { recursive: true, force: true }))
  const select = () =>
    spawnSync(process.execPath, [SELECTOR, '--root', root, '--changed', 'src/pr-view.ts'], {
      encoding: 'utf8',
      env: {
        ...process.env,
        KOVO_GATE_FULL: '0',
        KOVO_CACHE_DIR: cacheDir,
        KOVO_FAST_TEST_JOBS: '2',
      },
      timeout: 20_000,
    })
  const cold = select()
  const warm = select()
  assert.equal(cold.status, 0, cold.stderr)
  assert.equal(warm.status, 0, warm.stderr)
  // Everything but the wall-clock `elapsedMs` is the selection.
  const selection = (stdout: string): string => {
    const { elapsedMs: _elapsed, ...rest } = JSON.parse(stdout) as ImpactResult & {
      elapsedMs?: number
    }
    return JSON.stringify(rest)
  }
  assert.equal((JSON.parse(cold.stdout) as ImpactResult).mode, 'scoped')
  assert.equal(selection(warm.stdout), selection(cold.stdout))
  const traffic = (stderr: string): string[] | undefined =>
    /test-impact: repo-guards=(\d+) repo_guard_cache_hits=(\d+) repo_guard_cache_misses=(\d+)/
      .exec(stderr)
      ?.slice(1)
  const c = traffic(cold.stderr)
  const w = traffic(warm.stderr)
  assert.ok(c && w, `${cold.stderr}\n${warm.stderr}`)
  assert.equal(w[0], c[0])
  assert.equal(c[1], '0')
  assert.ok(Number(c[2]) > 0)
  assert.deepEqual([w[1], w[2]], [c[2], '0'])
})

/**
 * The fixture plus a repo-root walker (a repo-wide guard), the advisory timing seed with its routed suites, and a
 * boundary-layer module with one importer. Hermetic on purpose: a closure call on the real repo pays a whole-repo
 * repo-guard scan whose cost hangs on the shared per-host cache (cold: ~75 s CPU), which timed this file out under
 * gate load.
 */
function guardFixture(t: { after: (fn: () => void) => void }): string {
  const root = fixture(t)
  write(
    root,
    'tests/walks-root.test.ts',
    "import { readdirSync } from 'node:fs'\nimport { join } from 'node:path'\nimport { test } from 'node:test'\n" +
      "const ROOT = join(import.meta.dirname, '..')\n" +
      "test('walk', () => { readdirSync(ROOT, { recursive: true }) })\n",
  )
  write(root, 'scripts/fast-test-timings.json', '{"version":1,"files":{}}\n')
  for (const routed of [
    'tests/fast-test-timings-coverage.test.ts',
    'tests/fast-test-timings-refresh.test.ts',
    'tests/preflight-test-select.test.ts',
  ])
    write(root, routed, T(''))
  write(root, 'src/server/boundary/auth/pr-capture.ts', 'export const capture = 1\n')
  write(
    root,
    'tests/boundary.test.ts',
    T("import { capture } from '../src/server/boundary/auth/pr-capture.ts'\nvoid capture"),
  )
  return root
}

describe('closure-lane precision routing: scoped JSON and repo-wide guards (fixture repo)', () => {
  oneDeriveLane()
  const change = ['src/pr-view.ts']
  const GUARD = 'tests/walks-root.test.ts'

  test('merge-gate graph lane: a one-file change selects the repo-wide guard with reason repo-guards', t => {
    const r = closure(guardFixture(t), change)
    assertScoped(r, ['tests/view.test.ts', GUARD])
    assert.ok(r.alwaysOnTests.includes(GUARD), `${GUARD} always-on`)
    assert.match(r.reason, /; repo-guards: [1-9]\d*;/)
  })

  test('pre-enqueue selection for the same change includes it (same selector path)', t => {
    const sel = selectPreEnqueueTests(guardFixture(t), change)
    assert.match(sel.selection, /^scoped: .*; repo-guards: [1-9]\d*;/)
    assert.ok(sel.tests.includes(GUARD), sel.selection)
  })

  test('pre-enqueue floor: the kernel-guard selection and matched guards share one repo-guard scan', t => {
    const root = guardFixture(t)
    write(root, 'scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: change }))
    const session = importGraphSession()
    let consults = 0
    const graphs: ImportGraphSession = {
      ...session,
      guards: r => {
        consults++
        return session.guards(r)
      },
    }
    preEnqueueFloorSuites(root, { changed: change, mainChanged: [] }, {}, new Set(), graphs)
    // Both the kernel-guard selection and the matched-guard floor read the scan from the plan's (memoising) session.
    assert.ok(consults >= 2, `both floor selections consult the plan session (${consults})`)
  })
})

describe('pre-enqueue scope: the worker-preflight selector (fixture repo)', () => {
  oneDeriveLane()
  const PASS = "import test from 'node:test'\ntest('ok', () => {})\n"
  let root = ''
  before(() => {
    root = mkdtempSync(join(tmpdir(), 'pre-enqueue-preflight-'))
    for (const [file, body] of Object.entries({
      'scripts/lib/a.mts': 'export const a = 1\n',
      'scripts/lib/b.mts': "import { a } from './a.mts'\nexport const b = a\n",
      'src/server/kernel/k.ts': 'export const k = 1\n',
      'tests/a.test.ts': `import '../scripts/lib/a.mts'\n${PASS}`,
      'tests/b.test.ts': `import '../scripts/lib/b.mts'\n${PASS}`,
      'tests/bundle.test.ts': `// Reads build/server/server.js\nimport '../scripts/lib/a.mts'\n${PASS}`,
      'tests/dyn.test.ts': `${PASS}await import(process.env.DYN_MODULE!)\n`,
      'tests/kernel-parity-pin.test.ts': PASS,
      'tests/tp-scenarios-parity.test.ts': PASS,
      ...Object.fromEntries(Array.from({ length: 8 }, (_, i) => [`tests/u${i}.test.ts`, PASS])),
    }))
      write(root, file, body)
  })
  after(() => rmSync(root, { recursive: true, force: true }))
  // Unknown suites cost 1 s each (no timing seed): one job and a 2.5 s budget fit two closure suites.
  const env = {
    KOVO_FAST_TEST_JOBS: '1',
    KOVO_FAST_TEST_TIMINGS: 'off',
    KOVO_PREFLIGHT_TEST_BUDGET_MS: '2500',
  }
  const scope = (
    changed: string[],
    e: Record<string, string> = env,
    history: GateFailureHistory = NO_GATE_FAILURE_HISTORY,
  ) => selectPreEnqueueScope(root, { changed, mainChanged: [] }, e, history)

  test('a typical scripts change runs the preflight set: opaque loaders and over-budget suites stay the merge gate', () => {
    const pick = scope(['scripts/lib/a.mts'])
    const preflight = selectGatePreflightTests(
      root,
      ['scripts/lib/a.mts'],
      env,
      NO_GATE_FAILURE_HISTORY,
    )
    assert.deepEqual(preflight.selectedTests, ['tests/a.test.ts', 'tests/bundle.test.ts'])
    assert.deepEqual(preflight.deferredTests, ['tests/b.test.ts'])
    // The bundle suite consumes a build artifact: selected and run (the tree check builds first), never deferred.
    assert.deepEqual(pick.tests, ['tests/a.test.ts', 'tests/bundle.test.ts'])
    assert.equal('deferred' in pick, false)
    assert.match(pick.selection, /^scoped: preflight-affected: 2\/3 .*1 deferred to the merge gate/)
    assert.ok(!pick.tests.includes('tests/dyn.test.ts'), 'opaque loader left to the merge gate')
  })

  test('a build-input change runs the same selected build-artifact consumers', () => {
    const pick = scope(['package.json', 'scripts/lib/a.mts'])
    assert.deepEqual(pick.tests, ['tests/a.test.ts', 'tests/bundle.test.ts'])
  })

  test('kernel pins stay selected whatever the budget', () => {
    const pick = scope(['src/server/kernel/k.ts'], { ...env, KOVO_PREFLIGHT_TEST_BUDGET_MS: '1' })
    assert.deepEqual(pick.tests, [
      'tests/kernel-parity-pin.test.ts',
      'tests/tp-scenarios-parity.test.ts',
    ])
    assert.match(
      pick.selection,
      /^scoped: preflight-affected: .*mandatory: tests\/kernel-parity-pin/,
    )
  })

  // The suite the budget defers (tests/b.test.ts, 2 hops from a.mts) already failed a merge gate.
  const NO_LOCAL = { kind: 'local', recent: [], ownBranches: [], unreadable: 0 } as const
  const failedFor = (changedFiles: string[]): GateFailureHistory => ({
    ...NO_LOCAL,
    records: [{ changedFiles, failedTests: ['tests/b.test.ts', 'tests/gone.test.ts'] }],
  })

  test('a recorded gate failure for an overlapping change is must-run, never deferred', () => {
    const pick = scope(['scripts/lib/a.mts'], env, failedFor(['scripts/lib/a.mts', 'x.md']))
    assert.deepEqual(pick.tests, ['tests/b.test.ts', 'tests/a.test.ts', 'tests/bundle.test.ts'])
    assert.match(
      pick.selection,
      /3\/3 affected .*0 deferred.*; 1 promoted from recorded gate failures, 0 must-run from .*, 0\/0 budgeted from .* selected$/,
    )
    // Even a 1 ms budget never defers it (a test absent from the inventory is never run).
    const tight = scope(
      ['scripts/lib/a.mts'],
      { ...env, KOVO_PREFLIGHT_TEST_BUDGET_MS: '1' },
      failedFor(['scripts/lib/a.mts']),
    )
    assert.ok(tight.tests.includes('tests/b.test.ts'), tight.selection)
    assert.ok(!tight.tests.includes('tests/gone.test.ts'))
  })

  test('a recorded gate failure for an unrelated change keeps the budgeted selection', () => {
    const history = { ...failedFor(['scripts/lib/other.mts']), unreadable: 2 }
    const pick = scope(['scripts/lib/a.mts'], env, history)
    assert.deepEqual(pick.tests, ['tests/a.test.ts', 'tests/bundle.test.ts'])
    assert.match(
      pick.selection,
      /1 deferred.*; 0 promoted from recorded gate failures, 0 must-run from .*, 0\/0 budgeted from .* selected \(2 unreadable record\(s\)\)$/,
    )
  })

  test('the history reader keys each GATE_FAILED ticket by its own changed files (real git + queue file)', t => {
    const repo = mkdtempSync(join(tmpdir(), 'gate-failure-history-'))
    t.after(() => rmSync(repo, { recursive: true, force: true }))
    const git = (...args: string[]): string => {
      const r = spawnSync(
        'git',
        ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args],
        {
          encoding: 'utf8',
        },
      )
      assert.equal(r.status, 0, r.stderr)
      return r.stdout.trim()
    }
    git('init', '-q', '-b', 'main')
    write(repo, 'scripts/lib/a.mts', 'export const a = 1\n')
    git('add', '.')
    git('commit', '-qm', 'base')
    const main = git('rev-parse', 'HEAD')
    write(repo, 'scripts/lib/a.mts', 'export const a = 2\n')
    git('commit', '-qam', 'change')
    const head = git('rev-parse', 'HEAD')
    const state = join(repo, 'state')
    const failure = (sha: string, status = 'GATE_FAILED') => ({
      branch: `agents/x-${status}-${sha.slice(0, 4)}`,
      state: 'failed',
      failure: {
        branch: 'agents/x',
        sha,
        failedMainSha: main,
        status,
        failedTests: ['tests/b.test.ts'],
      },
    })
    write(
      state,
      'merge-train-queue.json',
      JSON.stringify({
        entries: [failure(head), failure(head, 'CONFLICT_DEFERRED'), failure('f'.repeat(40)), {}],
      }),
    )
    assert.deepEqual(readGateFailureHistory(repo, { KOVO_STATE_DIR: state }), {
      ...NO_LOCAL,
      records: [{ changedFiles: ['scripts/lib/a.mts'], failedTests: ['tests/b.test.ts'] }],
      unreadable: 1,
    })
    // No train state (a pool worker): an empty history.
    assert.deepEqual(
      readGateFailureHistory(repo, { KOVO_STATE_DIR: join(repo, 'none') }),
      NO_GATE_FAILURE_HISTORY,
    )
  })

  test('only OPEN failures are promoted: a landed, dropped, superseded or re-landed ticket never runs its git diff', () => {
    const state = mkdtempSync(join(tmpdir(), 'gate-failure-open-'))
    try {
      const sha = (c: string) => c.repeat(40)
      const ticket = (branch: string, st: string, head: string, updatedAt: string, extra = {}) => ({
        branch,
        state: st,
        updatedAt,
        ...extra,
        failure: {
          status: 'GATE_FAILED',
          sha: head,
          failedMainSha: sha('0'),
          failedTests: [`tests/${branch.slice(7)}.test.ts`],
        },
      })
      const entries = [
        ticket('agents/open', 'failed', sha('1'), '2026-12-01T00:00:00Z'),
        ticket('agents/landed', 'landed', sha('2'), '2026-12-01T00:00:00Z'),
        ticket('agents/dropped', 'dropped', sha('3'), '2026-12-01T00:00:00Z'),
        ticket('agents/superseded', 'superseded', sha('4'), '2026-12-01T00:00:00Z'),
        // Failed, then a renamed re-dispatch of the same stream landed after it: closed.
        ticket('agents/fix', 'failed', sha('5'), '2026-12-01T00:00:00Z'),
        {
          branch: 'agents/fix-v2',
          stream: 'fix-v2',
          slice: { base: 'fix', n: 2 },
          state: 'landed',
          updatedAt: '2026-12-02T00:00:00Z',
        },
        // Failed AFTER its stream's earlier landing: still open.
        ticket('agents/again', 'failed', sha('6'), '2026-12-03T00:00:00Z'),
        {
          branch: 'agents/again-old',
          slice: { base: 'again', n: 1 },
          state: 'landed',
          updatedAt: '2026-12-02T00:00:00Z',
        },
      ]
      writeFileSync(join(state, 'merge-train-queue.json'), JSON.stringify({ entries }))
      const diffed: string[] = []
      const history = readGateFailureHistory(
        '/nonexistent',
        { KOVO_STATE_DIR: state },
        (_r, _b, head) => {
          diffed.push(head)
          return [`src/${head.slice(0, 1)}.ts`]
        },
      )
      assert.deepEqual(diffed, [sha('1'), sha('6')])
      assert.deepEqual(history, {
        ...NO_LOCAL,
        records: [
          { changedFiles: ['src/1.ts'], failedTests: ['tests/open.test.ts'] },
          { changedFiles: ['src/6.ts'], failedTests: ['tests/again.test.ts'] },
        ],
        unreadable: 0,
      })
    } finally {
      rmSync(state, { recursive: true, force: true })
    }
  })
})

/**
 * One selection session for the real-repo and scenario-walker blocks: neither the repo nor a scenario fixture changes once
 * selected in, so the real-repo graph, clean-tree probe and gate-machinery walk happen once (as in production).
 */
const graphs = importGraphSession()

describe('real repo: the dj-prove parity shards run only when their closure or corpus changes', () => {
  // Reads (never writes) what this host's gates already derived for the same content; a miss computes. The fixture cases
  // above and below keep this file's empty cache directory.
  before(() => {
    const host = process.env.KOVO_HOST_CACHE_DIR
    if (host) process.env.KOVO_TEST_IMPACT_READ_CACHE_DIR = host
  })
  after(() => {
    delete process.env.KOVO_TEST_IMPACT_READ_CACHE_DIR
  })
  const SHARD = /^tests\/dj-prove-cross-oracle-parity-shard-(0|[1-9][0-9]*)\.test\.ts$/
  /** The shard suites the merge-gate graph lane selects for `changed` (FULL fails: it must stay scoped). */
  const selectedShards = (
    changed: readonly string[],
    base: ChangeBase = { kind: 'unknown' },
  ): readonly string[] => {
    const sel = selectGraphTests(
      REPO_ROOT,
      changed,
      () => ({ kind: 'scoped', newKernelTests: [] }),
      base,
      'full',
      graphs,
    )
    assert.equal(sel.kind, 'graph', `expected a graph-scoped selection, got FULL: ${sel.reason}`)
    return sel.kind === 'graph' ? sel.selectedTests.filter(t => SHARD.test(t)).sort() : []
  }
  const allShards = (): readonly string[] => {
    const shards = listFastTests(REPO_ROOT).universe.filter(t => SHARD.test(t))
    assert.ok(shards.length > 0, 'no dj-prove cross-oracle parity shard in the fast-test universe')
    return shards.sort()
  }

  test('an unrelated scripts + test-file change selects no shard', () => {
    const unrelated = [
      'scripts/lib/arena-scoring.ts',
      'tests/test-impact-precision-routing.test.ts',
    ]
    assert.deepEqual(selectedShards(unrelated), [])
  })

  const firstCorpus = (): string => {
    const corpus = readdirSync(join(REPO_ROOT, 'tests/parity/corpus'))
      .filter(f => f.endsWith('.json'))
      .sort()[0]
    assert.ok(corpus, 'no tests/parity/corpus/*.json')
    return `tests/parity/corpus/${corpus}`
  }

  test('a parity corpus file with no git base selects every shard; present at the base, only its owning shard', () => {
    const corpus = firstCorpus()
    const shards = allShards()
    assert.deepEqual(selectedShards([corpus]), shards)
    const name = corpus.slice(corpus.lastIndexOf('/') + 1)
    const own = `tests/dj-prove-cross-oracle-parity-shard-${parityShardOf(name, shards.length)}.test.ts`
    assert.deepEqual(selectedShards([corpus], { kind: 'git', ref: 'HEAD' }), [own])
  })

  test('a pin-signature edit or a kernel co-change beside a corpus file keeps every shard / FULL', () => {
    const corpus = firstCorpus()
    const sig = readdirSync(join(REPO_ROOT, 'tests/parity/pin-signatures')).find(f =>
      f.endsWith('.json'),
    )
    assert.ok(sig, 'no tests/parity/pin-signatures/*.json')
    const head: ChangeBase = { kind: 'git', ref: 'HEAD' }
    assert.deepEqual(
      selectedShards([corpus, `tests/parity/pin-signatures/${sig}`], head),
      allShards(),
    )
    const kernel = selectGraphTests(
      REPO_ROOT,
      [corpus, 'src/server/kernel/causal/adapters/auth-lifecycle-causal-adapter.ts'],
      () => ({ kind: 'scoped', newKernelTests: [] }),
      head,
      'full',
      graphs,
    )
    assert.equal(kernel.kind, 'full', kernel.reason)
  })

  test('an added-only parity corpus file (absent at the git base) selects only its owning shard', () => {
    const corpus = firstCorpus()
    // The empty tree: a git base every case is absent from (a real added-only diff, independent of history depth).
    const emptyTree = spawnSync('git', ['hash-object', '-t', 'tree', '/dev/null'], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
    }).stdout.trim()
    assert.ok(emptyTree, 'git hash-object of the empty tree')
    const shards = allShards()
    const name = corpus.slice(corpus.lastIndexOf('/') + 1)
    const own = `tests/dj-prove-cross-oracle-parity-shard-${parityShardOf(name, shards.length)}.test.ts`
    assert.deepEqual(selectedShards([corpus], { kind: 'git', ref: emptyTree }), [own])
  })

  test('G1: a paired added corpus case + pin signature selects only its owning shard; orphan signature keeps all', () => {
    const corpus = firstCorpus()
    const name = corpus.slice(corpus.lastIndexOf('/') + 1)
    const sig = `tests/parity/pin-signatures/${name}`
    assert.ok(existsSync(join(REPO_ROOT, sig)), `no paired pin signature for ${name}`)
    const emptyTree = spawnSync('git', ['hash-object', '-t', 'tree', '/dev/null'], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
    }).stdout.trim()
    const base: ChangeBase = { kind: 'git', ref: emptyTree }
    const shards = allShards()
    const own = `tests/dj-prove-cross-oracle-parity-shard-${parityShardOf(name, shards.length)}.test.ts`
    assert.deepEqual(selectedShards([corpus, sig], base), [own])
    // The signature alone (its case not in the diff) is an orphan: every shard.
    assert.deepEqual(selectedShards([sig], base), shards)
    // A modified signature (present at HEAD) beside its case keeps every shard.
    assert.deepEqual(selectedShards([corpus, sig], { kind: 'git', ref: 'HEAD' }), shards)
  })

  test("a change in the shard helper's import closure (the generated oracle index) selects every shard", () => {
    const index = 'src/server/verify/coding-prove/oracles/generated-oracle-specs.ts'
    assert.deepEqual(selectedShards([index]), allShards())
  })
})

const TP_SCENARIO = 'tests/parity/tp-scenarios/x.json'
const TP_FLOOR = 'tests/check-tp-scenarios-floor.test.ts'
const TP_OTHER_SCRIPT = 'scripts/unrelated-tool.mts'
const TP_OTHER_TEST = 'tests/unrelated-tool.test.ts'
/** The clean-twin fuzzer's suite (via the CLI naming the directory) and a recall-stack suite (via a tests/ helper). */
const TP_WALKERS = ['tests/kernel-clean-twin-fuzzer.test.ts', 'tests/recall-fixture-stacks.test.ts']

function tpScenarioFixture(t: { after: (fn: () => void) => void }): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-tp-scenario-walkers-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  write(root, 'scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: [] }))
  write(root, TP_SCENARIO, JSON.stringify({ id: 'x', status: 'active' }))
  write(root, TP_FLOOR, T(''))
  write(
    root,
    'scripts/kernel-clean-twin-fuzzer.mts',
    "import { readdirSync } from 'node:fs'\nconst SCENARIOS_REL = 'tests/parity/tp-scenarios'\n" +
      'export const seeds = () => readdirSync(SCENARIOS_REL)\n',
  )
  write(
    root,
    TP_WALKERS[0],
    T("import { seeds } from '../scripts/kernel-clean-twin-fuzzer.mts'\nvoid seeds"),
  )
  write(
    root,
    'tests/helpers/tp-scenarios/catalog.ts',
    "import { readdirSync } from 'node:fs'\nexport const catalog = () => readdirSync('tests/parity/tp-scenarios')\n",
  )
  write(
    root,
    TP_WALKERS[1],
    T("import { catalog } from './helpers/tp-scenarios/catalog.ts'\nvoid catalog"),
  )
  write(root, TP_OTHER_SCRIPT, 'export const tool = 1\n')
  write(root, TP_OTHER_TEST, T("import { tool } from '../scripts/unrelated-tool.mts'\nvoid tool"))
  for (let i = 0; i < 10; i++) write(root, `tests/filler-${i}.test.ts`, T(''))
  return root
}

describe('TP scenario records seed the scenario directory walkers (fixture repo)', () => {
  oneDeriveLane()
  test('a changed scenario record selects the floor suite and every scenario walker', t => {
    const r = computeImpactedTests(tpScenarioFixture(t), [TP_SCENARIO], {
      env: {},
      kernelScope: 'pre-enqueue-closure',
      maxClosureRatio: 1,
      graphs,
    })
    assertScoped(r, [TP_FLOOR, ...TP_WALKERS], [TP_OTHER_TEST, 'tests/filler-0.test.ts'])
  })

  test('a scripts-only change selects no scenario walker', t => {
    const r = computeImpactedTests(tpScenarioFixture(t), [TP_OTHER_SCRIPT], {
      env: {},
      kernelScope: 'pre-enqueue-closure',
      maxClosureRatio: 1,
      graphs,
    })
    assertScoped(r, [TP_OTHER_TEST], [TP_FLOOR, ...TP_WALKERS])
  })
})

/**
 * A checkout whose `node_modules` is a link selects the same tests as one with a real folder. Git answers no `check-ignore`
 * question at all when one path leads through a link, and then every test with a directory edge counted as a guard of the
 * whole repository.
 */
const LINK_DIRS = ['node_modules', 'node_modules/a', 'dist', 'tests/cases']

function linkedCheckout(t: TestContext, packages: (root: string, real: string) => void): string {
  const root = mkdtempSync(join(tmpdir(), 'linked-packages-'))
  const real = mkdtempSync(join(tmpdir(), 'real-packages-'))
  t.after(() => [root, real].forEach(d => rmSync(d, { recursive: true, force: true })))
  mkdirSync(join(real, 'a'))
  mkdirSync(join(root, 'tests/cases'), { recursive: true })
  writeFileSync(join(root, 'tests/cases/one.json'), '{}')
  writeFileSync(join(root, '.gitignore'), 'node_modules/\ndist/\n')
  assert.equal(spawnSync('git', ['init', '-q', root]).status, 0)
  packages(root, real)
  return root
}

const PACKAGE_LAYOUTS: Record<string, (root: string, real: string) => void> = {
  'a real folder': root => mkdirSync(join(root, 'node_modules/a'), { recursive: true }),
  'a link': (root, real) => symlinkSync(real, join(root, 'node_modules')),
  'no packages yet': () => {},
}

for (const [name, packages] of Object.entries(PACKAGE_LAYOUTS))
  test(`packages as ${name}: only the ignored folders are unversioned`, t => {
    const out = unversionedDirs(linkedCheckout(t, packages), LINK_DIRS)
    assert.deepEqual([...out].sort(), ['dist', 'node_modules', 'node_modules/a'])
  })
