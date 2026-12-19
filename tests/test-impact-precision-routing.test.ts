/**
 * Precision routing of the closure lanes (merge-gate graph lane + pre-enqueue) in `scripts/lib/test-impact.ts`:
 *
 *  1. A closure above the 40% ratio runs the exact closure instead of jumping to the FULL inventory (the default
 *     CLI lane keeps its ratio fallback).
 *  2. A data file with no path referrer or a nested build input fails closed to FULL, and true global inputs
 *     (`package-lock.json`) stay FULL.
 *  3. Repo-wide guard tests (`test-impact-repo-guards.mts`, GUARD-SET: a) are always on in every scoped selection
 *     (merge-gate graph lane and pre-enqueue alike), named as `repo-guards: N`.
 * Every case runs on a hermetic fixture repo (see `guardFixture`); the live repo's routes and guards are pinned by
 * `tests/scripts-json-selector-coverage.test.ts` and `tests/test-impact-repo-guards.test.ts`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { selectPreEnqueueTests } from '../scripts/lib/preflight-test-select.ts'
import { computeImpactedTests, type ImpactResult } from '../scripts/lib/test-impact.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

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

describe('closure-lane precision routing (fixture repo)', () => {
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
})

/**
 * The fixture plus a repo-root walker (a repo-wide guard), the advisory timing seed with its routed suites, and a
 * boundary-layer module with one importer. Hermetic on purpose: a closure call on the real repo pays a whole-repo
 * repo-guard scan whose cost hangs on the shared per-host cache (cold: ~75 s CPU), which timed this file out under
 * gate load. The live repo's routes and guards are pinned by `scripts-json-selector-coverage.test.ts` and
 * `test-impact-repo-guards.test.ts`.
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
})
