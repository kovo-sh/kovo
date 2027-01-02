/**
 * Which tests the check before queueing and the merge check run (`scripts/lib/test-impact.ts`), on small fixture repos:
 *
 *  1. Every changed or new test.
 *  2. Every test at most `NEAR_IMPORT_STEPS` steps from a changed file, and none farther away.
 *  3. Starting a program is a step like importing it: code that names a file's exact path and a shell script that runs it
 *     are one step from it. A folder that only product code names is no link, except for a changed file nobody can import.
 *     The search for a guilty change knows every link that the picker knows.
 *  4. The repo rule tests (`test-impact-repo-guards.mts`) and a small fixed set always run.
 *  5. A change to a kernel file, or to one that kernel code imports, runs every kernel test and the near ones, not the rest.
 *  6. Only a file that can change how every test runs, or an error, runs every test.
 *  7. An import the picker cannot resolve selects nothing by itself.
 *  8. A test of another tier runs where the picker says it does.
 *
 * The check before queueing adds the tests the merge train already saw fail. On the REAL repo, the DJ-PROVE cross-oracle
 * parity shards (`tests/dj-prove-cross-oracle-parity-shard-<k>.test.ts`, ~200 CPU-s) run only when their imports or
 * `tests/parity/corpus/**` change. `worker-gate.sh` itself: tests/gate-lane-plan-routing.test.ts.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, before, describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { otherTierNote, RUN_FAST_TESTS, tierExcluded } from '../scripts/lib/fast-test-inventory.mts'
import {
  NO_GATE_FAILURE_HISTORY,
  readGateFailureHistory,
  type GateFailureHistory,
} from '../scripts/lib/gate-failure-history.mts'
import { selectGateTests } from '../scripts/lib/gate-graph-select.mts'
import { isCodeFile } from '../scripts/lib/test-impact-code-file.mts'
import { unversionedDirs } from '../scripts/lib/test-impact-guard-rules.mts'
import { NEAR_IMPORT_STEPS } from '../scripts/lib/test-impact-links.mts'
import { parityShardOf, type ChangeBase } from '../scripts/lib/test-impact-parity-routes.ts'
import { reachedTests } from '../scripts/lib/test-impact-reach.mts'
import { selectPreEnqueueScope } from '../scripts/lib/pre-enqueue-test-scope.mts'
import {
  ALWAYS_ON_SPINE,
  computeImpactedTests,
  importGraphSession,
  linksFor,
  listFastTests,
  type ImpactResult,
} from '../scripts/lib/test-impact.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const SELECTOR = join(REPO_ROOT, 'scripts/lib/test-impact.ts')
const PREFLIGHT = join(REPO_ROOT, 'scripts/lib/preflight-test-select.ts')

type After = { after: (fn: () => void) => void }

function write(root: string, rel: string, content: string): void {
  const abs = join(root, rel)
  mkdirSync(dirname(abs), { recursive: true })
  writeFileSync(abs, content)
}

const T = (body: string): string =>
  `import { test } from 'node:test'\n${body}\ntest('x', () => {})\n`
/** A test that imports `spec` / a test that only names `path`. */
const USES = (spec: string): string => T(`import '${spec}'`)
const NAMES = (path: string): string => T(`export const named = '${path}'`)

const FAR = 'tests/filler-0.test.ts'

/** A mini-repo of `files` and three tests that touch none of them. */
function repo(t: After, files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-ti-near-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (let i = 0; i < 3; i++) write(root, `tests/filler-${i}.test.ts`, T(''))
  for (const [rel, text] of Object.entries(files)) write(root, rel, text)
  return root
}

const pick = (root: string, changed: string[]): ImpactResult =>
  computeImpactedTests(root, changed, { env: {} })

/** The tests picked for `changed` are exactly `expected`. */
function assertPicks(root: string, changed: string[], expected: string[]): void {
  const r = pick(root, changed)
  assert.equal(r.mode, 'scoped', r.reason)
  assert.deepEqual(r.selectedTests, expected.toSorted(), `${changed.join(', ')}: ${r.reason}`)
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

describe('the tests near a change', () => {
  oneDeriveLane()
  /** `src/m0.ts` <- `m1` <- ... and one test per module: `tests/m<k>.test.ts` is k + 1 steps from `m0`. */
  const chain = (length: number): Record<string, string> =>
    Object.fromEntries(
      Array.from({ length }, (_, k) => [
        [`src/m${k}.ts`, `${k > 0 ? `import './m${k - 1}.ts'\n` : ''}export const m${k} = 1\n`],
        [`tests/m${k}.test.ts`, USES(`../src/m${k}.ts`)],
      ]).flat(),
    )

  test('a changed and a new test run themselves, and nothing else', t => {
    const root = repo(t, { 'tests/new.test.ts': T('') })
    assertPicks(root, [FAR, 'tests/new.test.ts'], [FAR, 'tests/new.test.ts'])
  })

  test('a test at the last step runs, the next one does not; a deleted file counts the same', t => {
    const root = repo(t, chain(NEAR_IMPORT_STEPS + 2))
    const near = Array.from({ length: NEAR_IMPORT_STEPS }, (_, k) => `tests/m${k}.test.ts`)
    assertPicks(root, ['src/m0.ts'], near)
    rmSync(join(root, 'src/m0.ts'))
    assertPicks(root, ['src/m0.ts'], near)
  })

  test('any number of near tests is fine: a file that every test imports runs them all, by their distance', t => {
    const users = Array.from({ length: 9 }, (_, i) => `tests/hub-${i}.test.ts`)
    const root = repo(t, {
      'src/hub.ts': 'export const hub = 1\n',
      ...Object.fromEntries(users.map(f => [f, USES('../src/hub.ts')])),
    })
    assertPicks(root, ['src/hub.ts'], users)
  })

  test('a product change runs the tests that name its file, and those of a script that names it', t => {
    const root = repo(t, {
      'src/view.ts': 'export const view = 1\n',
      'tests/view.test.ts': USES('../src/view.ts'),
      'tests/census.test.ts': NAMES('src/view.ts'),
      'scripts/check-view.mts': "export const subject = 'src/view.ts'\n",
      'tests/check-view.test.ts': USES('../scripts/check-view.mts'),
    })
    assertPicks(
      root,
      ['src/view.ts'],
      ['tests/census.test.ts', 'tests/check-view.test.ts', 'tests/view.test.ts'],
    )
  })

  test('starting a program is a step like importing it, also through a test helper or a shell script', t => {
    const root = repo(t, {
      'packages/tool/src/core.mjs': 'export const core = 1\n',
      'packages/tool/bin/tool.mjs': "import '../src/core.mjs'\n",
      // The program is imported as well, and another file names it.
      'src/wraps.ts': "import '../packages/tool/bin/tool.mjs'\n",
      'tests/helpers/run-tool.ts': "export const tool = 'packages/tool/bin/tool.mjs'\n",
      'tests/runs-tool.test.ts': USES('./helpers/run-tool.ts'),
      'scripts/tool.sh': 'node packages/tool/bin/tool.mjs\n',
      'scripts/outer.sh': 'bash scripts/tool.sh\n',
      'tests/runs-shell.test.ts': NAMES('scripts/tool.sh'),
      'tests/runs-outer.test.ts': NAMES('scripts/outer.sh'),
    })
    const near = ['tests/runs-shell.test.ts', 'tests/runs-tool.test.ts']
    assertPicks(root, ['packages/tool/src/core.mjs'], near)
    assertPicks(root, ['packages/tool/bin/tool.mjs'], ['tests/runs-outer.test.ts', ...near])
    const { closureTests } = reachedTests(
      root,
      ['packages/tool/src/core.mjs'],
      importGraphSession(),
    )
    assert.deepEqual(closureTests, ['tests/runs-outer.test.ts', ...near])
  })

  test('a test that names a program without its path runs for it, however the path is built', t => {
    const from = (body: string) => T(`const at = (n: string) => process.argv[2] + n\n${body}`)
    const root = repo(t, {
      'scripts/only.mts': "import './lib/core.mts'\n",
      'scripts/lib/core.mts': 'export const core = 1\n',
      'scripts/lib/twin.sh': 'echo 1\n',
      'scripts/other/twin.sh': 'echo 2\n',
      'tests/by-helper.test.ts': from("export const p = at('only.mts')"),
      'tests/by-template.test.ts': from('export const p = `${at("")}/only.mts`'),
      'tests/by-folder.test.ts': from("export const p = at('lib/twin.sh')"),
      'tests/by-parts.test.ts': from("export const p = [at(''), 'other', 'twin.sh']"),
      'tests/by-name.test.ts': from("export const p = at('twin.sh')"),
      // Neither starts anything.
      'tests/comment.test.ts': T("// see 'only.mts'"),
      'tests/words.test.ts': T("export const label = 'only'"),
    })
    const only = ['tests/by-helper.test.ts', 'tests/by-template.test.ts']
    assertPicks(root, ['scripts/only.mts'], only)
    assertPicks(root, ['scripts/lib/core.mts'], only)
    // Two files have this name: the bare name means both, a folder in front of it one.
    const one = ['tests/by-name.test.ts', 'tests/by-folder.test.ts']
    assertPicks(root, ['scripts/lib/twin.sh'], one)
    const two = ['tests/by-name.test.ts', 'tests/by-parts.test.ts']
    assertPicks(root, ['scripts/other/twin.sh'], two)
    rmSync(join(root, 'scripts/only.mts'))
    assertPicks(root, ['scripts/only.mts'], only)
  })

  test('a changed file that leads to no test is named, also beside one that does', t => {
    const root = repo(t, {
      'src/view.ts': 'export const view = 1\n',
      'tests/view.test.ts': USES('../src/view.ts'),
      'ops/sensor.bpf.c': 'int a;\n',
    })
    const r = pick(root, ['ops/sensor.bpf.c', 'src/view.ts'])
    assert.deepEqual(r.unlinkedFiles, ['ops/sensor.bpf.c'])
    assert.match(r.reason, /; no test is near ops\/sensor\.bpf\.c$/)
    const led = pick(root, ['src/view.ts'])
    assert.deepEqual(led.unlinkedFiles, [])
    assert.doesNotMatch(led.reason, /no test is near/)
  })

  test('a program that another program starts, a module chosen at run time, and a folder that a test names', t => {
    const root = repo(t, {
      // The caller hands over the function that starts it, as `query.ts` does for `sql-child.ts`.
      'src/outer.ts':
        "export const run = (start: (file: string) => void) => start('src/inner.ts')\n",
      'src/inner.ts': "import './deep.ts'\n",
      'src/deep.ts': '',
      'tests/outer.test.ts': USES('../src/outer.ts'),
      // Product code that names a folder is mostly about its path.
      'src/walks.ts': "export const parts = 'src/parts'\n",
      'tests/walks.test.ts': USES('../src/walks.ts'),
      // Read and run in a container.
      'src/sends.ts':
        "import { readFileSync } from 'node:fs'\n" +
        "export const text = () => readFileSync(new URL('./inside.ts', import.meta.url), 'utf8')\n",
      'src/inside.ts': "import './deep-inside.ts'\n",
      'src/deep-inside.ts': '',
      'tests/sends.test.ts': USES('../src/sends.ts'),
      'src/loads.ts':
        "const beside = (f: string) => new URL(f, import.meta.url).href\nexport const late = () => import(beside('./late.ts'))\n",
      'src/late.ts': '',
      'tests/loads.test.ts': USES('../src/loads.ts'),
      'src/parts/a.ts': "import '../part-of-a.ts'\n",
      'src/part-of-a.ts': '',
      'tests/helpers/part.ts':
        'export const part = (n: string) => import(`../../src/parts/${n}.ts`)\n',
      'tests/part.test.ts': USES('./helpers/part.ts'),
      'tests/folder.test.ts': NAMES('src/parts'),
    })
    for (const file of ['src/inner.ts', 'src/deep.ts'])
      assertPicks(root, [file], ['tests/outer.test.ts'])
    for (const file of ['src/inside.ts', 'src/deep-inside.ts'])
      assertPicks(root, [file], ['tests/sends.test.ts'])
    assertPicks(root, ['src/late.ts'], ['tests/loads.test.ts'])
    assertPicks(root, ['src/parts/a.ts'], ['tests/folder.test.ts', 'tests/part.test.ts'])
    // Only the import carries on: the text of the file in the folder is the same.
    assertPicks(root, ['src/part-of-a.ts'], ['tests/part.test.ts'])
  })

  for (const file of [
    'src/run/start.sh',
    'src/run/flow.yaml',
    'src/run/table.json',
    'src/run/Dockerfile',
    'src/run/probe.py',
    'src/run/words.txt',
  ])
    test(`a file nobody can import counts where it is named or listed: ${file}`, t => {
      const root = repo(t, {
        [file]: 'x\n',
        'tests/names.test.ts': NAMES(file),
        'src/reader.ts': `export const path = '${file}'\n`,
        'tests/reader.test.ts': USES('../src/reader.ts'),
        'src/lister.ts':
          "import { readdirSync } from 'node:fs'\nexport const all = () => readdirSync('src/run')\n",
        'tests/lister.test.ts': USES('../src/lister.ts'),
      })
      const readers = ['tests/lister.test.ts', 'tests/names.test.ts', 'tests/reader.test.ts']
      assertPicks(root, [file], readers)
    })

  test('a changed file under scripts/ or .github/ runs the tests that name it, and those of a list that names it', t => {
    const root = repo(t, {
      'scripts/tool.mts': 'export const tool = 1\n',
      '.github/scripts/post.mjs': 'export const post = 1\n',
      '.github/workflows/verify.yml': 'on: push\n',
      'scripts/list.mts': "export const tools = ['scripts/tool.mts']\n",
      'tests/starts-tool.test.ts': NAMES('scripts/tool.mts'),
      'tests/starts-post.test.ts': NAMES('.github/scripts/post.mjs'),
      'tests/reads-flow.test.ts': NAMES('.github/workflows/verify.yml'),
      'tests/list.test.ts': USES('../scripts/list.mts'),
    })
    assertPicks(root, ['scripts/tool.mts'], ['tests/list.test.ts', 'tests/starts-tool.test.ts'])
    assertPicks(root, ['.github/scripts/post.mjs'], ['tests/starts-post.test.ts'])
    assertPicks(root, ['.github/workflows/verify.yml'], ['tests/reads-flow.test.ts'])
  })

  test('a deleted file runs the tests that still name it; one nothing names runs none, not all', t => {
    const root = repo(t, {
      'src/kept.ts': '',
      'tests/names-gone.test.ts': NAMES('src/gone.ts'),
    })
    assertPicks(root, ['src/gone.ts'], ['tests/names-gone.test.ts'])
    assertPicks(root, ['src/never-named.ts'], [])
  })

  test('a test whose import the picker cannot resolve runs only for a change near it', t => {
    const root = repo(t, {
      'src/a.ts': 'export const a = 1\n',
      'tests/a.test.ts': USES('../src/a.ts'),
      'src/loader.ts': 'export const load = (f: string) => import(f)\n',
      'tests/dynamic.test.ts': USES('../src/loader.ts'),
      'tests/stale.test.ts': USES('../src/missing.ts'),
    })
    assertPicks(root, ['src/a.ts'], ['tests/a.test.ts'])
    assertPicks(root, ['src/loader.ts'], ['tests/dynamic.test.ts'])
  })

  test('how far a change can reach is another question, and it knows no distance', t => {
    const root = repo(t, { ...chain(NEAR_IMPORT_STEPS + 3), 'src/orphan.txt': 'x\n' })
    const graphs = importGraphSession()
    const reach = (f: string) => reachedTests(root, [f], graphs)
    const all = Array.from({ length: NEAR_IMPORT_STEPS + 3 }, (_, k) => `tests/m${k}.test.ts`)
    assert.deepEqual(reach('src/m0.ts').closureTests, all)
    // Nobody is known to read it, so a search for a culprit may not rule it out.
    assert.equal(reach('src/orphan.txt').mode, 'full')
    assert.equal(reach('package.json').mode, 'full')
  })

  test('a link nobody can see counts for every change', t => {
    const root = repo(t, {
      'src/a.ts': '',
      'src/named.ts': "export const config = 'site.config.ts'\n",
      'tests/named.test.ts': USES('../src/named.ts'),
      'site.config.ts': '',
      'other.config.ts': '',
      'packages/tool/package.json': '{}',
      'src/lists.ts':
        "import { readdirSync } from 'node:fs'\nexport const all = () => readdirSync('packages/tool')\n",
      'tests/lists.test.ts': USES('../src/lists.ts'),
      'src/loader.ts': 'export const load = (f: string) => import(f)\n',
      'tests/loads-any.test.ts': USES('../src/loader.ts'),
      'tests/walks-root.test.ts':
        "import { readdirSync } from 'node:fs'\nimport { join } from 'node:path'\nimport { test } from 'node:test'\n" +
        "const ROOT = join(import.meta.dirname, '..')\n" +
        "test('walk', () => { readdirSync(ROOT, { recursive: true }) })\n",
    })
    const graphs = importGraphSession()
    const reach = (f: string) => reachedTests(root, [f], graphs)
    // An import that cannot be resolved, and a test that reads the whole repository.
    const unseen = ['tests/loads-any.test.ts', 'tests/walks-root.test.ts']
    assert.deepEqual(reach('src/a.ts').closureTests, unseen)
    assert.deepEqual(reach('site.config.ts').closureTests, [
      'tests/loads-any.test.ts',
      'tests/named.test.ts',
      'tests/walks-root.test.ts',
    ])
    // Tools find these by their place.
    for (const file of ['other.config.ts', 'packages/tool/package.json'])
      assert.equal(reach(file).mode, 'full', file)
  })
})

describe('what runs every test', () => {
  oneDeriveLane()
  const MANIFEST = 'scripts/kernel-manifest.json'

  test('only the files that can change how every test runs', t => {
    const root = repo(t, {})
    for (const file of [
      'package.json',
      'package-lock.json',
      'mise.toml',
      'tsconfig.json',
      'scripts/run-fast-tests.sh',
      'scripts/run-fast-tests.mjs',
      'scripts/runtime-profile.ts',
    ]) {
      const r = pick(root, [FAR, file])
      assert.equal(r.mode, 'full', file)
      assert.ok(r.reason.startsWith('touches ') && r.reason.endsWith(`: ${file}`), r.reason)
    }
  })

  for (const config of ['tsconfig.strict.json', 'tsconfig.scripts.json'])
    test(`a type-check list that a check names runs the tests near it, not all: ${config}`, t => {
      const root = repo(t, {
        [config]: '{"extends":"./tsconfig.json","include":["src/a/**/*.ts","src/b/**/*.ts"]}\n',
        'tsconfig.json': '{}\n',
        'scripts/check-scope.ts': `export const lane = '${config}'\n`,
        'tests/check-scope.test.ts': USES('../scripts/check-scope.ts'),
        'tests/reads-list.test.ts': NAMES(config),
      })
      const readers = ['tests/check-scope.test.ts', 'tests/reads-list.test.ts']
      assertPicks(root, [config], readers)
      const graphs = importGraphSession()
      assert.deepEqual(reachedTests(root, [config], graphs).closureTests, readers)
      // Tools find `tsconfig.json` by its place, and nobody is known to read a list that no file names.
      for (const file of ['tsconfig.json', 'tsconfig.unnamed.json'])
        assert.equal(reachedTests(root, [file], graphs).mode, 'full', file)
    })

  test('the root config takes nothing from another file, which would then run only the tests near it', () => {
    const config = readFileSync(join(import.meta.dirname, '../tsconfig.json'), 'utf8')
    assert.doesNotMatch(config, /"(?:extends|references)"/)
  })

  test('no other file does: each of these ran every test before', t => {
    const files = [
      'docs/guide/data/generated.json',
      'src/domain/project-inputs.ts',
      'src/components/run/event-kind-labels.ts',
      'src/server/execution.ts',
      'scripts/worker-gate.sh',
      'scripts/brand-registry.json',
      'scripts/lib/test-impact.ts',
      'worker/sub/package.json',
      'packages/lone/x.mjs',
      'tests/QUARANTINE.json',
      'public/logo.svg',
    ]
    const root = repo(t, Object.fromEntries(files.map(f => [f, 'x\n'])))
    for (const file of files) assertPicks(root, [file], [])
  })

  test('a forced run, no changed file, and an error while picking', t => {
    const root = repo(t, { [MANIFEST]: '{"files":"none"}' })
    const forced = computeImpactedTests(root, [FAR], { env: { KOVO_GATE_FULL: '1' } })
    assert.match(forced.reason, /^forced full gate/)
    assert.match(pick(root, []).reason, /^empty changed-file list/)
    const broken = pick(root, [FAR])
    assert.equal(broken.mode, 'full')
    assert.match(broken.reason, /^graph builder error \(fail-closed\): malformed/)
  })
})

describe('the tests that always run, and the kernel tests', () => {
  oneDeriveLane()
  const GUARD = 'tests/walks-root.test.ts'
  const FIXED = ['tests/finding-ledger.test.ts', 'tests/kernel-parity-pin.test.ts']
  const KERNEL = 'src/server/kernel/core.ts'
  const MANIFEST = 'scripts/kernel-manifest.json'
  const KERNEL_TESTS = [
    'tests/kernel-other.test.ts',
    'tests/some-contract.test.ts',
    'tests/tagged.test.ts',
    'tests/uses-core.test.ts',
    'tests/uses-helper.test.ts',
  ]
  /** A rule test that walks the repository, kernel tests of every kind, and a product chain that ends at the kernel. */
  const kernelRepo = (t: After): string =>
    repo(t, {
      [MANIFEST]: JSON.stringify({ version: 1, files: [KERNEL, 'src/k2.ts'] }),
      [GUARD]:
        "import { readdirSync } from 'node:fs'\nimport { join } from 'node:path'\nimport { test } from 'node:test'\n" +
        "const ROOT = join(import.meta.dirname, '..')\n" +
        "test('walk', () => { readdirSync(ROOT, { recursive: true }) })\n",
      ...Object.fromEntries(FIXED.map(f => [f, T('')])),
      [KERNEL]: "import '../../shared.ts'\nexport const k = 1\n",
      'src/shared.ts': "import type { Shape } from './shape.ts'\nexport const s = 1 as Shape\n",
      'src/shape.ts': 'export type Shape = number\n',
      // No test reaches this kernel file.
      'src/server/kernel/alone.ts': "import '../../only-alone.ts'\n",
      'src/only-alone.ts': 'export const only = 1\n',
      'src/k2.ts': 'export const k2 = 1\n',
      'tests/kernel-other.test.ts': T(''),
      'tests/some-contract.test.ts': T(''),
      'tests/tagged.test.ts': `// @kernel\n${T('')}`,
      'tests/uses-core.test.ts': USES(`../${KERNEL}`),
      'scripts/lib/kernel-list.mts': `export const list = '${MANIFEST}'\n`,
      'tests/reads-list.test.ts': USES('../scripts/lib/kernel-list.mts'),
      'tests/helpers/core.ts': "import '../../src/k2.ts'\n",
      'tests/uses-helper.test.ts': USES('./helpers/core.ts'),
      'src/p1.ts': `import './server/kernel/core.ts'\n`,
      'src/p2.ts': "import './p1.ts'\n",
      'src/p3.ts': "import './p2.ts'\n",
      'tests/p2.test.ts': USES('../src/p2.ts'),
      'tests/p3.test.ts': USES('../src/p3.ts'),
      'src/view.ts': 'export const view = 1\n',
      'tests/view.test.ts': USES('../src/view.ts'),
      'tests/parity/corpus/a.json': '{"id":"a"}\n',
    })

  test('the rule test and the fixed set run for any change, and are named', t => {
    const root = kernelRepo(t)
    assertPicks(root, ['src/view.ts'], [...FIXED, GUARD, 'tests/view.test.ts'])
    const r = pick(root, ['src/view.ts'])
    assert.deepEqual(r.alwaysOnTests, [...FIXED, GUARD])
    assert.match(r.reason, /; repo-guards: 1$/)
    // A renamed one would drop out without a word.
    for (const file of ALWAYS_ON_SPINE) assert.ok(existsSync(join(REPO_ROOT, file)), file)
  })

  test('a kernel file, alone or with its data, runs every kernel test and the near ones only', t => {
    const root = kernelRepo(t)
    const expected = [...FIXED, GUARD, ...KERNEL_TESTS, 'tests/p2.test.ts']
    for (const more of [[], ['tests/parity/corpus/a.json', 'scripts/kernel-manifest.json']]) {
      // The test near the manifest runs only with it.
      const reader = more.length > 0 ? ['tests/reads-list.test.ts'] : []
      assertPicks(root, [KERNEL, ...more], [...expected, ...reader])
      assert.equal(pick(root, [KERNEL, ...more]).kernelTouched, true)
    }
  })

  test('a file that kernel code imports at run time counts as a kernel file, whatever the manifest lists', t => {
    const root = kernelRepo(t)
    const all = [...FIXED, GUARD, ...KERNEL_TESTS]
    assertPicks(root, ['src/shared.ts'], all)
    assertPicks(root, ['src/only-alone.ts'], all)
    assertPicks(root, ['src/shape.ts'], [...FIXED, GUARD])
  })

  test('a kernel change can have broken a test that reads the kernel through its manifest', t => {
    const root = kernelRepo(t)
    const graphs = importGraphSession()
    for (const [file, reads] of [
      [KERNEL, true],
      ['src/shared.ts', true],
      ['src/view.ts', false],
    ] as const) {
      const reached = new Set<string>(reachedTests(root, [file], graphs).closureTests)
      assert.equal(reached.has('tests/reads-list.test.ts'), reads, file)
      assert.equal(reached.has('tests/kernel-other.test.ts'), reads, file)
    }
  })

  test('kernel data alone runs the kernel and parity suites', t => {
    const root = kernelRepo(t)
    const expected = [...FIXED, GUARD, 'tests/kernel-other.test.ts']
    assertPicks(root, ['tests/parity/corpus/a.json'], expected)
  })

  test('both checks pick the same tests', t => {
    const root = kernelRepo(t)
    const git = (...args: string[]): string => {
      const who = ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid']
      const r = spawnSync('git', ['-C', root, ...who, ...args], { encoding: 'utf8' })
      assert.equal(r.status, 0, r.stderr)
      return r.stdout.trim()
    }
    git('init', '-q')
    git('add', '-A')
    git('commit', '-qm', 'base')
    const base = git('rev-parse', 'HEAD')
    for (const file of ['src/view.ts', KERNEL, 'tests/kernel-other.test.ts', 'package.json']) {
      const merge = selectGateTests(root, [file], base, { env: {} })
      const before = selectPreEnqueueScope(
        root,
        { changed: [file], base },
        {},
        NO_GATE_FAILURE_HISTORY,
      )
      const all = listFastTests(root).universe
      assert.deepEqual(
        before.tests.toSorted(),
        merge.kind === 'graph' ? merge.selectedTests : all,
        `${file}: ${merge.reason}`,
      )
      assert.equal(before.tests.length === all.length, file === 'package.json', file)
    }
  })
})

test('preflight CLI (real process) ranks the suite naming a deleted file at hop 1', t => {
  const root = repo(t, {
    'src/pr-tpl/a.yaml': 'id: a\n',
    'src/pr-loader.ts':
      "import { readdirSync } from 'node:fs'\nexport const list = () => readdirSync('src/pr-tpl')\n",
    'tests/loader.test.ts': USES('../src/pr-loader.ts'),
    'tests/gone-ref.test.ts': NAMES('src/pr-gone.ts'),
  })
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

test('test-impact CLI (real process): cold and warm repo-guard caches give a byte-identical selection; traffic on stderr', t => {
  const root = repo(t, {
    'src/pr-view.ts': 'export const view = 1\n',
    'tests/view.test.ts': USES('../src/pr-view.ts'),
  })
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

describe('the check before queueing adds recorded failures', () => {
  oneDeriveLane()
  const CHANGED = 'scripts/lib/a.mts'
  const NEAR = 'tests/near.test.ts'
  const [REACHED, UNREACHED] = ['tests/far.test.ts', 'tests/other.test.ts']
  let root = ''
  let base = ''
  before(() => {
    root = mkdtempSync(join(tmpdir(), 'pre-enqueue-recorded-'))
    const kernel = 'src/server/kernel/k.ts'
    write(root, kernel, 'export const k = 1\n')
    write(root, 'scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: [kernel] }))
    write(root, CHANGED, 'export const a = 1\n')
    for (const [file, from] of ['ba', 'cb', 'dc', 'ed'])
      write(root, `scripts/lib/${file}.mts`, `import './${from}.mts'\n`)
    write(root, NEAR, USES(`../${CHANGED}`))
    write(root, REACHED, USES('../scripts/lib/e.mts'))
    write(root, UNREACHED, T(''))
    for (const args of [
      ['init', '-q'],
      ['add', '-A'],
      ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid', 'commit', '-qm', 'base'],
    ])
      assert.equal(spawnSync('git', ['-C', root, ...args]).status, 0)
    base = spawnSync('git', ['-C', root, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).stdout.trim()
  })
  after(() => rmSync(root, { recursive: true, force: true }))
  const scope = (history: GateFailureHistory) =>
    selectPreEnqueueScope(root, { changed: [CHANGED], base }, {}, history)
  const NO_LOCAL = { kind: 'local', recent: [], ownBranches: [], unreadable: 0 } as const
  const failedFor = (changedFiles: string[], unreadable = 0): GateFailureHistory => ({
    ...NO_LOCAL,
    unreadable,
    records: [{ changedFiles, failedTests: [REACHED, 'tests/gone.test.ts'] }],
  })

  test('without a record, the near tests alone run', () => {
    const none = scope(NO_GATE_FAILURE_HISTORY)
    assert.deepEqual(none.tests, [NEAR])
    assert.match(none.selection, /^scoped: near tests: 1\/3 .*; 0 promoted .*, 0 far test\(s\) /)
  })

  test('a failure of an open change to the same file runs, however far; one of another file does not', () => {
    const same = scope(failedFor([CHANGED, 'x.md']))
    assert.deepEqual(same.tests, [NEAR, REACHED], 'a test that no longer exists is left out')
    assert.match(same.selection, /; 1 promoted from recorded gate failures, 0 far test\(s\)/)
    const other = scope(failedFor(['scripts/lib/other.mts'], 2))
    assert.deepEqual(other.tests, [NEAR])
    assert.match(other.selection, /; 0 promoted .* \(2 unreadable record\(s\)\)$/)
  })

  test('a far test that failed two other branches runs when the change can reach it', () => {
    const failures = [REACHED, UNREACHED].flatMap(test =>
      ['agents/x', 'agents/y'].map(branch => ({ branch, test })),
    )
    const twice = scope({ ...NO_LOCAL, records: [], recent: failures })
    assert.deepEqual(twice.tests, [NEAR, REACHED])
    assert.match(twice.selection, /; 0 promoted .*, 1 far test\(s\) that recently failed 2\+ other/)
    const once = scope({ ...NO_LOCAL, records: [], recent: failures.slice(0, 1) })
    assert.deepEqual(once.tests, [NEAR])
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
 * selected in, so the real-repo graph and clean-tree probe happen once (as in production).
 */
const graphs = importGraphSession()

/** Reads (never writes) what this host's gates already derived for the same content; a miss computes. */
function readsHostCache(): void {
  before(() => {
    const host = process.env.KOVO_HOST_CACHE_DIR
    if (host) process.env.KOVO_TEST_IMPACT_READ_CACHE_DIR = host
  })
  after(() => {
    delete process.env.KOVO_TEST_IMPACT_READ_CACHE_DIR
  })
}

test('real repo: a test of another tier runs where the picker says it does', () => {
  const verify = readFileSync(join(REPO_ROOT, '.github/workflows/verify.yml'), 'utf8')
  const jobs = new Map(
    verify.split(/^  (?=[\w-]+:$)/m).map(text => [text.slice(0, text.indexOf(':')), text] as const),
  )
  const { scripts } = JSON.parse(readFileSync(join(REPO_ROOT, 'package.json'), 'utf8')) as {
    scripts: Record<string, string>
  }
  // `npm run x` of a job counts as its command.
  const commands = (job: string) =>
    (jobs.get(job) ?? '').replace(/npm run ([\w:-]+)/g, (_, name: string) => scripts[name] ?? '')
  for (const [file, tier] of tierExcluded(readFileSync(join(REPO_ROOT, RUN_FAST_TESTS), 'utf8'))) {
    const note = otherTierNote(file, tier)
    if (tier === 'docker-live') {
      assert.match(note, /: runs on GitHub in boundaries or docker-smoke\)$/)
      assert.ok(`${commands('boundaries')}${commands('docker-smoke')}`.includes(file), file)
    } else if (tier === 'ui-pinned') {
      assert.match(note, /: runs on GitHub in e2e-ui\)$/)
      assert.match(commands('e2e-ui'), /run-fast-tests\.sh --suites-only --ui-only /)
    } else {
      assert.equal(tier, 'ui-broken', `say where the tier ${tier} runs`)
      assert.match(note, /: runs nowhere until it is repaired\)$/)
    }
  }
})

describe('real repo: the dj-prove parity shards run only when their closure or corpus changes', () => {
  readsHostCache()
  const SHARD = /^tests\/dj-prove-cross-oracle-parity-shard-(0|[1-9][0-9]*)\.test\.ts$/
  /** The shard suites picked for `changed` (every test fails: the pick must stay scoped). */
  const selectedShards = (
    changed: readonly string[],
    changeBase: ChangeBase = { kind: 'unknown' },
  ): readonly string[] => {
    const sel = computeImpactedTests(REPO_ROOT, changed, { env: {}, changeBase, graphs })
    assert.equal(sel.mode, 'scoped', sel.reason)
    return sel.selectedTests.filter(t => SHARD.test(t)).sort()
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

  test('a pin-signature edit or a kernel co-change beside a corpus file keeps every shard', () => {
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
    const kernel = 'src/server/kernel/causal/adapters/auth-lifecycle-causal-adapter.ts'
    assert.deepEqual(selectedShards([corpus, kernel], head), allShards())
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

/**
 * The links of this repository's real files (`scripts/lib/test-impact-links.mts`). A test that the repo rule scan takes off
 * the always-run list, because it bounded every path that the test reads or starts, has a link to each of those files, and
 * whatever the picker follows or chooses, the search for the guilty change follows or reaches too.
 */
// Tests that hand the bare name of their program to a path helper.
for (const [script, own] of [
  ['scripts/council-to-wave-ledger.mts', 'tests/council-to-wave-ledger.test.ts'],
  [
    'scripts/lib/merge-train-queued-recheck.mts',
    'tests/merge-train-unverified-recheck-red-main.test.ts',
  ],
] as const)
  test(`real repo: an edit to ${script} picks the test that uses it`, () => {
    const pick = computeImpactedTests(REPO_ROOT, [script], { env: {}, graphs })
    assert.equal(pick.mode, 'scoped', pick.reason)
    assert.ok(pick.closureTests.includes(own), `${own} is not among them: ${pick.reason}`)
  })

describe('real repo: one set of links', () => {
  readsHostCache()

  test('a test that does not always run has a link to each file that the scan bounded for it', () => {
    const scan = graphs.guards(REPO_ROOT)
    const links = linksFor(REPO_ROOT, [], graphs)
    const always = new Set(scan.tests)
    const files = [...links.graph.forward.keys()]
    const noticedBy = new Map<string, ReadonlySet<string>>()
    const missing: string[] = []
    let checked = 0
    for (const [suite, edges] of scan.edges) {
      if (always.has(suite)) continue
      for (const [path, kind] of edges) {
        // A folder bounds what is in it and what will be. A program that does not exist is no file yet.
        const bounded =
          kind === 'directory'
            ? [
                `${path}/new.json`,
                `${path}/deep/new.ts`,
                ...files.filter(f => f.startsWith(`${path}/`)),
              ]
            : !isCodeFile(path) || links.graph.forward.has(path)
              ? [path]
              : []
        for (const file of bounded) {
          let by = noticedBy.get(file)
          if (!by) noticedBy.set(file, (by = new Set(links.sure(file, true))))
          checked++
          if (file !== suite && !by.has(suite)) missing.push(`${suite} -> ${file}`)
        }
      }
    }
    assert.ok(checked > scan.edges.size, `${checked} links checked`)
    // The count alone: a printed difference of two long lists needs memory with the square of their length.
    assert.equal(missing.length, 0, missing.slice(0, 20).join('\n'))
  })

  test('the search for the guilty change follows each link that the picker follows', () => {
    const links = linksFor(REPO_ROOT, [], graphs)
    const files = new Set([...links.graph.forward].flatMap(([from, to]) => [from, ...to.keys()]))
    for (const file of files)
      for (const changed of [true, false]) {
        const possible = new Set(links.possible(file, changed))
        const extra = links.sure(file, changed).filter(by => !possible.has(by))
        assert.deepEqual(extra, [], file)
      }
  })

  for (const file of [
    'scripts/lib/test-impact-links.mts',
    'scripts/merge-stream.sh',
    'scripts/kernel-manifest.json',
    'src/server/kernel/support/write-held.ts',
  ])
    test(`each test that the picker chooses for ${file} is reached`, () => {
      const pick = computeImpactedTests(REPO_ROOT, [file], { env: {}, graphs })
      const reach = reachedTests(REPO_ROOT, [file], graphs)
      assert.deepEqual([pick.mode, reach.mode], ['scoped', 'scoped'], pick.reason)
      const reached = new Set<string>(reach.closureTests)
      assert.deepEqual(
        pick.closureTests.filter(t => !reached.has(t)),
        [],
      )
    })

  for (const [file, own] of [
    // Its path is put together from a constant folder.
    ['scripts/stale-script-sweep.mts', 'tests/stale-script-sweep.test.ts'],
    // A shell part runs it, and the test names only the script that sources the part.
    ['scripts/lib/merge-stream-sweep-mark.mts', 'tests/r3-01-main-guard.test.ts'],
    // A test helper lists its folder.
    [
      'tests/fixtures/c111-open-by-design/cases/billing-delete-invoice.json',
      'tests/tier2-wire-corroboration-gate.test.ts',
    ],
    // Product code starts it: with a function that its caller hands over, and through a pool.
    ['src/server/discovery/code-graph/sql-child.ts', 'tests/query-code-graph-sql-ceiling.test.ts'],
    [
      'src/server/verify/coding-prove/prove-ts-preflight-worker.ts',
      'tests/prove-ts-strip-and-leaf-preflight.test.ts',
    ],
    // Found through its folder alone: `lab-boot.mjs`, which the test imports, hands out the folder's files, and other tests
    // say `server.mjs` for a file of their own. In one piece here, the path would be a link of its own.
    [`packages/cli/assets/lab-neon/${'server'}.mjs`, 'tests/cli-lab-repo-config.test.ts'],
  ] as const)
    test(`an edit to ${file} runs ${own}`, () => {
      const { closureTests, reason } = computeImpactedTests(REPO_ROOT, [file], { env: {}, graphs })
      assert.ok(closureTests.includes(own), reason)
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
      graphs,
    })
    assert.equal(r.mode, 'scoped', r.reason)
    assert.deepEqual(r.closureTests, [TP_FLOOR, ...TP_WALKERS].sort())
  })

  test('a scripts-only change selects no scenario walker', t => {
    const r = computeImpactedTests(tpScenarioFixture(t), [TP_OTHER_SCRIPT], {
      env: {},
      graphs,
    })
    assert.equal(r.mode, 'scoped', r.reason)
    assert.deepEqual(r.closureTests, [TP_OTHER_TEST])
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
