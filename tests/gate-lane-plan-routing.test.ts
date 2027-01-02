/**
 * The plan of a real `worker-gate.sh --print-plan` in a scratch repo: every diff of a gate but a docs-only one runs the tests
 * near the change (`scripts/lib/gate-graph-select.mts`; the rule itself is tested in
 * tests/test-impact-precision-routing.test.ts), while `--preflight` keeps its own plan:
 *   - a scripts and docs diff, a shell step that another script runs, a config file among the documents;
 *   - a changed browser suite runs, though the list of fast tests does not hold it;
 *   - an edited or new kernel test runs itself and not the other kernel tests, a deleted one runs none of them;
 *   - a changed program runs the test that starts it, also through a script or several shell scripts;
 *   - a file whose path a test puts together from a constant or a template runs that test;
 *   - a file the kernel imports runs the kernel tests, though the manifest does not list it;
 *   - an edit to the fast test runner runs everything;
 *   - a folder added to `tsconfig.strict.json` runs the tests near that list, and the strict type check of the whole list;
 *   - the retired no-LLM slice options (`--app` and friends) are refused as unknown.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { symlinkSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { gateLaneFixture, type GatePlan } from './helpers/gate-lane-fixture.ts'

const ROOT = resolve(import.meta.dirname, '..')
const UNRELATED = 'tests/unrelated.test.ts'

/** The plan takes the graph lane, runs every test of `runs`, and leaves out `skips` and the unrelated test. */
function assertRuns(plan: GatePlan, runs: readonly string[], skips: readonly string[] = []): void {
  assert.equal(plan.mode, 'graph', plan.reason)
  for (const f of runs) assert.ok(plan.scopedTestFiles.includes(f), `${f}: ${plan.reason}`)
  for (const f of [...skips, UNRELATED])
    assert.ok(!plan.scopedTestFiles.includes(f), `not ${f}: ${plan.reason}`)
}

describe('gate lane plan routing', { concurrency: true }, () => {
  test('a scripts and docs diff, and a shell step another script runs', async t => {
    const { put, git, plan } = gateLaneFixture(t, {
      'scripts/lib/report.mts': 'export const report = 1\n',
      'tests/report-consumer.test.ts':
        "import { report } from '../scripts/lib/report.mts'\nvoid report\n",
      'scripts/smoke.sh': '#!/usr/bin/env bash\nbash scripts/lib/smoke-step.sh\n',
      'scripts/lib/smoke-step.sh': '#!/usr/bin/env bash\necho step\n',
      'tests/smoke.test.ts': "export const entry = 'scripts/smoke.sh'\n",
      'scripts/tool.sh': 'echo tool\n',
    })
    put('scripts/lib/report.mts', 'export const report = 2\n')
    put('plans/report-note.md', '# note\n')
    const merge = await plan()
    assert.match(merge.reason, /^merge gate near tests: /)
    assertRuns(merge, ['tests/report-consumer.test.ts'])
    const preflight = await plan({ KOVO_MERGE_STREAM_BASE: '' }, ['--preflight'])
    assert.notEqual(preflight.mode, 'graph', 'worker preflight keeps its own lanes')
    git('checkout', '-q', '--', '.')

    put('scripts/lib/smoke-step.sh', '#!/usr/bin/env bash\necho step 2\n')
    assertRuns(await plan(), ['tests/smoke.test.ts'])
    git('checkout', '-q', '--', '.')

    put('scripts/tool.sh', 'echo tool 2\n')
    assertRuns(await plan(), [], ['tests/smoke.test.ts'])
  })

  test('registries and a config file among the documents run their readers, not everything', async t => {
    const { put, git, plan } = gateLaneFixture(t, {
      'scripts/brand-registry.json': '{}\n',
      'scripts/check-brands.ts': "export const registry = 'scripts/brand-registry.json'\n",
      'tests/brand-check.test.ts':
        "import { registry } from '../scripts/check-brands.ts'\nvoid registry\n",
      'docs/guide/data/generated.json': '{}\n',
      'tests/guide-data.test.ts': "export const data = 'docs/guide/data/generated.json'\n",
      'docs/guide/start.md': '# start\n',
    })
    put('scripts/brand-registry.json', '{"brands":{}}\n')
    assertRuns(await plan(), ['tests/brand-check.test.ts'])
    git('checkout', '-q', '--', '.')

    put('docs/guide/data/generated.json', '{"pages":[]}\n')
    assertRuns(await plan(), ['tests/guide-data.test.ts'], ['tests/brand-check.test.ts'])
    git('checkout', '-q', '--', '.')

    put('docs/guide/start.md', '# start here\n')
    assert.equal((await plan()).mode, 'docs-only')
  })

  test('a changed test, a changed browser suite, and a changed test helper', async t => {
    const { put, git, plan } = gateLaneFixture(t, {
      'tests/helpers/fixture.ts': 'export const fixture = 1\n',
      'tests/fixture-user.test.ts':
        "import { fixture } from './helpers/fixture.ts'\nvoid fixture\n",
      'tests/solo.test.ts': 'export {}\n',
      'tests/ui/page.test.ts': 'export {}\n',
    })
    put('tests/solo.test.ts', 'export const solo = 2\n')
    put('tests/ui/page.test.ts', 'export const page = 2\n')
    const solo = await plan({ KOVO_MERGE_STREAM_BASE: '' })
    assertRuns(
      solo,
      ['tests/solo.test.ts', 'tests/ui/page.test.ts'],
      ['tests/fixture-user.test.ts'],
    )
    assert.match(solo.reason, /; changed suites outside the fast list: tests\/ui\/page\.test\.ts$/)
    git('checkout', '-q', '--', '.')

    put('tests/helpers/fixture.ts', 'export const fixture = 2\n')
    const helper = await plan({ KOVO_MERGE_STREAM_BASE: '' })
    assertRuns(helper, ['tests/fixture-user.test.ts'], ['tests/solo.test.ts'])
  })

  test('a full run names the changed browser suite that it leaves out', async t => {
    const PAGE = 'tests/ui/page.test.ts'
    const { put, git, plan } = gateLaneFixture(t, {
      [PAGE]: 'export {}\n',
      'package.json': '{}\n',
    })
    const left = /; not run here: tests\/ui\/page\.test\.ts \(ui: runs on GitHub in e2e-ui\)$/
    put(PAGE, 'export const page = 2\n')
    for (const forced of [await plan({ KOVO_GATE_FULL: '1' }), await plan({}, ['--full'])]) {
      assert.equal(forced.mode, 'full')
      assert.match(forced.reason, /^forced full gate/)
      assert.match(forced.reason, left)
    }
    put('package.json', '{"type":"module"}\n')
    const caused = await plan()
    assert.equal(caused.mode, 'full', caused.reason)
    assert.match(caused.reason, left)
    git('checkout', '-q', '--', '.')
    put('src/other.ts', 'export const other = 2\n')
    assert.doesNotMatch((await plan({ KOVO_GATE_FULL: '1' })).reason, /not run here/)
  })

  test('an edited or new kernel test runs itself and not the other kernel tests, a deleted one none of them', async t => {
    const { put, git, plan } = gateLaneFixture(t, {
      'tests/kernel-guards.test.ts': 'export {}\n',
      'tests/tagged.test.ts': '// @kernel\nexport {}\n',
    })
    const others = ['tests/oracle.test.ts']
    put('tests/kernel-guards.test.ts', 'export const edited = 1\n')
    const named = await plan()
    assert.doesNotMatch(named.reason, /kernel tests for/)
    assertRuns(named, ['tests/kernel-guards.test.ts'], [...others, 'tests/tagged.test.ts'])

    put('tests/tagged.test.ts', '// @kernel\nexport const edited = 1\n')
    put('tests/kernel-new.test.ts', 'export {}\n')
    assertRuns(
      await plan(),
      ['tests/kernel-guards.test.ts', 'tests/tagged.test.ts', 'tests/kernel-new.test.ts'],
      others,
    )
    // Beside a kernel file every kernel test runs, as before.
    put('src/server/kernel/oracle.ts', 'export const k = 2\n')
    assertRuns(await plan(), [...others, 'tests/tagged.test.ts'])
    git('checkout', '-q', '--', '.')
    git('clean', '-qf', 'tests')

    git('rm', '-q', 'tests/kernel-guards.test.ts')
    assertRuns(await plan(), [], others)
  })

  /** A test that starts the program `path` (relative to `tests/`) in a child process, and is its only test. */
  const STARTS = (path: string): string =>
    "import { spawnSync } from 'node:child_process'\n" +
    "import { join } from 'node:path'\n" +
    "import { test } from 'node:test'\n" +
    `const PROGRAM = join(import.meta.dirname, '${path}')\n` +
    "test('runs', () => { spawnSync(process.execPath, [PROGRAM]) })\n"

  for (const [what, file] of [
    ['a child program among the test helpers', 'tests/helpers/claim-child.mts'],
    ['a tool command', 'tools/viewer/collect/cli.mts'],
    ['the shipped CLI', 'packages/cli/bin/app.mjs'],
    ['a worker entry', 'src/server/graph/worker-entry.ts'],
  ] as const)
    test(`${what} runs the test that starts it`, async t => {
      const { put, plan } = gateLaneFixture(t, {
        [file]: 'console.log(1)\n',
        'tests/starts-it.test.ts': STARTS(
          file.startsWith('tests/') ? `./${file.slice(6)}` : `../${file}`,
        ),
      })
      put(file, 'console.log(2)\n')
      assertRuns(await plan(), ['tests/starts-it.test.ts'])
    })

  test('a module of a script, tested by starting the script', async t => {
    const { put, plan } = gateLaneFixture(t, {
      'scripts/lib/export-rows.mts': 'export const rows = 1\n',
      'scripts/export.mjs': "import { rows } from './lib/export-rows.mts'\nconsole.log(rows)\n",
      'tests/export-rows.test.ts': STARTS('../scripts/export.mjs'),
    })
    put('scripts/lib/export-rows.mts', 'export const rows = 2\n')
    assertRuns(await plan(), ['tests/export-rows.test.ts'])
  })

  test('a module that a shell script runs, tested by starting the shell script', async t => {
    const { put, plan } = gateLaneFixture(t, {
      'scripts/lib/self-check-run.mts': 'console.log(1)\n',
      'scripts/self-check.sh': '#!/usr/bin/env bash\nnode scripts/lib/self-check-run.mts\n',
      // Another tested script names the module too.
      'scripts/lib/phases.mts': "export const runner = 'scripts/lib/self-check-run.mts'\n",
      'tests/phases.test.ts': "import { runner } from '../scripts/lib/phases.mts'\nvoid runner\n",
      'tests/self-check.test.ts': STARTS('../scripts/self-check.sh'),
    })
    put('scripts/lib/self-check-run.mts', 'console.log(2)\n')
    assertRuns(await plan(), ['tests/self-check.test.ts', 'tests/phases.test.ts'])
  })

  // As merge-stream.sh -> lib/merge-stream-sweep.sh -> lib/merge-stream-sweep-mark.mts; tests name merge-stream.sh alone.
  test('a program that a shell part runs, tested by starting the shell script that sources the part', async t => {
    const { put, plan } = gateLaneFixture(t, {
      'scripts/lib/land-mark.mts': 'console.log(1)\n',
      'scripts/lib/land-part.sh': 'mark() { node "${DIR}/lib/land-mark.mts"; }\n',
      'scripts/land.sh': 'DIR="$(dirname "$0")"\nsource "${DIR}/lib/land-part.sh"\nmark\n',
      'tests/land.test.ts': STARTS('../scripts/land.sh'),
    })
    put('scripts/lib/land-mark.mts', 'console.log(2)\n')
    assertRuns(await plan(), ['tests/land.test.ts'])
  })

  const READS = "import { readFileSync } from 'node:fs'\nimport { join } from 'node:path'\n"
  for (const [what, files, own] of [
    // As tests/stale-script-sweep.test.ts and tests/coord-backlog-defect.test.ts start their program.
    [
      'a program started as join(SCRIPTS, name)',
      ['scripts/old-sweep.mts'],
      "import { spawnSync } from 'node:child_process'\nimport { join, resolve } from 'node:path'\n" +
        "const SCRIPTS = resolve(import.meta.dirname, '../scripts')\n" +
        "const SWEEP = join(SCRIPTS, 'old-sweep.mts')\nspawnSync(process.execPath, [SWEEP])\n",
    ],
    // As tests/kernel-visibility-wire-refusals-structural-fp.test.ts reads its case.
    [
      'a fixture read through a template',
      ['tests/fixtures/price-case.json'],
      `${READS}const id = 'price-case'\n` +
        'readFileSync(new URL(`./fixtures/${id}.json`, import.meta.url))\n',
    ],
    // As tests/boundary-witness-pre-probe-seq.test.ts reads a parity case. Case and signature are edited together.
    [
      'an edited parity case with its signature',
      ['tests/parity/corpus/refund-fp.json', 'tests/parity/pin-signatures/refund-fp.json'],
      `${READS}const id = 'refund-fp'\n` +
        "readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`))\n",
    ],
  ] as const)
    test(`${what} runs the test that uses it`, async t => {
      const { put, plan } = gateLaneFixture(t, {
        ...Object.fromEntries(files.map(f => [f, '{}\n'])),
        'tests/own.test.ts': own,
      })
      for (const f of files) put(f, '{"edited":1}\n')
      assertRuns(await plan(), ['tests/own.test.ts'])
    })

  test('a program among the documents runs the test that imports it', async t => {
    const { put, plan } = gateLaneFixture(t, {
      'docs/replay/run.mjs': 'export const ok = true\n',
      'tests/replay-doc.test.ts': "import { ok } from '../docs/replay/run.mjs'\nvoid ok\n",
    })
    put('docs/replay/run.mjs', 'export const ok = false\n')
    assertRuns(await plan(), ['tests/replay-doc.test.ts'])
  })

  test('a file the kernel imports, though the manifest does not list it, runs the kernel tests', async t => {
    const { put, plan } = gateLaneFixture(t, {
      'src/server/terminal.ts': 'export const terminal = 1\n',
      'src/server/kernel/oracle.ts':
        "import { terminal } from '../terminal.ts'\nexport const k = terminal\n",
      'tests/kernel-verdicts.test.ts': 'export {}\n',
    })
    put('src/server/terminal.ts', 'export const terminal = 2\n')
    assertRuns(await plan(), ['tests/kernel-verdicts.test.ts'])
  })

  test('an edit to the fast test runner runs everything; one to the picker or the gate does not', async t => {
    const { put, git, plan } = gateLaneFixture(t, {
      'scripts/run-fast-tests.mjs': 'export const runner = 1\n',
      'scripts/lib/test-impact-session.ts': 'export const session = 1\n',
      'tests/session-reader.test.ts':
        "import { session } from '../scripts/lib/test-impact-session.ts'\nvoid session\n",
    })
    put('scripts/run-fast-tests.mjs', 'export const runner = 2\n')
    const runner = await plan()
    assert.equal(runner.mode, 'full')
    assert.match(runner.reason, /touches fast test runner: scripts\/run-fast-tests\.mjs$/)
    git('checkout', '-q', '--', '.')

    put('scripts/lib/test-impact-session.ts', 'export const session = 2\n')
    assertRuns(await plan(), ['tests/session-reader.test.ts'])
  })

  test('a folder added to the strict list is refused for an old type error in it, with no whole-suite run', async t => {
    const strictList = (...include: string[]): string =>
      `${JSON.stringify({
        compilerOptions: {
          noUncheckedIndexedAccess: true,
          strict: true,
          noEmit: true,
          types: [],
          incremental: true,
          tsBuildInfoFile: '.kovo/tsc-strict.tsbuildinfo',
        },
        include,
      })}\n`
    const { repo, put, plan } = gateLaneFixture(t, {
      'tsconfig.strict.json': strictList('src/clean/**/*.ts'),
      'tsconfig.scripts.json': strictList('src/clean/**/*.ts'),
      'src/clean/a.ts': 'export const a = 1\n',
      'src/old/b.ts': 'export const first = (xs: number[]): number => xs[0]\n',
      'scripts/check-no-new-mjs.mts': 'process.exit(0)\n',
      'tests/reads-list.test.ts': "export const list = 'tsconfig.strict.json'\n",
    })
    // The gate's own strict phase and checker; the checker runs the compiler of this checkout.
    for (const file of [
      'scripts/check-strict-scope.ts',
      'scripts/lib/gate-strict-scope.sh',
      'scripts/lib/tsc-seed.mts',
    ])
      symlinkSync(join(ROOT, file), join(repo, file))
    const strictPhase = () =>
      spawnSync('bash', ['scripts/lib/gate-strict-scope.sh'], {
        cwd: repo,
        encoding: 'utf8',
        env: {
          ...process.env,
          KOVO_STRICT_CACHE_FILE: join(repo, '.kovo/cache/strict.tsbuildinfo'),
          KOVO_STRICT_SCRIPTS_CACHE_FILE: join(repo, '.kovo/cache/scripts.tsbuildinfo'),
        },
      })
    // The pass leaves a warm build record of the old list behind, as on a merge host.
    const before = strictPhase()
    assert.equal(before.status, 0, before.stdout + before.stderr)

    put('tsconfig.strict.json', strictList('src/clean/**/*.ts', 'src/old/**/*.ts'))
    const widened = await plan()
    assertRuns(widened, ['tests/reads-list.test.ts'])
    assert.equal(widened.runStrictScope, true)
    const refused = strictPhase()
    assert.equal(refused.status, 1, refused.stdout + refused.stderr)
    assert.match(refused.stdout, /src\/old\/b\.ts\(1,\d+\): error TS2322/)
  })

  test('the retired no-LLM slice options are refused, never accepted to fail a green gate later', async t => {
    const { plan } = gateLaneFixture(t, {})
    for (const flag of ['--app', '--class', '--seed', '--split'])
      await assert.rejects(plan({}, [flag, 'app-a']), new RegExp(`unknown option: ${flag}\\b`))
  })
})
