/**
 * Reverse-import-graph test selector (`scripts/lib/test-impact.ts`) over a hermetic fixture repo, plus worker-gate
 * compatibility. Real-repository checks: `tests/test-impact-graph-real-repo.test.ts` and
 * `tests/test-impact-graph-kernel-closure.test.ts`. Shared fixture: `tests/helpers/test-impact-fixture.ts`.
 *
 *  1. Closure: transitive static imports, dynamic `import()`, barrel `export * from`, template-import
 *     directory prefixes, repo path literals (spawned files + their imports) select the right suites;
 *     type-only imports, comments, and import-looking text inside string fixtures do not.
 *  2. The always-on spine (path-parity, kernel-*, sys-contract-canary, finding-ledger, sim cassette replay ×2) and
 *     opaque (`import(env)`, caller-supplied specifier) suites are always selected; excluded/UI-pinned suites never
 *     are. Folded URL / const dynamic imports are concrete edges, not opaque. A kernel dependency (manifest file,
 *     kernel dir, or anything the kernel's forward closure observes) selects the whole kernel/parity suite.
 *  3. Every fail-closed trigger forces `mode: 'full'`; storage / boundary layers and ordinary `scripts/**` code
 *     (shell-invoked scripts through the suites spawning their entrypoint) are graph-scoped, while shell/JSON and
 *     the gate's own selection machinery stay FULL.
 *  4. worker-gate.sh: legacy graph options are no-ops; a code diff (storage layer included) takes the graph lane.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, readdirSync, rmSync, symlinkSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import {
  computeImpactedTests,
  importGraphSession,
  type ImpactResult,
} from '../scripts/lib/test-impact.ts'
import {
  ALWAYS_ON,
  makeFixture,
  REPO_ROOT,
  scoped,
  T,
  write,
} from './helpers/test-impact-fixture.ts'

describe('computeImpactedTests closure (hermetic fixture)', () => {
  test('transitive static imports select the importing suite (test -> a -> b -> changed c)', t => {
    const root = makeFixture(t)
    const r = scoped(root, ['src/c.ts'])
    assert.ok(r.closureTests.includes('tests/transitive.test.ts'), r.closureTests.join(','))
    assert.ok(
      r.closureTests.includes('tests/via-helper.test.ts'),
      'helper re-export chain must be followed',
    )
    for (const f of ALWAYS_ON) assert.ok(r.selectedTests.includes(f), `always-on ${f} missing`)
    assert.deepEqual(r.alwaysOnTests, [...ALWAYS_ON].sort())
    assert.ok(r.selectedTests.includes('tests/opaque.test.ts'), 'opaque suites are always selected')
    assert.deepEqual(r.opaqueTests, ['tests/opaque.test.ts'])
    for (const never of [
      'tests/excluded.test.ts',
      'tests/ui-pinned.test.ts',
      'tests/comment-only.test.ts',
      'tests/filler-00.test.ts',
    ]) {
      assert.equal(r.selectedTests.includes(never), false, `${never} must not be selected`)
    }
    assert.equal(r.fastTestCount, 34)
  })

  test('a shared importGraphSession builds each graph once and selects exactly what fresh calls select', t => {
    const root = makeFixture(t)
    const graphs = importGraphSession()
    const roots = ['tests/transitive.test.ts']
    assert.equal(
      graphs.graph(root, roots, false, new Set()),
      graphs.graph(root, roots, false, new Set()),
    )
    assert.notEqual(
      graphs.graph(root, roots, true, new Set()),
      graphs.graph(root, roots, false, new Set()),
    )
    const sansClock = ({ elapsedMs: _, ...rest }: ImpactResult) => rest
    for (const changed of [
      ['src/c.ts'],
      ['src/server/kernel/core.ts'],
      ['src/c.ts', 'src/gone.ts'],
    ]) {
      const opts = { env: {}, kernelScope: 'pre-enqueue-closure' } as const
      const shared = computeImpactedTests(root, changed, { ...opts, graphs })
      assert.deepEqual(
        sansClock(shared),
        sansClock(computeImpactedTests(root, changed, opts)),
        changed.join(','),
      )
    }
  })

  test('dynamic import(), barrel export * from, template-import prefix, and path-literal spawn edges', t => {
    const root = makeFixture(t)
    assert.ok(scoped(root, ['src/dyn-target.ts']).closureTests.includes('tests/dynamic.test.ts'))
    assert.ok(scoped(root, ['src/barrel/inner.ts']).closureTests.includes('tests/barrel.test.ts'))
    assert.ok(scoped(root, ['src/plugins/p1.ts']).closureTests.includes('tests/template.test.ts'))
    // join(REPO_ROOT, 'src', 'spawned.ts') -> spawned.ts -> spawned-dep.ts: the spawned file's imports run too.
    assert.ok(scoped(root, ['src/spawned-dep.ts']).closureTests.includes('tests/spawner.test.ts'))
  })

  test('a test walking a directory named with a trailing slash (new URL(dir/, import.meta.url)) observes its files', t => {
    const root = makeFixture(t)
    write(root, 'src/walked/one.ts', 'export const one = 1\n')
    write(
      root,
      'tests/dir-walker.test.ts',
      T(
        "import { readdirSync } from 'node:fs'\nimport { fileURLToPath } from 'node:url'\nconst DIR = fileURLToPath(new URL('../src/walked/', import.meta.url))\nvoid readdirSync(DIR)",
      ),
    )
    assert.ok(scoped(root, ['src/walked/one.ts']).closureTests.includes('tests/dir-walker.test.ts'))
  })

  test('type-only imports, comments, and import text inside string fixtures add no edges or errors', t => {
    const root = makeFixture(t)
    const r = scoped(root, ['src/typeonly.ts'])
    assert.equal(
      r.closureTests.includes('tests/typeonly.test.ts'),
      false,
      'import type is erased at runtime',
    )
    // The unresolvable `../src/does-not-exist.ts` lives inside a template literal: not a graph error.
    assert.equal(
      scoped(root, ['src/c.ts']).closureTests.includes('tests/string-fixture.test.ts'),
      false,
    )
  })

  test('a changed test file selects itself; allowlisted docs scope without a closure', t => {
    const root = makeFixture(t)
    assert.ok(
      scoped(root, ['tests/filler-19.test.ts']).selectedTests.includes('tests/filler-19.test.ts'),
    )
    write(root, 'docs/guide.md', '# guide\n')
    const doc = scoped(root, ['docs/guide.md'])
    assert.deepEqual(doc.closureTests, [])
  })
})

describe('URL-folded dynamic imports and the fail-closed kernel-dependency closure (hermetic fixture)', () => {
  test('a folded new URL(lit, import.meta.url) import is a concrete edge, not an opaque source (telemetry)', t => {
    const root = makeFixture(t)
    write(root, 'scripts/lib/url-target.mts', 'export const u = 1\n')
    write(
      root,
      'scripts/url-loader.mts',
      "const HREF = new URL('./lib/url-target.mts', import.meta.url).href\nawait import(HREF)\n",
    )
    write(root, 'tests/url-loader.test.ts', T("import '../scripts/url-loader.mts'"))
    const r = scoped(root, ['scripts/lib/url-target.mts'])
    assert.ok(r.closureTests.includes('tests/url-loader.test.ts'), r.closureTests.join(','))
    assert.deepEqual(
      r.opaqueTests,
      ['tests/opaque.test.ts'],
      'only the env-valued import stays opaque',
    )
    assert.ok(r.telemetry.urlResolvedEdges > 0, JSON.stringify(r.telemetry))
    assert.equal(r.telemetry.opaqueScriptSources, 0)
    write(
      root,
      'scripts/env-loader.mts',
      'await import(process.env.KOVO_FIXTURE_MODULE as string)\n',
    )
    write(root, 'tests/env-loader.test.ts', T("import '../scripts/env-loader.mts'"))
    const env = scoped(root, ['src/c.ts'])
    assert.equal(
      env.telemetry.opaqueScriptSources,
      1,
      'a genuine runtime value stays opaque (fail closed)',
    )
    assert.ok(env.opaqueTests.includes('tests/env-loader.test.ts'))
    // A caller-supplied specifier (exported loader parameter) is unbounded: no call site is proven literal.
    write(root, 'scripts/param-loader.mts', 'export const load = (name: string) => import(name)\n')
    write(
      root,
      'tests/param-loader.test.ts',
      T("import { load } from '../scripts/param-loader.mts'\nvoid load"),
    )
    const param = scoped(root, ['src/c.ts'])
    assert.equal(
      param.telemetry.opaqueScriptSources,
      2,
      'a caller-supplied loader stays opaque (fail closed)',
    )
    assert.ok(param.opaqueTests.includes('tests/param-loader.test.ts'))
  })

  test('a non-kernel edit keeps the kernel-parity-pin spine but skips other kernel suites; every kernel dependency selects all', t => {
    const root = makeFixture(t)
    write(root, 'tests/kernel-other.test.ts', T(''))
    write(root, 'tests/arch-w4c1-kernel-purity.test.ts', T(''))
    const plain = scoped(root, ['src/c.ts'])
    assert.equal(plain.kernelTouched, false, plain.reason)
    for (const k of ['tests/arch-w4c1-kernel-purity.test.ts', 'tests/kernel-other.test.ts'])
      assert.equal(
        plain.selectedTests.includes(k),
        false,
        `${k} is kernel-lane only: ${plain.reason}`,
      )
    assert.ok(
      plain.selectedTests.includes('tests/kernel-parity-pin.test.ts'),
      'spine: kernel-parity-pin',
    )
    const lanes: Array<[string, Parameters<typeof computeImpactedTests>[2]]> = [
      ['default', { env: {} }],
      ['pre-enqueue-closure', { env: {}, kernelScope: 'pre-enqueue-closure' }],
      [
        'advisory pre-enqueue',
        {
          env: {},
          kernelScope: 'pre-enqueue-closure',
          preEnqueue: { blocksIndirectImpact: () => true },
        },
      ],
    ]
    for (const [lane, opts] of lanes) {
      for (const dep of ['src/kdep.ts', 'src/pkdep.ts', 'src/server/proof-kernel/pk.ts']) {
        const r = computeImpactedTests(root, [dep], opts)
        assert.equal(r.mode, 'scoped', `${lane} ${dep}: ${r.reason}`)
        assert.match(r.reason, /kernel-dependency file\(s\)/, `${lane} ${dep}`)
        for (const k of ['tests/kernel-other.test.ts', 'tests/arch-w4c1-kernel-purity.test.ts'])
          assert.ok(r.selectedTests.includes(k), `${lane} ${dep} selects ${k}`)
      }
    }
    const manifest = computeImpactedTests(root, ['src/server/kernel/core.ts'], {
      env: {},
      kernelScope: 'pre-enqueue-closure',
    })
    assert.ok(manifest.selectedTests.includes('tests/kernel-other.test.ts'), manifest.reason)
  })

  test('an opaque file inside the kernel closure makes every change a kernel dependency (fail closed)', t => {
    const root = makeFixture(t)
    write(root, 'tests/kernel-other.test.ts', T(''))
    write(
      root,
      'src/pkdep.ts',
      'export const pd = await import(process.env.KOVO_FIXTURE_MODULE as string)\n',
    )
    const r = scoped(root, ['src/c.ts'])
    assert.ok(r.selectedTests.includes('tests/kernel-other.test.ts'), r.reason)
    assert.match(r.reason, /kernel-dependency/)
  })
})

describe('computeImpactedTests fail-closed triggers', () => {
  const cases: Array<[string, string[], RegExp]> = [
    ['confirmation-kernel manifest file', ['src/server/kernel/core.ts'], /confirmation-kernel/],
    ['src/server/execution.ts', ['src/server/execution.ts'], /execution hub/],
    ['scripts/**/*.sh', ['scripts/sim-gate.sh'], /non-TS script, shell, or config/],
    ['package.json', ['package.json'], /package manifest/],
    ['package-lock.json', ['package-lock.json'], /package manifest/],
    ['tsconfig.json', ['tsconfig.json'], /TypeScript config/],
    ['tests/QUARANTINE.json', ['tests/QUARANTINE.json'], /quarantine ledger/],
    ['tests/parity/**', ['tests/parity/corpus/case.json'], /parity corpus/],
    ['.github/**', ['.github/workflows/verify.yml'], /CI config/],
    ['non-code under src/', ['src/skills/guide.md'], /non-code file/],
    ['deleted code file', ['src/gone.ts'], /deleted\/missing/],
    ['path outside allowlist', ['benchmarks/x.ts'], /outside graph-scoping allowlist/],
    [
      'mixed: one trigger among scoped files',
      ['src/c.ts', 'src/server/execution.ts'],
      /execution hub/,
    ],
    ['empty change list', [], /empty changed-file list/],
  ]
  for (const [label, changed, reason] of cases) {
    test(`${label} forces FULL`, t => {
      const root = makeFixture(t)
      const r = computeImpactedTests(root, changed, { env: {} })
      assert.equal(r.mode, 'full', `${label}: ${r.reason}`)
      assert.match(r.reason, reason)
      assert.deepEqual(r.selectedTests, [])
    })
  }

  test('KOVO_GATE_FULL=1 and forceFull force FULL', t => {
    const root = makeFixture(t)
    assert.equal(
      computeImpactedTests(root, ['src/c.ts'], { env: { KOVO_GATE_FULL: '1' } }).mode,
      'full',
    )
    assert.equal(
      computeImpactedTests(root, ['src/c.ts'], { env: {}, forceFull: true }).mode,
      'full',
    )
  })

  test('impacted closure above 40% of fast tests forces FULL (and the ratio is configurable)', t => {
    const root = makeFixture(t)
    const r = computeImpactedTests(root, ['src/hub.ts'], { env: {} })
    assert.equal(r.mode, 'full')
    assert.match(r.reason, /impacted closure 14\/34 .* exceeds 40%/)
    assert.equal(
      computeImpactedTests(root, ['src/hub.ts'], { env: {}, maxClosureRatio: 0.5 }).mode,
      'scoped',
    )
  })

  test('an unresolved real import makes only its file opaque; a malformed kernel manifest fails closed', t => {
    const root = makeFixture(t)
    write(root, 'tests/broken.test.ts', T("import { nope } from '../src/nope.ts'\nvoid nope"))
    const broken = computeImpactedTests(root, ['src/c.ts'], { env: {} })
    assert.equal(broken.mode, 'scoped', broken.reason)
    assert.ok(broken.opaqueTests.includes('tests/broken.test.ts'), broken.reason)
    rmSync(join(root, 'tests/broken.test.ts'))
    write(root, 'scripts/kernel-manifest.json', '{not json')
    const bad = computeImpactedTests(root, ['src/c.ts'], { env: {} })
    assert.equal(bad.mode, 'full')
    assert.match(bad.reason, /graph builder error/)
  })
})

/** Storage / boundary layers are graph-scoped through their importers (no whole-layer FULL rule). */
describe('computeImpactedTests storage / boundary layers', () => {
  for (const file of ['src/server/boundary/auth.ts', 'src/server/storage/repo.ts']) {
    test(`${file} is scoped: its importer joins, an unrelated suite does not`, t => {
      const root = makeFixture(t)
      write(root, 'tests/layer-user.test.ts', T(`import * as m from '../${file}'\nvoid m`))
      for (const r of [
        scoped(root, [file]),
        computeImpactedTests(root, [file], { env: {}, kernelScope: 'pre-enqueue-closure' }),
      ]) {
        assert.equal(r.mode, 'scoped', r.reason)
        assert.ok(r.closureTests.includes('tests/layer-user.test.ts'), r.reason)
        assert.equal(r.selectedTests.includes('tests/transitive.test.ts'), false)
        assert.match(r.reason, /graph-scoped: .*; dir-root safety \d+/)
      }
    })
  }

  test('a suite walking the changed directory root joins as the dir-root safety set', t => {
    const root = makeFixture(t)
    write(
      root,
      'tests/layer-walk.test.ts',
      T(
        "import { readdirSync } from 'node:fs'\nexport const w = readdirSync('src/server/boundary')",
      ),
    )
    const r = scoped(root, ['src/server/boundary/auth.ts'])
    assert.ok(r.selectedTests.includes('tests/layer-walk.test.ts'), r.reason)
    assert.match(r.reason, /dir-root safety 1/)
  })
})

/** Ordinary `scripts/**` code is graph-scoped (shell-invoked scripts too); shell/JSON and gate machinery stay FULL. */
describe('computeImpactedTests scripts/** scoping', () => {
  function scriptsFixture(t: { after: (fn: () => void) => void }): string {
    const root = makeFixture(t)
    write(root, 'scripts/lib/upper-bound-cases.ts', 'export const cases = 1\n')
    write(
      root,
      'scripts/bench-trajectory-digest.mts',
      "import { cases } from './lib/upper-bound-cases.ts'\nconsole.log(cases)\n",
    )
    write(root, 'scripts/lib/shell-run.mts', 'console.log(1)\n')
    write(
      root,
      'scripts/sim-driver.sh',
      '#!/usr/bin/env bash\nnode "$ROOT/scripts/lib/shell-run.mts"\n',
    )
    write(root, 'scripts/sim-outer.sh', '#!/usr/bin/env bash\nbash scripts/sim-driver.sh\n')
    write(root, 'tests/sim-outer.test.ts', T("export const sh = 'scripts/sim-outer.sh'"))
    write(
      root,
      'tests/upper-user.test.ts',
      T("import { cases } from '../scripts/lib/upper-bound-cases.ts'\nvoid cases"),
    )
    for (const f of [
      'scripts/run-fast-tests.mjs',
      'scripts/lib/test-impact.ts',
      'scripts/lib/gate-graph-select.mts',
      'scripts/check-x.ts',
    ]) {
      write(root, f, 'export const g = 1\n')
    }
    write(root, 'scripts/worker-gate.sh', '#!/usr/bin/env bash\n')
    write(root, 'scripts/size-baseline.json', '{}\n')
    write(
      root,
      'tests/digest.test.ts',
      T(
        "import { join } from 'node:path'\nexport const s = join(process.cwd(), 'scripts', 'bench-trajectory-digest.mts')",
      ),
    )
    return root
  }

  test('standalone leaf scripts are graph-scoped through their importing/spawning suites', t => {
    const root = scriptsFixture(t)
    for (const leaf of [
      'scripts/bench-trajectory-digest.mts',
      'scripts/lib/upper-bound-cases.ts',
    ]) {
      const r = scoped(root, [leaf])
      assert.ok(
        r.closureTests.includes('tests/digest.test.ts'),
        `${leaf}: ${r.closureTests.join(',')}`,
      )
      assert.equal(r.selectedTests.includes('tests/filler-00.test.ts'), false)
    }
  })

  test('a scripts/lib tooling file is scoped to its importers and spawners only', t => {
    const root = scriptsFixture(t)
    const r = scoped(root, ['scripts/lib/upper-bound-cases.ts'])
    for (const want of ['tests/digest.test.ts', 'tests/upper-user.test.ts'])
      assert.ok(r.closureTests.includes(want), r.reason)
    assert.equal(r.selectedTests.includes('tests/sim-outer.test.ts'), false)
    // A check-* script outside the selection machinery is ordinary graph-scoped code now.
    assert.equal(scoped(root, ['scripts/check-x.ts']).mode, 'scoped')
  })

  test('a shell-invoked script selects the suites spawning its entrypoint (transitively), never FULL', t => {
    const r = scoped(scriptsFixture(t), ['scripts/lib/shell-run.mts'])
    assert.ok(r.closureTests.includes('tests/sim-outer.test.ts'), r.reason)
    assert.equal(r.selectedTests.includes('tests/digest.test.ts'), false)
    assert.match(
      r.reason,
      /via shell\/npm entrypoint\(s\): scripts\/sim-driver\.sh, scripts\/sim-outer\.sh$/,
    )
  })

  const fullCases: Array<[string, RegExp]> = [
    ['scripts/worker-gate.sh', /gate selection machinery/],
    ['scripts/run-fast-tests.sh', /gate selection machinery/],
    ['scripts/size-baseline.json', /non-TS script, shell, or config/],
    ['scripts/run-fast-tests.mjs', /gate selection machinery/],
    ['scripts/lib/test-impact.ts', /gate selection machinery/],
    ['scripts/lib/gate-graph-select.mts', /gate selection machinery/],
    ['scripts/lib/deleted.mts', /deleted\/missing/],
  ]
  for (const [file, reason] of fullCases) {
    test(`${file} still forces FULL`, t => {
      const r = computeImpactedTests(scriptsFixture(t), [file], { env: {} })
      assert.equal(r.mode, 'full', r.reason)
      assert.match(r.reason, reason)
    })
  }

  test('CLI (real process): leaf script scoped, gate tooling FULL', t => {
    const root = scriptsFixture(t)
    const cli = (changed: string): ImpactResult => {
      const res = spawnSync(
        process.execPath,
        [join(REPO_ROOT, 'scripts/lib/test-impact.ts'), '--root', root, '--changed', changed],
        {
          encoding: 'utf8',
          env: { ...process.env, KOVO_GATE_FULL: '0' },
        },
      )
      assert.equal(res.status, 0, res.stderr)
      return JSON.parse(res.stdout) as ImpactResult
    }
    assert.equal(cli('scripts/bench-trajectory-digest.mts').mode, 'scoped')
    assert.equal(cli('scripts/run-fast-tests.mjs').mode, 'full')
  })
})

describe('worker-gate.sh legacy graph options', () => {
  function gateRepo(
    t: { after: (fn: () => void) => void },
    changedPath: string,
  ): { repo: string; base: string } {
    const repo = makeFixture(t)
    mkdirSync(join(repo, 'scripts/lib'), { recursive: true })
    copyFileSync(join(REPO_ROOT, 'scripts/worker-gate.sh'), join(repo, 'scripts/worker-gate.sh'))
    // Symlinked: the selector lazily loads its sibling URL/barrel folder (and the parser) from the real tree.
    symlinkSync(
      join(REPO_ROOT, 'scripts/lib/test-impact.ts'),
      join(repo, 'scripts/lib/test-impact.ts'),
    )
    symlinkSync(
      join(REPO_ROOT, 'scripts/lib/gate-graph-select.mts'),
      join(repo, 'scripts/lib/gate-graph-select.mts'),
    )
    symlinkSync(
      join(REPO_ROOT, 'scripts/lib/gate-lane-plan.mts'),
      join(repo, 'scripts/lib/gate-lane-plan.mts'),
    )
    write(repo, 'package.json', '{ "type": "module" }\n')
    write(repo, '.gitignore', '/.kovo/\n') // as in the real repo: the repo-guard cache is not a changed file
    const git = (...args: string[]): string =>
      execFileSync('git', args, { cwd: repo, encoding: 'utf8' }).trim()
    git('init', '-q', '-b', 'main')
    git('config', 'user.email', 'test-impact@example.invalid')
    git('config', 'user.name', 'Test Impact')
    git('add', '-A')
    git('commit', '-q', '-m', 'base')
    const base = git('rev-parse', 'HEAD')
    git('checkout', '-q', '-b', 'feat/change')
    write(repo, changedPath, 'export const changed = 2\n')
    git('commit', '-q', '-am', 'edit leaf')
    return { repo, base }
  }

  function plan(
    repo: string,
    base: string,
    args: string[],
    env: Record<string, string> = {},
  ): Record<string, unknown> {
    const res = spawnSync('bash', ['scripts/worker-gate.sh', '--print-plan', ...args], {
      cwd: repo,
      encoding: 'utf8',
      env: {
        ...process.env,
        KOVO_GATE_BASE_REF: base,
        KOVO_GATE_FULL: '0',
        KOVO_GATE_GRAPH_SCOPE: '0',
        KOVO_MERGE_STREAM_BASE: '',
        ...env,
      },
    })
    assert.equal(res.status, 0, res.stderr)
    return JSON.parse(res.stdout) as Record<string, unknown>
  }

  test('code diffs select the same graph plan with or without legacy graph options', t => {
    const { repo, base } = gateRepo(t, 'src/c.ts')
    const def = plan(repo, base, [])
    assert.equal(def.mode, 'graph', String(def.reason))
    assert.match(String(def.reason), /^gate graph-scoped: /)

    for (const [args, env] of [
      [['--scope=graph'], {}],
      [['--scope', 'graph'], {}],
      [[], { KOVO_GATE_GRAPH_SCOPE: '1' }],
    ] as const) {
      assert.deepEqual(plan(repo, base, [...args], { ...env }), def)
    }

    const forced = plan(repo, base, ['--scope=graph'], { KOVO_GATE_FULL: '1' })
    assert.equal(forced.mode, 'full')
    assert.match(String(forced.reason), /forced full gate/)
  })

  test('a storage diff takes the graph lane with the legacy graph option', t => {
    const { repo, base } = gateRepo(t, 'src/server/storage/repo.ts')
    const p = plan(repo, base, ['--scope=graph'])
    assert.equal(p.mode, 'graph', String(p.reason))
    assert.equal(p.fastTestMode, 'scoped')
    assert.match(String(p.reason), /^gate graph-scoped: /)
  })
})
