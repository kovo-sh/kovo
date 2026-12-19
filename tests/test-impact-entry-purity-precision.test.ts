/**
 * Test-impact over-selection fixes (PERF-10X-NEXT: a), each pinned with its fail-closed counterpart:
 *   1. shell/npm entrypoints: `#` comments, help text, and non-`scripts` package.json fields never seed; a real
 *      invocation (path, interpreter operand, `source`, npm `scripts` value) still does, transitively;
 *   2. `declarationOnly`: `Object.freeze` / `Object.keys` arguments and same-file pure `const` data are pure, while
 *      callbacks, accessors, imports, shadowed builtins, and `const` cycles still fail closed;
 *   3. repo guards: the default move-ledger drop-in dir folds to `scripts/path-moves.d` (no repo-root walk), and a
 *      spawned script's literal `import()` is scanned like a static import while a computed one stays unknown.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import ts from 'typescript-v6'
import { declarationOnly } from '../scripts/lib/test-impact-barrel-symbols.mts'
import { repoGuardTests } from '../scripts/lib/test-impact-repo-guards.mts'
import { shellEntries, shellEntrySeeds } from '../scripts/lib/test-impact-shell-entries.ts'
import { makeFixture, REPO_ROOT, T, write } from './helpers/test-impact-fixture.ts'

type After = { after: (fn: () => void) => void }

function tempRoot(t: After): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-ti-entry-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return root
}

describe('shell/npm entrypoint seeds: executing text only', () => {
  const seedsOf = (t: After, files: Record<string, string>, changed: string): string[] => {
    const root = tempRoot(t)
    for (const [rel, text] of Object.entries(files)) write(root, rel, text)
    return shellEntrySeeds(shellEntries(root), changed)
  }

  test('comments, echo/help text, and case arms naming a script never seed it', t => {
    const seeds = seedsOf(
      t,
      {
        'scripts/target.mjs': 'console.log(1)\n',
        'scripts/commented.sh':
          '#!/usr/bin/env bash\n# target.mjs runs elsewhere (see scripts/target.mjs)\n' +
          'echo "re-run target.mjs by hand"\nrun() { :; } # scripts/target.mjs\n' +
          'case "$1" in target.mjs) w=1 ;; esac\n',
        'package.json': JSON.stringify({
          description: 'runs scripts/target.mjs',
          scripts: { lint: 'echo lint' },
        }),
      },
      'scripts/target.mjs',
    )
    assert.deepEqual(seeds, [])
  })

  test('path, interpreter-operand, and source invocations seed, transitively through npm scripts', t => {
    const seeds = seedsOf(
      t,
      {
        'scripts/target.mjs': 'console.log(1)\n',
        'scripts/lib/target.sh': ':\n',
        'scripts/by-path.sh': 'node "$ROOT/scripts/target.mjs" --x # trailing comment\n',
        'scripts/by-operand.sh': 'cd scripts && node --no-warnings target.mjs\n',
        'scripts/by-source.sh': 'source lib/target.sh\n',
        'scripts/outer.sh': 'bash "$(dirname "$0")/by-operand.sh"\n',
        'package.json': JSON.stringify({ scripts: { gate: 'bash scripts/outer.sh' } }),
      },
      'scripts/target.mjs',
    )
    assert.deepEqual(seeds, [
      'package.json',
      'scripts/by-operand.sh',
      'scripts/by-path.sh',
      'scripts/outer.sh',
    ])
    assert.deepEqual(
      seedsOf(t, { 'scripts/by-source.sh': 'source lib/target.sh\n' }, 'scripts/lib/target.sh'),
      ['scripts/by-source.sh'],
    )
  })

  test('a quoted `#` is not a comment; npm `bin` values count as entrypoints', t => {
    const seeds = seedsOf(
      t,
      {
        'scripts/target.mjs': '',
        'scripts/quoted.sh': 'echo "# not a comment" && node scripts/target.mjs\n',
        'package.json': JSON.stringify({ bin: { tool: './scripts/target.mjs' } }),
      },
      'scripts/target.mjs',
    )
    assert.deepEqual(seeds, ['package.json', 'scripts/quoted.sh'])
  })

  test('test-impact CLI (real process): a comment-only mention seeds nothing, a real runner still does', t => {
    const root = makeFixture(t)
    const cacheDir = tempRoot(t)
    write(root, 'scripts/target.mjs', 'console.log(1)\n')
    write(root, 'scripts/mentions.sh', '# scripts/target.mjs is the entry\necho "target.mjs"\n')
    write(root, 'package.json', JSON.stringify({ description: 'scripts/target.mjs', scripts: {} }))
    const select = () => {
      const cli = spawnSync(
        process.execPath,
        [
          join(REPO_ROOT, 'scripts/lib/test-impact.ts'),
          '--root',
          root,
          '--changed',
          'scripts/target.mjs',
        ],
        {
          encoding: 'utf8',
          env: {
            ...process.env,
            KOVO_GATE_FULL: '0',
            KOVO_CACHE_DIR: cacheDir,
            KOVO_FAST_TEST_JOBS: '2',
          },
          timeout: 30_000,
        },
      )
      assert.equal(cli.status, 0, cli.stderr)
      return JSON.parse(cli.stdout) as { mode: string; reason: string }
    }
    const quiet = select()
    assert.equal(quiet.mode, 'scoped', quiet.reason)
    assert.doesNotMatch(quiet.reason, /via shell\/npm entrypoint/)
    write(root, 'scripts/runner.sh', 'node scripts/target.mjs\n')
    const run = select()
    assert.match(run.reason, /via shell\/npm entrypoint\(s\): scripts\/runner\.sh/)
  })
})

describe('declarationOnly: Object.freeze and same-file pure const data', () => {
  const declOnly = (src: string): boolean =>
    declarationOnly(ts.createSourceFile('m.ts', src, ts.ScriptTarget.Latest, true))

  test('frozen budgets over consts, imports, and nested freezes are declaration-only', () => {
    for (const src of [
      'const MAX = 4\nexport const B = Object.freeze({ max: MAX, nested: Object.freeze({ n: MAX * 2 }) })\n',
      "import { fn } from './x.ts'\nexport const HOST = Object.freeze({ fn, label: 'x' })\n",
      "const A = 'a'\nconst B = 'b'\nexport const S = new Set([A, B])\n",
      'const T = Object.freeze({ a: 1, b: 2 })\nexport const V = new Set(Object.values(T))\n',
      "import { TABLE } from './x.ts'\nexport const K = new Set(Object.keys(TABLE))\n",
      "export const W = new Set('a b c'.split(' '))\n",
      'const XS = [1, 2]\nexport const F = Object.freeze(XS)\n',
    ])
      assert.equal(declOnly(src), true, src)
  })

  test('effects, accessors, imported data, shadowed builtins, and const cycles still fail closed', () => {
    for (const src of [
      "import { register } from './x.ts'\nexport const B = Object.freeze({ id: register() })\n",
      'const T = { get a() { return globalThis.x = 1 } }\nexport const V = new Set(Object.values(T))\n',
      'const O = { toString() { return String(globalThis.y = 1) } }\nexport const S = String(O)\n',
      "import { XS } from './x.ts'\nexport const S = new Set(XS)\n",
      "import { XS } from './x.ts'\nexport const V = Object.values(XS)\n",
      "import { evil } from './x.ts'\nconst Object = evil\nexport const B = Object.freeze({ a: 1 })\n",
      'const A = [B]\nconst B = [A]\nexport const S = new Set(A)\n',
      'let N = 1\nexport const S = new Set([N])\n',
    ])
      assert.equal(declOnly(src), false, src)
  })
})

describe('repo guards: literal ledger dir and literal dynamic imports', () => {
  /** The guard scan of a committed fixture (git-versioned, so directory edges select instead of guarding). */
  const scan = (t: After, files: Record<string, string>) => {
    const root = makeFixture(t)
    const cacheDir = tempRoot(t)
    for (const [rel, text] of Object.entries(files)) write(root, rel, text)
    const git = (...args: string[]) =>
      execFileSync('git', ['-C', root, ...args], { stdio: 'ignore' })
    git('init', '-q')
    git('add', '-A')
    git('-c', 'user.name=t', '-c', 'user.email=t@example.invalid', 'commit', '-qm', 'fixture')
    return repoGuardTests(root, {
      ...process.env,
      KOVO_CACHE_DIR: cacheDir,
      KOVO_FAST_TEST_JOBS: '2',
    })
  }

  test('loadRepoMoveLedger folds to the scripts/path-moves.d edge, never a repo-root walk', t => {
    const g = scan(t, {
      'scripts/lib/path-aliases.ts': readFileSync(
        join(REPO_ROOT, 'scripts/lib/path-aliases.ts'),
        'utf8',
      ),
      'scripts/path-moves.json': '{"version":1,"moves":[]}\n',
      'scripts/path-moves.d/a.json': '{"version":1,"moves":[]}\n',
      'tests/ledger.test.ts': T(
        "import { loadRepoMoveLedger } from '../scripts/lib/path-aliases.ts'\n" +
          'void loadRepoMoveLedger(process.cwd())',
      ),
    })
    assert.ok(!g.tests.includes('tests/ledger.test.ts'), `a repo guard: ${g.tests.join(', ')}`)
    const edges = g.edges.get('tests/ledger.test.ts') ?? []
    assert.ok(
      edges.some(([p, k]) => p === 'scripts/path-moves.d' && k === 'directory'),
      JSON.stringify(edges),
    )
  })

  test("a spawned script's literal import() is scanned; a computed one keeps the test always-on", t => {
    const spawnTest = (entry: string): string =>
      T(
        "import { execFileSync } from 'node:child_process'\n" +
          `export const run = () => execFileSync(process.execPath, ['${entry}'], { cwd: process.cwd() })`,
      )
    const g = scan(t, {
      'scripts/lib/dyn-dep.mts': 'export const v = 1\n',
      'scripts/dyn-literal.mts':
        "const fs = await import('node:fs')\nconst m = await import('./lib/dyn-dep.mts')\nconsole.log(m.v, fs)\n",
      'scripts/dyn-computed.mts': 'const m = await import(process.argv[2])\nconsole.log(m)\n',
      'tests/dyn-literal.test.ts': spawnTest('scripts/dyn-literal.mts'),
      'tests/dyn-computed.test.ts': spawnTest('scripts/dyn-computed.mts'),
    })
    assert.ok(!g.tests.includes('tests/dyn-literal.test.ts'), `a repo guard: ${g.tests.join(', ')}`)
    assert.ok(
      (g.edges.get('tests/dyn-literal.test.ts') ?? []).some(
        ([p, k]) => p === 'scripts/lib/dyn-dep.mts' && k === 'import',
      ),
    )
    assert.ok(g.tests.includes('tests/dyn-computed.test.ts'))
  })
})
