/**
 * Test-impact over-selection fixes (PERF-10X-NEXT: a), each pinned with its fail-closed counterpart:
 *   1. shell/npm entrypoints: `#` comments, help text, and non-`scripts` package.json fields never seed; a real
 *      invocation (path, interpreter operand, `source`, npm `scripts` value) still does, transitively;
 *   2. repo guards: the default move-ledger drop-in dir folds to `scripts/path-moves.d` (no repo-root walk), and a
 *      spawned script's literal `import()` is scanned like a static import while a computed one stays unknown;
 *   3. path literals (`test-impact-literal-use.mts`, `test-impact-named-edges.mts`): a name that is only compared, or only
 *      looked up in a table, reads nothing; its twin that can reach a path function keeps its edge.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { buildImportGraph, type ImportGraph } from '../scripts/lib/test-impact-graph.ts'
import { withNamedEdges } from '../scripts/lib/test-impact-named-edges.mts'
import { repoGuardTests } from '../scripts/lib/test-impact-repo-guards.mts'
import { walkLinks } from '../scripts/lib/test-impact-links.mts'
import { shellRuns } from '../scripts/lib/test-impact-shell-entries.ts'
import { impact, makeFixture, REPO_ROOT, T, write } from './helpers/test-impact-fixture.ts'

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
    const runs = shellRuns(root, files[changed] === undefined ? [changed] : [])
    return [...walkLinks(f => runs.get(f) ?? [], [changed]).keys()].slice(1).sort()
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

const refs = (m: ReadonlyMap<string, ReadonlySet<string>>, key: string): string[] =>
  [...(m.get(key) ?? [])].sort()

/** The graph of a fixture holding `files`, from the suite importing each of them. */
function graphOf(t: After, files: Record<string, string>, ghosts: string[] = []): ImportGraph {
  const root = makeFixture(t)
  for (const [rel, text] of Object.entries(files)) write(root, rel, text)
  return buildImportGraph(root, Object.keys(files), new Set(ghosts), true)
}

describe('a bare relative prefix', () => {
  const FILE = 'packages/tool/src/a.mjs'
  const readsFolder = (t: After, body: string, file = FILE): boolean => {
    const g = graphOf(t, { [file]: body })
    const dir = file.slice(0, file.lastIndexOf('/', file.lastIndexOf('/') - 1))
    const read = [g.runtimeDirRefs, g.dirRefs].some(m => refs(m, dir).includes(file))
    assert.equal(refs(g.namedDirRefs, dir).includes(file), !read, 'a dropped edge is recorded')
    return read
  }

  for (const [name, body] of [
    ['startsWith', "export const up = rel => rel !== '..' && !rel.startsWith('../')\n"],
    ['includes', "export const up = rel => rel.includes('../')\n"],
    ['endsWith', "export const up = rel => rel.endsWith('../')\n"],
    ['===', "export const up = rel => rel === '../'\n"],
    ['switch case', "export const up = r => { switch (r) { case '../': return 1 } return 0 }\n"],
    ['a private const', "const UP = '../'\nexport const up = r => r.startsWith(UP)\n"],
    [
      'a private list',
      "const UP = ['../']\nexport const up = r => UP.some(u => r.startsWith(u))\n",
    ],
  ] as const)
    test(`only compared (${name}) reads no folder`, t => assert.equal(readsFolder(t, body), false))

  for (const [name, body] of [
    ['join', "export const d = join(import.meta.dirname, '../')\n"],
    ['resolve', "export const d = resolve(import.meta.dirname, '../')\n"],
    ['new URL', "export const d = new URL('../', import.meta.url)\n"],
    ['readdir', "export const d = readdirSync('../')\n"],
    [
      'a const that is joined',
      "const UP = '../'\nexport const d = join(import.meta.dirname, UP)\n",
    ],
    ['an exported const', "export const UP = '../'\n"],
    ['a let the graph cannot follow', "let up = '../'\nexport const d = r => r.startsWith(up)\n"],
    ['a returned value', "export const d = deep => (deep ? '../' : '')\n"],
    ['a call it does not know', "export const d = walk('../')\n"],
    [
      'compared once, joined once',
      "export const d = r => (r.startsWith('../') ? r : join(r, '../'))\n",
    ],
  ] as const)
    test(`${name} keeps the folder edge`, t => assert.equal(readsFolder(t, body), true))

  test('the rule holds for a test file too', t => {
    const file = 'tests/sim/prefix.test.ts'
    assert.equal(
      readsFolder(t, T("export const up = (r: string) => r.startsWith('../')"), file),
      false,
    )
    assert.equal(readsFolder(t, T("export const d = join(import.meta.dirname, '../')"), file), true)
  })

  test('a compared folder that has a name keeps its edge', t => {
    const g = graphOf(t, { [FILE]: "export const own = r => r.startsWith('src/plugins/')\n" })
    assert.deepEqual(refs(g.runtimeDirRefs, 'src/plugins'), [FILE])
  })
})

describe('a lookup table keyed by file name', () => {
  const TABLE = 'scripts/lib/table.mts'
  const LISTED = 'src/spawned.ts'
  const table = (head: string): string =>
    `${head} REVIEWED: Record<string, string> = { '${LISTED}': 'reviewed', 'src/plugins/': 'tree' }\n` +
    'export const why = (f: string) => (Object.hasOwn(REVIEWED, f) ? REVIEWED[f] : undefined)\n'

  test('a key makes no edge; a real import of the same file does', t => {
    const named = graphOf(t, { [TABLE]: table('const') })
    assert.deepEqual([...named.forward.get(TABLE)!], [])
    assert.deepEqual(refs(named.named, TABLE), [LISTED])
    assert.deepEqual(refs(named.runtimeDirRefs, 'src/plugins'), [])
    const real = graphOf(t, { [TABLE]: `import '../../${LISTED}'\n${table('const')}` })
    assert.deepEqual([...real.forward.get(TABLE)!], [[LISTED, 'import']])
    assert.deepEqual(refs(real.named, TABLE), [])
  })

  test('a table other modules can read, or whose keys are listed, keeps its edges', t => {
    const listed = `${table('const')}export const all = () => Object.keys(REVIEWED)\n`
    for (const text of [table('export const'), listed]) {
      const g = graphOf(t, { [TABLE]: text })
      assert.deepEqual([...g.forward.get(TABLE)!], [[LISTED, 'path']])
      assert.deepEqual(refs(g.runtimeDirRefs, 'src/plugins'), [TABLE])
    }
  })

  test('a changed listed file selects no suite of the table; a deleted or moved one still does', t => {
    const root = makeFixture(t)
    write(root, TABLE, table('const'))
    write(
      root,
      'tests/table.test.ts',
      T("import { why } from '../scripts/lib/table.mts'\nvoid why"),
    )
    write(root, 'tests/uses.test.ts', T(`import '../${LISTED}'`))
    const select = () => impact(root, [LISTED])
    const kept = select()
    assert.ok(kept.selectedTests.includes('tests/uses.test.ts'), kept.reason)
    assert.ok(!kept.selectedTests.includes('tests/table.test.ts'), kept.reason)
    rmSync(join(root, LISTED))
    const gone = select()
    assert.ok(gone.selectedTests.includes('tests/table.test.ts'), gone.reason)
  })
})

describe('the folder of a gate rule', () => {
  const RULE = 'scripts/rules/no-x.mts'
  const CHECK = 'scripts/check-rules.mts'
  const gate = (script: string): string =>
    `static_check() {\n  STATIC_SPECS+=("$(printf '%s\\t' "$@")")\n}\nstatic_check "rules" node ${script}\n`
  const files = {
    'scripts/worker-gate.sh': gate(CHECK),
    'scripts/run-static-checks.ts':
      'export const run = async (script: string) => (await import(script)).main()\n',
    [CHECK]:
      "import { readdirSync } from 'node:fs'\n" +
      "import { join } from 'node:path'\n" +
      "import { fileURLToPath, pathToFileURL } from 'node:url'\n" +
      "const RULES = fileURLToPath(new URL('./rules/', import.meta.url))\n" +
      "export const OWN = 'packages/tool/assets'\n" +
      'export async function main() {\n' +
      '  for (const n of readdirSync(RULES)) await import(pathToFileURL(join(RULES, n)).href)\n' +
      '}\n',
    [RULE]: "export const SCOPE = 'packages/tool/src'\nexport const invariant = 1\n",
    'scripts/lib/helper.mts': "export const SCOPE = 'packages/tool/src'\n",
    'packages/tool/src/a.mjs': 'export const a = 1\n',
    'packages/tool/src/deep/b.mjs': 'export const b = 1\n',
    'packages/tool/assets/c.mjs': 'export const c = 1\n',
  }

  test('a rule the gate loads by folder keeps no folder edge; the check itself and a helper do', t => {
    const g = graphOf(t, files)
    assert.deepEqual(refs(g.ruleDirRefs, 'packages/tool/src'), [RULE])
    assert.deepEqual(refs(g.runtimeDirRefs, 'packages/tool/src'), ['scripts/lib/helper.mts'])
    assert.deepEqual(refs(g.runtimeDirRefs, 'packages/tool/assets'), [CHECK])
  })

  test('the same module keeps its folder edge when no gate check loads it', t => {
    const g = graphOf(t, { ...files, 'scripts/worker-gate.sh': gate('scripts/o.mts') })
    assert.deepEqual(refs(g.runtimeDirRefs, 'packages/tool/src'), ['scripts/lib/helper.mts', RULE])
  })

  test('a changed file selects no suite of the rule', t => {
    const root = makeFixture(t)
    const { 'scripts/lib/helper.mts': _, ...rest } = files
    for (const [rel, text] of Object.entries(rest)) write(root, rel, text)
    write(root, 'tests/rule.test.ts', T(`import { invariant } from '../${RULE}'\nvoid invariant`))
    write(
      root,
      'tests/gate.test.ts',
      T("import { run } from '../scripts/run-static-checks.ts'\nvoid run"),
    )
    const r = impact(root, ['packages/tool/src/deep/b.mjs'])
    assert.equal(r.mode, 'scoped', r.reason)
    for (const suite of ['tests/rule.test.ts', 'tests/gate.test.ts'])
      assert.ok(!r.selectedTests.includes(suite), `${suite}: ${r.reason}`)
  })
})

test('the dropped edges can be put back', t => {
  const table = 'scripts/lib/table.mts'
  const graph = graphOf(t, {
    [table]: "const R = { 'src/a.ts': 1 }\nexport const why = f => R[f]\n",
  })
  assert.deepEqual([...graph.forward.get(table)!], [])
  assert.deepEqual([...withNamedEdges(graph).forward.get(table)!], [['src/a.ts', 'path']])
})
