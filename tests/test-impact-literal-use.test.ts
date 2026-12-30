/**
 * What a path literal means to the test selector (`scripts/lib/test-impact-literal-use.mts` and
 * `scripts/lib/test-impact-named-edges.mts`): a name that is only compared, or only looked up in a table, reads nothing.
 * Every case has a twin whose literal can reach a path function, and that twin keeps its edge.
 */
import assert from 'node:assert/strict'
import { rmSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { buildImportGraph, type ImportGraph } from '../scripts/lib/test-impact-graph.ts'
import { withNamedEdges } from '../scripts/lib/test-impact-named-edges.mts'
import { impact, makeFixture, T, write } from './helpers/test-impact-fixture.ts'

type After = { after: (fn: () => void) => void }

const refs = (m: ReadonlyMap<string, ReadonlySet<string>>, key: string): string[] =>
  [...(m.get(key) ?? [])].sort()

/** The graph of a fixture holding `files`, from the suite importing each of them. */
function graphOf(t: After, files: Record<string, string>, ghosts: string[] = []): ImportGraph {
  const root = makeFixture(t)
  for (const [rel, text] of Object.entries(files)) write(root, rel, text)
  return buildImportGraph(root, Object.keys(files), false, new Set(ghosts), true)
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
    const select = () => impact(root, [LISTED], { env: {}, kernelScope: 'pre-enqueue-closure' })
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

  test('a changed file selects no suite of the rule, and the rule still counts as its observer', t => {
    const root = makeFixture(t)
    const { 'scripts/lib/helper.mts': _, ...rest } = files
    for (const [rel, text] of Object.entries(rest)) write(root, rel, text)
    write(root, 'tests/rule.test.ts', T(`import { invariant } from '../${RULE}'\nvoid invariant`))
    write(
      root,
      'tests/gate.test.ts',
      T("import { run } from '../scripts/run-static-checks.ts'\nvoid run"),
    )
    const r = impact(root, ['packages/tool/src/deep/b.mjs'], {
      env: {},
      kernelScope: 'pre-enqueue-closure',
    })
    assert.equal(r.mode, 'scoped', r.reason)
    for (const suite of ['tests/rule.test.ts', 'tests/gate.test.ts'])
      assert.ok(!r.selectedTests.includes(suite), `${suite}: ${r.reason}`)
  })
})

test('a changed kernel file still selects by every edge the graph found', t => {
  const table = 'scripts/lib/table.mts'
  const root = makeFixture(t)
  write(root, table, "const R = { 'src/a.ts': 1 }\nexport const why = f => R[f]\n")
  write(root, 'src/a.ts', "import { k } from './server/kernel/core.ts'\nexport const a = k\n")
  write(root, 'tests/table.test.ts', T("import { why } from '../scripts/lib/table.mts'\nvoid why"))
  const select = (f: string) =>
    impact(root, [f], { env: {}, kernelScope: 'pre-enqueue-closure' }).selectedTests
  assert.ok(select('src/server/kernel/core.ts').includes('tests/table.test.ts'))
  assert.ok(!select('src/a.ts').includes('tests/table.test.ts'))
  const graph = buildImportGraph(root, [table], false, new Set(), true)
  assert.deepEqual([...graph.forward.get(table)!], [])
  assert.deepEqual([...withNamedEdges(graph).forward.get(table)!], [['src/a.ts', 'path']])
})
