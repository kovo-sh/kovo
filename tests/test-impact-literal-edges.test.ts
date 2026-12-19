/**
 * Test CPU S9 (`scripts/lib/test-impact-literal-use.mts`, `scripts/lib/static-check-specs.mts`): a `path` literal is
 * demoted to a name-only edge (hop 0 only) iff its value is provably only compared, and the static-check runner's
 * dynamic-import scope is the registry's `static_check` sites over every branch. Each red-team hole (neon report §1
 * literal edges, §2 registry-derived scope) is pinned here: closed by the rule, or failing closed (edge kept, or the
 * graph throws so the selector runs FULL).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { registryCheckScripts } from '../scripts/lib/static-check-specs.mts'
import { buildImportGraph, buildReverseEdges } from '../scripts/lib/test-impact-graph.ts'
import { nameOnlyLiterals } from '../scripts/lib/test-impact-literal-use.mts'
import { reverseReach } from '../scripts/lib/test-impact-opaque.mts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')

/** Whether the single repo-path literal `'scripts/x.ts'` in `src` is name-only. */
function nameOnly(src: string, file = 'scripts/a.ts'): boolean {
  const at = src.indexOf("'scripts/x.ts'")
  assert.ok(at >= 0, 'fixture names scripts/x.ts')
  return nameOnlyLiterals(file, src, new Set([at])).has(at)
}

test('name-only: equality, case, string predicates, type positions, and queried local collections', () => {
  const shapes = [
    "export const f = (p: string) => p === 'scripts/x.ts'",
    "export function f(p: string) { switch (p) { case 'scripts/x.ts': return 1 } return 0 }",
    "export const f = (p: string) => 'scripts/x.ts'.startsWith(p)",
    "export type T = 'scripts/x.ts'",
    "const ROOTS = new Set(['scripts/x.ts', 'scripts/y.ts'])\nexport const f = (p: string) => ROOTS.has(p)",
    "const L = ['scripts/x.ts'] as const\nexport const f = (p: string) => L.includes(p) || L.length",
    "const M = new Map([['scripts/x.ts', 'why']])\nexport const f = (p: string) => M.has(p) && M.get(p)",
    "const P = ['scripts/x.ts']\nexport const f = (p: string) => P.some(q => q === p || q.endsWith(p))",
    "const P = ['scripts/x.ts']\nexport function f(p: string) { for (const q of P) if (q === p) return 1 }",
    "const O = { 'scripts/x.ts': 1 }\nexport const f = (p: string) => Object.hasOwn(O, p) && p in O && O[p]",
    "const X = 'scripts/x.ts'\nexport const f = (p: string) => p === X",
  ]
  for (const src of shapes) assert.equal(nameOnly(src), true, src)
})

test('red-team 1.1 destructuring: a tuple / object binding of the literal keeps the edge', () => {
  assert.equal(
    nameOnly(
      "const PAIRS = [['scripts/x.ts', 'b']]\nfor (const [s, lane] of PAIRS) readFileSync(lane).includes(s)",
    ),
    false,
  )
  assert.equal(
    nameOnly("const cfg = { farm: 'scripts/x.ts' }\nconst { farm } = cfg\nspawn('bash', [farm])"),
    false,
  )
  assert.equal(
    nameOnly("const L = ['scripts/x.ts']\nL.forEach((p, i, all) => spawn('node', all))"),
    false,
    'the 3rd callback parameter is the whole collection',
  )
})

test('red-team 1.2 spread / argv: a literal in an array that reaches any call keeps the edge', () => {
  assert.equal(
    nameOnly("const args = ['scripts/x.ts', '--check']\nspawnSync('bash', [...args, '--dir', d])"),
    false,
  )
  assert.equal(nameOnly("spawnSync(process.execPath, ['--import', p, 'scripts/x.ts'])"), false)
  assert.equal(nameOnly("const A = ['scripts/x.ts']\nexport const argv = () => A"), false, 'return')
})

test('red-team 1.3 template literals: a literal inside a template span or a data argument keeps the edge', () => {
  assert.equal(nameOnly("writeFileSync(pre, `import x from ${src('scripts/x.ts')}`)"), false)
  assert.equal(nameOnly("writeFileSync(pre, 'scripts/x.ts')"), false)
})

test('red-team 1.4 export: an exported (or re-exported) table escapes the module and keeps the edge', () => {
  assert.equal(
    nameOnly("export const T = { 'scripts/x.ts': 1 }\nexport const f = (p: string) => p in T"),
    false,
  )
  assert.equal(
    nameOnly(
      "const T = new Set(['scripts/x.ts'])\nexport { T }\nexport const f = (p: string) => T.has(p)",
    ),
    false,
  )
  assert.equal(nameOnly("const T = ['scripts/x.ts']\nexport default T"), false)
  assert.equal(
    nameOnly("const O = { 'scripts/x.ts': 1 }\nexport const keys = Object.keys(O)"),
    false,
  )
})

test('red-team 1.5 Map keys: membership is name-only; an exported map, keys(), or for-of over entries is not', () => {
  assert.equal(
    nameOnly(
      "const A = new Map([['scripts/x.ts', 'why']])\nexport const waived = (r: string) => A.has(r)",
    ),
    true,
  )
  assert.equal(
    nameOnly(
      "export const A = new Map([['scripts/x.ts', 'why']])\nexport const w = (r: string) => A.has(r)",
    ),
    false,
  )
  assert.equal(
    nameOnly("const A = new Map([['scripts/x.ts', 'why']])\nfor (const r of A.keys()) stale(r)"),
    false,
  )
  assert.equal(
    nameOnly("const A = new Map([['scripts/x.ts', 'why']])\nfor (const [r] of A) stale(r)"),
    false,
  )
})

test('red-team 1.6 unknown callee: a literal passed to an injected reader (ctx.read) keeps the edge', () => {
  assert.equal(
    nameOnly(
      "const TARGET = 'scripts/x.ts'\nexport const rule = { check: (ctx) => ctx.read(TARGET) }",
    ),
    false,
  )
  assert.equal(
    nameOnly(
      "const S = new Set(['scripts/x.ts'])\nexport const f = (p: string) => S.has(p) && run(S)",
    ),
    false,
  )
  assert.equal(
    nameOnly(
      "const P = ['scripts/x.ts']\nexport const f = (p: Path) => P.some(q => p.startsWith(q))",
    ),
    false,
    'an argument to a method of an unknown receiver',
  )
})

test('shadowed built-ins and eval: a local Set / Map / Object or any eval makes every literal unknown', () => {
  const has = "const S = new Set(['scripts/x.ts'])\nexport const f = (p: string) => S.has(p)"
  assert.equal(nameOnly(`import { Set } from './io.ts'\n${has}`), false)
  assert.equal(nameOnly(`${has}\nexport const g = (s: string) => eval(s)`), false)
  assert.equal(nameOnly(`${has}\nclass Set { has(p: string) { return read(p) } }`), false)
})

function fixture(t: TestContext, files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-literal-edges-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

test('reach: a name-only edge is a hop-0 observer of the named file, never of what reaches it', t => {
  const root = fixture(t, {
    'src/leaf.ts': 'export const leaf = 1\n',
    'src/hub.ts': "import { leaf } from './leaf.ts'\nexport const hub = leaf\n",
    'scripts/roots.ts':
      "const ROOTS = new Set(['src/hub.ts'])\nexport const isRoot = (p: string) => ROOTS.has(p)\n",
    'scripts/reader.ts':
      "import { readFileSync } from 'node:fs'\nexport const text = () => readFileSync('src/hub.ts', 'utf8')\n",
    'tests/roots.test.ts': "import { isRoot } from '../scripts/roots.ts'\nvoid isRoot\n",
    'tests/reader.test.ts': "import { text } from '../scripts/reader.ts'\nvoid text\n",
  })
  const graph = buildImportGraph(root, ['tests/roots.test.ts', 'tests/reader.test.ts'])
  assert.deepEqual([...(graph.nameOnly.get('scripts/roots.ts') ?? [])], ['src/hub.ts'])
  assert.equal(graph.nameOnly.has('scripts/reader.ts'), false, 'a read keeps the transitive edge')
  const tests = new Set(['tests/roots.test.ts', 'tests/reader.test.ts'])
  const reach = (changed: string): string[] =>
    [
      ...reverseReach(
        { ...buildReverseEdges(graph), changed: new Set([changed]), tests, narrow: undefined },
        [changed],
      ),
    ]
      .filter(f => tests.has(f))
      .sort()
  assert.deepEqual(reach('src/hub.ts'), ['tests/reader.test.ts', 'tests/roots.test.ts'], 'hop 0')
  assert.deepEqual(
    reach('src/leaf.ts'),
    ['tests/reader.test.ts'],
    'hop > 0: the name-only edge stops',
  )
})

const reg = (text: string, lib = '') =>
  registryCheckScripts([
    { file: 'scripts/worker-gate.sh', text },
    { file: 'scripts/lib/gate-static.sh', text: lib },
  ])
const DEF =
  'static_check() {\n  local label="$1"; shift\n  STATIC_SPECS+=("${label}"$\'\\t\'"$*")\n}\n'

test('red-team 2.1/2.2/2.4/2.5 registry: every branch, spliced arrays, continuations, &&-chains, lib sites', () => {
  const r = reg(
    DEF +
      'CMD=(node scripts/check-prod-deps.ts)\nUNW=(node scripts/check-unwired.ts)\n' +
      'if [[ "${SCOPE_MODE:-full}" != full ]]; then\n' +
      '  static_check "review" node scripts/check-kernel-review.ts --base "$B"\nfi\n' +
      'static_check "$LABEL" "${CMD[@]}"\n(( W == 0 )) || static_check "$U" "${UNW[@]}"\n' +
      'static_check "obligation-IR" \\\n  node scripts/check-kernel-obligation-ir.ts --base x\n' +
      'fixture_ships x && static_check "flash" node scripts/check-no-flash.mts # trailing comment\n' +
      'static_check "oxlint" "$oxlint_bin" -- "${FILES[@]}"\n',
    'helper() {\n  static_check "lib check" node scripts/check-lib.ts\n}\n',
  )
  assert.deepEqual(r, {
    kind: 'resolved',
    scripts: [
      '--',
      'scripts/check-kernel-obligation-ir.ts',
      'scripts/check-kernel-review.ts',
      'scripts/check-lib.ts',
      'scripts/check-no-flash.mts',
      'scripts/check-prod-deps.ts',
      'scripts/check-unwired.ts',
    ],
  })
})

test('red-team 2.1/2.5 registry fails closed on a site it cannot bound', () => {
  const unresolved = [
    'static_check "x" node "$checker"',
    'static_check $label node scripts/check-a.ts',
    'static_check "x" "${NOPE[@]}"',
    'C=(node scripts/a.ts)\nC=(node scripts/b.ts)\nstatic_check "x" "${C[@]}"',
    'C=(node scripts/a.ts)\nC+=(scripts/b.ts)\nstatic_check "x" "${C[@]}"',
    'C=(node scripts/a.ts)\nread -r -a C <<<"$x"\nstatic_check "x" "${C[@]}"',
    'STATIC_SPECS+=("x\tnode\tscripts/hidden.ts")',
    'extra=("x\tnode\tscripts/hidden.ts")\nSTATIC_SPECS=("${STATIC_SPECS[@]}" "${extra[@]}")',
    'STATIC_SPECS=("${STATIC_SPECS[@]}" "x")',
    'read -r -a STATIC_SPECS <<<"$x"',
  ]
  for (const text of unresolved) assert.equal(reg(DEF + text).kind, 'unresolved', text)
  const filters =
    'keep=()\nfor i in "${!STATIC_SPECS[@]}"; do keep+=("${STATIC_SPECS[i]}"); done\n' +
    'STATIC_SPECS=("${keep[@]}" "${STATIC_SPECS[@]:2}")\n'
  assert.equal(reg(DEF, filters).kind, 'resolved', 'a reorder/filter over spec elements is bounded')
})

test('registry graph edges: run-static-checks loads registry checks only; an unbounded registry throws', t => {
  const graph = buildImportGraph(ROOT, ['scripts/run-static-checks.ts'])
  const edges = graph.forward.get('scripts/run-static-checks.ts') ?? new Map()
  for (const f of [
    'scripts/check-clones.ts',
    'scripts/check-unwired.ts',
    'scripts/check-prod-deps.ts',
  ])
    assert.equal(edges.get(f), 'import', f)
  for (const f of ['scripts/check-kis-flips.mts', 'scripts/check-docs-flag-drift.mts'])
    assert.equal(edges.has(f), false, `${f} is no registry check`)
  assert.equal(edges.get('scripts/worker-gate.sh'), 'path', 'a registry edit reaches the runner')
  const root = fixture(t, {
    'scripts/run-static-checks.ts': 'export const load = (s: string) => import(s)\n',
    'scripts/worker-gate.sh': `${DEF}static_check "x" node "$dynamic"\n`,
    'tests/runner.test.ts': "import { load } from '../scripts/run-static-checks.ts'\nvoid load\n",
  })
  assert.throws(() => buildImportGraph(root, ['tests/runner.test.ts']), /cannot be bounded/)
})

test('red-team 2.3 caller specs: a --specs writer names its extra check by a literal edge that stays transitive', () => {
  const graph = buildImportGraph(ROOT, ['scripts/lib/pre-enqueue-static-ratchets.mts'])
  const from = 'scripts/lib/pre-enqueue-static-ratchets.mts'
  assert.equal(graph.forward.get(from)?.get('scripts/check-bl-heuristic-ratchet.mts'), 'path')
  assert.equal(
    graph.nameOnly.get(from)?.has('scripts/check-bl-heuristic-ratchet.mts') ?? false,
    false,
  )
  assert.equal(graph.forward.get(from)?.get('scripts/lib/static-check-specs.mts'), 'import')
  assert.equal(
    graph.forward.get(from)?.get('scripts/run-static-checks.ts'),
    'path',
    'it spawns the runner (a run edge, kept); only its spec helpers moved to static-check-specs.mts',
  )
})
