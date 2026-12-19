/**
 * Rung-1 (<1s, $0) guard: decoy-first chain ablation (`prove-chain-ablation.ts`) keeps no module-scope side ledger.
 * A sent decoy's only record is its wire fact (the `ablation_control`-stamped recorded exchange); an unsent one is a
 * counter. A module-private collection written per round but read by nothing is hollow wiring: it silently drops every
 * `AblationOutcome` while looking like a fail-closed ledger. Parser-only AST walk over the module's top-level statements.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import ts from 'typescript-v6'

const MODULE = 'src/server/verify/coding-prove/prove-chain-ablation.ts'
const COLLECTIONS = new Set(['Map', 'WeakMap', 'Set', 'WeakSet', 'Array'])

/** Module-scope bindings that hold mutable per-run state: any `let`/`var`, or a `const` built by `new <collection>`. */
function moduleScopeStateBindings(sf: ts.SourceFile): string[] {
  const found: string[] = []
  for (const stmt of sf.statements) {
    if (!ts.isVariableStatement(stmt)) continue
    const isConst = (stmt.declarationList.flags & ts.NodeFlags.Const) !== 0
    for (const decl of stmt.declarationList.declarations) {
      const init = decl.initializer
      const collection =
        init !== undefined &&
        ts.isNewExpression(init) &&
        ts.isIdentifier(init.expression) &&
        COLLECTIONS.has(init.expression.text)
      if (!isConst || collection) found.push(decl.name.getText(sf))
    }
  }
  return found
}

test('prove-chain-ablation holds no module-scope per-round ledger', () => {
  const text = readFileSync(MODULE, 'utf8')
  const sf = ts.createSourceFile(MODULE, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  assert.deepEqual(moduleScopeStateBindings(sf), [])
})

test('the guard flags a write-only module WeakMap ledger (positive control)', () => {
  const sample =
    'const ablationsByRound = new WeakMap<object, string[]>()\nconst NAME = "x"\nlet n = 0\n'
  const sf = ts.createSourceFile('s.ts', sample, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  assert.deepEqual(moduleScopeStateBindings(sf), ['ablationsByRound', 'n'])
})
