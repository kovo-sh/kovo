/**
 * Harness Law 3 for the closed `retryDisposition` reject-lattice attribute (C74 M7), static half of
 * `tests/reject-lattice-retry-disposition.test.ts` (totality and pre-M7 parity stay runtime tests there): no `src/`
 * or `worker/` module imports `retryDispositionOf` (AST import bindings, never source-text matching), so the
 * disposition never gates a round.
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const ROOTS = ['src', 'worker'] as const
const SYMBOL = 'retryDispositionOf'

const importsSymbol = (sf: ts.SourceFile): boolean =>
  sf.statements.some(
    st =>
      ts.isImportDeclaration(st) &&
      st.importClause?.namedBindings !== undefined &&
      ts.isNamedImports(st.importClause.namedBindings) &&
      st.importClause.namedBindings.elements.some(
        el => (el.propertyName ?? el.name).text === SYMBOL,
      ),
  )

const DECLARING = `export function ${SYMBOL}(code: string) { return code }\n`

export const invariant: RepoInvariant = {
  id: 'reject-lattice-retry-disposition',
  description: 'no src/ or worker/ module imports retryDispositionOf (it never gates a round)',
  check(ctx) {
    const out: string[] = []
    for (const root of ROOTS)
      for (const rel of ctx.files(root)) {
        if (!rel.endsWith('.ts') && !rel.endsWith('.mts')) continue
        // An import binding names the symbol: skip parsing files whose text never mentions it.
        if (!ctx.read(rel).includes(SYMBOL)) continue
        if (importsSymbol(ctx.sourceFile(rel))) out.push(`${rel} imports ${SYMBOL} (Harness Law 3)`)
      }
    return out
  },
  fixtures: {
    clean: {
      'src/server/verify/leads/reject-lattice.ts': DECLARING,
      'worker/bridge.ts': `// ${SYMBOL} is diagnostic only\nexport const b = 1\n`,
    },
    violating: {
      'src/server/verify/leads/reject-lattice.ts': DECLARING,
      'worker/bridge.ts': `import { ${SYMBOL} as d } from '../src/server/verify/leads/reject-lattice.ts'\nexport const b = d\n`,
    },
  },
}
