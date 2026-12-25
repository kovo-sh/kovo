/**
 * SINGLE-SURFACE-LEDGER: the run's surface (operations, answers, prove verdicts, mounts) lives in one `RunSurfaceLedger`.
 * The dual coverage ledgers and their glue files were deleted; this keeps a second one from growing back:
 *
 *   1. `retired-module`: none of the deleted modules exists again;
 *   2. `second-ledger`: under `src/`, only `run-surface-ledger.ts` declares a class whose name ends in `SurfaceLedger`,
 *      `CoverageLedger` or `RouteLedger`;
 *   3. `ledger-owner`: under `src/`, only the seam bridge constructs a `RunSurfaceLedger` (every other module is handed
 *      `rt.surfaceLedger`), and it does so exactly once.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const LEDGER = 'src/server/core/coverage/run-surface-ledger.ts'
const OWNER = 'src/server/engine/coding-swarm/seam-runtime-bridge.ts'
const LEDGER_CLASS = 'RunSurfaceLedger'
const LEDGER_SUFFIXES = ['SurfaceLedger', 'CoverageLedger', 'RouteLedger'] as const

const RETIRED: readonly string[] = [
  'src/server/core/coverage/host-coverage-ledger.ts',
  'src/server/core/coverage/coverage-summary.ts',
  'src/server/core/coverage/source-map-frontier.ts',
  'src/server/engine/runtime-coverage-binding.ts',
  'src/server/engine/coding-swarm/swarm-route-ledger.ts',
  'src/server/engine/coding-swarm/swarm-route-ledger-types.ts',
  'src/server/engine/coding-swarm/route-ledger-settlement.ts',
  'src/server/engine/coding-swarm/route-ledger-operation.ts',
  'src/server/engine/coding-swarm/route-live.ts',
  'src/server/engine/coding-swarm/route-provenance.ts',
  'src/server/engine/coding-swarm/root-coverage-frontier.ts',
  'src/server/engine/coding-swarm/seam-coverage-frontier.ts',
]

interface LedgerSites {
  /** `line name` of each ledger-named class the file declares. */
  readonly classes: readonly { readonly line: number; readonly name: string }[]
  /** Lines constructing a `RunSurfaceLedger`. */
  readonly constructed: readonly number[]
}

function ledgerSites(sf: ts.SourceFile): LedgerSites {
  const classes: { line: number; name: string }[] = []
  const constructed: number[] = []
  const lineOf = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const visit = (n: ts.Node): void => {
    if (ts.isClassDeclaration(n) && n.name !== undefined) {
      const name = n.name.text
      if (LEDGER_SUFFIXES.some(s => name.endsWith(s))) classes.push({ line: lineOf(n), name })
    }
    if (ts.isNewExpression(n) && n.expression.getText(sf) === LEDGER_CLASS)
      constructed.push(lineOf(n))
    n.forEachChild(visit)
  }
  visit(sf)
  return { classes, constructed }
}

function check(ctx: RepoInvariantContext): string[] {
  const out = RETIRED.filter(rel => ctx.exists(rel)).map(
    rel => `${rel}: retired-module: record the fact on ${LEDGER_CLASS} (${LEDGER}) instead`,
  )
  let owned = 0
  for (const rel of ctx.files('src')) {
    if (!/\.tsx?$/.test(rel)) continue
    const text = ctx.read(rel)
    if (!LEDGER_SUFFIXES.some(s => text.includes(s))) continue
    const { classes, constructed } = ledgerSites(ctx.sourceFile(rel))
    if (rel !== LEDGER)
      for (const { line, name } of classes)
        out.push(
          `${rel}:${line} second-ledger: class ${name} duplicates ${LEDGER_CLASS}; extend that one`,
        )
    if (rel === OWNER) owned = constructed.length
    else
      for (const line of constructed)
        out.push(
          `${rel}:${line} ledger-owner: take the run's rt.surfaceLedger, never a second instance`,
        )
  }
  if (owned !== 1)
    out.push(`${OWNER}: ledger-owner: constructs ${owned} ${LEDGER_CLASS} (exactly one per run)`)
  return out
}

const CLEAN = {
  [LEDGER]: `export class ${LEDGER_CLASS} {}\n`,
  [OWNER]: `const surfaceLedger = new ${LEDGER_CLASS}()\n`,
}

export const invariant: RepoInvariant = {
  id: 'single-surface-ledger',
  description:
    'one RunSurfaceLedger per run: no retired coverage ledger, second ledger class or second instance',
  check,
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      [RETIRED[0]!]: 'export const revived = 1\n',
      'src/server/engine/other-ledger.ts': `class ShadowRouteLedger {}\nconst l = new ${LEDGER_CLASS}()\n`,
    },
  },
}
