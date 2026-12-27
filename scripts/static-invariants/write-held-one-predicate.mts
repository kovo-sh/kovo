/**
 * R3-05 (`QA-WRITE-HELD-WINDOW-END-20261227`): every kernel write-readback credit routes through the ONE shared write-held
 * predicate (`src/server/kernel/support/write-held.ts`), so one readback that shows a value never credits a write a later
 * owner read contradicts. Each credit site value-imports `writeHeld`, `transcriptWriteHeld` or `protocolStateWriteHeld`
 * from that module and calls it. The module exports `writeHeld`, and both entries call it (one judge, never two copies).
 */
import { posix } from 'node:path'
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const PREDICATE = 'src/server/kernel/support/write-held.ts'
const DELEGATES = ['transcriptWriteHeld', 'protocolStateWriteHeld'] as const
const ENTRIES: ReadonlySet<string> = new Set(['writeHeld', ...DELEGATES])
/** The kernel write-readback credit sites (a vanished one is itself a finding). */
const WRITE_PATHS = [
  'src/server/kernel/causal/evaluator.ts',
  'src/server/kernel/authz/authz-effect-witness.ts',
  'src/server/kernel/oracles/same-tenant-refused-then-done.ts',
  'src/server/kernel/oracles/resource-scoped-rbac.ts',
  'src/server/kernel/oracles/protocol-state.ts',
  'src/server/kernel/support/protocol-state-prerequisite.ts',
] as const

/** Local names `sf` value-imports from the predicate module (type-only imports judge nothing). */
function predicateImports(rel: string, sf: ts.SourceFile): ReadonlySet<string> {
  const out = new Set<string>()
  for (const s of sf.statements) {
    if (!ts.isImportDeclaration(s) || !ts.isStringLiteral(s.moduleSpecifier)) continue
    if (s.importClause?.isTypeOnly) continue
    if (posix.join(posix.dirname(rel), s.moduleSpecifier.text) !== PREDICATE) continue
    const named = s.importClause?.namedBindings
    if (!named || !ts.isNamedImports(named)) continue
    for (const e of named.elements)
      if (!e.isTypeOnly && ENTRIES.has((e.propertyName ?? e.name).text)) out.add(e.name.text)
  }
  return out
}

/** Whether `root` calls any identifier of `names`. */
function callsAny(root: ts.Node, names: ReadonlySet<string>): boolean {
  let found = false
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && names.has(n.expression.text))
      found = true
    if (!found) ts.forEachChild(n, visit)
  }
  visit(root)
  return found
}

const JUDGE: ReadonlySet<string> = new Set(['writeHeld'])

/** The predicate module exports `writeHeld`, and both of its entries delegate to it. */
function predicateMisses(ctx: RepoInvariantContext): string[] {
  if (!ctx.exists(PREDICATE)) return [`${PREDICATE} is missing: the one write-held predicate`]
  const sf = ctx.sourceFile(PREDICATE)
  const exported = (name: string): ts.FunctionDeclaration | undefined =>
    sf.statements.find(
      (s): s is ts.FunctionDeclaration =>
        ts.isFunctionDeclaration(s) &&
        s.name?.text === name &&
        (s.modifiers?.some(m => m.kind === ts.SyntaxKind.ExportKeyword) ?? false),
    )
  if (!exported('writeHeld')) return [`${PREDICATE} must export function writeHeld`]
  return DELEGATES.flatMap(name => {
    const entry = exported(name)
    if (!entry) return [`${PREDICATE} must export function ${name}`]
    return callsAny(entry, JUDGE) ? [] : [`${PREDICATE}: ${name} must delegate to writeHeld`]
  })
}

function check(ctx: RepoInvariantContext): string[] {
  const out = predicateMisses(ctx)
  for (const rel of WRITE_PATHS) {
    if (!ctx.exists(rel)) {
      out.push(`${rel} is missing: a write-readback credit site this rule guards`)
      continue
    }
    const sf = ctx.sourceFile(rel)
    if (!callsAny(sf, predicateImports(rel, sf)))
      out.push(`${rel} credits a write readback without calling writeHeld from ${PREDICATE}`)
  }
  return out
}

const PREDICATE_SRC =
  'export function writeHeld(c) { return true }\n' +
  'export function transcriptWriteHeld(c) { return writeHeld(c) }\n' +
  'export function protocolStateWriteHeld(c) { return writeHeld(c) }\n'
const routed = (rel: string, call: string): string => {
  const spec = posix.relative(posix.dirname(rel), PREDICATE)
  const from = spec.startsWith('.') ? spec : `./${spec}`
  return `import { ${call} } from '${from}'\nexport const judge = c => ${call}(c)\n`
}
const CLEAN: Record<string, string> = {
  [PREDICATE]: PREDICATE_SRC,
  ...Object.fromEntries(
    WRITE_PATHS.map(rel => [
      rel,
      routed(
        rel,
        rel.includes('protocol-state') ? 'protocolStateWriteHeld' : 'transcriptWriteHeld',
      ),
    ]),
  ),
}

export const invariant: RepoInvariant = {
  id: 'write-held-one-predicate',
  description: 'every kernel write-readback credit calls the one shared writeHeld predicate',
  check,
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      // A judge that credits its one readback and never asks whether the value held.
      [WRITE_PATHS[4]]: 'export const judge = (after, v) => after.role === v\n',
    },
  },
}
