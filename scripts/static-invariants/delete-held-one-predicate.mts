/**
 * R3-05 (`c60-6dbc86ae99`, `c60-457e81e305`, `c60-df78002554`): every kernel delete-effect credit routes through the ONE
 * shared delete-held predicate (`src/server/kernel/support/delete-held.ts`), so a single transient owner `404` never
 * credits a delete a later sealed owner read contradicts. Each delete path:
 *   - value-imports `deleteHeld` (or its fact-graph transcript entry `transcriptDeleteHeld`) from that module and calls
 *     it;
 *   - holds no ad-hoc `404` / `410` status literal: gone-ness is judged by the typed outcome fold or the shared
 *     predicate, never a hand-rolled status compare beside it.
 * The predicate module exports `deleteHeld`, and `transcriptDeleteHeld` calls it (one judge, never two copies).
 */
import { posix } from 'node:path'
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const PREDICATE = 'src/server/kernel/support/delete-held.ts'
const ENTRIES: ReadonlySet<string> = new Set(['deleteHeld', 'transcriptDeleteHeld'])
/** The kernel delete-effect credit sites (a vanished one fails closed: `ctx.read` throws). */
const DELETE_PATHS = [
  'src/server/kernel/causal/anon-mutation-entitlement.ts',
  'src/server/kernel/causal/effects/tenancy-canary-effect.ts',
  'src/server/kernel/oracles/intra-tenant-rbac-settlement.ts',
  'src/server/kernel/oracles/tenancy-canary-settlement.ts',
] as const
/** RFC 9110 not-found / gone statuses: only the shared predicate (or the typed fold) reads them. */
const GONE_STATUSES: ReadonlySet<number> = new Set([404, 410])

const lineOf = (sf: ts.SourceFile, n: ts.Node): number =>
  sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1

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

/** Callee identifiers of every call in `sf`, and every `404` / `410` numeric literal site. */
function scan(sf: ts.SourceFile): { calls: Set<string>; statuses: string[] } {
  const calls = new Set<string>()
  const statuses: string[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n) && ts.isIdentifier(n.expression)) calls.add(n.expression.text)
    if (ts.isNumericLiteral(n) && GONE_STATUSES.has(Number(n.text)))
      statuses.push(`${lineOf(sf, n)} ${n.text}`)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return { calls, statuses }
}

/** The predicate module exports `deleteHeld` and its transcript entry delegates to it. */
function predicateMisses(ctx: RepoInvariantContext): string[] {
  if (!ctx.exists(PREDICATE)) return [`${PREDICATE} is missing: the one delete-held predicate`]
  const sf = ctx.sourceFile(PREDICATE)
  const exported = (name: string): ts.FunctionDeclaration | undefined =>
    sf.statements.find(
      (s): s is ts.FunctionDeclaration =>
        ts.isFunctionDeclaration(s) &&
        s.name?.text === name &&
        (s.modifiers?.some(m => m.kind === ts.SyntaxKind.ExportKeyword) ?? false),
    )
  if (!exported('deleteHeld')) return [`${PREDICATE} must export function deleteHeld`]
  const entry = exported('transcriptDeleteHeld')
  if (entry === undefined) return []
  let delegates = false
  const visit = (n: ts.Node): void => {
    if (
      ts.isCallExpression(n) &&
      ts.isIdentifier(n.expression) &&
      n.expression.text === 'deleteHeld'
    )
      delegates = true
    ts.forEachChild(n, visit)
  }
  visit(entry)
  return delegates ? [] : [`${PREDICATE}: transcriptDeleteHeld must delegate to deleteHeld`]
}

function check(ctx: RepoInvariantContext): string[] {
  const out = predicateMisses(ctx)
  for (const rel of DELETE_PATHS) {
    if (!ctx.exists(rel)) {
      out.push(`${rel} is missing: a delete-effect credit site this rule guards`)
      continue
    }
    const sf = ctx.sourceFile(rel)
    const names = predicateImports(rel, sf)
    const { calls, statuses } = scan(sf)
    if (![...names].some(n => calls.has(n)))
      out.push(`${rel} credits a delete without calling deleteHeld from ${PREDICATE}`)
    for (const site of statuses)
      out.push(`${rel}:${site} is an ad-hoc gone-status literal: judge deletion through deleteHeld`)
  }
  return out
}

const PREDICATE_SRC =
  'export function deleteHeld(w, t, o) { return true }\n' +
  'export function transcriptDeleteHeld(xs, r) { return deleteHeld(xs, r, r) }\n'
const routed = (spec: string, call: string): string =>
  `import { ${call} } from '${spec}'\nexport const judge = (p, a) => ${call}(p, a, a)\n`
const CLEAN: Record<string, string> = {
  [PREDICATE]: PREDICATE_SRC,
  [DELETE_PATHS[0]]: routed('../support/delete-held.ts', 'deleteHeld'),
  [DELETE_PATHS[1]]: routed('../../support/delete-held.ts', 'deleteHeld'),
  [DELETE_PATHS[2]]: routed('../support/delete-held.ts', 'transcriptDeleteHeld'),
  [DELETE_PATHS[3]]: routed('../support/delete-held.ts', 'transcriptDeleteHeld'),
}

export const invariant: RepoInvariant = {
  id: 'delete-held-one-predicate',
  description:
    'every kernel delete-effect credit calls the one shared deleteHeld predicate, with no ad-hoc 404 / 410 status check',
  check,
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      // An ad-hoc single-readback status check, never the shared predicate.
      [DELETE_PATHS[0]]: 'export const judge = (after) => after.fact.status === 404\n',
      // Imported but never called (a hollow route).
      [DELETE_PATHS[2]]: "import { transcriptDeleteHeld } from '../support/delete-held.ts'\n",
      // Routed, but a hand-rolled gone status beside it.
      [DELETE_PATHS[3]]:
        routed('../support/delete-held.ts', 'transcriptDeleteHeld') +
        'export const gone = (f) => f.status === 410\n',
    },
  },
}
