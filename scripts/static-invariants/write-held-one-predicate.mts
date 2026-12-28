/**
 * R3-05 (`QA-WRITE-HELD-WINDOW-END-20261227`): every kernel write-readback credit routes through the ONE shared write-held
 * predicate (`src/server/kernel/support/write-held.ts`), so one readback that shows a value never credits a write a later
 * owner read contradicts. The rule discovers the judges itself: every exported `evaluate*` of the kernel whose own code (its
 * body and the same-file helpers it reaches) credits a write readback. EACH one must reach a call of a value-imported
 * `writeHeld`, `transcriptWriteHeld` or `protocolStateWriteHeld`; a sibling judge's call in the same file never counts, and
 * finding no judge at all is itself a finding. The module exports `writeHeld`, and both entries call it (one judge, never two copies).
 */
import { posix } from 'node:path'
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const PREDICATE = 'src/server/kernel/support/write-held.ts'
const DELEGATES = ['transcriptWriteHeld', 'protocolStateWriteHeld'] as const
const ENTRIES: ReadonlySet<string> = new Set(['writeHeld', ...DELEGATES])
const KERNEL = 'src/server/kernel'
/**
 * How a judge's own code spells a wire write-readback credit: it names every term of one row (identifiers, property
 * names and string literals; comments and types never count). A row holds what the credit is built from beside the
 * predicate call, so deleting that call never hides the judge.
 */
const CREDITS: readonly (readonly string[])[] = [
  ['beforeReadback', 'afterReadback', 'transcript'],
  ['creditedWriteClaim'],
  // The canary is what credits: `evaluateUniverseIsolation` only lists the arms of the same effect.
  ['wire_readback_delta', 'writeCanary'],
  ['write_marker'],
  ['alternate_route_readback'],
  // A sealed typed-state round. `readback_unstable` alone also names value layers that are handed no round to re-read.
  ['typed_state_delta', 'rounds', 'baseline', 'readback'],
]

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

type Decl = ts.FunctionDeclaration | ts.VariableDeclaration

/** Top-level functions and constants of `sf` by name, and the exported `evaluate*` judges among them. */
function declarations(sf: ts.SourceFile): {
  readonly decls: ReadonlyMap<string, Decl>
  readonly judges: ReadonlySet<string>
} {
  const decls = new Map<string, Decl>()
  const exported = new Set<string>()
  for (const s of sf.statements) {
    if (ts.isExportDeclaration(s) && s.exportClause && ts.isNamedExports(s.exportClause)) {
      if (s.moduleSpecifier === undefined)
        for (const e of s.exportClause.elements) exported.add((e.propertyName ?? e.name).text)
      continue
    }
    if (!ts.isFunctionDeclaration(s) && !ts.isVariableStatement(s)) continue
    const isExported = s.modifiers?.some(m => m.kind === ts.SyntaxKind.ExportKeyword) ?? false
    for (const d of ts.isFunctionDeclaration(s) ? [s] : s.declarationList.declarations) {
      if (!d.name || !ts.isIdentifier(d.name)) continue
      // An overload signature never replaces the body it declares.
      if (!ts.isFunctionDeclaration(d) || d.body) decls.set(d.name.text, d)
      if (isExported) exported.add(d.name.text)
    }
  }
  const judges = new Set([...decls.keys()].filter(n => n.startsWith('evaluate') && exported.has(n)))
  return { decls, judges }
}

/** Whether `id` is a member or key name (`x.id`, `{ id: v }`), which refers to no top-level declaration. */
function isMemberName(id: ts.Identifier): boolean {
  const p = id.parent
  return (
    (ts.isPropertyAccessExpression(p) && p.name === id) ||
    (ts.isPropertyAssignment(p) && p.name === id) ||
    (ts.isBindingElement(p) && p.propertyName === id)
  )
}

/**
 * Every term `judge` names and every function it calls, over its own body and the same-file declarations it refers to.
 * The walk stops at another judge, which answers for itself: a dispatcher holds no credit of its own, and a judge never
 * passes on a sibling's predicate call.
 */
function reach(
  judge: string,
  { decls, judges }: ReturnType<typeof declarations>,
): { readonly terms: ReadonlySet<string>; readonly calls: ReadonlySet<string> } {
  const terms = new Set<string>()
  const calls = new Set<string>()
  const queued = new Set([judge])
  const visit = (n: ts.Node): void => {
    if (ts.isTypeNode(n)) return
    if (ts.isStringLiteralLike(n)) terms.add(n.text)
    if (ts.isCallExpression(n) && ts.isIdentifier(n.expression)) calls.add(n.expression.text)
    if (ts.isIdentifier(n)) {
      terms.add(n.text)
      if (decls.has(n.text) && !judges.has(n.text) && !isMemberName(n)) queued.add(n.text)
    }
    ts.forEachChild(n, visit)
  }
  // A `Set` iterates over the names added while it is walked.
  for (const name of queued) visit(decls.get(name)!)
  return { terms, calls }
}

function check(ctx: RepoInvariantContext): string[] {
  const out = predicateMisses(ctx)
  let discovered = 0
  for (const rel of ctx.files(KERNEL)) {
    if (!rel.endsWith('.ts') || rel === PREDICATE) continue
    const sf = ctx.sourceFile(rel)
    const held = predicateImports(rel, sf)
    const declared = declarations(sf)
    for (const judge of declared.judges) {
      const { terms, calls } = reach(judge, declared)
      const routed = [...held].some(name => calls.has(name))
      if (!routed && !CREDITS.some(row => row.every(term => terms.has(term)))) continue
      discovered += 1
      if (!routed)
        out.push(
          `${rel}: ${judge} credits a write readback without calling writeHeld (${PREDICATE})`,
        )
    }
  }
  if (discovered === 0)
    out.push(`${KERNEL} has no write-readback judge: the discovery of this rule is broken`)
  return out
}

const PREDICATE_SRC =
  'export function writeHeld(c) { return true }\n' +
  'export function transcriptWriteHeld(c) { return writeHeld(c) }\n' +
  'export function protocolStateWriteHeld(c) { return writeHeld(c) }\n'
const ORACLES = `${KERNEL}/oracles`
const TWO_JUDGES = `${ORACLES}/two-judges.ts`
const SECOND_HELD = 'protocolStateWriteHeld(claimOf(i)) && i.second'
const CLEAN: Record<string, string> = {
  [PREDICATE]: PREDICATE_SRC,
  // Two judges over one shared claim helper, behind a dispatcher that holds no credit of its own.
  [TWO_JUDGES]:
    "import { protocolStateWriteHeld } from '../support/write-held.ts'\n" +
    'const claimOf = i => [i.beforeReadback, i.afterReadback, i.transcript]\n' +
    'export function evaluateFirst(i) { return protocolStateWriteHeld(claimOf(i)) }\n' +
    `export function evaluateSecond(i) { return ${SECOND_HELD} }\n` +
    'export function evaluateEither(i) {\n' +
    "  switch (i.kind) { case 'first': return evaluateFirst(i); default: return evaluateSecond(i) }\n" +
    '}\n',
  // The predicate call sits in a same-file helper.
  [`${ORACLES}/one-judge.ts`]:
    "import { transcriptWriteHeld as held } from '../support/write-held.ts'\n" +
    "const shown = d => d.kind === 'write_marker' && held(d)\n" +
    'export const evaluateMarker = i => shown(i.durable)\n',
  // Compares two browser state digests: no wire transcript, so no write-readback credit.
  [`${ORACLES}/digests.ts`]:
    'export const evaluateDigests = i => i.beforeReadback.digest !== i.afterReadback.digest\n',
}

export const invariant: RepoInvariant = {
  id: 'write-held-one-predicate',
  description: 'every kernel write-readback judge itself calls the one shared writeHeld predicate',
  check,
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      // The second judge credits its one readback and never asks whether the value held; its sibling still does.
      [TWO_JUDGES]: CLEAN[TWO_JUDGES]!.replace(SECOND_HELD, 'claimOf(i).length > 0 && i.second'),
    },
  },
}
