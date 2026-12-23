/**
 * Browser visit outcome guard (`BrowserVisitResult` closed union, QA 587a60b65): a server consumer reads a browser
 * visit's silence-bearing facts (`callbackCount`, `attestedSinks`, `domSinkTraces`, `sinks`) only after switching on
 * the visit's settlement outcome. A visit whose hydration budget closed first (`budget_exhausted`) or whose settle
 * cycle was unreadable was never observed settled, so reading its zero callbacks / empty sinks bare turns "never
 * observed" into "absent" (a patch retest signed `succeeded`, an inert control read `silent`).
 *
 * A read is legal when it sits (a) inside a `case` of `switch (<visit>.kind)` on a boundary visit (`visitPage(...)` /
 * `BrowserVisitResult`, whose `kind` IS the settlement) or of `switch (<...>hydration.kind)`, or (b) inside an object
 * literal that also relays the visit's `hydration` (a projection carrying the fact with its outcome). Visit bindings
 * are tracked syntactically: `await x.visitPage(...)` / `await x.visit(...)` initializers, parameters and variables
 * annotated with a visit result type, and their member aliases / destructured members.
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const SCAN_DIR = 'src/server'
const KERNEL_DIR = 'src/server/kernel/'
/** Visit result type names (boundary union, port projection, render-sweep visit). */
const VISIT_TYPE = /\b(?:Runtime)?BrowserVisitResult\b|\bRenderSweepVisit\b/
const SETTLED_KIND_TYPE = /(?<!Runtime)\bBrowserVisitResult\b/
const SILENCE_MEMBERS: ReadonlySet<string> = new Set([
  'callbackCount',
  'attestedSinks',
  'domSinkTraces',
  'sinks',
])
const PREFILTER = /BrowserVisitResult|RenderSweepVisit|\.visitPage\(|\.visit\(/

/**
 * A tracked visit binding: `settledKind` = its own `.kind` is the settlement outcome (a boundary visit); `origin` =
 * the identity of the visit it was derived from (shared by aliases and destructured members), so a hydration switch
 * clears only reads of the visit that owns that hydration.
 */
type VisitBinding = { readonly settledKind: boolean; readonly origin: object }

const fresh = (settledKind: boolean): VisitBinding => ({ settledKind, origin: {} })

const memberName = (node: ts.Node): string | null => {
  if (ts.isPropertyAccessExpression(node)) return node.name.text
  if (ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression))
    return node.argumentExpression.text
  return null
}

/** Root identifier of a member chain (`a.b?.c!.d` -> `a`), through transparent wrappers. */
const rootOf = (expr: ts.Expression): ts.Identifier | null => {
  let cur = unwrapExpression(expr)
  while (ts.isPropertyAccessExpression(cur) || ts.isElementAccessExpression(cur))
    cur = unwrapExpression(cur.expression)
  return ts.isIdentifier(cur) ? cur : null
}

/** `visitPage` / `visit` callee of an (awaited) call initializer, else null. */
const visitCallee = (init: ts.Expression): string | null => {
  let cur = unwrapExpression(init)
  if (ts.isAwaitExpression(cur)) cur = unwrapExpression(cur.expression)
  if (!ts.isCallExpression(cur) || !ts.isPropertyAccessExpression(cur.expression)) return null
  const name = cur.expression.name.text
  return name === 'visitPage' || name === 'visit' ? name : null
}

interface UncheckedVisitRead {
  readonly line: number
  readonly member: string
  readonly root: string
}

/** Silence-bearing member reads of tracked browser visit bindings outside an outcome switch (one source file). */
function scanUncheckedVisitReads(sf: ts.SourceFile): UncheckedVisitRead[] {
  // Bindings per declaring scope (function or file), resolved from a read by walking up its enclosing scopes.
  const scopes = new Map<ts.Node, Map<string, VisitBinding>>()
  const scopeOf = (node: ts.Node): ts.Node => {
    let cur = node.parent
    while (!ts.isSourceFile(cur) && !ts.isFunctionLike(cur)) cur = cur.parent
    return cur
  }
  const lookup = (from: ts.Node, name: string): VisitBinding | undefined => {
    for (let cur: ts.Node | undefined = from; cur; cur = cur.parent) {
      const hit = scopes.get(cur)?.get(name)
      if (hit) return hit
    }
    return undefined
  }
  const bind = (decl: ts.Node, name: string, b: VisitBinding): void => {
    const scope = ts.isParameter(decl) ? decl.parent : scopeOf(decl)
    const names = scopes.get(scope) ?? new Map<string, VisitBinding>()
    names.set(name, b)
    scopes.set(scope, names)
  }
  const typed = (t: ts.TypeNode | undefined): VisitBinding | null => {
    if (t === undefined || ts.isArrayTypeNode(t)) return null
    const text = t.getText(sf)
    return VISIT_TYPE.test(text) ? fresh(SETTLED_KIND_TYPE.test(text)) : null
  }
  const declare = (node: ts.Node): void => {
    if (ts.isParameter(node) && ts.isIdentifier(node.name)) {
      const b = typed(node.type)
      if (b) bind(node, node.name.text, b)
    }
    if (ts.isVariableDeclaration(node)) {
      const init = node.initializer
      const annotated = typed(node.type)
      const callee = init ? visitCallee(init) : null
      const source = init ? rootOf(init) : null
      const aliased = source ? lookup(node, source.text) : undefined
      if (ts.isIdentifier(node.name)) {
        const name = node.name.text
        if (annotated) bind(node, name, annotated)
        else if (callee) bind(node, name, fresh(callee === 'visitPage'))
        else if (aliased && init && unwrapExpression(init) !== source)
          bind(node, name, { settledKind: false, origin: aliased.origin })
        else if (aliased) bind(node, name, aliased)
      } else if (ts.isObjectBindingPattern(node.name) && (aliased || callee || annotated)) {
        // Destructured members of a visit are visit facts too (never its settlement `kind`).
        const origin = (aliased ?? annotated ?? fresh(false)).origin
        for (const el of node.name.elements)
          if (ts.isIdentifier(el.name)) bind(node, el.name.text, { settledKind: false, origin })
      }
    }
    ts.forEachChild(node, declare)
  }
  declare(sf)
  if (scopes.size === 0) return []

  const outcomeSwitchFor = (clause: ts.CaseClause, root: string): boolean => {
    const subject = unwrapExpression(clause.parent.parent.expression)
    if (!ts.isPropertyAccessExpression(subject) || subject.name.text !== 'kind') return false
    const receiver = unwrapExpression(subject.expression)
    const target = lookup(clause, root)
    if (!target) return false
    // `switch (<owner>.hydration.kind)` / `switch (hydration.kind)`: only when that hydration is this visit's own.
    const owner =
      ts.isIdentifier(receiver) && receiver.text === 'hydration'
        ? receiver
        : ts.isPropertyAccessExpression(receiver) && receiver.name.text === 'hydration'
          ? rootOf(receiver.expression)
          : null
    if (owner) return lookup(clause, owner.text)?.origin === target.origin
    return ts.isIdentifier(receiver) && receiver.text === root && target.settledKind
  }
  const relaysHydration = (obj: ts.ObjectLiteralExpression): boolean =>
    obj.properties.some(
      p =>
        (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) &&
        ts.isIdentifier(p.name) &&
        p.name.text === 'hydration',
    )
  const narrowed = (node: ts.Node, root: string): boolean => {
    for (let cur = node.parent; cur && !ts.isSourceFile(cur); cur = cur.parent) {
      if (ts.isCaseClause(cur) && outcomeSwitchFor(cur, root)) return true
      if (ts.isObjectLiteralExpression(cur) && relaysHydration(cur)) return true
    }
    return false
  }

  const out: UncheckedVisitRead[] = []
  const flag = (node: ts.Node, member: string, root: string): void => {
    if (!SILENCE_MEMBERS.has(member) || !lookup(node, root) || narrowed(node, root)) return
    out.push({ line: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1, member, root })
  }
  const visit = (node: ts.Node): void => {
    const member = memberName(node)
    if (
      member !== null &&
      (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node))
    ) {
      const root = rootOf(node.expression)
      if (root) flag(node, member, root.text)
    }
    if (
      ts.isVariableDeclaration(node) &&
      ts.isObjectBindingPattern(node.name) &&
      node.initializer
    ) {
      const root = rootOf(node.initializer)
      if (root)
        for (const el of node.name.elements)
          flag(el, (el.propertyName ?? el.name).getText(sf), root.text)
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

const CLEAN = [
  'export async function retest(browser, req) {',
  '  const visit = await browser.visitPage(req)',
  '  switch (visit.kind) {',
  "    case 'quiesced':",
  '      return visit.attestedSinks ?? []',
  "    case 'budget_exhausted':",
  "    case 'unreadable':",
  '      return visit.domSinkTraces.length > 0 ? [] : null',
  '    default:',
  '      return assertNever(visit)',
  '  }',
  '}',
  'export async function control(port, req) {',
  '  const visit = await port.visit(req)',
  "  if (visit.kind !== 'loaded') return null",
  '  switch (visit.hydration.kind) {',
  "    case 'quiesced':",
  '      return visit.attestation.callbackCount',
  '    default:',
  '      return null',
  '  }',
  '}',
  'export function project(r: BrowserVisitResult) {',
  '  return { count: r.attestation.callbackCount, hydration: outcomeOf(r) }',
  '}',
  '',
].join('\n')

export const invariant: RepoInvariant = {
  id: 'no-unchecked-browser-visit-sinks',
  description:
    'server consumers read a browser visit callbackCount / sinks only after switching on its settlement outcome',
  check(ctx) {
    const out: string[] = []
    for (const file of ctx.files(SCAN_DIR)) {
      if (!file.endsWith('.ts') || file.startsWith(KERNEL_DIR)) continue
      if (!PREFILTER.test(ctx.read(file))) continue
      for (const read of scanUncheckedVisitReads(ctx.sourceFile(file)))
        out.push(
          `${file}:${read.line}: \`${read.root}…${read.member}\` read off a browser visit outside its outcome ` +
            "switch; switch on the visit's `kind` (or `hydration.kind`) with assertNever first: an unsettled " +
            'visit (budget_exhausted / unreadable) never observed its silence',
        )
    }
    return out
  },
  fixtures: {
    clean: { 'src/server/remediation/retest.ts': CLEAN },
    violating: {
      'src/server/remediation/retest.ts': CLEAN,
      'src/server/remediation/planted.ts': [
        'export async function retest(browser, req) {',
        '  const visit = await browser.visitPage(req)',
        '  return visit.attestedSinks ?? []',
        '}',
        'export async function control(port, req) {',
        '  const visit = await port.visit(req)',
        '  switch (visit.kind) {',
        "    case 'loaded':",
        '      return visit.attestation.callbackCount === 0',
        '    default:',
        '      return false',
        '  }',
        '}',
        '',
      ].join('\n'),
    },
  },
}
