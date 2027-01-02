/**
 * Parser-only detectors behind `scripts/static-invariants/dead-witness-fields.mts` (no TypeChecker: every input is a
 * `ts.SourceFile` from the shared static-invariants context, scanned through its per-file store, so nothing here builds a program or reads the disk).
 *
 *  - DEAD_WITNESS_FIELD: an exported `*Witness*` / `*Custody*` function returns an object literal carrying a
 *    property no non-test `src/` file ever reads (property access, element access, destructuring or `in` probe).
 *  - UNREACHABLE_LITERAL_BRANCH: `x === 'lit'` / `case 'lit':` where `x` (after `as` / `String(..)` widening) is a
 *    file-unique identifier or call whose declared type is a closed string-literal union that omits `'lit'`.
 *  - HOLLOW_BRANCH_WRAPPER: an exported `*Witness*` / `*Custody*` / `*Manifest*` function whose top-level
 *    `if/else`, `if (c) return A; return B` tail or `switch` (with `default`, no fallthrough) returns the same
 *    non-literal expression from every branch (printer-normalized text): the branch decides nothing. It also flags
 *    an exported `*TacticTable*` / `*BrokerTable*` / `*DispatchTable*` factory whose every returned table (object
 *    literal or `new Map([[k, v], ..])`) maps every entry, through local `const`s and `?:` arms, to a static refusal
 *    record (`{ kind: 'declined' | 'unsupported' | 'unavailable' | 'noop', ..literal fields }`): a dispatch table
 *    that can never dispatch. Any opaque entry (call, spread, parameter, callback) counts as live (no false positive).
 *  (OPTIONAL_CONTROL_FIELD and BARE_BRANDED_ID live in the plugin itself.)
 */
import ts from 'typescript-v6'
import type { FileScan, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression as strip } from './ts-unwrap-expression.mts'

export type DeadWitnessKind =
  | 'DEAD_WITNESS_FIELD'
  | 'UNREACHABLE_LITERAL_BRANCH'
  | 'OPTIONAL_CONTROL_FIELD'
  | 'HOLLOW_BRANCH_WRAPPER'
  | 'BARE_BRANDED_ID'

export interface DeadWitnessFinding {
  readonly kind: DeadWitnessKind
  readonly file: string
  readonly line: number
  /** Line-free fingerprint `<kind> <file> <owner>.<member>` (legacy pins match on it). */
  readonly key: string
  readonly detail: string
}

/** The slice of the static-invariants context the detectors read (one walk, one scan per file and version of it). */
export type SourceView = Pick<RepoInvariantContext, 'files' | 'read' | 'scan'>

const WITNESS_NAME = /Witness|Custody/
const HOLLOW_NAME = /Witness|Custody|Manifest/
const TABLE_NAME = /TacticTable|BrokerTable|DispatchTable/
const K = ts.SyntaxKind
const EQUALITY = new Set([K.EqualsEqualsEqualsToken, K.ExclamationEqualsEqualsToken])

const isSource = (rel: string): boolean =>
  /\.tsx?$/.test(rel) && !/\.d\.ts$|\.(?:test|spec)\.tsx?$|(?:^|\/)__tests__\//.test(rel)

export const lineOf = (sf: ts.SourceFile, n: ts.Node): number =>
  sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1

export const nameText = (n: ts.PropertyName | ts.BindingName | undefined): string | null =>
  n !== undefined && (ts.isIdentifier(n) || ts.isStringLiteral(n) || ts.isPrivateIdentifier(n))
    ? n.text
    : null

export const finding = (
  kind: DeadWitnessKind,
  file: string,
  line: number,
  subject: string,
  detail: string,
): DeadWitnessFinding => ({ kind, file, line, key: `${kind} ${file} ${subject}`, detail })

export function walk(n: ts.Node, visit: (n: ts.Node) => void): void {
  visit(n)
  n.forEachChild(c => walk(c, visit))
}

// ---------------------------------------------------------------- DEAD_WITNESS_FIELD

interface WitnessProp {
  readonly fn: string
  readonly prop: string
  readonly file: string
  readonly line: number
}

function returnedObjects(body: ts.ConciseBody): ts.ObjectLiteralExpression[] {
  if (!ts.isBlock(body)) {
    const e = strip(body)
    return ts.isObjectLiteralExpression(e) ? [e] : []
  }
  const out: ts.ObjectLiteralExpression[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isFunctionLike(n) || ts.isClassLike(n)) return
    if (ts.isReturnStatement(n) && n.expression !== undefined) {
      const e = strip(n.expression)
      if (ts.isObjectLiteralExpression(e)) out.push(e)
    }
    n.forEachChild(visit)
  }
  body.forEachChild(visit)
  return out
}

const isExported = (n: ts.Node): boolean =>
  ts.canHaveModifiers(n) &&
  (ts.getModifiers(n) ?? []).some(m => m.kind === ts.SyntaxKind.ExportKeyword)

/** Exported top-level functions of `sf` (declarations and `const f = () => ..` / function expressions). */
function exportedFunctions(sf: ts.SourceFile): [string, ts.ConciseBody][] {
  const fns: [string, ts.ConciseBody][] = []
  for (const st of sf.statements) {
    if (ts.isFunctionDeclaration(st) && isExported(st) && st.name && st.body)
      fns.push([st.name.text, st.body])
    if (ts.isVariableStatement(st) && isExported(st))
      for (const d of st.declarationList.declarations) {
        const init = d.initializer && strip(d.initializer)
        if (
          ts.isIdentifier(d.name) &&
          init &&
          (ts.isArrowFunction(init) || ts.isFunctionExpression(init))
        )
          fns.push([d.name.text, init.body])
      }
  }
  return fns
}

function witnessProps(rel: string, sf: ts.SourceFile): WitnessProp[] {
  const out: WitnessProp[] = []
  for (const [fn, body] of exportedFunctions(sf)) {
    if (!WITNESS_NAME.test(fn)) continue
    for (const obj of returnedObjects(body))
      for (const p of obj.properties) {
        const prop = ts.isSpreadAssignment(p) ? null : nameText(p.name)
        if (prop !== null) out.push({ fn, prop, file: rel, line: lineOf(sf, p) })
      }
  }
  return out
}

/** Property names `sf` reads: `.x`, `['x']`, `{ x } =` / `{ x: y } =`, `'x' in o`. */
function readNames(sf: ts.SourceFile): string[] {
  const names = new Set<string>()
  walk(sf, n => {
    let name: string | null = null
    if (ts.isPropertyAccessExpression(n)) name = n.name.text
    else if (ts.isElementAccessExpression(n) && ts.isStringLiteralLike(n.argumentExpression))
      name = n.argumentExpression.text
    else if (ts.isBindingElement(n) && ts.isObjectBindingPattern(n.parent))
      name = nameText(n.propertyName ?? n.name)
    else if (
      ts.isBinaryExpression(n) &&
      n.operatorToken.kind === ts.SyntaxKind.InKeyword &&
      ts.isStringLiteral(n.left)
    )
      name = n.left.text
    else if (
      ts.isShorthandPropertyAssignment(n) &&
      ts.isObjectLiteralExpression(n.parent) &&
      isAssignTarget(n.parent)
    )
      name = n.name.text
    if (name !== null) names.add(name)
  })
  return [...names]
}

const isAssignTarget = (o: ts.ObjectLiteralExpression): boolean =>
  ts.isBinaryExpression(o.parent) &&
  o.parent.left === o &&
  o.parent.operatorToken.kind === ts.SyntaxKind.EqualsToken

function deadWitnessFields(view: SourceView, server: readonly string[]): DeadWitnessFinding[] {
  const props = server
    .filter(rel => WITNESS_NAME.test(view.read(rel)))
    .flatMap(rel =>
      view.scan(import.meta.url, 'witness-props', rel, (_rel, _text, sf) =>
        witnessProps(rel, sf()),
      ),
    )
  if (props.length === 0) return []
  const wanted = new Set(props.map(p => p.prop))
  const read = new Set<string>()
  for (const rel of view.files('src').filter(isSource)) {
    const text = view.read(rel)
    if (![...wanted].some(w => !read.has(w) && text.includes(w))) continue
    const names = view.scan(import.meta.url, 'read-names', rel, (_rel, _text, sf) =>
      readNames(sf()),
    )
    for (const name of names) if (wanted.has(name)) read.add(name)
    if (read.size === wanted.size) break
  }
  return props
    .filter(p => !read.has(p.prop))
    .map(p =>
      finding(
        'DEAD_WITNESS_FIELD',
        p.file,
        p.line,
        `${p.fn}.${p.prop}`,
        `${p.fn}() returns ` +
          `'${p.prop}' but no non-test src/ file reads it: consume it or drop it`,
      ),
    )
}

// ---------------------------------------------------------------- UNREACHABLE_LITERAL_BRANCH

/** Closed string-literal unions declared by type aliases in `sf` (aliases of aliases expand; anything else opens). */
function closedAliases(sf: ts.SourceFile): ReadonlyMap<string, ReadonlySet<string>> {
  const decls = new Map<string, ts.TypeNode | null>()
  for (const st of sf.statements)
    if (ts.isTypeAliasDeclaration(st) && st.typeParameters === undefined)
      decls.set(st.name.text, decls.has(st.name.text) ? null : st.type)
  const memo = new Map<string, ReadonlySet<string> | null>()
  const expand = (t: ts.TypeNode, seen: ReadonlySet<string>): ReadonlySet<string> | null => {
    if (ts.isParenthesizedTypeNode(t)) return expand(t.type, seen)
    if (ts.isLiteralTypeNode(t))
      return ts.isStringLiteral(t.literal) ? new Set([t.literal.text]) : null
    if (ts.isUnionTypeNode(t)) {
      const acc = new Set<string>()
      for (const m of t.types) {
        const s = expand(m, seen)
        if (s === null) return null
        for (const v of s) acc.add(v)
      }
      return acc
    }
    if (ts.isTypeReferenceNode(t) && ts.isIdentifier(t.typeName) && !t.typeArguments) {
      const name = t.typeName.text
      if (seen.has(name)) return null
      if (!memo.has(name)) {
        const d = decls.get(name)
        memo.set(name, d ? expand(d, new Set([...seen, name])) : null)
      }
      return memo.get(name)!
    }
    return null
  }
  const out = new Map<string, ReadonlySet<string>>()
  for (const [name, t] of decls) {
    const s = t && expand(t, new Set([name]))
    if (s && s.size > 0) out.set(name, s)
  }
  return out
}

/**
 * Identifier -> count of nodes in `sf` naming it (every binding plus member/property names: over-counting only ever
 * drops a candidate, so a shadowed or reused name is never flagged).
 */
function declarationCounts(sf: ts.SourceFile): ReadonlyMap<string, number> {
  const counts = new Map<string, number>()
  walk(sf, n => {
    const name = ts.isPropertyAccessExpression(n) ? undefined : (n as { name?: ts.Node }).name
    if (name && ts.isIdentifier(name)) counts.set(name.text, (counts.get(name.text) ?? 0) + 1)
  })
  return counts
}

function unreachableLiterals(rel: string, sf: ts.SourceFile): DeadWitnessFinding[] {
  const aliases = closedAliases(sf)
  if (aliases.size === 0) return []
  const counts = declarationCounts(sf)
  const typed = new Map<string, readonly [string, ReadonlySet<string>]>()
  const bind = (name: ts.Node | undefined, t: ts.TypeNode | undefined): void => {
    const ref = t && ts.isTypeReferenceNode(t) && ts.isIdentifier(t.typeName) ? t.typeName.text : ''
    const lits = aliases.get(ref)
    if (lits && name && ts.isIdentifier(name) && counts.get(name.text) === 1)
      typed.set(name.text, [ref, lits])
  }
  walk(sf, n => {
    if (ts.isVariableDeclaration(n) || ts.isParameter(n)) bind(n.name, n.type)
    else if (ts.isFunctionDeclaration(n)) bind(n.name, n.type)
  })
  if (typed.size === 0) return []
  const subject = (
    e: ts.Expression,
  ): readonly [string, readonly [string, ReadonlySet<string>]] | null => {
    let s = strip(e)
    if (
      ts.isCallExpression(s) &&
      ts.isIdentifier(s.expression) &&
      s.expression.text === 'String' &&
      s.arguments.length === 1
    )
      s = strip(s.arguments[0]!)
    if (ts.isCallExpression(s)) s = strip(s.expression)
    if (!ts.isIdentifier(s)) return null
    const t = typed.get(s.text)
    return t ? [s.text, t] : null
  }
  const out: DeadWitnessFinding[] = []
  const flag = (at: ts.Node, sub: NonNullable<ReturnType<typeof subject>>, lit: string): void => {
    const [name, [alias, lits]] = sub
    if (!lits.has(lit))
      out.push(
        finding(
          'UNREACHABLE_LITERAL_BRANCH',
          rel,
          lineOf(sf, at),
          `${name}.${lit}`,
          `'${lit}' is not a ` +
            `member of ${alias} (${[...lits].map(l => `'${l}'`).join(' | ')}) compared via ${name}: dead branch`,
        ),
      )
  }
  walk(sf, n => {
    if (ts.isBinaryExpression(n) && EQUALITY.has(n.operatorToken.kind)) {
      for (const [a, b] of [
        [n.left, n.right],
        [n.right, n.left],
      ] as const) {
        const lit = strip(b)
        const sub = ts.isStringLiteralLike(lit) ? subject(a) : null
        if (sub && ts.isStringLiteralLike(lit)) flag(n, sub, lit.text)
      }
    } else if (ts.isSwitchStatement(n)) {
      const sub = subject(n.expression)
      if (sub)
        for (const c of n.caseBlock.clauses)
          if (ts.isCaseClause(c) && ts.isStringLiteralLike(strip(c.expression)))
            flag(c, sub, (strip(c.expression) as ts.StringLiteralLike).text)
    }
  })
  return out
}

// ---------------------------------------------------------------- HOLLOW_BRANCH_WRAPPER

const LITERAL_KINDS = new Set([K.NullKeyword, K.TrueKeyword, K.FalseKeyword])
const printer = ts.createPrinter({ removeComments: true })

/**
 * The return expressions of a branch made only of returns: `return e`, `{ return e }`, or an `if/else` chain of such
 * branches (`tail` stands in for a missing final `else`). Null when any branch does anything else or returns bare.
 */
function branchReturns(
  st: ts.Statement | undefined,
  tail: ts.Statement | undefined,
): ts.Expression[] | null {
  if (st === undefined) return tail === undefined ? null : branchReturns(tail, undefined)
  if (ts.isReturnStatement(st)) return st.expression ? [st.expression] : null
  if (ts.isBlock(st))
    return st.statements.length === 1 ? branchReturns(st.statements[0], undefined) : null
  if (ts.isIfStatement(st)) {
    const a = branchReturns(st.thenStatement, undefined)
    const b = branchReturns(st.elseStatement, tail)
    return a && b ? [...a, ...b] : null
  }
  return null
}

/** The clause returns of a `switch` with a `default`, every clause a lone `return e` (no fallthrough, no effects). */
function switchReturns(st: ts.SwitchStatement): ts.Expression[] | null {
  const clauses = st.caseBlock.clauses
  if (clauses.length < 2 || !clauses.some(ts.isDefaultClause)) return null
  const out: ts.Expression[] = []
  for (const c of clauses) {
    const r = c.statements.length === 1 ? branchReturns(c.statements[0], undefined) : null
    if (r === null) return null
    out.push(...r)
  }
  return out
}

/** True when every expression is non-literal and all print to the same comment/whitespace-free text. */
function vacuous(sf: ts.SourceFile, exprs: readonly ts.Expression[]): boolean {
  if (exprs.length < 2) return false
  const texts = new Set<string>()
  for (const e of exprs) {
    const s = strip(e)
    if (LITERAL_KINDS.has(s.kind) || (ts.isIdentifier(s) && s.text === 'undefined')) return false
    texts.add(printer.printNode(ts.EmitHint.Expression, s, sf))
  }
  return texts.size === 1
}

function hollowBranchWrappers(rel: string, sf: ts.SourceFile): DeadWitnessFinding[] {
  const out: DeadWitnessFinding[] = []
  for (const [fn, body] of exportedFunctions(sf)) {
    if (!HOLLOW_NAME.test(fn) || !ts.isBlock(body)) continue
    const sts = body.statements
    sts.forEach((st, i) => {
      const tail =
        i === sts.length - 2 && ts.isReturnStatement(sts[i + 1]!) ? sts[i + 1] : undefined
      const exprs = ts.isIfStatement(st)
        ? branchReturns(st, tail)
        : ts.isSwitchStatement(st)
          ? switchReturns(st)
          : null
      if (exprs === null || !vacuous(sf, exprs)) return
      const kind = ts.isIfStatement(st) ? 'if' : 'switch'
      out.push(
        finding(
          'HOLLOW_BRANCH_WRAPPER',
          rel,
          lineOf(sf, st),
          `${fn}.${kind}`,
          `${fn}() returns the same expression from every ${kind} branch: the branch is vacuous, ` +
            'make each branch witness its own fact or drop the branch',
        ),
      )
    })
  }
  return out
}

/** The `kind` tags of a record that refuses to dispatch (a table of only these can never run a broker). */
const REFUSAL_KINDS: ReadonlySet<string> = new Set([
  'declined',
  'unsupported',
  'unavailable',
  'noop',
])

const isStaticLiteral = (e: ts.Expression): boolean => {
  const s = strip(e)
  return (
    ts.isStringLiteralLike(s) ||
    ts.isNumericLiteral(s) ||
    LITERAL_KINDS.has(s.kind) ||
    (ts.isIdentifier(s) && s.text === 'undefined')
  )
}

/** `{ kind: '<refusal>', ..only literal-valued fields }`: no callback, broker handle or computed value. */
function isStaticRefusal(o: ts.ObjectLiteralExpression): boolean {
  let refusal = false
  for (const p of o.properties) {
    if (!ts.isPropertyAssignment(p) || !isStaticLiteral(p.initializer)) return false
    const v = strip(p.initializer)
    if (nameText(p.name) === 'kind' && ts.isStringLiteralLike(v) && REFUSAL_KINDS.has(v.text))
      refusal = true
  }
  return refusal
}

/** `const x = e` bindings among `statements` (the only aliases an entry value is resolved through). */
function constsOf(statements: readonly ts.Statement[], into: Map<string, ts.Expression>): void {
  for (const st of statements)
    if (ts.isVariableStatement(st) && st.declarationList.flags & ts.NodeFlags.Const)
      for (const d of st.declarationList.declarations)
        if (ts.isIdentifier(d.name) && d.initializer) into.set(d.name.text, d.initializer)
}

/** Module-level then factory-body-level `const`s (a body binding shadows a module one of the same name). */
function scopeConsts(sf: ts.SourceFile, body: ts.ConciseBody): ReadonlyMap<string, ts.Expression> {
  const out = new Map<string, ts.Expression>()
  constsOf(sf.statements, out)
  if (ts.isBlock(body)) constsOf(body.statements, out)
  return out
}

/** True when every value `e` can take (through `?:` arms and local `const`s) is a static refusal record. */
function refusesOnly(
  e: ts.Expression,
  consts: ReadonlyMap<string, ts.Expression>,
  seen: ReadonlySet<string>,
): boolean {
  const s = strip(e)
  if (ts.isConditionalExpression(s))
    return refusesOnly(s.whenTrue, consts, seen) && refusesOnly(s.whenFalse, consts, seen)
  if (ts.isIdentifier(s)) {
    const init = consts.get(s.text)
    return (
      init !== undefined &&
      !seen.has(s.text) &&
      refusesOnly(init, consts, new Set([...seen, s.text]))
    )
  }
  return ts.isObjectLiteralExpression(s) && isStaticRefusal(s)
}

/** The entry values of a returned table (null: not a table literal, or an entry is not a plain key/value pair). */
function tableEntries(e: ts.Expression): ts.Expression[] | null {
  const s = strip(e)
  if (ts.isObjectLiteralExpression(s)) {
    const out: ts.Expression[] = []
    for (const p of s.properties)
      if (ts.isPropertyAssignment(p)) out.push(p.initializer)
      else if (ts.isShorthandPropertyAssignment(p)) out.push(p.name)
      else return null
    return out
  }
  const arg =
    ts.isNewExpression(s) && ts.isIdentifier(s.expression) && s.expression.text === 'Map'
      ? s.arguments?.[0]
      : undefined
  const list = arg && strip(arg)
  if (list === undefined || !ts.isArrayLiteralExpression(list)) return null
  const out: ts.Expression[] = []
  for (const el of list.elements) {
    const pair = strip(el as ts.Expression)
    if (!ts.isArrayLiteralExpression(pair) || pair.elements.length !== 2) return null
    out.push(pair.elements[1]!)
  }
  return out
}

/** The returned expressions of a factory body (concise body or `return e` outside nested functions/classes). */
function returnedExpressions(body: ts.ConciseBody): ts.Expression[] {
  if (!ts.isBlock(body)) return [body]
  const out: ts.Expression[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isFunctionLike(n) || ts.isClassLike(n)) return
    if (ts.isReturnStatement(n) && n.expression !== undefined) out.push(n.expression)
    n.forEachChild(visit)
  }
  body.forEachChild(visit)
  return out
}

function hollowDispatchTables(rel: string, sf: ts.SourceFile): DeadWitnessFinding[] {
  const out: DeadWitnessFinding[] = []
  for (const [fn, body] of exportedFunctions(sf)) {
    if (!TABLE_NAME.test(fn)) continue
    const returns = returnedExpressions(body)
    const tables = returns.map(tableEntries)
    if (returns.length === 0 || tables.some(t => t === null || t.length === 0)) continue
    const consts = scopeConsts(sf, body)
    if (!tables.every(t => t!.every(v => refusesOnly(v, consts, new Set())))) continue
    out.push(
      finding(
        'HOLLOW_BRANCH_WRAPPER',
        rel,
        lineOf(sf, returns[0]!),
        `${fn}.table`,
        `${fn}() returns a dispatch table whose every entry is a static refusal record ` +
          `(${[...REFUSAL_KINDS].join(' | ')}) with no broker: the table dispatches nothing, ` +
          'bind >= 1 live broker or drop the table',
      ),
    )
  }
  return out
}

// ---------------------------------------------------------------- entry

/** The non-test `src/server/**` TypeScript sources of `view` (the scope of all four classes). */
export const serverSources = (view: SourceView): string[] =>
  view.files('src/server').filter(isSource)

const fileFindings: FileScan<DeadWitnessFinding[]> = (rel, text, sourceFile) => [
  ...(text.includes('type ') ? unreachableLiterals(rel, sourceFile()) : []),
  ...(HOLLOW_NAME.test(text) ? hollowBranchWrappers(rel, sourceFile()) : []),
  ...(TABLE_NAME.test(text) ? hollowDispatchTables(rel, sourceFile()) : []),
]

/**
 * DEAD_WITNESS_FIELD + UNREACHABLE_LITERAL_BRANCH + HOLLOW_BRANCH_WRAPPER findings over `server`
 * (OPTIONAL_CONTROL_FIELD: the plugin).
 */
export function deadWitnessFindings(
  view: SourceView,
  server: readonly string[],
): DeadWitnessFinding[] {
  return [
    ...deadWitnessFields(view, server),
    ...server.flatMap(rel => view.scan(import.meta.url, 'file-findings', rel, fileFindings)),
  ]
}
