/**
 * Syntax-only AST helpers of `scripts/check-host-order-window.ts` (extracted verbatim): order-field reads, unwrapping, lexical
 * binding lookup over the walk's recorded ancestor chain, and array-position reads (the QA-08B119959 index axis).
 */
import { posix } from 'node:path'
import ts from 'typescript-v6'
import { unwrapExpression } from './ts-unwrap-expression.mts'

export const unwrap = unwrapExpression

export type Binding = ts.VariableDeclaration | ts.ParameterDeclaration | ts.BindingElement

function bindsName(
  decl: ts.VariableDeclaration | ts.ParameterDeclaration,
  name: string,
): Binding | null {
  const walk = (b: ts.BindingName, owner: Binding): Binding | null => {
    if (ts.isIdentifier(b)) return b.text === name ? owner : null
    for (const el of b.elements)
      if (!ts.isOmittedExpression(el)) {
        const hit = walk(el.name, el)
        if (hit !== null) return hit
      }
    return null
  }
  return walk(decl.name, decl)
}

/**
 * The nearest lexical binding of `id` (block / function / loop / catch scopes), or null when unbound in-file. `scopes`
 * is the comparison's ancestor chain (outermost first) recorded by `scanFile`'s walk: no parent pointers are built.
 */
export function bindingOf(id: ts.Identifier, scopes: readonly ts.Node[]): Binding | null {
  const inList = (list: ts.VariableDeclarationList): Binding | null => {
    for (const d of list.declarations) {
      const hit = bindsName(d, id.text)
      if (hit !== null) return hit
    }
    return null
  }
  for (let i = scopes.length - 1; i >= 0; i--) {
    const p = scopes[i]!
    let hit: Binding | null = null
    if (ts.isFunctionLike(p)) for (const param of p.parameters) hit ??= bindsName(param, id.text)
    else if (
      ts.isBlock(p) ||
      ts.isSourceFile(p) ||
      ts.isModuleBlock(p) ||
      ts.isCaseOrDefaultClause(p)
    ) {
      for (const st of p.statements)
        if (ts.isVariableStatement(st)) hit ??= inList(st.declarationList)
    } else if (
      (ts.isForStatement(p) || ts.isForOfStatement(p) || ts.isForInStatement(p)) &&
      p.initializer !== undefined &&
      ts.isVariableDeclarationList(p.initializer)
    )
      hit = inList(p.initializer)
    else if (ts.isCatchClause(p) && p.variableDeclaration !== undefined)
      hit = bindsName(p.variableDeclaration, id.text)
    if (hit !== null) return hit
  }
  return null
}

/** Array position reads (`indexOf` / `lastIndexOf` with one non-literal element argument; `findIndex` / `findLastIndex`). */
const INDEX_METHODS: ReadonlySet<string> = new Set([
  'indexOf',
  'lastIndexOf',
  'findIndex',
  'findLastIndex',
])

/** `xs.indexOf(e)` (and friends) as `xs.indexOf(...)`, or null (a string scan: literal needle or a `from` argument). */
export function indexRead(e: ts.Expression, sf: ts.SourceFile): string | null {
  const x = unwrap(e)
  if (!ts.isCallExpression(x) || !ts.isPropertyAccessExpression(x.expression)) return null
  const method = x.expression.name.text
  if (!INDEX_METHODS.has(method)) return null
  if (method === 'indexOf' || method === 'lastIndexOf') {
    const arg = x.arguments.length === 1 ? unwrap(x.arguments[0]!) : null
    if (arg === null || ts.isStringLiteralLike(arg) || ts.isTemplateExpression(arg)) return null
  }
  return `${x.expression.expression.getText(sf)}.${method}(...)`
}

/** A position read, or a conditional with a position read in either branch. */
export function indexValue(e: ts.Expression, sf: ts.SourceFile): string | null {
  const x = unwrap(e)
  if (ts.isConditionalExpression(x))
    return indexValue(x.whenTrue, sf) ?? indexValue(x.whenFalse, sf)
  return indexRead(x, sf)
}

/** The scanned file a relative module specifier of `from` names (`./x`, `./x.ts`, `./x.js`, `./x/index.ts`), or null. */
export function resolveScanned(
  from: string,
  spec: string,
  scanned: ReadonlySet<string>,
): string | null {
  if (!spec.startsWith('.')) return null
  const base = posix.normalize(posix.join(posix.dirname(from), spec))
  const stem = base.replace(/\.[cm]?[jt]s$/, '')
  return [base, `${stem}.ts`, `${stem}/index.ts`].find(c => scanned.has(c)) ?? null
}

export const specOf = (n: ts.ImportDeclaration | ts.ExportDeclaration): string | null =>
  n.moduleSpecifier !== undefined && ts.isStringLiteral(n.moduleSpecifier)
    ? n.moduleSpecifier.text
    : null

export const hasExport = (n: ts.Node): boolean =>
  ts.canHaveModifiers(n) &&
  (ts.getModifiers(n) ?? []).some(m => m.kind === ts.SyntaxKind.ExportKeyword)

/**
 * What a raw comparison of the field orders by; each kind names its own failure detail. `host-tick`: a sealed unit's
 * `tick` or a capture's own `streamTick` (a per-capture dispatch axis): order goes through the host-order primitives.
 */
export type OrderKind =
  | 'completion-order'
  | 'completion-rank'
  | 'timestamp'
  | 'host-span'
  | 'host-tick'
const ORDER_FIELDS: ReadonlyMap<string, OrderKind> = new Map([
  ['seq', 'completion-order'],
  ['factLogSeq', 'completion-order'],
  ['completionRank', 'completion-rank'],
  ['doneRank', 'completion-rank'],
  ['rank', 'completion-rank'],
  ['timestampMs', 'timestamp'],
  ['timestamp', 'timestamp'],
  ['startedAt', 'timestamp'],
  ['endedAt', 'timestamp'],
  ['receivedAtMs', 'timestamp'],
  ['sent', 'host-span'],
  ['done', 'host-span'],
  ['sentOrder', 'host-span'],
  ['doneOrder', 'host-span'],
  ['tick', 'host-tick'],
  ['streamTick', 'host-tick'],
])
/** Generic names that are completion-order fields only as a property / element read, never as a bare identifier. */
const PROPERTY_ONLY_FIELDS: ReadonlySet<string> = new Set([
  'rank',
  'timestamp',
  'startedAt',
  'endedAt',
  'receivedAtMs',
  'sent',
  'done',
  'sentOrder',
  'doneOrder',
  'tick',
])
/** Every `*AtMs` name (`sentAtMs`, `settledAtMs`, ...) is a raw host-clock field (property / element reads only). */
const CLOCK_FIELD_SUFFIX = 'AtMs'
const clockField = (name: string): boolean =>
  name.length > CLOCK_FIELD_SUFFIX.length && name.endsWith(CLOCK_FIELD_SUFFIX)
export interface OrderRead {
  readonly kind: OrderKind
  readonly what: string
  /** The read's receiver (`a.hostOrder` of `a.hostOrder.done`), null for a bare identifier. */
  readonly recv?: string | null
}
export const isAggregate = (x: ts.Expression): x is ts.CallExpression =>
  ts.isCallExpression(x) &&
  ts.isPropertyAccessExpression(x.expression) &&
  ts.isIdentifier(x.expression.expression) &&
  x.expression.expression.text === 'Math' &&
  (x.expression.name.text === 'min' || x.expression.name.text === 'max')

/** `.seq` / `['seq']` / bare `seq` (and every other ORDER_FIELDS name, plus every `*AtMs` clock field). */
export function orderFieldRead(e: ts.Expression): OrderRead | null {
  const x = unwrap(e)
  const of = (name: string, what: string): OrderRead | null => {
    const kind = ORDER_FIELDS.get(name) ?? (clockField(name) ? 'timestamp' : undefined)
    return kind === undefined ? null : { kind, what }
  }
  if (ts.isPropertyAccessExpression(x)) return of(x.name.text, `.${x.name.text}`)
  if (ts.isElementAccessExpression(x) && ts.isStringLiteralLike(x.argumentExpression))
    return of(x.argumentExpression.text, `['${x.argumentExpression.text}']`)
  if (ts.isIdentifier(x) && !PROPERTY_ONLY_FIELDS.has(x.text) && !clockField(x.text))
    return of(x.text, x.text)
  return null
}
