/**
 * AST predicates of `scripts/check-lossless-binding-firewall.ts` (rules 1-7): the lossy-rule vocabulary, the header /
 * query fold detectors and the `requestJson` read classifiers the per-file scanners in
 * `scripts/lib/lossless-binding-scanners.ts` compose.
 */
import ts from 'typescript-v6'
import { unwrapExpression } from './ts-unwrap-expression.mts'
import type { IdentityKeyRule } from './lossless-binding-identity-keys.ts'

const REQUEST_JSON = 'requestJson'
const REQUEST_BODY = 'requestBody'

export type LossyRule =
  | 'request-json-read'
  | 'folded-query-entries'
  | 'single-query-get'
  | 'folded-query-record'
  | 'folded-header-entries'
  | 'case-folded-header-map'
  | 'overwritten-query-param'
  | 'header-line-set'
  | 'single-value-map-read'
  | 'raw-json-parse'
  | 'sorted-query-pairs'
  | 'folded-response-json'
  | 'json-first-body'
  | IdentityKeyRule

export interface LossyFinding {
  readonly file: string
  readonly line: number
  readonly rule: LossyRule
}

export const nameOf = (n: ts.Node): string | null =>
  ts.isIdentifier(n) || ts.isPrivateIdentifier(n)
    ? n.text
    : ts.isPropertyAccessExpression(n)
      ? n.name.text
      : null

/** `Object.<method>` callee. */
export const isObjectMethod = (callee: ts.Expression, methods: readonly string[]): boolean =>
  ts.isPropertyAccessExpression(callee) &&
  ts.isIdentifier(callee.expression) &&
  callee.expression.text === 'Object' &&
  methods.includes(callee.name.text)

/** The iterated source of an `Object.fromEntries` argument: unwraps `x.entries()`, `[...x]` and parentheses. */
export function iteratedSource(arg: ts.Expression): ts.Expression {
  let e = arg
  for (;;) {
    e = unwrapExpression(e)
    if (
      ts.isCallExpression(e) &&
      e.arguments.length === 0 &&
      ts.isPropertyAccessExpression(e.expression) &&
      e.expression.name.text === 'entries'
    )
      e = e.expression.expression
    else if (
      ts.isArrayLiteralExpression(e) &&
      e.elements.length === 1 &&
      ts.isSpreadElement(e.elements[0]!)
    )
      e = e.elements[0].expression
    else return e
  }
}

export const isNewOf = (e: ts.Expression, ctor: string): boolean =>
  ts.isNewExpression(e) && ts.isIdentifier(e.expression) && e.expression.text === ctor

export const isSearchParams = (e: ts.Expression): boolean =>
  isNewOf(e, 'URLSearchParams') || nameOf(e) === 'searchParams'

export const isHeaderList = (e: ts.Expression): boolean => {
  const name = nameOf(e)
  return isNewOf(e, 'Headers') || (name !== null && name.toLowerCase().endsWith('headers'))
}

/** Resolve local const aliases and parameter annotations without constructing a TypeScript program. */
function localDeclaration(
  id: ts.Identifier,
): ts.VariableDeclaration | ts.ParameterDeclaration | undefined {
  const bindsName = (name: ts.BindingName): boolean =>
    ts.isIdentifier(name)
      ? name.text === id.text
      : name.elements.some(element => ts.isBindingElement(element) && bindsName(element.name))
  for (let node = id.parent; node; node = node.parent) {
    if (ts.isBlock(node) || ts.isSourceFile(node)) {
      for (const statement of node.statements) {
        if (statement.pos > id.pos) break
        if (!ts.isVariableStatement(statement)) continue
        const decl = statement.declarationList.declarations.find(d => bindsName(d.name))
        if (decl) return decl
      }
    }
    if (ts.isFunctionLike(node)) {
      const param = node.parameters.find(p => bindsName(p.name))
      if (param) return param
    }
    if (
      ts.isForOfStatement(node) &&
      id.pos >= node.statement.pos &&
      ts.isVariableDeclarationList(node.initializer)
    ) {
      const decl = node.initializer.declarations.find(d => bindsName(d.name))
      if (decl) return decl
    }
  }
  return undefined
}

export function resolveConst(expr: ts.Expression): ts.Expression {
  let e = unwrapExpression(expr)
  while (ts.isIdentifier(e)) {
    const decl = localDeclaration(e)
    if (
      !decl ||
      !ts.isVariableDeclaration(decl) ||
      !ts.isIdentifier(decl.name) ||
      !(decl.parent.flags & ts.NodeFlags.Const) ||
      !decl.initializer ||
      decl.initializer.end > e.pos
    )
      break
    e = unwrapExpression(decl.initializer)
  }
  return e
}

function isHeaderSource(expr: ts.Expression): boolean {
  const e = unwrapExpression(expr)
  if (isHeaderList(e)) return true
  if (ts.isConditionalExpression(e))
    return isHeaderSource(e.whenTrue) || isHeaderSource(e.whenFalse)
  if (
    ts.isBinaryExpression(e) &&
    (e.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken ||
      e.operatorToken.kind === ts.SyntaxKind.BarBarToken)
  )
    return isHeaderSource(e.left) || isHeaderSource(e.right)
  if (!ts.isIdentifier(e)) return false
  const decl = localDeclaration(e)
  const type = decl?.type
  if (
    type &&
    ts.isTypeReferenceNode(type) &&
    nameOf(type.typeName)?.toLowerCase().includes('header')
  )
    return true
  if (
    type &&
    ts.isIndexedAccessTypeNode(type) &&
    ts.isLiteralTypeNode(type.indexType) &&
    ts.isStringLiteralLike(type.indexType.literal) &&
    type.indexType.literal.text.toLowerCase().endsWith('headers')
  )
    return true
  if (decl && ts.isParameter(decl) && enclosingFunctionName(e)?.toLowerCase().endsWith('headers'))
    return true
  const resolved = resolveConst(e)
  return resolved !== e && isHeaderSource(resolved)
}

export function isHeaderEntries(expr: ts.Expression): boolean {
  const e = resolveConst(expr)
  if (ts.isConditionalExpression(e))
    return isHeaderEntries(e.whenTrue) || isHeaderEntries(e.whenFalse)
  if (
    ts.isBinaryExpression(e) &&
    (e.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken ||
      e.operatorToken.kind === ts.SyntaxKind.BarBarToken)
  )
    return isHeaderEntries(e.left) || isHeaderEntries(e.right)
  if (ts.isCallExpression(e)) {
    const [arg] = e.arguments
    if (arg && isObjectMethod(e.expression, ['entries'])) return isHeaderSource(arg)
    if (ts.isPropertyAccessExpression(e.expression) && e.expression.name.text === 'filter')
      return isHeaderEntries(e.expression.expression)
  }
  const source = iteratedSource(e)
  return source === e ? isHeaderSource(expr) : isHeaderEntries(source)
}

const bindingIdentifier = (node: ts.Node | undefined): ts.Identifier | undefined =>
  node && ts.isBindingElement(node) && ts.isIdentifier(node.name) ? node.name : undefined

function isFoldedKey(expr: ts.Expression, key: ts.Identifier): boolean {
  let e = resolveConst(expr)
  let folded = false
  while (
    ts.isCallExpression(e) &&
    e.arguments.length === 0 &&
    ts.isPropertyAccessExpression(e.expression)
  ) {
    const method = e.expression.name.text
    if (method === 'toLowerCase') folded = true
    else if (method !== 'trim') return false
    e = resolveConst(e.expression.expression)
  }
  return folded && ts.isIdentifier(e) && referencesEntryBinding(e, key)
}

const referencesEntryBinding = (use: ts.Identifier, binding: ts.Identifier): boolean =>
  use.text === binding.text && localDeclaration(use) === binding.parent.parent.parent

interface HeaderWrite {
  readonly receiver: ts.Expression
  readonly key: ts.Expression
  readonly value: ts.Expression
  readonly kind: 'record' | 'map'
}

function headerWrite(node: ts.Node): HeaderWrite | undefined {
  if (
    ts.isBinaryExpression(node) &&
    node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
    ts.isElementAccessExpression(node.left)
  )
    return {
      receiver: node.left.expression,
      key: node.left.argumentExpression,
      value: node.right,
      kind: 'record',
    }
  if (
    ts.isCallExpression(node) &&
    ts.isPropertyAccessExpression(node.expression) &&
    node.expression.name.text === 'set' &&
    node.arguments.length === 2
  )
    return {
      receiver: node.expression.expression,
      key: node.arguments[0]!,
      value: node.arguments[1]!,
      kind: 'map',
    }
  return undefined
}

/** Compare the AST expressions used by a write and a read/guard of the same slot. */
function sameSlotExpression(a: ts.Expression, b: ts.Expression): boolean {
  const left = resolveConst(a)
  const right = resolveConst(b)
  if (left === right) return true
  if (ts.isIdentifier(left) && ts.isIdentifier(right))
    return left.text === right.text && localDeclaration(left) === localDeclaration(right)
  if (ts.isPropertyAccessExpression(left) && ts.isPropertyAccessExpression(right))
    return (
      left.name.text === right.name.text && sameSlotExpression(left.expression, right.expression)
    )
  if (
    ts.isCallExpression(left) &&
    ts.isCallExpression(right) &&
    !left.arguments.length &&
    !right.arguments.length
  )
    return sameSlotExpression(left.expression, right.expression)
  return false
}

function readsHeaderSlot(expr: ts.Expression, write: HeaderWrite): boolean {
  const e = resolveConst(expr)
  const matches = (receiver: ts.Expression, key: ts.Expression): boolean =>
    sameSlotExpression(receiver, write.receiver) && sameSlotExpression(key, write.key)
  if (write.kind === 'record' && ts.isElementAccessExpression(e))
    return matches(e.expression, e.argumentExpression)
  return (
    write.kind === 'map' &&
    ts.isCallExpression(e) &&
    ts.isPropertyAccessExpression(e.expression) &&
    e.expression.name.text === 'get' &&
    e.arguments.length === 1 &&
    matches(e.expression.expression, e.arguments[0]!)
  )
}

/** The value of a test known on the duplicate path. */
function onDuplicate(expr: ts.Expression, write: HeaderWrite): boolean | undefined {
  const e = resolveConst(expr)
  const matches = (receiver: ts.Expression, key: ts.Expression): boolean =>
    sameSlotExpression(receiver, write.receiver) && sameSlotExpression(key, write.key)
  if (ts.isCallExpression(e) && ts.isPropertyAccessExpression(e.expression)) {
    const callee = e.expression
    const [first, second] = e.arguments
    if (
      first &&
      write.kind === 'map' &&
      callee.name.text === 'has' &&
      matches(callee.expression, first)
    )
      return true
    if (
      first &&
      second &&
      write.kind === 'record' &&
      isObjectMethod(callee, ['hasOwn']) &&
      matches(first, second)
    )
      return true
  }
  if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken) {
    const inner = onDuplicate(e.operand, write)
    return inner === undefined ? undefined : !inner
  }
  if (!ts.isBinaryExpression(e)) return undefined
  const op = e.operatorToken.kind
  if (op === ts.SyntaxKind.InKeyword && write.kind === 'record' && matches(e.right, e.left))
    return true
  if (op === ts.SyntaxKind.BarBarToken || op === ts.SyntaxKind.AmpersandAmpersandToken) {
    const left = onDuplicate(e.left, write)
    const right = onDuplicate(e.right, write)
    const decisive = op === ts.SyntaxKind.BarBarToken
    if (left === decisive || right === decisive) return decisive
    if (left === !decisive && right === !decisive) return !decisive
    return undefined
  }
  if (
    (nameOf(e.right) === 'undefined' && readsHeaderSlot(e.left, write)) ||
    (nameOf(e.left) === 'undefined' && readsHeaderSlot(e.right, write))
  ) {
    if (op === ts.SyntaxKind.EqualsEqualsEqualsToken) return false
    if (op === ts.SyntaxKind.ExclamationEqualsEqualsToken) return true
  }
  return undefined
}

function rejectsDuplicate(statement: ts.Statement, allowReturn: boolean): boolean {
  if (ts.isBlock(statement)) {
    const exit = statement.statements.find(
      s => !ts.isVariableStatement(s) && !ts.isExpressionStatement(s),
    )
    return exit !== undefined && rejectsDuplicate(exit, allowReturn)
  }
  return (
    ts.isThrowStatement(statement) ||
    (allowReturn &&
      ts.isReturnStatement(statement) &&
      (!statement.expression ||
        statement.expression.kind === ts.SyntaxKind.NullKeyword ||
        statement.expression.kind === ts.SyntaxKind.FalseKeyword ||
        nameOf(statement.expression) === 'undefined'))
  )
}

function hasDuplicateGuard(
  node: ts.Node,
  scope: ts.Node,
  write: HeaderWrite,
  allowReturn: boolean,
): boolean {
  for (let child = node; child !== scope; child = child.parent) {
    const parent = child.parent
    if (ts.isBlock(parent)) {
      for (const statement of parent.statements) {
        if (statement.pos >= child.pos) break
        if (
          ts.isIfStatement(statement) &&
          onDuplicate(statement.expression, write) === true &&
          rejectsDuplicate(statement.thenStatement, allowReturn)
        )
          return true
      }
    }
    if (
      ts.isIfStatement(parent) &&
      (child === parent.thenStatement || child === parent.elseStatement)
    ) {
      const other = child === parent.thenStatement ? parent.elseStatement : parent.thenStatement
      if (
        other &&
        rejectsDuplicate(other, allowReturn) &&
        onDuplicate(parent.expression, write) === (child === parent.elseStatement)
      )
        return true
    }
  }
  return false
}

/** Follow expressions that append the old value; testing for it alone does not preserve it. */
function accumulatesHeaderValue(write: HeaderWrite, incoming: ts.Identifier | undefined): boolean {
  if (!incoming) return false
  const OLD = 1
  const INCOMING = 2
  const usesIncoming = (node: ts.Node): boolean => {
    if (ts.isIdentifier(node)) {
      const value = resolveConst(node)
      if (value !== node) return usesIncoming(value)
      return referencesEntryBinding(node, incoming)
    }
    if (ts.isPropertyAccessExpression(node)) return usesIncoming(node.expression)
    return ts.forEachChild(node, child => usesIncoming(child) || undefined) === true
  }
  const parts = (value: ts.Expression): number => {
    const e = resolveConst(value)
    if (readsHeaderSlot(e, write)) return OLD
    if (ts.isConditionalExpression(e)) {
      const branch = onDuplicate(e.condition, write)
      if (branch === true) return parts(e.whenTrue)
      if (branch === false) return parts(e.whenFalse)
      return parts(e.whenTrue) & parts(e.whenFalse)
    }
    if (ts.isBinaryExpression(e)) {
      if (e.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken) return parts(e.left) & OLD
      if (e.operatorToken.kind === ts.SyntaxKind.PlusToken) return parts(e.left) | parts(e.right)
    }
    if (ts.isTemplateExpression(e))
      return e.templateSpans.reduce((bits, span) => bits | parts(span.expression), 0)
    if (ts.isArrayLiteralExpression(e))
      return e.elements.reduce(
        (bits, item) => bits | parts(ts.isSpreadElement(item) ? item.expression : item),
        0,
      )
    if (
      ts.isCallExpression(e) &&
      ts.isPropertyAccessExpression(e.expression) &&
      e.expression.name.text === 'join'
    )
      return parts(e.expression.expression)
    if (
      ts.isCallExpression(e) &&
      ts.isPropertyAccessExpression(e.expression) &&
      e.expression.name.text === 'filter'
    ) {
      const [fn] = e.arguments
      const parameter = fn && ts.isArrowFunction(fn) ? fn.parameters[0]?.name : undefined
      // A join over defined entries drops only the missing previous slot, not a recorded string.
      if (
        fn &&
        ts.isArrowFunction(fn) &&
        parameter &&
        ts.isIdentifier(parameter) &&
        ts.isBinaryExpression(fn.body) &&
        fn.body.operatorToken.kind === ts.SyntaxKind.ExclamationEqualsEqualsToken &&
        ts.isIdentifier(fn.body.left) &&
        fn.body.left.text === parameter.text &&
        nameOf(fn.body.right) === 'undefined'
      )
        return parts(e.expression.expression)
    }
    return usesIncoming(e) ? INCOMING : 0
  }
  return parts(write.value) === (OLD | INCOMING)
}

export function scanHeaderWrites(
  scope: ts.Node,
  binding: ts.BindingName | undefined,
  allowReturn: boolean,
  report: (node: ts.Node) => void,
): void {
  if (!binding || !ts.isArrayBindingPattern(binding)) return
  const key = bindingIdentifier(binding.elements[0])
  if (!key) return
  const value = bindingIdentifier(binding.elements[1])
  const visit = (node: ts.Node): void => {
    if (node !== scope && ts.isFunctionLike(node)) return
    const write = headerWrite(node)
    if (
      write &&
      isFoldedKey(write.key, key) &&
      !accumulatesHeaderValue(write, value) &&
      !hasDuplicateGuard(node, scope, write, allowReturn)
    )
      report(node)
    ts.forEachChild(node, visit)
  }
  visit(scope)
}

export function hasFoldedHeaderProjection(expr: ts.Expression): boolean {
  const e = resolveConst(expr)
  if (!ts.isCallExpression(e) || !ts.isPropertyAccessExpression(e.expression)) return false
  const method = e.expression.name.text
  if (method === 'filter') return hasFoldedHeaderProjection(e.expression.expression)
  if ((method !== 'map' && method !== 'flatMap') || !isHeaderEntries(e.expression.expression))
    return false
  const [fn] = e.arguments
  if (!fn || (!ts.isArrowFunction(fn) && !ts.isFunctionExpression(fn))) return false
  const binding = fn.parameters[0]?.name
  const key = binding && ts.isArrayBindingPattern(binding) && bindingIdentifier(binding.elements[0])
  if (!key) return false
  const projects = (node: ts.Expression): boolean => {
    const value = resolveConst(node)
    if (ts.isConditionalExpression(value))
      return projects(value.whenTrue) || projects(value.whenFalse)
    if (!ts.isArrayLiteralExpression(value)) return false
    const [first] = value.elements
    return method === 'map'
      ? first !== undefined && isFoldedKey(first, key)
      : value.elements.some(pair => {
          const entry = resolveConst(pair)
          const name = ts.isArrayLiteralExpression(entry) ? entry.elements[0] : undefined
          return name !== undefined && isFoldedKey(name, key)
        })
  }
  if (!ts.isBlock(fn.body)) return projects(fn.body)
  let folded = false
  const visit = (node: ts.Node): void => {
    if (folded || ts.isFunctionLike(node)) return
    if (ts.isReturnStatement(node) && node.expression) folded = projects(node.expression)
    else ts.forEachChild(node, visit)
  }
  visit(fn.body)
  return folded
}

/** A `.set` receiver's class: `new X(...)`, `.searchParams` / `.headers`, or a local typed `: X` / initialized to one. */
export function receiverClass(expr: ts.Expression, depth = 0): string | null {
  const e = resolveConst(expr)
  if (ts.isNewExpression(e)) return nameOf(e.expression)
  const name = nameOf(e)
  if (name === 'searchParams') return 'URLSearchParams'
  if (name === 'headers') return 'Headers'
  const decl = ts.isIdentifier(e) && depth < 8 ? localDeclaration(e) : undefined
  if (decl?.type && ts.isTypeReferenceNode(decl.type)) return nameOf(decl.type.typeName)
  const init = decl && ts.isVariableDeclaration(decl) ? decl.initializer : undefined
  return init ? receiverClass(init, depth + 1) : null
}

/** `.set(k, v)` / `['set'](k, v)` on a `URLSearchParams` / `Headers` value: every prior pair of the key is dropped. */
export function lastWinsSetRule(call: ts.CallExpression): LossyRule | null {
  const callee = unwrapExpression(call.expression)
  const recv =
    ts.isPropertyAccessExpression(callee) && callee.name.text === 'set'
      ? callee.expression
      : ts.isElementAccessExpression(callee) &&
          ts.isStringLiteralLike(callee.argumentExpression) &&
          callee.argumentExpression.text === 'set'
        ? callee.expression
        : null
  if (!recv || call.arguments.length !== 2) return null
  const cls = receiverClass(recv)
  return cls === 'URLSearchParams'
    ? 'overwritten-query-param'
    : cls === 'Headers'
      ? 'header-line-set'
      : null
}

/** `queryRecordOf(...)` as an object literal's `query:` beside a `path:` that is a bare `<url>.pathname` (or absent). */
export function isBarePathQueryFold(call: ts.CallExpression): boolean {
  if (!ts.isIdentifier(call.expression) || call.expression.text !== 'queryRecordOf') return false
  const prop = call.parent
  if (!ts.isPropertyAssignment(prop) || !ts.isObjectLiteralExpression(prop.parent)) return true
  const path = prop.parent.properties.find(
    (p): p is ts.PropertyAssignment =>
      ts.isPropertyAssignment(p) && ts.isIdentifier(p.name) && p.name.text === 'path',
  )
  return !path || nameOf(path.initializer) === 'pathname'
}

/** A `requestJson` read: property access (not an assignment target), string-literal element access, destructuring. */
export function isRequestJsonRead(node: ts.Node): boolean {
  if (ts.isPropertyAccessExpression(node) && node.name.text === REQUEST_JSON) {
    const p = node.parent
    return !(
      ts.isBinaryExpression(p) &&
      p.left === node &&
      p.operatorToken.kind === ts.SyntaxKind.EqualsToken
    )
  }
  if (ts.isElementAccessExpression(node))
    return (
      ts.isStringLiteralLike(node.argumentExpression) &&
      node.argumentExpression.text === REQUEST_JSON
    )
  if (ts.isBindingElement(node) && ts.isObjectBindingPattern(node.parent)) {
    const key = node.propertyName ?? node.name
    return (ts.isIdentifier(key) || ts.isStringLiteralLike(key)) && key.text === REQUEST_JSON
  }
  return false
}

/** `x.requestBody ?? x.requestJson`: the fold is read only when no raw wire body exists. */
export function isWireFirstFallback(node: ts.Node): boolean {
  const p = node.parent
  return (
    ts.isBinaryExpression(p) &&
    p.right === node &&
    p.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken &&
    ts.isPropertyAccessExpression(p.left) &&
    p.left.name.text === REQUEST_BODY
  )
}

/** The name of the nearest named function-like declaration enclosing `node` (`null` at module scope). */
export function enclosingFunctionName(node: ts.Node): string | null {
  for (let n: ts.Node | undefined = node.parent; n; n = n.parent) {
    if ((ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n)) && n.name) return nameOf(n.name)
    if (
      (ts.isArrowFunction(n) || ts.isFunctionExpression(n)) &&
      ts.isVariableDeclaration(n.parent) &&
      ts.isIdentifier(n.parent.name)
    )
      return n.parent.name.text
  }
  return null
}

/** Every declared function name of a file (for stale-accessor detection). */
export function declaredFunctionNames(sf: ts.SourceFile): Set<string> {
  const out = new Set<string>()
  const visit = (n: ts.Node): void => {
    if ((ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n)) && n.name) {
      const name = nameOf(n.name)
      if (name) out.add(name)
    } else if (
      ts.isVariableDeclaration(n) &&
      ts.isIdentifier(n.name) &&
      n.initializer &&
      (ts.isArrowFunction(n.initializer) || ts.isFunctionExpression(n.initializer))
    )
      out.add(n.name.text)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}
