/**
 * Rule 12 of `scripts/check-lossless-binding-firewall.ts` (`json-first-body`, QA `lossy-duplicate-key`): inside the
 * confirmation kernel (`src/server/kernel/**`), a body identity built json-first off the parsed view folds a repeated
 * key last-wins (`{"role":"member","role":"admin"}` reads as `{"role":"admin"}`) and a number lexeme the decode does
 * not round-trip, so two wire-distinct request bodies compare equal. Flags:
 *   - a json-first fallback `x.json ?? x.text` / `x.json || x.text` (also `x.json ?? (x.text || null)`): the parsed
 *     view wins whenever it exists, so the raw wire text never decides the identity;
 *   - `boundedCanonicalJson(...)` over a parsed field (a property / element access such as `b.json`, or a `??` / `||`
 *     fallback over one), the canonical form of a fold;
 *   - a `JSON.parse` -> serialize identity (QA d0fc1d6d8): a serializer (`JSON.stringify`, `boundedCanonicalJson`, or
 *     a function declared in the same file that calls one) applied to a `JSON.parse(...)` result, directly or through
 *     a local binding initialized with it (`2^53 + 1` re-serializes as `2^53`).
 * Key bodies through `wireBodyIdentity` (`src/server/kernel/support/wire-body-identity.ts`), which binds the raw wire
 * text and fails closed on a repeated key or folded number. Pure TS-AST (`typescript-v6` parse shared with the
 * firewall), no type checker, no source-text regexes.
 */
import ts from 'typescript-v6'
import { unwrapExpression } from './ts-unwrap-expression.mts'

/** Rule 12 scope: the confirmation kernel tree. */
const KERNEL_TREE = 'src/server/kernel/'
const CANONICAL_FN = 'boundedCanonicalJson'
const PARSE_FN = 'parse'
const STRINGIFY_FN = 'stringify'
export const JSON_FIRST_BODY_SECTION = 'jsonFirstBody'
export const JSON_FIRST_BODY_DESCRIPTION =
  'Shrink-only per-file ratchet of kernel json-first body identities (rule 12 json-first-body, QA lossy-duplicate-key): ' +
  '`x.json ?? x.text`, boundedCanonicalJson over a parsed field, or a JSON.parse -> serialize identity folds a ' +
  'repeated key last-wins and numbers past 2^53. Key bodies through ' +
  'wireBodyIdentity (src/server/kernel/support/wire-body-identity.ts) and prune with --write-pending.'

export interface JsonFirstBodyHit {
  readonly file: string
  readonly line: number
}

const unwrap = unwrapExpression
const isFallback = (e: ts.Expression): e is ts.BinaryExpression =>
  ts.isBinaryExpression(e) &&
  (e.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken ||
    e.operatorToken.kind === ts.SyntaxKind.BarBarToken)
/** The member name of a property access or string-literal element access (`null` otherwise). */
function memberName(e: ts.Expression): string | null {
  if (ts.isPropertyAccessExpression(e)) return e.name.text
  if (ts.isElementAccessExpression(e) && ts.isStringLiteralLike(e.argumentExpression))
    return e.argumentExpression.text
  return null
}
/** `x.text`, or a fallback chain led by it (`x.text || null`). */
function isTextRead(e: ts.Expression): boolean {
  const x = unwrap(e)
  return memberName(x) === 'text' || (isFallback(x) && isTextRead(x.left))
}
/** `x.json ?? x.text` / `x.json || x.text` (left operand `.json`, right led by `.text`). */
function isJsonFirst(e: ts.Expression): boolean {
  return isFallback(e) && memberName(unwrap(e.left)) === 'json' && isTextRead(e.right)
}
/** A parsed field (`b.json`, `r['json']`) or a fallback over one that rule 12 has not already flagged. */
function isParsedField(e: ts.Expression): boolean {
  const x = unwrap(e)
  if (memberName(x) !== null) return true
  return (
    isFallback(x) &&
    !isJsonFirst(x) &&
    (memberName(unwrap(x.left)) !== null || memberName(unwrap(x.right)) !== null)
  )
}
function isCanonicalCall(node: ts.Node): node is ts.CallExpression {
  if (!ts.isCallExpression(node)) return false
  const callee = unwrap(node.expression)
  const name = ts.isIdentifier(callee) ? callee.text : memberName(callee)
  return name === CANONICAL_FN
}

/** `JSON.<method>(...)` (also `globalThis.JSON.<method>`). */
function isJsonMethodCall(node: ts.Node, method: string): node is ts.CallExpression {
  if (!ts.isCallExpression(node)) return false
  const callee = unwrap(node.expression)
  if (memberName(callee) !== method) return false
  const owner = unwrap(
    (callee as ts.PropertyAccessExpression | ts.ElementAccessExpression).expression,
  )
  return (ts.isIdentifier(owner) && owner.text === 'JSON') || memberName(owner) === 'JSON'
}
const calleeName = (call: ts.CallExpression): string | null => {
  const callee = unwrap(call.expression)
  return ts.isIdentifier(callee) ? callee.text : memberName(callee)
}
/** A serializer call: `JSON.stringify`, `boundedCanonicalJson`, or a same-file wrapper in `local`. */
const isSerializerCall = (node: ts.Node, local: ReadonlySet<string>): node is ts.CallExpression =>
  isJsonMethodCall(node, STRINGIFY_FN) ||
  (ts.isCallExpression(node) && [CANONICAL_FN, ...local].includes(calleeName(node) ?? ''))
function containsNode(root: ts.Node, pred: (n: ts.Node) => boolean): boolean {
  let found = false
  const walk = (n: ts.Node): void => {
    if (found) return
    if (pred(n)) found = true
    else ts.forEachChild(n, walk)
  }
  walk(root)
  return found
}
/** Same-file functions (declarations or `const f = (...) =>`) whose body calls a core serializer (one hop). */
function localSerializers(sf: ts.SourceFile): Set<string> {
  const out = new Set<string>()
  const core = (n: ts.Node): boolean => isSerializerCall(n, out)
  const visit = (node: ts.Node): void => {
    if (ts.isFunctionDeclaration(node) && node.name && node.body && containsNode(node.body, core))
      out.add(node.name.text)
    else if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      node.initializer &&
      (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer)) &&
      containsNode(node.initializer.body, core)
    )
      out.add(node.name.text)
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}
/** The nearest enclosing function-like node (the source file at top level): a parsed binding's lexical home. */
function enclosingScope(node: ts.Node): ts.Node {
  let n = node.parent
  while (n && !ts.isFunctionLike(n) && !ts.isSourceFile(n)) n = n.parent
  return n ?? node.getSourceFile()
}
/** How `scope` (outside nested functions) declares `name`: from `JSON.parse(...)`, otherwise, or not at all. */
function declaration(scope: ts.Node, name: string): 'parsed' | 'other' | null {
  if (
    ts.isFunctionLike(scope) &&
    scope.parameters.some(p => ts.isIdentifier(p.name) && p.name.text === name)
  )
    return 'other'
  let found: 'parsed' | 'other' | null = null
  const walk = (n: ts.Node): void => {
    if (found || (n !== scope && ts.isFunctionLike(n))) return
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.name.text === name)
      found =
        n.initializer && isJsonMethodCall(unwrap(n.initializer), PARSE_FN) ? 'parsed' : 'other'
    else ts.forEachChild(n, walk)
  }
  walk(scope)
  return found
}
/** A `JSON.parse(...)` result, directly or through the nearest enclosing binding of that name initialized with one. */
function isParsedValue(e: ts.Expression): boolean {
  const x = unwrap(e)
  if (isJsonMethodCall(x, PARSE_FN)) return true
  if (!ts.isIdentifier(x)) return false
  for (let scope = enclosingScope(x); ; scope = enclosingScope(scope)) {
    const d = declaration(scope, x.text)
    if (d !== null) return d === 'parsed'
    if (ts.isSourceFile(scope)) return false
  }
}

/** Rule 12 hits (one per json-first fallback or parsed-field canonicalization) in one kernel file. */
export function scanJsonFirstBody(rel: string, sf: ts.SourceFile): JsonFirstBodyHit[] {
  if (!rel.startsWith(KERNEL_TREE)) return []
  const out: JsonFirstBodyHit[] = []
  const hit = (node: ts.Node): void => {
    out.push({ file: rel, line: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1 })
  }
  const serializers = localSerializers(sf)
  const visit = (node: ts.Node): void => {
    if (ts.isBinaryExpression(node) && isJsonFirst(node)) hit(node)
    else if (isCanonicalCall(node) && node.arguments.some(isParsedField)) hit(node)
    else if (isSerializerCall(node, serializers) && node.arguments.some(isParsedValue)) hit(node)
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}
