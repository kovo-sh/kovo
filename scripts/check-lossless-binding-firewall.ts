#!/usr/bin/env node
/**
 * Lossless-binding firewall (QA 0b992cab0, 4th recurrence of the last-wins duplicate-key/header class): proof binding
 * code must read repeated JSON keys, query parameters and header lines off the lossless wire (raw `requestBody` text,
 * ordered query pairs, raw header pairs), never off a last-wins fold. One TS-AST pass (no type checker, no source-text
 * regexes) over the coding-prove host, the proof / composite receipts and the confirmation kernel flags:
 *   1. `request-json-read`     — a read of `requestJson` (property access, string-literal element access or object
 *                                destructuring): `JSON.parse` keeps only the last value of a repeated key. Exempt:
 *                                the wire-first fallback `x.requestBody ?? x.requestJson` (the fold is read only when
 *                                no wire bytes exist) and the reviewed accessors in {@link LOSSLESS_ACCESSORS};
 *   2. `folded-query-entries`  — `Object.fromEntries(...)` over URL search params (`.searchParams`, `new
 *                                URLSearchParams(...)`, their `.entries()` or spread);
 *   3. `single-query-get`      — `.searchParams.get(...)` / `new URLSearchParams(...).get(...)` (first value only);
 *   4. `folded-query-record`   — `Object.entries` / `Object.values` of a `.query` record (the single-value fold), or a
 *                                `queryRecordOf(...)` fold that travels beside a bare `path: <url>.pathname` (no
 *                                lossless raw query rides the path when a key repeats);
 *   5. `folded-header-entries` — `Object.fromEntries(...)` over a header list / `Headers` object (repeated lines, e.g.
 *                                `Set-Cookie`, collapse to the last one);
 *   6. `case-folded-header-map` — writing a lowercased header key into a record or Map, including mapped entry
 *                                 constructors, without accumulating prior values or rejecting duplicate keys;
 *   7. `overwritten-query-param` / `header-line-set` — `.set(k, v)` (or `['set'](k, v)`) on a `URLSearchParams` /
 *                                `Headers` value (a `new` expression, `.searchParams` / `.headers`, or a local typed
 *                                or initialized as one): `set` deletes every earlier pair of the key, so a repeated
 *                                key collapses to one last-wins value (use `append`; QA d4b5d17c7).
 *   8. `single-value-map-read` — a keyed read off a folded single-value wire map (`ex.query[k]`, `ex.requestHeaders[h]`,
 *                                 native-TS-7-checked `Record<string, string>`): `scripts/lib/lossless-binding-keyed-reads.ts`.
 *   9. `raw-json-parse`        — any reference to `JSON.parse` (a call, an alias `const p = JSON.parse; p(b)`, a
 *                                callback `.map(JSON.parse)`, `const { parse } = JSON`, `JSON['parse']`, a const alias
 *                                of `JSON`): it folds a repeated key last-wins. Decode through the reviewed leaves in
 *                                {@link RAW_JSON_PARSE_EXEMPT}; own shrink-only baseline {@link JSON_PARSE_PENDING_FILE}
 *                                (absent = empty, the strictest baseline).
 *  10. `sorted-query-pairs`   — a `.sort()` / `.toSorted()` whose receiver derives from URL search params (`new
 *                                URLSearchParams(...)`, `.searchParams`, a local of either; through `[...x]`,
 *                                `Array.from(x)`, `.entries()` / `.map(...)` chains, or `URLSearchParams#sort`): sorting
 *                                raw pairs makes `?id=b&id=a` and `?id=a&id=b` one identity key although a first-wins
 *                                server reads another object (QA d3b9c4fcf). Build identity keys from the lossless
 *                                `parseDecodedQueryPlane` (`src/server/core/http/decoded-param-plane.ts`) instead. Own
 *                                shrink-only section `sortedQueryPairs` of {@link JSON_PARSE_PENDING_FILE}.
 *  11. `folded-response-json` — in the confirmation kernel (`src/server/kernel/**`, `src/server/proof-kernel/**`), a
 *                                response-plane JSON read (`view.responseJson(ref)`, a `.resJson` property) whose
 *                                enclosing function never consults the duplicate-key plane (`walkPayload`,
 *                                `repeatsJsonKey`, `resUnwalkable`, `'json_duplicate_key'`): the decode folds a
 *                                repeated key last-wins (QA b5cbada71, 5th recurrence). Own shrink-only section
 *                                `foldedResponseJson` of {@link JSON_PARSE_PENDING_FILE}.
 *  12. `json-first-body`      — in `src/server/kernel/**`, a json-first body identity (`x.json ?? x.text`, or
 *                                `boundedCanonicalJson` over a parsed field) folds a repeated key / number lexeme
 *                                (QA lossy-duplicate-key): `scripts/lib/lossless-binding-json-first-body.ts`. Own
 *                                shrink-only section `jsonFirstBody` of {@link JSON_PARSE_PENDING_FILE}.
 *  13-15. lossy identity keys — in kernel / protocol trees and the kernel-exchange builders (`src/server/verify/**`,
 *                                `src/server/boundary/**`, walked for these rules only), a number-narrowed value stringified without a safe-integer
 *                                check, decoded query pairs re-joined without `encodeURIComponent`, or a regex /
 *                                `JSON.parse` part joined bare beside a delimiter (QA lossy-identity-keys):
 *                                `scripts/lib/lossless-binding-identity-keys.ts`, own shrink-only baseline
 *                                `scripts/lossless-binding-identity-keys-pending.json`.
 * Scope is every `.ts` file under {@link SCAN_DIRS}, the {@link SCAN_FILES}, and every confirmation-kernel file listed in
 * {@link KERNEL_MANIFEST} (fail closed when it is missing), so a new kernel module is scanned by default.
 * Legacy sites live in `scripts/lossless-binding-pending.json`, a per-file shrink-only count ratchet: a file with
 * findings that is not listed, or whose count grew, fails; a listed count that shrank (or a clean / missing / out-of-
 * scope entry) fails until pruned with `--write-pending` (which only ever lowers or removes entries).
 *
 * Usage: node scripts/check-lossless-binding-firewall.ts [--json] [--root <dir>] [--write-pending]
 */
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import { unwrapExpression } from './lib/ts-unwrap-expression.mts'
import {
  comparePooledCounts,
  liveShimGroupFiles,
  loadLiveShimPooling,
  pooledGroupLabel,
  type LiveShimPooling,
} from './lib/path-aliases.ts'
import {
  JSON_FIRST_BODY_DESCRIPTION,
  JSON_FIRST_BODY_SECTION,
  scanJsonFirstBody,
} from './lib/lossless-binding-json-first-body.ts'
import { scanSingleValueMapReads } from './lib/lossless-binding-keyed-reads.ts'
import {
  IDENTITY_KEY_ADAPTER_DIRS,
  type IdentityKeyRule,
  LOSSY_IDENTITY_KEYS_DESCRIPTION,
  LOSSY_IDENTITY_KEYS_PENDING_FILE,
  scanLossyIdentityKeys,
} from './lib/lossless-binding-identity-keys.ts'

export const PENDING_FILE = 'scripts/lossless-binding-pending.json'
export const JSON_PARSE_PENDING_FILE = 'scripts/lossless-binding-firewall-pending.json'
/** Reviewed JSON decode leaves (rule 9): the only scanned files that may reference `JSON.parse`. */
const RAW_JSON_PARSE_EXEMPT: ReadonlySet<string> = new Set([
  'src/server/kernel/support/json-leaves.ts',
  'src/server/core/json/wire-json.ts',
])
export const KERNEL_MANIFEST = 'scripts/kernel-manifest.json'
/** Scanned trees (every `.ts` file below them) and single files, repo-relative. */
export const SCAN_DIRS: readonly string[] = ['src/server/verify/coding-prove', 'src/server/kernel']
export const SCAN_FILES: readonly string[] = [
  'src/server/proof-receipt.ts',
  'src/server/composite-receipt.ts',
]
/**
 * Reviewed lossless accessors per file: each reads the host-encoded `requestJson` only when the raw wire text has no
 * lossless JSON reading (no wire bytes, or WebSocket frames the host encoded). A listed function that no longer
 * exists fails (prune it here).
 */
export const LOSSLESS_ACCESSORS: Readonly<Record<string, readonly string[]>> = {
  'src/server/verify/coding-prove/prove-csrf-token-carrier.ts': ['requestBodyViewOf'],
}
const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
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

export interface FirewallReport {
  readonly ok: boolean
  readonly scannedFiles: number
  /** Rules 1-8 findings. */
  readonly findings: readonly LossyFinding[]
  /** Per-file finding counts (rules 1-8) of every file with findings. */
  readonly counts: Record<string, number>
  /** Rule-9 `raw-json-parse` findings, ratcheted apart from rules 1-8 by {@link JSON_PARSE_PENDING_FILE}. */
  readonly rawJsonParse: readonly LossyFinding[]
  /** Per-file rule-9 counts. */
  readonly rawJsonParseCounts: Record<string, number>
  /** Rule-10 `sorted-query-pairs` findings, ratcheted by the `sortedQueryPairs` section of the rule-9 file. */
  readonly sortedQueryPairs: readonly LossyFinding[]
  /** Per-file rule-10 counts. */
  readonly sortedQueryPairsCounts: Record<string, number>
  /** Rule-11 `folded-response-json` findings, ratcheted by the `foldedResponseJson` section of the rule-9 file. */
  readonly foldedResponseJson: readonly LossyFinding[]
  /** Rule-12 `json-first-body` findings, ratcheted by the `jsonFirstBody` section of the rule-9 file. */
  readonly jsonFirstBody: readonly LossyFinding[]
  /** Rules 13-15 lossy identity keys, ratcheted by their own shrink-only `LOSSY_IDENTITY_KEYS_PENDING_FILE`. */
  readonly lossyIdentityKeys: readonly LossyFinding[]
  readonly errors: readonly string[]
}

const nameOf = (n: ts.Node): string | null =>
  ts.isIdentifier(n) || ts.isPrivateIdentifier(n)
    ? n.text
    : ts.isPropertyAccessExpression(n)
      ? n.name.text
      : null

/** `Object.<method>` callee. */
const isObjectMethod = (callee: ts.Expression, methods: readonly string[]): boolean =>
  ts.isPropertyAccessExpression(callee) &&
  ts.isIdentifier(callee.expression) &&
  callee.expression.text === 'Object' &&
  methods.includes(callee.name.text)

/** The iterated source of an `Object.fromEntries` argument: unwraps `x.entries()`, `[...x]` and parentheses. */
function iteratedSource(arg: ts.Expression): ts.Expression {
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

const isNewOf = (e: ts.Expression, ctor: string): boolean =>
  ts.isNewExpression(e) && ts.isIdentifier(e.expression) && e.expression.text === ctor

const isSearchParams = (e: ts.Expression): boolean =>
  isNewOf(e, 'URLSearchParams') || nameOf(e) === 'searchParams'

const isHeaderList = (e: ts.Expression): boolean => {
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

function resolveConst(expr: ts.Expression): ts.Expression {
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

function isHeaderEntries(expr: ts.Expression): boolean {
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

function scanHeaderWrites(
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

function hasFoldedHeaderProjection(expr: ts.Expression): boolean {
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
function receiverClass(expr: ts.Expression, depth = 0): string | null {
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
function lastWinsSetRule(call: ts.CallExpression): LossyRule | null {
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
function isBarePathQueryFold(call: ts.CallExpression): boolean {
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
function isRequestJsonRead(node: ts.Node): boolean {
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
function isWireFirstFallback(node: ts.Node): boolean {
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
function enclosingFunctionName(node: ts.Node): string | null {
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
function declaredFunctionNames(sf: ts.SourceFile): Set<string> {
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

/** Lossy last-wins binding reads of one source file. */
export function scanLossyBindingReads(
  rel: string,
  source: string | ts.SourceFile,
  accessors: readonly string[] = [],
): LossyFinding[] {
  const sf = typeof source === 'string' ? parseTs(rel, source) : source
  const out: LossyFinding[] = []
  const push = (node: ts.Node, rule: LossyRule): void => {
    out.push({
      file: rel,
      line: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1,
      rule,
    })
  }
  const headerFold = (at: ts.Node): void => push(at, 'case-folded-header-map')
  const visit = (node: ts.Node): void => {
    if (ts.isForOfStatement(node) && ts.isVariableDeclarationList(node.initializer)) {
      const binding = node.initializer.declarations[0]?.name
      if (binding && ts.isArrayBindingPattern(binding) && isHeaderEntries(node.expression))
        scanHeaderWrites(node.statement, binding, true, headerFold)
    } else if (ts.isNewExpression(node) && isNewOf(node, 'Map')) {
      const entries = node.arguments?.[0]
      if (entries && hasFoldedHeaderProjection(entries)) headerFold(node)
    }
    if (isRequestJsonRead(node)) {
      const fn = enclosingFunctionName(node)
      if (!isWireFirstFallback(node) && !(fn !== null && accessors.includes(fn)))
        push(node, 'request-json-read')
    } else if (ts.isCallExpression(node)) {
      const [arg] = node.arguments
      const callee = node.expression
      if (arg && isObjectMethod(callee, ['fromEntries'])) {
        const src = iteratedSource(arg)
        if (hasFoldedHeaderProjection(arg)) headerFold(node)
        else if (isSearchParams(src)) push(node, 'folded-query-entries')
        else if (isHeaderList(src)) push(node, 'folded-header-entries')
      } else if (
        arg &&
        ts.isPropertyAccessExpression(callee) &&
        (ts.isArrowFunction(arg) || ts.isFunctionExpression(arg)) &&
        (callee.name.text === 'forEach' || callee.name.text === 'reduce')
      ) {
        const binding = arg.parameters[callee.name.text === 'forEach' ? 0 : 1]?.name
        if (binding && ts.isArrayBindingPattern(binding) && isHeaderEntries(callee.expression))
          scanHeaderWrites(arg.body, binding, false, headerFold)
      } else if (arg && isObjectMethod(callee, ['entries', 'values'])) {
        if (ts.isPropertyAccessExpression(arg) && arg.name.text === 'query')
          push(node, 'folded-query-record')
      } else if (
        ts.isPropertyAccessExpression(callee) &&
        callee.name.text === 'get' &&
        isSearchParams(callee.expression)
      )
        push(node, 'single-query-get')
      else if (isBarePathQueryFold(node)) push(node, 'folded-query-record')
      else {
        const rule = lastWinsSetRule(node)
        if (rule) push(node, rule)
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

/** `JSON` itself: bare, `globalThis.JSON`, or a const alias of either (a shadowed `JSON` over-counts: fail closed). */
const isJsonNamespace = (expr: ts.Expression): boolean => nameOf(resolveConst(expr)) === 'JSON'

/** A `parse` member key: a property name, or an element / computed key resolving to a `parse` string literal. */
function isParseKey(key: ts.Node): boolean {
  if (ts.isIdentifier(key) && !ts.isElementAccessExpression(key.parent)) return key.text === 'parse'
  const e = ts.isComputedPropertyName(key)
    ? resolveConst(key.expression)
    : ts.isExpression(key)
      ? resolveConst(key)
      : key
  return ts.isStringLiteralLike(e) && e.text === 'parse'
}

/** Rule 9: every reference to `JSON.parse` (called, aliased, passed or destructured) of one source file. */
export function scanRawJsonParse(rel: string, source: string | ts.SourceFile): LossyFinding[] {
  if (RAW_JSON_PARSE_EXEMPT.has(rel)) return []
  const sf = typeof source === 'string' ? parseTs(rel, source) : source
  const out: LossyFinding[] = []
  const visit = (node: ts.Node): void => {
    const ref =
      ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)
        ? isParseKey(ts.isPropertyAccessExpression(node) ? node.name : node.argumentExpression) &&
          isJsonNamespace(node.expression)
        : ts.isBindingElement(node) &&
          ts.isObjectBindingPattern(node.parent) &&
          ts.isVariableDeclaration(node.parent.parent) &&
          node.parent.parent.initializer !== undefined &&
          isParseKey(node.propertyName ?? node.name) &&
          isJsonNamespace(node.parent.parent.initializer)
    if (ref) {
      const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
      out.push({ file: rel, line, rule: 'raw-json-parse' })
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

/** Rule 10: `expr` derives from URL search params (spread, `Array.from`, or any method chain over them). */
function derivesFromSearchParams(expr: ts.Expression, depth = 0): boolean {
  const e = resolveConst(expr)
  if (isSearchParams(e) || receiverClass(e) === 'URLSearchParams') return true
  if (depth >= 8) return false
  if (ts.isArrayLiteralExpression(e))
    return e.elements.some(
      el => ts.isSpreadElement(el) && derivesFromSearchParams(el.expression, depth + 1),
    )
  if (!ts.isCallExpression(e)) return false
  const callee = unwrapExpression(e.expression)
  if (!ts.isPropertyAccessExpression(callee)) return false
  const [first] = e.arguments
  if (nameOf(callee.expression) === 'Array' && callee.name.text === 'from')
    return first !== undefined && derivesFromSearchParams(first, depth + 1)
  return derivesFromSearchParams(callee.expression, depth + 1)
}

/** Rule 10: every sort (`.sort` / `.toSorted`, also `['sort']`) of raw URL search-param pairs in one source file. */
function scanSortedQueryPairs(rel: string, sf: ts.SourceFile): LossyFinding[] {
  const out: LossyFinding[] = []
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const callee = unwrapExpression(node.expression)
      const key = ts.isPropertyAccessExpression(callee)
        ? callee.name.text
        : ts.isElementAccessExpression(callee) && ts.isStringLiteralLike(callee.argumentExpression)
          ? callee.argumentExpression.text
          : null
      if (
        (key === 'sort' || key === 'toSorted') &&
        (ts.isPropertyAccessExpression(callee) || ts.isElementAccessExpression(callee)) &&
        derivesFromSearchParams(callee.expression)
      ) {
        const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
        out.push({ file: rel, line, rule: 'sorted-query-pairs' })
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

/** Rule 11 scope: the confirmation kernel trees. */
const KERNEL_TREES: readonly string[] = ['src/server/kernel/', 'src/server/proof-kernel/']
/** Rule 11 duplicate-key plane readers: a call / property of one of these names, or the contradiction literal. */
const DUP_KEY_GUARDS: ReadonlySet<string> = new Set([
  'walkPayload',
  'repeatsJsonKey',
  'resUnwalkable',
])
const isFunctionLike = (n: ts.Node): n is ts.SignatureDeclaration =>
  ts.isFunctionDeclaration(n) ||
  ts.isMethodDeclaration(n) ||
  ts.isArrowFunction(n) ||
  ts.isFunctionExpression(n)
/** `node`'s subtree names a duplicate-key plane reader. */
function consultsDupKeyPlane(node: ts.Node): boolean {
  let hit = false
  const visit = (n: ts.Node): void => {
    if (hit) return
    if (
      (ts.isIdentifier(n) && DUP_KEY_GUARDS.has(n.text)) ||
      (ts.isStringLiteralLike(n) && n.text === 'json_duplicate_key')
    )
      hit = true
    else ts.forEachChild(n, visit)
  }
  visit(node)
  return hit
}
/** Some function enclosing `node` (up to its named declaration) consults the duplicate-key plane. */
function guardedByDupKeyPlane(node: ts.Node): boolean {
  for (let n: ts.Node | undefined = node.parent; n; n = n.parent) {
    if (!isFunctionLike(n)) continue
    if (consultsDupKeyPlane(n)) return true
    if (ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n)) return false
  }
  return false
}
/** Rule 11: unguarded response-plane JSON folds (`x.responseJson(ref)` calls, `.resJson` reads) in one kernel file. */
export function scanFoldedResponseJson(rel: string, sf: ts.SourceFile): LossyFinding[] {
  if (!KERNEL_TREES.some(t => rel.startsWith(t))) return []
  const out: LossyFinding[] = []
  const visit = (node: ts.Node): void => {
    const read =
      (ts.isCallExpression(node) &&
        ts.isPropertyAccessExpression(node.expression) &&
        node.expression.name.text === 'responseJson' &&
        node.arguments.length === 1) ||
      (ts.isPropertyAccessExpression(node) && node.name.text === 'resJson')
    if (read && !guardedByDupKeyPlane(node)) {
      const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
      out.push({ file: rel, line, rule: 'folded-response-json' })
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

/** One parse per file feeds rules 1-7, 9, 10 and 11 and the rule-8 prefilter. */
const parseTs = (rel: string, text: string): ts.SourceFile =>
  ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)

function walkTs(rootDir: string, dir: string, out: string[]): void {
  const abs = join(rootDir, dir)
  if (!existsSync(abs)) return
  for (const entry of readdirSync(abs).sort()) {
    const rel = `${dir}/${entry}`
    if (statSync(join(rootDir, rel)).isDirectory()) walkTs(rootDir, rel, out)
    else if (entry.endsWith('.ts') && !entry.endsWith('.d.ts')) out.push(rel)
  }
}

/** Confirmation-kernel files of `scripts/kernel-manifest.json` (fails closed when missing or malformed). */
function kernelManifestFiles(rootDir: string): string[] {
  const path = join(rootDir, KERNEL_MANIFEST)
  if (!existsSync(path))
    throw new Error(`${KERNEL_MANIFEST}: missing (the kernel scan scope fails closed)`)
  const files = (JSON.parse(readFileSync(path, 'utf8')) as { files?: unknown }).files
  if (!Array.isArray(files) || !files.every(f => typeof f === 'string'))
    throw new Error(`${KERNEL_MANIFEST}: expected { files: string[] }`)
  return files.filter(f => f.endsWith('.ts') && !f.endsWith('.d.ts'))
}

/** Every scanned repo-relative `.ts` file under `rootDir`, sorted. */
export function scannedFiles(rootDir: string): string[] {
  const out: string[] = []
  for (const dir of SCAN_DIRS) walkTs(rootDir, dir, out)
  for (const f of [...SCAN_FILES, ...kernelManifestFiles(rootDir)])
    if (existsSync(join(rootDir, f))) out.push(f)
  return [...new Set(out)].sort()
}

const RAW_JSON_PARSE_DESCRIPTION =
  'Shrink-only per-file ratchet of raw JSON.parse references (rule 9 raw-json-parse, C79-W0D1): JSON.parse folds a ' +
  'repeated key last-wins. Counts may only fall: decode through src/server/kernel/support/json-leaves.ts and prune ' +
  'with --write-pending.'

const SORTED_QUERY_PAIRS_SECTION = 'sortedQueryPairs'
const SORTED_QUERY_PAIRS_DESCRIPTION =
  'Shrink-only per-file ratchet of sorted raw URL search-param pairs (rule 10 sorted-query-pairs, QA d3b9c4fcf): ' +
  'sorting raw pairs folds a repeated key into one identity. Build identity keys from parseDecodedQueryPlane ' +
  '(src/server/core/http/decoded-param-plane.ts) and prune with --write-pending.'

const FOLDED_RESPONSE_JSON_SECTION = 'foldedResponseJson'
const FOLDED_RESPONSE_JSON_DESCRIPTION =
  'Shrink-only per-file ratchet of kernel response-plane JSON reads that never consult the duplicate-key plane ' +
  '(rule 11 folded-response-json, QA b5cbada71): a repeated key folds last-wins. Check view.walkPayload(ref, ' +
  "'response', ...) for a contradiction (or repeatsJsonKey on the raw text) first and prune with --write-pending."

interface PendingFile {
  readonly version: 1
  readonly description: string
  readonly pending: Record<string, number>
}
/** A baseline file, or one named section (`{ description, pending }`) of it. */
interface PendingSource {
  readonly rel: string
  readonly section: string | null
  readonly description: string
}

/** `absent: 'empty'` reads a missing baseline (or section) as `{}` (the strictest ratchet: every finding fails). */
function loadPending(rootDir: string, src: PendingSource, absent: 'throw' | 'empty'): PendingFile {
  const { rel, section } = src
  const path = join(rootDir, rel)
  const empty: PendingFile = { version: 1, description: src.description, pending: {} }
  if (!existsSync(path) && absent === 'empty') return empty
  if (!existsSync(path)) throw new Error(`${rel}: missing (the pending ratchet fails closed)`)
  const top = JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>
  if (section !== null && top[section] === undefined && absent === 'empty') return empty
  const raw = (
    section === null ? top : { version: 1, ...(top[section] as object) }
  ) as Partial<PendingFile>
  const counts = raw.pending
  const valid =
    raw.version === 1 &&
    typeof raw.description === 'string' &&
    counts !== null &&
    typeof counts === 'object' &&
    !Array.isArray(counts) &&
    Object.values(counts).every(n => Number.isInteger(n) && n > 0)
  if (!valid)
    throw new Error(
      `${rel}${section === null ? '' : ` (section ${section})`}: expected { version: 1, description, pending: ` +
        '{ "<file>": <positive count> } }',
    )
  return { version: 1, description: raw.description!, pending: counts! }
}

export interface FirewallOptions {
  readonly rootDir?: string
  readonly writePending?: boolean
}

export function runLosslessBindingFirewall(opts: FirewallOptions = {}): FirewallReport {
  const rootDir = resolve(opts.rootDir ?? REPO_ROOT)
  const files = scannedFiles(rootDir)
  const scanned = new Set(files)
  const pendingFile = loadPending(
    rootDir,
    { rel: PENDING_FILE, section: null, description: '' },
    'throw',
  )
  const errors: string[] = []
  const findings: LossyFinding[] = []
  const counts: Record<string, number> = {}
  const sources = new Map(
    files.map(rel => [rel, parseTs(rel, readFileSync(join(rootDir, rel), 'utf8'))]),
  )
  // Conserved mass: a validated live-shim split (`liveShimUntil`) is one pooled group (pending counts, accessors,
  // accessor declarations); every other file keeps the exact per-file ratchet.
  const pooling = loadLiveShimPooling(rootDir)
  const groupOf = (rel: string) => liveShimGroupFiles(rel, pooling)
  const declaredOf = new Map<string, Set<string>>()
  const declared = (rel: string): Set<string> => {
    let names = declaredOf.get(rel)
    if (names === undefined) {
      const abs = join(rootDir, rel)
      names = declaredFunctionNames(
        sources.get(rel) ?? parseTs(rel, existsSync(abs) ? readFileSync(abs, 'utf8') : ''),
      )
      declaredOf.set(rel, names)
    }
    return names
  }
  for (const [rel, fns] of Object.entries(LOSSLESS_ACCESSORS)) {
    if (!scanned.has(rel) && !groupOf(rel).some(f => scanned.has(f))) continue
    for (const fn of fns)
      if (!groupOf(rel).some(f => declared(f).has(fn)))
        errors.push(`LOSSLESS_ACCESSORS: '${rel}' no longer declares '${fn}' (prune it)`)
  }
  for (const [rel, sf] of sources) {
    const accessors = groupOf(rel).flatMap(f => LOSSLESS_ACCESSORS[f] ?? [])
    findings.push(...scanLossyBindingReads(rel, sf, accessors))
  }
  for (const f of scanSingleValueMapReads(rootDir, sources))
    findings.push({ ...f, rule: 'single-value-map-read' })
  for (const f of findings) counts[f.file] = (counts[f.file] ?? 0) + 1
  const rawJsonParse = [...sources].flatMap(([rel, sf]) => scanRawJsonParse(rel, sf))
  const rawJsonParseCounts: Record<string, number> = {}
  for (const f of rawJsonParse) rawJsonParseCounts[f.file] = (rawJsonParseCounts[f.file] ?? 0) + 1
  const sortedQueryPairs = [...sources].flatMap(([rel, sf]) => scanSortedQueryPairs(rel, sf))
  const sortedQueryPairsCounts: Record<string, number> = {}
  for (const f of sortedQueryPairs)
    sortedQueryPairsCounts[f.file] = (sortedQueryPairsCounts[f.file] ?? 0) + 1
  const foldedResponseJson = [...sources].flatMap(([rel, sf]) => scanFoldedResponseJson(rel, sf))
  const foldedResponseJsonCounts: Record<string, number> = {}
  for (const f of foldedResponseJson)
    foldedResponseJsonCounts[f.file] = (foldedResponseJsonCounts[f.file] ?? 0) + 1
  const jsonFirstBody: LossyFinding[] = [...sources].flatMap(([rel, sf]) =>
    scanJsonFirstBody(rel, sf).map(h => ({ ...h, rule: 'json-first-body' as const })),
  )
  const jsonFirstBodyCounts: Record<string, number> = {}
  for (const f of jsonFirstBody)
    jsonFirstBodyCounts[f.file] = (jsonFirstBodyCounts[f.file] ?? 0) + 1
  // Rules 13-15 also walk the kernel-exchange builders (verify/**, boundary/**) outside the rule 1-12 scope.
  const identitySources = new Map(sources)
  const adapterFiles: string[] = []
  for (const dir of IDENTITY_KEY_ADAPTER_DIRS) walkTs(rootDir, dir, adapterFiles)
  for (const rel of adapterFiles)
    if (!identitySources.has(rel))
      identitySources.set(rel, parseTs(rel, readFileSync(join(rootDir, rel), 'utf8')))
  const lossyIdentityKeys = [...identitySources].flatMap(([rel, sf]) =>
    scanLossyIdentityKeys(rel, sf),
  )
  const identityKeyCounts: Record<string, number> = {}
  for (const f of lossyIdentityKeys)
    identityKeyCounts[f.file] = (identityKeyCounts[f.file] ?? 0) + 1
  for (const rel of Object.keys(LOSSLESS_ACCESSORS))
    if (!scanned.has(rel) && existsSync(join(rootDir, rel)) && !pooling.canonicalOf.has(rel))
      errors.push(`LOSSLESS_ACCESSORS: '${rel}' is outside the scanned scope (drop it)`)
  const ratchet = { rootDir, scanned, pooling, writePending: opts.writePending === true }
  const jsonParseSource: PendingSource = {
    rel: JSON_PARSE_PENDING_FILE,
    section: null,
    description: RAW_JSON_PARSE_DESCRIPTION,
  }
  const sortedQuerySource: PendingSource = {
    rel: JSON_PARSE_PENDING_FILE,
    section: SORTED_QUERY_PAIRS_SECTION,
    description: SORTED_QUERY_PAIRS_DESCRIPTION,
  }
  const foldedResponseSource: PendingSource = {
    rel: JSON_PARSE_PENDING_FILE,
    section: FOLDED_RESPONSE_JSON_SECTION,
    description: FOLDED_RESPONSE_JSON_DESCRIPTION,
  }
  const jsonFirstBodySource: PendingSource = {
    rel: JSON_PARSE_PENDING_FILE,
    section: JSON_FIRST_BODY_SECTION,
    description: JSON_FIRST_BODY_DESCRIPTION,
  }
  const identityKeySource: PendingSource = {
    rel: LOSSY_IDENTITY_KEYS_PENDING_FILE,
    section: null,
    description: LOSSY_IDENTITY_KEYS_DESCRIPTION,
  }
  errors.push(
    ...ratchetErrors(ratchet, {
      rel: PENDING_FILE,
      section: null,
      file: pendingFile,
      counts,
      findings,
      outside: 'lossy last-wins binding read(s)',
      grew: 'lossy binding reads',
      fix: 'read the lossless wire',
    }),
    ...ratchetErrors(ratchet, {
      ...jsonParseSource,
      file: loadPending(rootDir, jsonParseSource, 'empty'),
      counts: rawJsonParseCounts,
      findings: rawJsonParse,
      outside: 'raw JSON.parse reference(s)',
      grew: 'raw JSON.parse references',
      fix: 'decode via src/server/kernel/support/json-leaves.ts',
    }),
    ...ratchetErrors(ratchet, {
      ...sortedQuerySource,
      file: loadPending(rootDir, sortedQuerySource, 'empty'),
      counts: sortedQueryPairsCounts,
      findings: sortedQueryPairs,
      outside: 'sorted raw query pair identity key(s)',
      grew: 'sorted raw query pairs',
      fix: 'key off parseDecodedQueryPlane',
    }),
    ...ratchetErrors(ratchet, {
      ...foldedResponseSource,
      file: loadPending(rootDir, foldedResponseSource, 'empty'),
      counts: foldedResponseJsonCounts,
      findings: foldedResponseJson,
      outside: 'unguarded response-plane JSON fold(s)',
      grew: 'unguarded response-plane JSON folds',
      fix: 'consult the duplicate-key plane (view.walkPayload)',
    }),
    ...ratchetErrors(ratchet, {
      ...jsonFirstBodySource,
      file: loadPending(rootDir, jsonFirstBodySource, 'empty'),
      counts: jsonFirstBodyCounts,
      findings: jsonFirstBody,
      outside: 'json-first body identit(ies)',
      grew: 'json-first body identities',
      fix: 'key the body through wireBodyIdentity',
    }),
    ...ratchetErrors(
      { ...ratchet, scanned: new Set(identitySources.keys()) },
      {
        ...identityKeySource,
        file: loadPending(rootDir, identityKeySource, 'empty'),
        counts: identityKeyCounts,
        findings: lossyIdentityKeys,
        outside: 'lossy identity key(s)',
        grew: 'lossy identity keys',
        fix: 'read wire spellings; encode or escape every joined part',
      },
    ),
  )
  return {
    ok: errors.length === 0,
    scannedFiles: files.length,
    findings,
    counts,
    rawJsonParse,
    rawJsonParseCounts,
    sortedQueryPairs,
    sortedQueryPairsCounts,
    foldedResponseJson,
    jsonFirstBody,
    lossyIdentityKeys,
    errors,
  }
}

interface RatchetScope {
  readonly rootDir: string
  readonly scanned: ReadonlySet<string>
  readonly pooling: LiveShimPooling
  readonly writePending: boolean
}

/** One shrink-only per-file baseline: what it counts, and the message parts of its failures. */
interface RatchetBaseline {
  readonly rel: string
  /** A named section of `rel` (`null`: the file's top-level `pending`). */
  readonly section: string | null
  readonly file: PendingFile
  readonly counts: Readonly<Record<string, number>>
  readonly findings: readonly LossyFinding[]
  readonly outside: string
  readonly grew: string
  readonly fix: string
}

/** The shared shrink-only ratchet of every firewall baseline (`--write-pending` only lowers or removes entries). */
function ratchetErrors(scope: RatchetScope, b: RatchetBaseline): string[] {
  const { rootDir, scanned, pooling } = scope
  const { counts, findings } = b
  const pendingRel = b.section === null ? b.rel : `${b.rel}#${b.section}`
  const errors: string[] = []
  const pending = { ...b.file.pending }
  const keys = Object.keys(pending)
  if (keys.some((k, i) => i > 0 && keys[i - 1]! >= k))
    errors.push(`${pendingRel}: entries must be sorted and unique`)
  if (scope.writePending) {
    const next: Record<string, number> = {}
    for (const k of keys) {
      const now = Math.min(pending[k]!, counts[k] ?? 0)
      if (now > 0) next[k] = now
    }
    // A non-grown pooled group is re-keyed onto its members' current counts (its total never rises).
    for (const members of pooling.members.values()) {
      const sum = (t: Readonly<Record<string, number>>) =>
        members.reduce((a, f) => a + (t[f] ?? 0), 0)
      if (sum(pending) === 0 || sum(counts) > sum(pending)) continue
      for (const f of members) delete next[f]
      for (const f of members) if ((counts[f] ?? 0) > 0) next[f] = counts[f]!
    }
    const sorted = Object.fromEntries(Object.entries(next).sort(([a], [b]) => (a < b ? -1 : 1)))
    // Sections share one file: re-read it so a write keeps every other section (an empty section is dropped).
    const path = join(rootDir, b.rel)
    const top = existsSync(path)
      ? (JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>)
      : { version: 1, description: RAW_JSON_PARSE_DESCRIPTION, pending: {} }
    const section = { description: b.file.description, pending: sorted }
    const body =
      b.section === null
        ? { ...top, version: 1, ...section }
        : Object.keys(sorted).length > 0
          ? { ...top, [b.section]: section }
          : Object.fromEntries(Object.entries(top).filter(([k]) => k !== b.section))
    writeFileSync(path, `${JSON.stringify(body, null, 2)}\n`)
    for (const k of Object.keys(pending)) delete pending[k]
    Object.assign(pending, sorted)
  }
  const linesOf = (group: readonly string[]) =>
    findings
      .filter(f => group.includes(f.file))
      .map(f => `${group.length > 1 ? `${f.file}:` : ''}${f.line}:${f.rule}`)
      .join(', ')
  for (const d of comparePooledCounts(counts, pending, pooling)) {
    const rel = pooledGroupLabel(d)
    if (d.current > d.baseline && d.files.every(f => pending[f] === undefined))
      errors.push(
        `${rel}: ${d.current} ${b.outside} in a file outside the ratchet [${linesOf(d.files)}]`,
      )
    else if (d.current > d.baseline)
      errors.push(
        `${rel}: ${b.grew} grew ${d.baseline} -> ${d.current} (${b.fix}) [${linesOf(d.files)}]`,
      )
    else if (d.pooled || scanned.has(d.key))
      errors.push(
        `${pendingRel}: '${rel}' shrank ${d.baseline} -> ${d.current}; ratchet it (--write-pending)`,
      )
  }
  for (const rel of Object.keys(pending))
    if (!scanned.has(rel) && !pooling.canonicalOf.has(rel))
      errors.push(`${pendingRel}: '${rel}' is not a scanned file (prune it: --write-pending)`)
  return errors
}

function printHuman(r: FirewallReport): void {
  const debt = Object.values(r.counts).reduce((a, b) => a + b, 0)
  const files = Object.keys(r.counts).length
  const parses = Object.values(r.rawJsonParseCounts).reduce((a, b) => a + b, 0)
  if (r.ok) {
    console.log(
      `check-lossless-binding-firewall: OK (${r.scannedFiles} files scanned; ${debt} legacy lossy reads in ` +
        `${files} pending files; ${parses} legacy raw JSON.parse references in ` +
        `${Object.keys(r.rawJsonParseCounts).length} files; ${r.sortedQueryPairs.length} legacy sorted raw query ` +
        `pairs in ${Object.keys(r.sortedQueryPairsCounts).length} files)`,
    )
    return
  }
  for (const e of r.errors) console.error(`FAIL ${e}`)
  console.error(`check-lossless-binding-firewall: FAIL (${r.errors.length} errors)`)
}

export function main(argv: readonly string[] = process.argv.slice(2)): number {
  const opts: { rootDir?: string; writePending?: boolean } = {}
  let json = false
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]!
    if (a === '--json') json = true
    else if (a === '--write-pending') opts.writePending = true
    else if (a === '--root' && argv[i + 1] !== undefined) opts.rootDir = argv[++i]!
    else {
      console.error(
        'Usage: node scripts/check-lossless-binding-firewall.ts [--json] [--root <dir>] [--write-pending]',
      )
      return 2
    }
  }
  try {
    const report = runLosslessBindingFirewall(opts)
    if (json) console.log(JSON.stringify(report, null, 2))
    else printHuman(report)
    return report.ok ? 0 : 1
  } catch (err) {
    console.error(
      `check-lossless-binding-firewall: ${err instanceof Error ? err.message : String(err)}`,
    )
    return 2
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.exitCode = main()
