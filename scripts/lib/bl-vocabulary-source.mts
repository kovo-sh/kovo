/**
 * Vocabulary-source inventory for the Bitter-Lesson scanners (`scripts/lib/bl-audit-debt.mts`) plus the AST-verified
 * closed-enum (`kovo-adt`) exemption shared with `scripts/lib/semantic-regex-scan.ts`.
 *
 * A vocabulary source is a literal word list a matcher can probe. The variants, all parser-only AST shapes:
 *   - `V1` frozen list: `new Set([...])` / `Object.freeze([...])` over string / regex literals only (the ratcheted
 *     `wordlistSets` metric).
 *   - `V2` map entries: `new Map([['k', v], ...])` whose every entry is keyed by a string literal.
 *   - `V3` split literal: `.split(..)` on a string literal or a `+` concat of literals, or a declaration initialised
 *     by a one-argument helper call over a pure word-list literal (`wordSet('a b c')`, `pluralSet('x|y')`).
 *   - `V4` probed binding: a `const` plain string array (`[...]` / `[...] as const`) probed by `.includes` /
 *     `.indexOf` / `.lastIndexOf` / `.some` / `.find` / `.findIndex` or iterated by `for..of`.
 *   - `V5` inline probed array: a string array literal that is itself the receiver of one of those probes.
 *   - `lookup_record`: a `const` object literal with literal values only (e.g. a `Record<string, true>` table), probed
 *     by a computed key (`X[k]`, `k in X`, `Object.hasOwn(X, k)`, `X.hasOwnProperty(k)`) or whose keys are rebuilt
 *     into a matcher (`Object.keys(X)`, `Object.entries(X)`, e.g. `new Set(Object.keys(X))`).
 *
 * Closed-enum exemption (`kovo-adt`): a `const` vocabulary binding is a closed ADT enum, not a heuristic word list,
 * when BOTH hold, verified on the AST of its own file (fail closed on anything the parser cannot see):
 *   1. it is pinned to a non-`string` NAMED type declared in the same file: a type alias whose body is a union of
 *      string / number literal types, a type alias `(typeof X)[number]` over an `as const` X, or an `enum`. The pin is
 *      a container type argument (`new Set<T>(..)`, `new Map<T, V>(..)`) or the declared / `satisfies` type
 *      (`ReadonlySet<T>`, `readonly T[]`, `Record<T, V>`, ...). An imported type cannot be verified: not exempt.
 *   2. no statement referencing the binding does fuzzy or case-folded matching: none calls `.startsWith`,
 *      `.endsWith`, `.test`, `.match`, `.matchAll`, `.search`, `.toLowerCase`, `.toUpperCase`,
 *      `.toLocaleLowerCase`, `.toLocaleUpperCase`, `.localeCompare`, or `.includes` / `.indexOf` / `.lastIndexOf` on any
 *      receiver other than the binding itself (exact membership). An exported binding is never exempt: its
 *      cross-file uses are outside this file's AST.
 */
import ts from 'typescript-v6'
import { unwrapExpression } from './ts-unwrap-expression.mts'

export const VOCABULARY_VARIANTS = [
  'V1_frozen_list',
  'V2_map_entries',
  'V3_split_literal',
  'V4_probed_binding',
  'V5_inline_probed_array',
  'lookup_record',
] as const
export type VocabularyVariant = (typeof VOCABULARY_VARIANTS)[number]
export type VocabularyCounts = Record<VocabularyVariant, number>

export interface VocabularySource {
  readonly variant: VocabularyVariant
  /** 1-based line of the literal container. */
  readonly line: number
  /** The `const` binding the source initialises, when it is one. */
  readonly binding: string | null
}

export interface ClosedEnumFact {
  readonly binding: string
  /** The same-file named type the binding is pinned to. */
  readonly pinnedType: string
  /** 1-based declaration line. */
  readonly line: number
}

export type VocabularyFinding =
  | ({ readonly status: 'counted' } & VocabularySource)
  | ({ readonly status: 'tag_exempt' } & VocabularySource)
  | ({ readonly status: 'closed_enum' } & VocabularySource & { readonly pinnedType: string })

const PROBE_METHODS: ReadonlySet<string> = new Set([
  'includes',
  'indexOf',
  'lastIndexOf',
  'some',
  'find',
  'findIndex',
])
/** Substring / case-folded matching members: any of these in a referencing statement voids the exemption. */
const FUZZY_METHODS: ReadonlySet<string> = new Set([
  'startsWith',
  'endsWith',
  'test',
  'match',
  'matchAll',
  'search',
  'toLowerCase',
  'toUpperCase',
  'toLocaleLowerCase',
  'toLocaleUpperCase',
  'localeCompare',
])
/** Exact membership on the binding itself, substring search on any other receiver. */
const RECEIVER_SENSITIVE_METHODS: ReadonlySet<string> = new Set([
  'includes',
  'indexOf',
  'lastIndexOf',
])
const PINNING_GENERICS: ReadonlySet<string> = new Set([
  'Set',
  'ReadonlySet',
  'Map',
  'ReadonlyMap',
  'Record',
  'Array',
  'ReadonlyArray',
])
/** `Object.<static>(X, ..)` calls that read X's keys: a computed-key probe or a key-list rebuild. */
const KEY_READING_OBJECT_STATICS: ReadonlySet<string> = new Set(['hasOwn', 'keys', 'entries'])
/** A one-argument helper literal that is a pure word list: words split by whitespace, `,` or `|`. */
const WORD_LIST_LITERAL_RE = /^[\w$.-]+(?:[\s,|]+[\w$.-]+)+$/

const isStringLit = (n: ts.Node): boolean =>
  ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)

/** Literal-only array (string / template / regex literals, spreads of such arrays allowed): literal count, else -1. */
function literalArrayCount(arr: ts.ArrayLiteralExpression): number {
  let n = 0
  for (const el of arr.elements) {
    if (ts.isSpreadElement(el)) {
      const inner = unwrapExpression(el.expression)
      if (ts.isArrayLiteralExpression(inner)) {
        const k = literalArrayCount(inner)
        if (k < 0) return -1
        n += k
      }
      continue
    }
    const v = unwrapExpression(el)
    if (isStringLit(v) || ts.isRegularExpressionLiteral(v)) n += 1
    else return -1
  }
  return n
}

/** Number of string-literal elements when every element is one, else -1. */
function stringArrayCount(arr: ts.ArrayLiteralExpression): number {
  for (const el of arr.elements) if (!isStringLit(unwrapExpression(el as ts.Expression))) return -1
  return arr.elements.length
}

/** The argument array of `new Set([...])` / `Object.freeze([...])` (V1 container), else null. */
function frozenListArray(node: ts.Node): ts.ArrayLiteralExpression | null {
  let arg: ts.Expression | undefined
  if (
    ts.isNewExpression(node) &&
    ts.isIdentifier(node.expression) &&
    node.expression.text === 'Set'
  )
    arg = node.arguments?.[0]
  else if (
    ts.isCallExpression(node) &&
    ts.isPropertyAccessExpression(node.expression) &&
    ts.isIdentifier(node.expression.expression) &&
    node.expression.expression.text === 'Object' &&
    node.expression.name.text === 'freeze'
  )
    arg = node.arguments[0]
  if (!arg) return null
  const inner = unwrapExpression(arg)
  return ts.isArrayLiteralExpression(inner) && literalArrayCount(inner) > 0 ? inner : null
}

function isMapEntries(node: ts.Node): boolean {
  if (
    !ts.isNewExpression(node) ||
    !ts.isIdentifier(node.expression) ||
    node.expression.text !== 'Map'
  )
    return false
  const arg = node.arguments?.[0]
  const arr = arg ? unwrapExpression(arg) : undefined
  if (!arr || !ts.isArrayLiteralExpression(arr) || arr.elements.length === 0) return false
  return arr.elements.every(el => {
    const e = unwrapExpression(el as ts.Expression)
    return (
      ts.isArrayLiteralExpression(e) &&
      e.elements.length > 0 &&
      isStringLit(unwrapExpression(e.elements[0]!))
    )
  })
}

/** String literal, or a `+` concat of string literals (parens / casts peeled). */
function isLiteralText(node: ts.Expression): boolean {
  const e = unwrapExpression(node)
  if (isStringLit(e)) return true
  return (
    ts.isBinaryExpression(e) &&
    e.operatorToken.kind === ts.SyntaxKind.PlusToken &&
    isLiteralText(e.left) &&
    isLiteralText(e.right)
  )
}
function literalText(node: ts.Expression): string {
  const e = unwrapExpression(node)
  if (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e)) return e.text
  const b = e as ts.BinaryExpression
  return literalText(b.left) + literalText(b.right)
}

function isSplitLiteral(node: ts.Node): boolean {
  return (
    ts.isCallExpression(node) &&
    ts.isPropertyAccessExpression(node.expression) &&
    node.expression.name.text === 'split' &&
    isLiteralText(node.expression.expression)
  )
}

/** `helper('a b c')`: a call with exactly one argument that is a pure word-list literal. */
function isWordListHelperCall(node: ts.Expression): boolean {
  const e = unwrapExpression(node)
  if (!ts.isCallExpression(e) || e.arguments.length !== 1 || !isLiteralText(e.arguments[0]!))
    return false
  if (ts.isPropertyAccessExpression(e.expression) && e.expression.name.text === 'split')
    return false
  return WORD_LIST_LITERAL_RE.test(literalText(e.arguments[0]!).trim())
}

function isLiteralValue(node: ts.Expression): boolean {
  const e = unwrapExpression(node)
  return (
    isStringLit(e) ||
    ts.isNumericLiteral(e) ||
    ts.isRegularExpressionLiteral(e) ||
    e.kind === ts.SyntaxKind.TrueKeyword ||
    e.kind === ts.SyntaxKind.FalseKeyword ||
    e.kind === ts.SyntaxKind.NullKeyword
  )
}

/** Object literal (optionally `Object.freeze`d) with >= 2 string-keyed properties and literal values only. */
function literalRecord(node: ts.Expression): ts.ObjectLiteralExpression | null {
  let e = unwrapExpression(node)
  if (
    ts.isCallExpression(e) &&
    ts.isPropertyAccessExpression(e.expression) &&
    ts.isIdentifier(e.expression.expression) &&
    e.expression.expression.text === 'Object' &&
    e.expression.name.text === 'freeze' &&
    e.arguments[0]
  )
    e = unwrapExpression(e.arguments[0])
  if (!ts.isObjectLiteralExpression(e) || e.properties.length < 2) return null
  const ok = e.properties.every(
    p =>
      ts.isPropertyAssignment(p) &&
      (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name)) &&
      isLiteralValue(p.initializer),
  )
  return ok ? e : null
}

// ---------------------------------------------------------------------------------------------------------------
// One top-down walk: bindings, same-file named types, references with their statement facts, probes.
// ---------------------------------------------------------------------------------------------------------------

interface StatementFacts {
  fuzzy: boolean
  /** Receivers (identifier text, `null` for a non-identifier) of `.includes` / `.indexOf` / `.lastIndexOf`. */
  readonly sensitiveReceivers: Set<string | null>
}

interface ConstBinding {
  readonly name: string
  readonly decl: ts.VariableDeclaration
  /** The initializer with wrappers peeled. */
  readonly init: ts.Expression
  readonly asConst: boolean
  /** Type nodes that may pin the element / key type (declared type, `satisfies`, `as T`, container type args). */
  readonly pinTypes: ts.TypeNode[]
  readonly exported: boolean
}

interface FileFacts {
  readonly bindings: Map<string, ConstBinding>
  /** Same-file alias name -> literal union (`true`) or `(typeof X)[number]` source binding (string). */
  readonly literalAliases: Map<string, true | string>
  readonly enums: Set<string>
  /** Binding name -> facts of every statement that references it. */
  readonly refStatements: Map<string, StatementFacts[]>
  /** Bindings probed for membership (`V4`) or by computed key (`lookup_record`). */
  readonly memberProbed: Set<string>
  readonly keyProbed: Set<string>
  readonly exportedNames: Set<string>
}

const hasExport = (node: ts.Node): boolean =>
  ts.canHaveModifiers(node) &&
  (ts.getModifiers(node) ?? []).some(m => m.kind === ts.SyntaxKind.ExportKeyword)

function isLiteralUnionType(t: ts.TypeNode): boolean {
  if (ts.isParenthesizedTypeNode(t)) return isLiteralUnionType(t.type)
  if (ts.isUnionTypeNode(t)) return t.types.every(isLiteralUnionType)
  return (
    ts.isLiteralTypeNode(t) && (ts.isStringLiteral(t.literal) || ts.isNumericLiteral(t.literal))
  )
}

/** `(typeof X)[number]` -> `X`. */
function typeofIndexSource(t: ts.TypeNode): string | null {
  if (!ts.isIndexedAccessTypeNode(t) || t.indexType.kind !== ts.SyntaxKind.NumberKeyword)
    return null
  let obj = t.objectType
  while (ts.isParenthesizedTypeNode(obj)) obj = obj.type
  if (!ts.isTypeQueryNode(obj) || !ts.isIdentifier(obj.exprName)) return null
  return obj.exprName.text
}

/** Identifier occupies a declaration-name / member-name slot rather than reading a value. */
function isNameSlot(id: ts.Identifier, parent: ts.Node | undefined): boolean {
  if (!parent) return false
  if (
    ts.isVariableDeclaration(parent) ||
    ts.isParameter(parent) ||
    ts.isBindingElement(parent) ||
    ts.isFunctionDeclaration(parent) ||
    ts.isClassDeclaration(parent) ||
    ts.isPropertyAssignment(parent) ||
    ts.isPropertyDeclaration(parent) ||
    ts.isMethodDeclaration(parent) ||
    ts.isPropertySignature(parent) ||
    ts.isEnumMember(parent) ||
    ts.isTypeAliasDeclaration(parent) ||
    ts.isEnumDeclaration(parent)
  )
    return (parent as { name?: ts.Node }).name === id
  if (ts.isPropertyAccessExpression(parent)) return parent.name === id
  return ts.isImportSpecifier(parent) || ts.isImportClause(parent) || ts.isNamespaceImport(parent)
}

const isStatementContainer = (n: ts.Node): boolean =>
  ts.isSourceFile(n) ||
  ts.isBlock(n) ||
  ts.isModuleBlock(n) ||
  ts.isCaseClause(n) ||
  ts.isDefaultClause(n)

function collectBinding(
  decl: ts.VariableDeclaration,
  exported: boolean,
  out: Map<string, ConstBinding>,
): void {
  if (!ts.isIdentifier(decl.name) || !decl.initializer || out.has(decl.name.text)) return
  const pinTypes: ts.TypeNode[] = decl.type ? [decl.type] : []
  let asConst = false
  let e: ts.Expression = decl.initializer
  for (;;) {
    if (ts.isAsExpression(e)) {
      const t = e.type
      if (ts.isTypeReferenceNode(t) && ts.isIdentifier(t.typeName) && t.typeName.text === 'const')
        asConst = true
      else pinTypes.push(t)
    } else if (ts.isSatisfiesExpression(e)) pinTypes.push(e.type)
    else if (!ts.isParenthesizedExpression(e) && !ts.isNonNullExpression(e)) break
    e = (e as ts.AsExpression).expression
  }
  if (ts.isNewExpression(e) && e.typeArguments) pinTypes.push(...e.typeArguments)
  out.set(decl.name.text, { name: decl.name.text, decl, init: e, asConst, pinTypes, exported })
}

function fileFacts(sf: ts.SourceFile): FileFacts {
  const facts: FileFacts = {
    bindings: new Map(),
    literalAliases: new Map(),
    enums: new Set(),
    refStatements: new Map(),
    memberProbed: new Set(),
    keyProbed: new Set(),
    exportedNames: new Set(),
  }
  const refsByStatement = new Map<ts.Node, Set<string>>()
  const statementFacts = new Map<ts.Node, StatementFacts>()
  const visit = (node: ts.Node, parent: ts.Node | undefined, stmts: readonly ts.Node[]): void => {
    if (ts.isVariableStatement(node) && (node.declarationList.flags & ts.NodeFlags.Const) !== 0)
      for (const d of node.declarationList.declarations)
        collectBinding(d, hasExport(node), facts.bindings)
    else if (ts.isTypeAliasDeclaration(node)) {
      const src = typeofIndexSource(node.type)
      if (src !== null) facts.literalAliases.set(node.name.text, src)
      else if (isLiteralUnionType(node.type)) facts.literalAliases.set(node.name.text, true)
    } else if (ts.isEnumDeclaration(node)) facts.enums.add(node.name.text)
    else if (ts.isExportSpecifier(node))
      facts.exportedNames.add((node.propertyName ?? node.name).text)
    else if (ts.isExportAssignment(node) && ts.isIdentifier(node.expression))
      facts.exportedNames.add(node.expression.text)
    else if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
      const method = node.expression.name.text
      const recv = unwrapExpression(node.expression.expression)
      const recvName = ts.isIdentifier(recv) ? recv.text : null
      for (const s of stmts) {
        const f = statementFacts.get(s)!
        if (FUZZY_METHODS.has(method)) f.fuzzy = true
        if (RECEIVER_SENSITIVE_METHODS.has(method)) f.sensitiveReceivers.add(recvName)
      }
      if (recvName !== null && PROBE_METHODS.has(method)) facts.memberProbed.add(recvName)
      if (recvName !== null && method === 'hasOwnProperty') facts.keyProbed.add(recvName)
      const arg0 = node.arguments[0] ? unwrapExpression(node.arguments[0]) : undefined
      // `Object.hasOwn(X, k)` probes X by key; `Object.keys(X)` / `Object.entries(X)` rebuild X's keys into a
      // matcher (`new Set(Object.keys(TABLE))`), so a literal Record read only that way is a word list too.
      if (
        KEY_READING_OBJECT_STATICS.has(method) &&
        ts.isIdentifier(recv) &&
        recv.text === 'Object' &&
        arg0 !== undefined &&
        ts.isIdentifier(arg0)
      )
        facts.keyProbed.add(arg0.text)
    } else if (ts.isForOfStatement(node)) {
      const it = unwrapExpression(node.expression)
      if (ts.isIdentifier(it)) facts.memberProbed.add(it.text)
    } else if (ts.isElementAccessExpression(node)) {
      const obj = unwrapExpression(node.expression)
      const key = unwrapExpression(node.argumentExpression)
      if (ts.isIdentifier(obj) && !isStringLit(key) && !ts.isNumericLiteral(key))
        facts.keyProbed.add(obj.text)
    } else if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.InKeyword) {
      const obj = unwrapExpression(node.right)
      if (ts.isIdentifier(obj)) facts.keyProbed.add(obj.text)
    } else if (ts.isIdentifier(node) && !isNameSlot(node, parent) && stmts.length > 0) {
      const s = stmts[stmts.length - 1]!
      const set = refsByStatement.get(s) ?? new Set<string>()
      set.add(node.text)
      refsByStatement.set(s, set)
    }
    const container = isStatementContainer(node)
    ts.forEachChild(node, child => {
      if (!container) return visit(child, node, stmts)
      statementFacts.set(child, { fuzzy: false, sensitiveReceivers: new Set() })
      visit(child, node, [...stmts, child])
    })
  }
  visit(sf, undefined, [])
  for (const [stmt, names] of refsByStatement)
    for (const name of names) {
      const list = facts.refStatements.get(name) ?? []
      list.push(statementFacts.get(stmt)!)
      facts.refStatements.set(name, list)
    }
  return facts
}

/** The same-file named element / key type a pin type node names, else null. */
function pinnedTypeName(t: ts.TypeNode): string | null {
  if (ts.isTypeReferenceNode(t) && ts.isIdentifier(t.typeName)) {
    const name = t.typeName.text
    if (PINNING_GENERICS.has(name)) {
      const arg = t.typeArguments?.[0]
      return arg ? pinnedTypeName(arg) : null
    }
    return name
  }
  if (ts.isTypeOperatorNode(t) && t.operator === ts.SyntaxKind.ReadonlyKeyword)
    return pinnedTypeName(t.type)
  if (ts.isArrayTypeNode(t)) return pinnedTypeName(t.elementType)
  if (ts.isParenthesizedTypeNode(t)) return pinnedTypeName(t.type)
  return null
}

function closedEnumOf(b: ConstBinding, facts: FileFacts, sf: ts.SourceFile): ClosedEnumFact | null {
  if (b.exported || facts.exportedNames.has(b.name)) return null
  let pinned: string | null = null
  for (const t of b.pinTypes) {
    const name = pinnedTypeName(t)
    if (name === null) continue
    const alias = facts.literalAliases.get(name)
    if (
      alias === true ||
      facts.enums.has(name) ||
      (alias !== undefined && alias === b.name && b.asConst)
    ) {
      pinned = name
      break
    }
  }
  if (pinned === null && b.asConst)
    for (const [alias, src] of facts.literalAliases) if (src === b.name) pinned = alias
  if (pinned === null) return null
  for (const s of facts.refStatements.get(b.name) ?? []) {
    if (s.fuzzy) return null
    for (const recv of s.sensitiveReceivers) if (recv !== b.name) return null
  }
  return {
    binding: b.name,
    pinnedType: pinned,
    line: sf.getLineAndCharacterOfPosition(b.decl.getStart(sf)).line + 1,
  }
}

/**
 * Literal container nodes (array / object literals) of every AST-verified closed-enum binding in `sf`, mapped to
 * their fact. Parent links are not required. Shared by both scanners.
 */
export function closedEnumContainers(sf: ts.SourceFile): Map<ts.Node, ClosedEnumFact> {
  return closedEnumContainersOf(sf, fileFacts(sf))
}

function closedEnumContainersOf(sf: ts.SourceFile, facts: FileFacts): Map<ts.Node, ClosedEnumFact> {
  const out = new Map<ts.Node, ClosedEnumFact>()
  for (const b of facts.bindings.values()) {
    const fact = closedEnumOf(b, facts, sf)
    if (fact === null) continue
    const containers: ts.Node[] = [b.init]
    const frozen = frozenListArray(b.init)
    if (frozen) containers.push(frozen)
    if (ts.isNewExpression(b.init) && b.init.arguments?.[0])
      containers.push(unwrapExpression(b.init.arguments[0]))
    const rec = literalRecord(b.init)
    if (rec) containers.push(rec)
    for (const c of containers) out.set(c, fact)
  }
  return out
}

/** First line (1-based) of the statement / member / property that hosts `node` (needs parent links). */
function anchorLine(sf: ts.SourceFile, node: ts.Node): number {
  let cur: ts.Node = node
  while (
    cur.parent &&
    !ts.isSourceFile(cur.parent) &&
    !ts.isBlock(cur.parent) &&
    !ts.isModuleBlock(cur.parent) &&
    !ts.isClassLike(cur.parent) &&
    !ts.isObjectLiteralExpression(cur.parent)
  )
    cur = cur.parent
  return sf.getLineAndCharacterOfPosition(cur.getStart(sf)).line + 1
}

export const emptyVocabularyCounts = (): VocabularyCounts =>
  Object.fromEntries(VOCABULARY_VARIANTS.map(v => [v, 0])) as VocabularyCounts

/**
 * Every vocabulary source of `sf` (parsed WITH parent links), classified `counted` / `tag_exempt` (an adjacent valid
 * `@syntactic-regex` tag: `tagged(line)` over the hosting statement's lines) / `closed_enum`.
 */
export function scanVocabularySources(
  sf: ts.SourceFile,
  tagged: (line: number) => boolean,
): VocabularyFinding[] {
  const facts = fileFacts(sf)
  const closed = closedEnumContainersOf(sf, facts)
  const bindingOfInit = new Map<ts.Node, string>()
  for (const b of facts.bindings.values()) bindingOfInit.set(b.init, b.name)
  const out: VocabularyFinding[] = []
  const lineOf = (n: ts.Node) => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const push = (
    variant: VocabularyVariant,
    node: ts.Node,
    binding: string | null,
    closedKeys: ts.Node[],
  ): void => {
    const line = lineOf(node)
    const source = { variant, line, binding }
    const fact = closedKeys.map(k => closed.get(k)).find(f => f !== undefined)
    if (fact)
      return void out.push({ status: 'closed_enum', ...source, pinnedType: fact.pinnedType })
    let exempt = false
    for (let l = anchorLine(sf, node) - 1; l <= line && !exempt; l += 1) exempt = tagged(l)
    out.push({ status: exempt ? 'tag_exempt' : 'counted', ...source })
  }
  const visit = (node: ts.Node): void => {
    const binding = bindingOfInit.get(node) ?? null
    const frozen = frozenListArray(node)
    if (frozen) push('V1_frozen_list', node, binding, [node, frozen])
    else if (isMapEntries(node)) push('V2_map_entries', node, binding, [node])
    else if (isSplitLiteral(node)) push('V3_split_literal', node, binding, [node])
    else if (binding !== null && ts.isExpression(node) && isWordListHelperCall(node))
      push('V3_split_literal', node, binding, [node])
    else if (
      binding !== null &&
      ts.isArrayLiteralExpression(node) &&
      stringArrayCount(node) >= 2 &&
      facts.memberProbed.has(binding)
    )
      push('V4_probed_binding', node, binding, [node])
    else if (
      binding !== null &&
      ts.isExpression(node) &&
      literalRecord(node) &&
      facts.keyProbed.has(binding)
    )
      push('lookup_record', node, binding, [node, literalRecord(node)!])
    else if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      PROBE_METHODS.has(node.expression.name.text)
    ) {
      const recv = unwrapExpression(node.expression.expression)
      if (ts.isArrayLiteralExpression(recv) && stringArrayCount(recv) >= 2)
        push('V5_inline_probed_array', recv, null, [recv])
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

/** Per-variant counts of the `counted` findings (exempt sources never count). */
export function countVocabulary(findings: readonly VocabularyFinding[]): VocabularyCounts {
  const counts = emptyVocabularyCounts()
  for (const f of findings) if (f.status === 'counted') counts[f.variant] += 1
  return counts
}
