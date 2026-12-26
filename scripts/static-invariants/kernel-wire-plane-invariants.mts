/**
 * The confirmation kernel's wire plane keeps its closed shapes (zero baseline, no debt table):
 *  - `shared-truncated`: `WireLeafExtraction` is a union whose arms each fix `truncated` to a literal `true` / `false`. A
 *    `truncated: boolean` beside the leaves lets a reader take a cut leaf set for the whole message.
 *  - `untagged-opaque`: a `bodyFormat: 'opaque'` (object literal or type member) sits beside a `kind` tag, and no type
 *    member mixes `'opaque'` with decoded formats. An untagged one reads as "no leaves", i.e. a proven absence.
 *  - `bare-numeral`: the wire-plane modules ({@link NUMERAL_FILES}) spell a decoded scalar only through `wireNumeral`, never
 *    `String(leaf)`, `leaf.toString()` or `${leaf}` alone. The rule has no type information, so it bans these spellings for
 *    every plain identifier there; a string needs none of them and a boolean has two literals.
 *  - `last-wins-param`: `proof-kernel/**` and `kernel/support/**` never overwrite a runtime key of a
 *    `Record<string, string>` (`out[k] = v`, `Object.assign(out, ...)`): the second copy of a repeated parameter hides
 *    the first. Keep every copy (`Record<string, string[]>`). A write that reads `out[k]` back (a join) and a key looped
 *    over a source-constant list pass. The record type is read from the declaration, cast, same-file alias or member.
 *  - `no-boolean-session-custody`: kernel code reads the bare `cleanSession` flag only as the host taint (`=== false` /
 *    `!== false`) or passes it on; clean credit goes through {@link CUSTODY_LEAF} over the verified fact log, and the
 *    entry carriers ({@link CARRIER_FILES}) take the flag only from `SessionCustodyCarrier`, beside its custody stamp.
 *  - `json-without-wire-body`: a verify-side function that parses a fact's `rawRequestBody` into a `requestJson` member
 *    also writes `requestBody`. Without the wire text the kernel seals a form or other non-JSON body as "no body sent".
 *  - `rounded-numerals`: a protocol function that reads `.wire.value` of a decoded body also reads `.exactNumerals`, or it
 *    takes two 64-bit ids for one. {@link READINGS_OWNER} hands out the raw readings themselves (`readRequestArgs` respells
 *    them); a value tested to be a string holds no numeral.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const ROOT = 'src/server/kernel'
const LEAVES = `${ROOT}/wire-leaves.ts`
const DISPATCH = `${ROOT}/wire-body-dispatch.ts`
const NUMERAL_FILES: readonly string[] = [
  LEAVES,
  DISPATCH,
  `${ROOT}/support/response-leaves.ts`,
  `${ROOT}/oracles/header-contract.ts`,
  `${ROOT}/invariants/crypto-forgery.ts`,
]
/** Where wire parameters are collected: a repeated name keeps every copy. */
const PARAM_ROOTS: readonly string[] = ['src/server/proof-kernel', `${ROOT}/support`]
/** The one module that may credit `cleanSession: true` (beside the verified stamp). */
const CUSTODY_LEAF = `${ROOT}/support/session-custody.ts`
const CARRIER_FILES: readonly string[] = [
  `${ROOT}/ir/transcript-entry.ts`,
  `${ROOT}/receipts/composite-receipt-1.ts`,
  `${ROOT}/support/hydrate-6.ts`,
  `${ROOT}/support/hydrated-entry-primitives.ts`,
  `${ROOT}/support/stale-privilege-guard.ts`,
]
/** Where the host builds the kernel's exchange arms. */
const ARM_BUILDERS = 'src/server/verify'
const PROTOCOL = 'src/server/protocol'
/** The module that owns `WireBodyReading`. */
const READINGS_OWNER = `${PROTOCOL}/wire-payload.ts`
/** The one function that may spell a number, in its home module. */
const MINT = 'wireNumeral'

const at = (rel: string, sf: ts.SourceFile, n: ts.Node): string =>
  `${rel}:${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}`

const nameOf = (n: ts.PropertyName | undefined): string | null =>
  n && (ts.isIdentifier(n) || ts.isStringLiteralLike(n)) ? n.text : null

const isBooleanLiteralType = (t: ts.TypeNode | undefined): boolean =>
  t !== undefined &&
  ts.isLiteralTypeNode(t) &&
  (t.literal.kind === ts.SyntaxKind.TrueKeyword || t.literal.kind === ts.SyntaxKind.FalseKeyword)

const isOpaqueType = (t: ts.TypeNode): boolean =>
  ts.isLiteralTypeNode(t) && ts.isStringLiteral(t.literal) && t.literal.text === 'opaque'

function sharedTruncated(ctx: RepoInvariantContext): string[] {
  const sf = ctx.sourceFile(LEAVES)
  const decl = sf.statements.find(
    (s): s is ts.TypeAliasDeclaration | ts.InterfaceDeclaration =>
      (ts.isTypeAliasDeclaration(s) || ts.isInterfaceDeclaration(s)) &&
      s.name.text === 'WireLeafExtraction',
  )
  if (!decl) return [`${LEAVES}: no \`WireLeafExtraction\` declaration to check (fail closed)`]
  if (!ts.isTypeAliasDeclaration(decl) || !ts.isUnionTypeNode(decl.type))
    return [
      `${at(LEAVES, sf, decl)} shared-truncated: \`WireLeafExtraction\` must be a tagged union`,
    ]
  // An arm may intersect a named base, so a shared `truncated` could hide in any interface of the module.
  const out: string[] = []
  const visit = (n: ts.Node): void => {
    if (
      ts.isPropertySignature(n) &&
      nameOf(n.name) === 'truncated' &&
      (n.questionToken !== undefined || !isBooleanLiteralType(n.type))
    )
      out.push(
        `${at(LEAVES, sf, n)} shared-truncated: give each \`WireLeafExtraction\` arm a literal \`truncated\`, ` +
          'never a shared `boolean`',
      )
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

function untaggedOpaque(rel: string, sf: ts.SourceFile): string[] {
  const out: string[] = []
  const flag = (n: ts.Node): void => {
    out.push(
      `${at(rel, sf, n)} untagged-opaque: \`bodyFormat: 'opaque'\` needs its own arm with a \`kind\` tag`,
    )
  }
  const visit = (n: ts.Node): void => {
    if (ts.isObjectLiteralExpression(n)) {
      const tagged = n.properties.some(p => nameOf(p.name) === 'kind')
      for (const p of n.properties) {
        if (!ts.isPropertyAssignment(p) || nameOf(p.name) !== 'bodyFormat') continue
        const v = unwrapExpression(p.initializer)
        if (!tagged && ts.isStringLiteralLike(v) && v.text === 'opaque') flag(p)
      }
    }
    if (ts.isTypeLiteralNode(n) || ts.isInterfaceDeclaration(n)) {
      const tagged = n.members.some(m => nameOf(m.name) === 'kind')
      for (const m of n.members) {
        if (!ts.isPropertySignature(m) || nameOf(m.name) !== 'bodyFormat' || !m.type) continue
        const mixed = ts.isUnionTypeNode(m.type) && m.type.types.some(isOpaqueType)
        if (mixed || (!tagged && isOpaqueType(m.type))) flag(m)
      }
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

/** The plain identifier a `String(x)` / `x.toString()` / `${x}`-only template spells, else `null`. */
function spelledIdentifier(n: ts.Node): string | null {
  const id = (e: ts.Expression | undefined): string | null => {
    const u = e && unwrapExpression(e)
    return u && ts.isIdentifier(u) ? u.text : null
  }
  if (ts.isTemplateExpression(n)) {
    const [only, ...rest] = n.templateSpans
    return n.head.text === '' && rest.length === 0 && only?.literal.text === ''
      ? id(only.expression)
      : null
  }
  if (!ts.isCallExpression(n)) return null
  const callee = unwrapExpression(n.expression)
  if (ts.isIdentifier(callee)) return callee.text === 'String' ? id(n.arguments[0]) : null
  return ts.isPropertyAccessExpression(callee) &&
    callee.name.text === 'toString' &&
    n.arguments.length === 0
    ? id(callee.expression)
    : null
}

function bareNumerals(rel: string, sf: ts.SourceFile): string[] {
  const out: string[] = []
  const visit = (n: ts.Node): void => {
    if (
      rel === DISPATCH &&
      ts.isVariableDeclaration(n) &&
      ts.isIdentifier(n.name) &&
      n.name.text === MINT
    )
      return
    const name = spelledIdentifier(n)
    if (name !== null)
      out.push(
        `${at(rel, sf, n)} bare-numeral: spell \`${name}\` through \`${MINT}\` (${DISPATCH})`,
      )
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

type Binding = ts.VariableDeclaration | ts.ParameterDeclaration | ts.BindingElement

const isBinding = (n: ts.Node): n is Binding =>
  ts.isVariableDeclaration(n) || ts.isParameter(n) || ts.isBindingElement(n)

const isScope = (n: ts.Node): boolean =>
  ts.isFunctionLike(n) || ts.isBlock(n) || ts.isSourceFile(n) || ts.isIterationStatement(n, false)

/** Repeated wire names folded into one `string` slot of a record. */
function lastWinsParams(rel: string, sf: ts.SourceFile): string[] {
  const bindings = new Map<string, Binding[]>()
  const aliases = new Map<string, ts.TypeNode>()
  const members = new Map<string, ts.TypeNode[]>()
  const push = <V,>(m: Map<string, V[]>, k: string, v: V): void => {
    m.set(k, [...(m.get(k) ?? []), v])
  }
  const index = (n: ts.Node): void => {
    if (isBinding(n) && ts.isIdentifier(n.name)) push(bindings, n.name.text, n)
    if (ts.isTypeAliasDeclaration(n)) aliases.set(n.name.text, n.type)
    const member = ts.isPropertySignature(n) ? nameOf(n.name) : null
    if (member !== null && ts.isPropertySignature(n) && n.type) push(members, member, n.type)
    ts.forEachChild(n, index)
  }
  index(sf)

  const isStringRecord = (t: ts.TypeNode | undefined, seen: ReadonlySet<string>): boolean => {
    if (!t) return false
    if (ts.isParenthesizedTypeNode(t)) return isStringRecord(t.type, seen)
    if (ts.isUnionTypeNode(t) || ts.isIntersectionTypeNode(t))
      return t.types.some(x => isStringRecord(x, seen))
    if (ts.isTypeLiteralNode(t))
      return t.members.some(
        // A template index (`open${number}`) is host-numbered, never a wire name.
        m =>
          ts.isIndexSignatureDeclaration(m) &&
          m.type.kind === ts.SyntaxKind.StringKeyword &&
          m.parameters[0]?.type?.kind === ts.SyntaxKind.StringKeyword,
      )
    if (!ts.isTypeReferenceNode(t) || !ts.isIdentifier(t.typeName)) return false
    const name = t.typeName.text
    const args = t.typeArguments ?? []
    if (name === 'Record')
      return args.length === 2 && args.every(a => a.kind === ts.SyntaxKind.StringKeyword)
    if (name === 'Readonly' || name === 'Partial') return isStringRecord(args[0], seen)
    return !seen.has(name) && isStringRecord(aliases.get(name), new Set([...seen, name]))
  }
  const scopeOf = (b: Binding): ts.Node => {
    let p: ts.Node = b.parent
    while (!isScope(p)) p = p.parent
    return p
  }
  /** The innermost binding of `id` whose scope holds the reference. */
  const resolve = (id: ts.Identifier): Binding | null => {
    const found = bindings.get(id.text) ?? []
    for (let p: ts.Node = id.parent; p; p = p.parent) {
      const hit = found.find(b => scopeOf(b) === p)
      if (hit) return hit
    }
    return null
  }
  const memberIsRecord = (name: string): boolean =>
    (members.get(name) ?? []).some(t => isStringRecord(t, new Set()))
  const castIsRecord = (e: ts.Expression | undefined): boolean => {
    let cur = e
    while (cur && cur !== unwrapExpression(cur)) {
      if (
        (ts.isAsExpression(cur) || ts.isTypeAssertionExpression(cur)) &&
        isStringRecord(cur.type, new Set())
      )
        return true
      cur = (cur as ts.ParenthesizedExpression).expression
    }
    return false
  }
  const holdsRecord = (e: ts.Expression, seen: ReadonlySet<Binding>): boolean => {
    if (castIsRecord(e)) return true
    const u = unwrapExpression(e)
    if (ts.isPropertyAccessExpression(u)) return memberIsRecord(u.name.text)
    const b = ts.isIdentifier(u) ? resolve(u) : null
    if (b === null || seen.has(b)) return false
    if (ts.isBindingElement(b)) {
      const prop = b.propertyName ?? b.name
      return ts.isIdentifier(prop) && memberIsRecord(prop.text)
    }
    if (b.type) return isStringRecord(b.type, new Set())
    return b.initializer !== undefined && holdsRecord(b.initializer, new Set([...seen, b]))
  }
  const isConstantList = (e: ts.Expression): boolean => {
    const u = unwrapExpression(e)
    if (ts.isArrayLiteralExpression(u))
      return u.elements.every(x => ts.isStringLiteralLike(unwrapExpression(x)))
    const b = ts.isIdentifier(u) ? resolve(u) : null
    return (
      b !== null &&
      ts.isVariableDeclaration(b) &&
      b.initializer !== undefined &&
      ts.isArrayLiteralExpression(unwrapExpression(b.initializer)) &&
      isConstantList(b.initializer)
    )
  }
  const isConstantKey = (key: ts.Expression): boolean => {
    const u = unwrapExpression(key)
    if (ts.isStringLiteralLike(u) || ts.isNumericLiteral(u)) return true
    const b = ts.isIdentifier(u) ? resolve(u) : null
    const loop = b && ts.isVariableDeclaration(b) ? b.parent.parent : null
    return loop !== null && ts.isForOfStatement(loop) && isConstantList(loop.expression)
  }
  const spelled = (e: ts.Expression): string => unwrapExpression(e).getText(sf)
  const readsBack = (n: ts.Node, slot: ts.ElementAccessExpression): boolean =>
    (ts.isElementAccessExpression(n) &&
      spelled(n.expression) === spelled(slot.expression) &&
      spelled(n.argumentExpression) === spelled(slot.argumentExpression)) ||
    ts.forEachChild(n, c => readsBack(c, slot) || undefined) === true

  const out: string[] = []
  const flag = (n: ts.Node, sink: ts.Expression): void => {
    out.push(
      `${at(rel, sf, n)} last-wins-param: \`${spelled(sink)}\` keeps only the last copy of a repeated key; ` +
        'keep every copy (`Record<string, string[]>`)',
    )
  }
  const visit = (n: ts.Node): void => {
    if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      const slot = unwrapExpression(n.left)
      if (
        ts.isElementAccessExpression(slot) &&
        !isConstantKey(slot.argumentExpression) &&
        holdsRecord(slot.expression, new Set()) &&
        !readsBack(n.right, slot)
      )
        flag(n, slot.expression)
    }
    if (ts.isCallExpression(n) && unwrapExpression(n.expression).getText(sf) === 'Object.assign') {
      const sink = n.arguments[0]
      if (sink && holdsRecord(sink, new Set())) flag(n, sink)
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

const isFlagRead = (n: ts.Node): boolean =>
  (ts.isPropertyAccessExpression(n) && n.name.text === 'cleanSession') ||
  (ts.isElementAccessExpression(n) &&
    ts.isStringLiteralLike(n.argumentExpression) &&
    n.argumentExpression.text === 'cleanSession')

const isFlagExpr = (e: ts.Expression | undefined): boolean =>
  e !== undefined && isFlagRead(unwrapExpression(e))

const EQUALITY: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
])
const LOGICAL: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.AmpersandAmpersandToken,
  ts.SyntaxKind.BarBarToken,
])

/** Whether `n` reads the flag as a boolean verdict: compared to anything but `false`, tested, or bound to a local. */
function creditsFlag(n: ts.Node): boolean {
  if (ts.isBinaryExpression(n)) {
    const op = n.operatorToken.kind
    if (LOGICAL.has(op)) return isFlagExpr(n.left) || isFlagExpr(n.right)
    if (!EQUALITY.has(op)) return false
    const other = isFlagExpr(n.left) ? n.right : isFlagExpr(n.right) ? n.left : undefined
    return other !== undefined && unwrapExpression(other).kind !== ts.SyntaxKind.FalseKeyword
  }
  if (ts.isPrefixUnaryExpression(n)) return isFlagExpr(n.operand)
  if (ts.isIfStatement(n)) return isFlagExpr(n.expression)
  if (ts.isConditionalExpression(n)) return isFlagExpr(n.condition)
  if (ts.isArrowFunction(n)) return !ts.isBlock(n.body) && isFlagExpr(n.body)
  if (ts.isReturnStatement(n)) return isFlagExpr(n.expression)
  if (ts.isCallExpression(n)) return n.arguments.some(isFlagExpr)
  if (ts.isVariableDeclaration(n)) return isFlagExpr(n.initializer)
  return ts.isBindingElement(n) && nameOf(n.propertyName ?? asName(n.name)) === 'cleanSession'
}
const asName = (n: ts.BindingName): ts.Identifier | undefined =>
  ts.isIdentifier(n) ? n : undefined

function booleanSessionCustody(rel: string, sf: ts.SourceFile): string[] {
  const out: string[] = []
  const visit = (n: ts.Node): void => {
    if (rel !== CUSTODY_LEAF && creditsFlag(n))
      out.push(
        `${at(rel, sf, n)} no-boolean-session-custody: credit a clean session through \`creditsClean\` / ` +
          `\`creditsCleanAblation\` (${CUSTODY_LEAF}), never the bare \`cleanSession\` flag`,
      )
    if (
      CARRIER_FILES.includes(rel) &&
      ts.isPropertySignature(n) &&
      nameOf(n.name) === 'cleanSession'
    )
      out.push(
        `${at(rel, sf, n)} no-boolean-session-custody: take \`cleanSession\` from \`SessionCustodyCarrier\``,
      )
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

/** Functions that write a `requestJson` parsed from `rawRequestBody` and no `requestBody` beside it. */
function jsonWithoutWireBody(rel: string, sf: ts.SourceFile): string[] {
  const out: string[] = []
  const contains = (n: ts.Node, hit: (x: ts.Node) => boolean): boolean =>
    hit(n) || (ts.forEachChild(n, c => contains(c, hit) || undefined) ?? false)
  const writes = (n: ts.Node, name: string): boolean =>
    contains(
      n,
      x =>
        (ts.isPropertyAssignment(x) || ts.isShorthandPropertyAssignment(x)) &&
        nameOf(x.name) === name,
    )
  const parsesRawBody = (n: ts.Node): boolean =>
    ts.isCallExpression(n) &&
    /parse/i.test(n.expression.getText(sf)) &&
    n.arguments.some(a => contains(a, x => ts.isIdentifier(x) && x.text === 'rawRequestBody'))
  const visit = (n: ts.Node): void => {
    if (
      ts.isFunctionLike(n) &&
      contains(n, parsesRawBody) &&
      writes(n, 'requestJson') &&
      !writes(n, 'requestBody')
    )
      out.push(
        `${at(rel, sf, n)} json-without-wire-body: parses \`rawRequestBody\` into \`requestJson\` without ` +
          'forwarding `requestBody`; spread `hostRequestBodyPlaneOf(rawRequestBody)`',
      )
    else ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

/** `.wire.value` reads in a function that never looks at `.exactNumerals`. */
function roundedNumerals(rel: string, sf: ts.SourceFile): string[] {
  const out: string[] = []
  const contains = (n: ts.Node, hit: (x: ts.Node) => boolean): boolean =>
    hit(n) || ts.forEachChild(n, c => contains(c, hit) || undefined) === true
  const isWireValue = (n: ts.Node): n is ts.PropertyAccessExpression => {
    if (!ts.isPropertyAccessExpression(n) || n.name.text !== 'value') return false
    const on = unwrapExpression(n.expression)
    return ts.isPropertyAccessExpression(on) && on.name.text === 'wire'
  }
  const testsString = (n: ts.Node, read: string): boolean =>
    ts.isBinaryExpression(n) &&
    n.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken &&
    ts.isTypeOfExpression(n.left) &&
    unwrapExpression(n.left.expression).getText(sf) === read &&
    ts.isStringLiteral(n.right) &&
    n.right.text === 'string'
  const visit = (n: ts.Node, scope: ts.Node): void => {
    const inner = ts.isFunctionLike(n) ? n : scope
    if (
      isWireValue(n) &&
      !contains(scope, x => ts.isIdentifier(x) && x.text === 'exactNumerals') &&
      !contains(scope, x => testsString(x, n.getText(sf)))
    )
      out.push(
        `${at(rel, sf, n)} rounded-numerals: reads \`.wire.value\` and never \`.exactNumerals\`; ` +
          'two 64-bit ids may be one number here (`readRequestArgs`)',
      )
    ts.forEachChild(n, c => visit(c, inner))
  }
  visit(sf, sf)
  return out
}

function check(ctx: RepoInvariantContext): string[] {
  const out = sharedTruncated(ctx)
  for (const rel of ctx.files(ROOT))
    if (rel.endsWith('.ts') && ctx.read(rel).includes('cleanSession'))
      out.push(...booleanSessionCustody(rel, ctx.sourceFile(rel)))
  for (const rel of ctx.files(ROOT)) {
    if (!rel.endsWith('.ts') || !ctx.read(rel).includes('bodyFormat')) continue
    out.push(...untaggedOpaque(rel, ctx.sourceFile(rel)))
  }
  for (const rel of NUMERAL_FILES) out.push(...bareNumerals(rel, ctx.sourceFile(rel)))
  for (const root of PARAM_ROOTS)
    for (const rel of ctx.files(root))
      if (rel.endsWith('.ts')) out.push(...lastWinsParams(rel, ctx.sourceFile(rel)))
  for (const rel of ctx.files(ARM_BUILDERS))
    if (rel.endsWith('.ts') && ctx.read(rel).includes('rawRequestBody'))
      out.push(...jsonWithoutWireBody(rel, ctx.sourceFile(rel)))
  for (const rel of ctx.files(PROTOCOL))
    if (rel.endsWith('.ts') && rel !== READINGS_OWNER && ctx.read(rel).includes('.value'))
      out.push(...roundedNumerals(rel, ctx.sourceFile(rel)))
  return out
}

const CLEAN_DISPATCH = [
  'export const wireNumeral = (n) => String(n) as WireNumeral',
  "export const leaf = (x) => (typeof x === 'number' ? wireNumeral(x) : x ? 'true' : 'false')",
  'export const path = (key) => `json:${key}`',
  '',
].join('\n')
const CLEAN_LEAVES = [
  'interface Base { readonly leaves: readonly string[] }',
  'export type WireLeafExtraction =',
  "  | (Base & { readonly kind: 'complete'; readonly truncated: false; readonly bodyFormat: 'json' })",
  "  | (Base & { readonly kind: 'opaque'; readonly truncated: false; readonly bodyFormat: 'opaque' })",
  "export const cut = { kind: 'opaque_cut', leaves: [], bodyFormat: 'opaque', truncated: true }",
  "export const reads = (set) => set.bodyFormat === 'opaque'",
  '',
].join('\n')
const PARAMS = 'src/server/proof-kernel/params.ts'
const CLEAN_PARAMS = [
  'type Sink = Record<string, string[]>',
  "const NAMES = ['location', 'content-type'] as const",
  'export function every(pairs: [string, string][], out: Sink) {',
  '  for (const [k, v] of pairs) (out[k] ??= []).push(v)',
  '}',
  'export function joined(pairs: [string, string][]) {',
  '  const out = Object.create(null) as Record<string, string>',
  '  for (const [k, v] of pairs) out[k] = out[k] ? `${out[k]}, ${v}` : v',
  '  for (const name of NAMES) out[name] = name',
  '  return out',
  '}',
  '',
].join('\n')
const EMPTY = 'export {}\n'
const WITNESS = `${ROOT}/invariants/state-witness.ts`
const CARRIER = `${ROOT}/support/hydrate-6.ts`
const CLEAN_CUSTODY = {
  [CUSTODY_LEAF]: 'export const creditsClean = (e) => e.cleanSession === true\n',
  [CARRIER]: 'export interface DagEntry extends SessionCustodyCarrier { origin?: string }\n',
  [WITNESS]: [
    'export const tainted = (e) => e.cleanSession === false',
    'export const veto = (e) => e.cleanSession !== false',
    'export const copy = (e) => ({ cleanSession: e.cleanSession })',
    "export const diag = (e) => `cleanSession=${e.cleanSession ?? 'unset'}`",
    'export const credit = (e, custodyOf) => creditsClean(e, custodyOf)',
    '',
  ].join('\n'),
}
const ARM_BUILDER = `${ARM_BUILDERS}/inline/arm.ts`
const CLEAN_ARM = [
  'export const planeOf = (rawRequestBody) => {',
  '  const requestJson = safeJsonParse(rawRequestBody, undefined)',
  '  return { requestBody: rawRequestBody, requestJson }',
  '}',
  'export const arm = (f) => ({ ...planeOf(f.rawRequestBody) })',
  'export const leaf = (f) => leafOf(parseJsonSafe(f.rawRequestBody))',
  '',
].join('\n')
const NUMERAL_READER = `${PROTOCOL}/args.ts`
const CLEAN_NUMERAL_READER = [
  'export const exact = (body) => (body.wire.exactNumerals.size === 0 ? body.wire.value : null)',
  "export const text = (body) => (typeof body.wire.value === 'string' ? body.wire.value : '')",
  '',
].join('\n')
const REST = Object.fromEntries(
  NUMERAL_FILES.filter(f => f !== LEAVES && f !== DISPATCH).map(f => [f, EMPTY]),
)

export const invariant: RepoInvariant = {
  id: 'kernel-wire-plane-invariants',
  description:
    'kernel wire leaves keep tagged cut / opaque arms, spell numbers only through wireNumeral, keep every parameter ' +
    'copy, and never credit a clean session from the bare cleanSession flag; host arm builders keep the wire body and ' +
    'protocol readers keep exact numerals',
  check,
  fixtures: {
    clean: {
      ...REST,
      ...CLEAN_CUSTODY,
      [DISPATCH]: CLEAN_DISPATCH,
      [LEAVES]: CLEAN_LEAVES,
      [PARAMS]: CLEAN_PARAMS,
      [ARM_BUILDER]: CLEAN_ARM,
      [NUMERAL_READER]: CLEAN_NUMERAL_READER,
      [READINGS_OWNER]: 'export const readingsOf = (body) => [body.wire.value]\n',
    },
    violating: {
      ...REST,
      [CARRIER]: 'export interface DagEntry { cleanSession?: boolean }\n',
      [WITNESS]: [
        'export const a = (e) => e.cleanSession === true',
        'export const b = (e) => e.cleanSession !== true',
        'export const c = (e) => (e.cleanSession ? 1 : 0)',
        'export const d = ({ cleanSession }) => 1',
        '',
      ].join('\n'),
      [ARM_BUILDER]: [
        'export function arm(f) {',
        "  const requestJson = safeJsonParse(f.rawRequestBody ?? '', undefined)",
        '  return { method: f.method, ...(requestJson !== undefined ? { requestJson } : {}) }',
        '}',
        '',
      ].join('\n'),
      [NUMERAL_READER]: [
        'export function argsOf(body) {',
        "  return body.kind === 'json_unique' ? body.wire.value : undefined",
        '}',
        '',
      ].join('\n'),
      [DISPATCH]: [
        CLEAN_DISPATCH,
        'export const a = (numLeaf) => String(numLeaf)',
        'export const b = (numLeaf) => numLeaf.toString()',
        'export const c = (numLeaf) => `${numLeaf}`',
        '',
      ].join('\n'),
      [LEAVES]: [
        "interface Base { readonly truncated: boolean; readonly bodyFormat: 'json' | 'opaque' }",
        "export type WireLeafExtraction = (Base & { kind: 'a' }) | (Base & { kind: 'b' })",
        "export const untagged = { leaves: [], bodyFormat: 'opaque' }",
        '',
      ].join('\n'),
      [PARAMS]: [
        'type Sink = Record<string, string>',
        'interface Carrier { readonly params: Sink }',
        'export function a(pairs: [string, string][], c: Carrier) {',
        '  const out = Object.create(null) as Record<string, string>',
        '  for (const [k, v] of pairs) out[k] = v',
        '  for (const [k, v] of pairs) c.params[`q:${k}`] = v',
        '  Object.assign(c.params, out)',
        '}',
        '',
      ].join('\n'),
    },
  },
}
