/**
 * L9-01 / L9-02 / L9-04 (`TYPE-SAFETY-MIGRATION`, plugin 3): kernel evidence never turns "the host did not record this"
 * into "the wire showed none". Each rule is structural (AST) and has no baseline:
 *   - `absent-from-unobserved` (kernel): a null / undefined / unobserved / unrecorded value never becomes a
 *     `{ kind: '*_absent' }` fact, by `??`, a ternary arm or a guarded return;
 *   - `headers-coalesced` (fact graph): a header plane never falls back to `{}`;
 *   - `unguarded-request-plane` (fact graph, evidence view): `...x.requestHeaders` only where `hasRecordedRequestPlane`
 *     already holds;
 *   - `decode-error-as-wire-failure` (kernel, protocol): a `decode_error` branch never throws or calls `.fail(...)`;
 *   - `arity-one-to-null` (fact graph, evidence view): a one-element list never reads as `null` (none);
 *   - `host-order-stamp-dropped` (fact graph, evidence view): a fact's `hostOrder` is `null` for an unstamped and for a
 *     malformed arm, so code that tests or unpacks it, or rebuilds a fact with it, also reads or carries
 *     `hostOrderStamp`;
 *   - `shape-mismatch-to-empty` (evidence liveness / retention readers): parsed JSON of an unexpected shape never reads as
 *     `[]` ("cites nothing"), which would let GC delete what the reference protects;
 *   - `malformed-path-to-empty` (prove host): a `catch` around `parseProveJsonPath` never returns `[]`, which reads a
 *     misspelled path param as one the caller left out.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const KERNEL = 'src/server/kernel'
const FACT_GRAPH = `${KERNEL}/fact-graph`
const EVIDENCE_VIEW = `${KERNEL}/evidence-view`
const PROTOCOL = 'src/server/protocol'
const PROVE_HOST = 'src/server/verify/coding-prove'
const PLANE_GUARD = 'hasRecordedRequestPlane'
const STAMP = 'hostOrderStamp'
const UNSEEN_KINDS: ReadonlySet<string> = new Set(['unobserved', 'unrecorded'])

type Rule = (n: ts.Node) => string | null

function some(n: ts.Node, hit: (n: ts.Node) => boolean): boolean {
  return hit(n) || ts.forEachChild(n, c => some(c, hit) || undefined) === true
}
const names = (n: ts.Node, id: string): boolean => some(n, x => ts.isIdentifier(x) && x.text === id)

const isNullish = (n: ts.Expression): boolean => {
  const e = unwrapExpression(n)
  return e.kind === ts.SyntaxKind.NullKeyword || (ts.isIdentifier(e) && e.text === 'undefined')
}
/** The member or variable name `e` reads (`x.requestHeaders`, `headers`). */
function readName(e: ts.Expression): string {
  const x = unwrapExpression(e)
  if (ts.isPropertyAccessExpression(x)) return x.name.text
  return ts.isIdentifier(x) ? x.text : ''
}
const propName = (p: ts.ObjectLiteralElementLike): string | null =>
  p.name && (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name)) ? p.name.text : null

/** Whether `e` compares two operands with `===` / `==` (`true`), `!==` / `!=` (`false`), or neither (`null`). */
function equality(
  e: ts.Expression,
): { readonly same: boolean; readonly of: ts.BinaryExpression } | null {
  if (!ts.isBinaryExpression(e)) return null
  switch (e.operatorToken.kind) {
    case ts.SyntaxKind.EqualsEqualsEqualsToken:
    case ts.SyntaxKind.EqualsEqualsToken:
      return { same: true, of: e }
    case ts.SyntaxKind.ExclamationEqualsEqualsToken:
    case ts.SyntaxKind.ExclamationEqualsToken:
      return { same: false, of: e }
    default:
      return null
  }
}
const operands = (b: ts.BinaryExpression): readonly ts.Expression[] => [
  unwrapExpression(b.left),
  unwrapExpression(b.right),
]
const flip = (o: Outcome): Outcome => (o === 'then' ? 'else' : o === 'else' ? 'then' : null)

/** The branch of a condition on which a property holds (`null`: neither branch proves it). */
type Outcome = 'then' | 'else' | null
/** `&&` proves its operands on the true branch, `||` disproves them on the false one. */
function branchOf(cond: ts.Expression, leaf: (e: ts.Expression) => Outcome): Outcome {
  const e = unwrapExpression(cond)
  if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken)
    return flip(branchOf(e.operand, leaf))
  if (ts.isBinaryExpression(e)) {
    const op = e.operatorToken.kind
    const sides = () => [branchOf(e.left, leaf), branchOf(e.right, leaf)]
    if (op === ts.SyntaxKind.AmpersandAmpersandToken)
      return sides().includes('then') ? 'then' : null
    if (op === ts.SyntaxKind.BarBarToken) return sides().includes('else') ? 'else' : null
  }
  return leaf(e)
}
/** A disjunct that alone reaches the true branch counts too: `x === null || y` still sends a null `x` there. */
function reaches(cond: ts.Expression, leaf: (e: ts.Expression) => Outcome): Outcome {
  const e = unwrapExpression(cond)
  if (ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.BarBarToken)
    return reaches(e.left, leaf) === 'then' || reaches(e.right, leaf) === 'then' ? 'then' : null
  return branchOf(e, leaf)
}

/** `x === null`, `x === undefined`, `x.kind === 'unobserved'`: the branch on which the value was never seen. */
function unseenLeaf(e: ts.Expression): Outcome {
  const eq = equality(e)
  if (eq === null) return null
  const sides = operands(eq.of)
  const unseen = sides.some(
    s => isNullish(s) || (ts.isStringLiteral(s) && UNSEEN_KINDS.has(s.text)),
  )
  return unseen ? (eq.same ? 'then' : 'else') : null
}
/** `x.length === 1` / `< 2` / `<= 1`: the branch a one-element list takes. */
function arityOneLeaf(e: ts.Expression): Outcome {
  if (!ts.isBinaryExpression(e)) return null
  const [l, r] = operands(e)
  if (!l || !r || readName(l) !== 'length' || !ts.isNumericLiteral(r)) return null
  const eq = equality(e)
  if (eq !== null) return r.text === '1' ? (eq.same ? 'then' : 'else') : null
  const op = e.operatorToken.kind
  if (op === ts.SyntaxKind.LessThanToken) return r.text === '2' ? 'then' : null
  if (op === ts.SyntaxKind.LessThanEqualsToken) return r.text === '1' ? 'then' : null
  if (op === ts.SyntaxKind.GreaterThanToken) return r.text === '1' ? 'else' : null
  return op === ts.SyntaxKind.GreaterThanEqualsToken && r.text === '2' ? 'else' : null
}

/** The values a statement returns directly (`return v`, or a block that is only that). */
function returned(s: ts.Statement | undefined): readonly ts.Expression[] {
  if (s === undefined) return []
  if (ts.isReturnStatement(s)) return s.expression ? [s.expression] : []
  return ts.isBlock(s) && s.statements.length === 1 ? returned(s.statements[0]) : []
}
/** What `n` yields on the branch `pick` selects, when `n` is a ternary or an `if` (its `else` is not followed on). */
function yields(n: ts.Node, pick: (cond: ts.Expression) => Outcome): readonly ts.Expression[] {
  if (ts.isConditionalExpression(n)) {
    const at = pick(n.condition)
    return at === null ? [] : [at === 'then' ? n.whenTrue : n.whenFalse]
  }
  if (!ts.isIfStatement(n)) return []
  const at = pick(n.expression)
  return at === null ? [] : returned(at === 'then' ? n.thenStatement : n.elseStatement)
}

function isAbsentFact(e: ts.Expression): boolean {
  const x = unwrapExpression(e)
  if (!ts.isObjectLiteralExpression(x)) return false
  return x.properties.some(p => {
    if (!ts.isPropertyAssignment(p) || propName(p) !== 'kind') return false
    const kind = unwrapExpression(p.initializer)
    return ts.isStringLiteral(kind) && kind.text.endsWith('_absent')
  })
}
const isNullishFallback = (n: ts.Node): n is ts.BinaryExpression =>
  ts.isBinaryExpression(n) &&
  (n.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken ||
    n.operatorToken.kind === ts.SyntaxKind.BarBarToken)

const absentFromUnobserved: Rule = n =>
  (isNullishFallback(n) && isAbsentFact(n.right)) ||
  yields(n, c => reaches(c, unseenLeaf)).some(isAbsentFact)
    ? "reads an unrecorded / unobserved value as a `{ kind: '*_absent' }` fact; keep an explicit unobserved arm"
    : null

const headersCoalesced: Rule = n => {
  if (!isNullishFallback(n) || !readName(n.left).toLowerCase().endsWith('headers')) return null
  const right = unwrapExpression(n.right)
  return ts.isObjectLiteralExpression(right) && right.properties.length === 0
    ? 'coalesces an unrecorded header plane to `{}` (an observed empty one); branch on whether it was recorded'
    : null
}

const planeLeaf = (e: ts.Expression): Outcome => {
  const called = ts.isCallExpression(e) ? e.expression : e
  if (readName(called) === PLANE_GUARD) return 'then'
  const eq = equality(e)
  if (eq === null || !operands(eq.of).some(s => readName(s) === PLANE_GUARD)) return null
  const truth = operands(eq.of).find(
    s => s.kind === ts.SyntaxKind.TrueKeyword || s.kind === ts.SyntaxKind.FalseKeyword,
  )
  if (truth === undefined) return null
  return (truth.kind === ts.SyntaxKind.TrueKeyword) === eq.same ? 'then' : 'else'
}
const exits = (s: ts.Statement): boolean =>
  ts.isReturnStatement(s) ||
  ts.isThrowStatement(s) ||
  ts.isContinueStatement(s) ||
  ts.isBreakStatement(s) ||
  (ts.isBlock(s) && s.statements.length > 0 && exits(s.statements.at(-1)!))
/** Whether control reaches `n` only where the plane was recorded (guarding branch, `&&`, or an earlier early exit). */
function planeGuarded(n: ts.Node): boolean {
  for (let at = n, up = n.parent; up; at = up, up = up.parent) {
    if (ts.isConditionalExpression(up) && at !== up.condition) {
      if (branchOf(up.condition, planeLeaf) === (at === up.whenTrue ? 'then' : 'else')) return true
    } else if (ts.isIfStatement(up) && at !== up.expression) {
      if (branchOf(up.expression, planeLeaf) === (at === up.thenStatement ? 'then' : 'else'))
        return true
    } else if (
      ts.isBinaryExpression(up) &&
      up.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken &&
      at === up.right
    ) {
      if (branchOf(up.left, planeLeaf) === 'then') return true
    } else if (ts.isBlock(up) || ts.isSourceFile(up)) {
      const before = up.statements.slice(0, up.statements.indexOf(at as ts.Statement))
      const guards = (s: ts.Statement): boolean =>
        ts.isIfStatement(s) &&
        exits(s.thenStatement) &&
        branchOf(s.expression, planeLeaf) === 'else'
      if (before.some(guards)) return true
    }
  }
  return false
}
const unguardedRequestPlane: Rule = n => {
  if (!ts.isSpreadAssignment(n) && !ts.isSpreadElement(n)) return null
  const source = some(n.expression, x => ts.isIdentifier(x) && x.text === 'requestHeaders')
  return source && !planeGuarded(n)
    ? `spreads \`requestHeaders\` where no \`${PLANE_GUARD}\` check holds (an unrecorded plane spreads as empty)`
    : null
}

const failsTheWire = (n: ts.Node): boolean =>
  some(
    n,
    x =>
      ts.isThrowStatement(x) ||
      (ts.isCallExpression(x) &&
        ts.isPropertyAccessExpression(x.expression) &&
        x.expression.name.text === 'fail'),
  )
const isDecodeError = (e: ts.Expression): boolean => {
  const x = unwrapExpression(e)
  return ts.isStringLiteral(x) && x.text === 'decode_error'
}
const decodeErrorLeaf = (e: ts.Expression): Outcome => {
  const eq = equality(e)
  return eq !== null && operands(eq.of).some(isDecodeError) ? (eq.same ? 'then' : 'else') : null
}
function decodeErrorBody(n: ts.Node): readonly ts.Node[] {
  if (ts.isCaseClause(n) && isDecodeError(n.expression)) {
    // An empty clause falls through to the first following clause that has a body.
    const clauses = n.parent.clauses
    const body = clauses.slice(clauses.indexOf(n)).find(c => c.statements.length > 0)
    return body ? [...body.statements] : []
  }
  if (ts.isConditionalExpression(n)) {
    const at = reaches(n.condition, decodeErrorLeaf)
    return at === null ? [] : [at === 'then' ? n.whenTrue : n.whenFalse]
  }
  if (!ts.isIfStatement(n)) return []
  const at = reaches(n.expression, decodeErrorLeaf)
  const taken = at === 'then' ? n.thenStatement : at === 'else' ? n.elseStatement : undefined
  return taken ? [taken] : []
}
const decodeErrorAsWireFailure: Rule = n =>
  decodeErrorBody(n).some(failsTheWire)
    ? 'fails the wire on a `decode_error`: the exchange happened, only its body did not decode (an unobserved body)'
    : null

const arityOneToNull: Rule = n =>
  yields(n, c => reaches(c, arityOneLeaf)).some(
    v => unwrapExpression(v).kind === ts.SyntaxKind.NullKeyword,
  )
    ? 'collapses a one-element list to `null` (none); keep the single value as its own arm'
    : null

/** Whether a function around `n` also reads the stamp custody. */
function readsStamp(n: ts.Node): boolean {
  for (let up = n.parent; up; up = up.parent)
    if (ts.isFunctionLike(up) && names(up, STAMP)) return true
  return false
}
/** `f.hostOrder` of a fact (a `WindowArm`, `p.arm.hostOrder`, is the seal's own judged arm). */
const readsFactOrder = (e: ts.Expression): boolean => {
  const x = unwrapExpression(e)
  return (
    ts.isPropertyAccessExpression(x) &&
    x.name.text === 'hostOrder' &&
    readName(x.expression) !== 'arm'
  )
}
const hostOrderStampDropped: Rule = n => {
  const message = `reads or rebuilds a fact's \`hostOrder\` without \`${STAMP}\`: a malformed stamp would pass as unstamped`
  if (ts.isObjectLiteralExpression(n)) {
    const props = new Set(n.properties.map(propName))
    const fact = props.has('exchangeId') && props.has('hostOrder')
    return fact && !props.has(STAMP) && !n.properties.some(ts.isSpreadAssignment) ? message : null
  }
  const unpacks =
    ts.isPropertyAccessExpression(n) && n.questionDotToken && readsFactOrder(n.expression)
  const eq = ts.isBinaryExpression(n) ? equality(n) : null
  const tests =
    eq !== null && operands(eq.of).some(readsFactOrder) && operands(eq.of).some(isNullish)
  return (unpacks || tests) && !readsStamp(n) ? message : null
}

const testsArray = (n: ts.Node): boolean =>
  ts.isCallExpression(n) &&
  ts.isPropertyAccessExpression(n.expression) &&
  n.expression.name.text === 'isArray'
const isEmptyArray = (e: ts.Expression): boolean => {
  const x = unwrapExpression(e)
  return ts.isArrayLiteralExpression(x) && x.elements.length === 0
}
const shapeMismatchToEmpty: Rule = n =>
  ts.isConditionalExpression(n) &&
  some(n.condition, testsArray) &&
  (isEmptyArray(n.whenTrue) || isEmptyArray(n.whenFalse))
    ? 'reads parsed JSON of an unexpected shape as `[]` (cites nothing); throw `corrupt_reference` so GC deletes nothing'
    : null

const PATH_PARSER = 'parseProveJsonPath'
const malformedPathToEmpty: Rule = n =>
  ts.isTryStatement(n) &&
  n.catchClause !== undefined &&
  names(n.tryBlock, PATH_PARSER) &&
  some(
    n.catchClause.block,
    x => ts.isReturnStatement(x) && x.expression !== undefined && isEmptyArray(x.expression),
  )
    ? `returns \`[]\` when \`${PATH_PARSER}\` refuses the path (reads as absent); keep a \`malformed\` arm with the reason`
    : null

/** Readers whose answer decides which evidence GC may delete. */
const RETENTION_READERS = [
  'src/server/storage/repos/evidence-pins.ts',
  'src/server/storage/repos/findings-queries.ts',
  'src/server/storage/artifact-ttl.ts',
  'src/server/storage/storage-maintenance.ts',
  'src/server/storage/storage-maintenance-orphans.ts',
]
const PLANES = [FACT_GRAPH, EVIDENCE_VIEW]
const RULES: readonly {
  readonly id: string
  readonly roots: readonly string[]
  readonly rule: Rule
}[] = [
  { id: 'absent-from-unobserved', roots: [KERNEL], rule: absentFromUnobserved },
  { id: 'headers-coalesced', roots: [FACT_GRAPH], rule: headersCoalesced },
  { id: 'unguarded-request-plane', roots: PLANES, rule: unguardedRequestPlane },
  { id: 'decode-error-as-wire-failure', roots: [KERNEL, PROTOCOL], rule: decodeErrorAsWireFailure },
  { id: 'arity-one-to-null', roots: PLANES, rule: arityOneToNull },
  { id: 'host-order-stamp-dropped', roots: PLANES, rule: hostOrderStampDropped },
  { id: 'shape-mismatch-to-empty', roots: RETENTION_READERS, rule: shapeMismatchToEmpty },
  { id: 'malformed-path-to-empty', roots: [PROVE_HOST], rule: malformedPathToEmpty },
]

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  for (const rel of ctx.files('src/server')) {
    if (!rel.endsWith('.ts')) continue
    const active = RULES.filter(r =>
      r.roots.some(root => rel === root || rel.startsWith(`${root}/`)),
    )
    if (active.length === 0) continue
    const sf = ctx.sourceFile(rel)
    const visit = (n: ts.Node): void => {
      for (const { id, rule } of active) {
        const why = rule(n)
        if (why === null) continue
        out.push(
          `${rel}:${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1} [${id}] ${why}`,
        )
      }
      ts.forEachChild(n, visit)
    }
    visit(sf)
  }
  return out
}

const CLEAN: Readonly<Record<string, string>> = {
  [`${FACT_GRAPH}/builder.ts`]: [
    '/** Prose may say headers ?? {} freely. */',
    "const UNRECORDED = { kind: 'unrecorded' }",
    'export const lower = (headers: object | null) => (headers === null ? UNRECORDED : Object.entries(headers))',
    'export const raw = (ex: Ex) => ({ requestHeaders: ex.requestHeaders ?? null })',
    'export const spread = (f: Fact) => (f.hasRecordedRequestPlane ? { ...f.requestHeaders } : null)',
    'export function copy(f: Fact) {',
    '  if (f.status === null || !f.hasRecordedRequestPlane) return null',
    '  return { ...f.requestHeaders }',
    '}',
    'export const merged = (f: Fact) => hasRecordedRequestPlane(f) && [...Object.keys(f.requestHeaders)]',
    'export const fact = (raw: Raw) => ({ exchangeId: raw.id, hostOrder: orderOf(raw), hostOrderStamp: stampOf(raw) })',
    'export const reseq = (f: Fact) => ({ ...f, exchangeId: f.exchangeId, hostOrder: f.hostOrder })',
    'export const sole = (xs: string[]) => (xs.length === 1 ? xs[0] : null)',
  ].join('\n'),
  [`${EVIDENCE_VIEW}/seal.ts`]: [
    'export function stamps(f: Fact) {',
    "  if (f.hostOrderStamp === 'malformed') return MALFORMED",
    '  return f.hostOrder === null ? NONE : [f.hostOrder.sent, f.hostOrder.done]',
    '}',
    'export const stamped = (arms: Placed[]) => arms.filter(p => p.arm.hostOrder !== null)',
  ].join('\n'),
  [`${KERNEL}/causal/premise.ts`]: [
    "export const row = (r: Row | null) => (r === null ? { kind: 'unobserved' } : { kind: 'present', r })",
    "export const cred = (atoms: string[]) => (atoms.length === 0 ? { kind: 'credential_absent' } : { kind: 'held' })",
  ].join('\n'),
  'src/server/storage/repos/findings-queries.ts': [
    'export function ids(parsed: unknown) {',
    "  if (!Array.isArray(parsed)) throw new StageError('corrupt_reference', 'not a list')",
    '  return parsed.length === 0 ? [] : parsed',
    '}',
  ].join('\n'),
  [`${PROTOCOL}/body.ts`]: [
    'export function read(c: Capture) {',
    '  switch (c.kind) {',
    "    case 'decode_error':",
    "      return { kind: 'unobserved', reason: c.code }",
    '    default:',
    '      throw new TypeError(c.kind)',
    '  }',
    '}',
  ].join('\n'),
  [`${PROVE_HOST}/path-param.ts`]: [
    'export function pathOf(raw?: string) {',
    '  if (raw === undefined) return []',
    '  try {',
    '    return parseProveJsonPath(raw)',
    '  } catch (err) {',
    "    return { kind: 'malformed', detail: String(err) }",
    '  }',
    '}',
  ].join('\n'),
}

/** One violating shape per file, so each is shown to be caught on its own (`tests/no-absence-collapse.test.ts`). */
const VIOLATING: Readonly<Record<string, string>> = {
  [`${KERNEL}/causal/absent-coalesced.ts`]:
    "export const row = (r?: Row) => r ?? { kind: 'row_absent' }",
  [`${KERNEL}/causal/absent-ternary.ts`]:
    "export const row = (r: Row | null) => (r !== null ? r : ({ kind: 'row_absent' } as const))",
  [`${KERNEL}/causal/absent-return.ts`]: [
    'export function cred(p: Plane) {',
    "  if (p.kind === 'unrecorded' || p.cut) return { kind: 'credential_absent' }",
    '  return p',
    '}',
  ].join('\n'),
  [`${FACT_GRAPH}/headers-coalesced.ts`]:
    'export const lower = (headers?: object) => Object.entries(headers ?? {})',
  [`${FACT_GRAPH}/headers-member-coalesced.ts`]:
    'export const lower = (ex: Ex) => Object.entries(ex.responseHeaders || {})',
  [`${FACT_GRAPH}/plane-spread.ts`]:
    'export const copy = (f: Fact) => ({ ...f.requestHeaders, accept: null })',
  [`${EVIDENCE_VIEW}/plane-spread-wrong-branch.ts`]: [
    'export function copy(f: Fact) {',
    '  if (f.hasRecordedRequestPlane) return null',
    '  return { ...f.requestHeaders }',
    '}',
  ].join('\n'),
  [`${PROTOCOL}/decode-throw.ts`]: [
    'export function read(c: Capture) {',
    '  switch (c.kind) {',
    "    case 'unsupported_encoding':",
    "    case 'decode_error':",
    '      throw new Error(c.message)',
    '  }',
    '}',
  ].join('\n'),
  [`${KERNEL}/decode-fail.ts`]:
    "export const read = (c: Capture, r: Read) => { if (c.kind === 'decode_error') r.fail(c.message) }",
  [`${FACT_GRAPH}/arity-ternary.ts`]:
    'export const ids = (xs: string[]) => (xs.length === 1 ? null : xs)',
  [`${EVIDENCE_VIEW}/arity-return.ts`]: [
    'export function ids(xs: string[]) {',
    '  if (xs.length < 2) return null',
    '  return xs',
    '}',
  ].join('\n'),
  [`${EVIDENCE_VIEW}/stamp-unpacked.ts`]:
    'export const sent = (f: Fact) => f.hostOrder?.sent ?? null',
  [`${EVIDENCE_VIEW}/stamp-tested.ts`]:
    'export const unstamped = (arms: Fact[]) => arms.every(c => c.hostOrder === null)',
  [`${FACT_GRAPH}/stamp-rebuilt.ts`]:
    'export const fact = (raw: Raw) => ({ exchangeId: raw.id, hostOrder: orderOf(raw) })',
  'src/server/storage/repos/evidence-pins.ts':
    'export const ids = (p: unknown) => (Array.isArray(p) ? p : isDoc(p) && Array.isArray(p.ids) ? p.ids : [])',
  [`${PROVE_HOST}/malformed-path.ts`]: [
    'export function pathOf(raw: string) {',
    '  try {',
    '    return parseProveJsonPath(raw)',
    '  } catch (err) {',
    '    if (err instanceof TypeError) return []',
    '    throw err',
    '  }',
    '}',
  ].join('\n'),
}

export const invariant: RepoInvariant = {
  id: 'no-absence-collapse',
  description:
    'kernel evidence keeps unrecorded, undecoded and malformed facts distinct from observed absence',
  check,
  fixtures: { clean: CLEAN, violating: VIOLATING },
}
