/**
 * An unrecorded, unobserved or undecodable wire fact never collapses into an observed one inside the kernel. The host
 * keeps "nothing was recorded" (`null`, `unrecorded`, `unobserved`, `malformed`) apart from "observed to be absent";
 * a verdict that reads one as the other confirms on evidence nobody saw. Zero baseline: no debt list, no exemption.
 *
 * Shapes flagged (syntax only; an alias this file cannot resolve is not reported):
 *  - `absent-from-unobserved` (`src/server/kernel/**`): a `{ kind: '*_absent' }` value (inline or a module constant,
 *    `Object.freeze` peeled) as the `??` / `||` fallback, or as the branch a null / `unrecorded` / `unobserved` test selects;
 *  - `header-plane-coalesce` (`kernel/fact-graph/**`): `<headers> ?? {}` / `|| {}`;
 *  - `unguarded-header-spread` (`kernel/fact-graph/**`): `...x.requestHeaders` outside a `hasRecordedRequestPlane` guard;
 *  - `decode-error-as-wire-failure` (`src/server/kernel/**`): a `decode_error` branch that throws or calls `.fail(…)`;
 *  - `arity-one-to-null` (`kernel/{fact-graph,evidence-view}/**`; elsewhere `null` may be a "no refusal" verdict): a
 *    `xs.length === 1` test selecting `null`;
 *  - `host-order-stamp-dropped` (`kernel/{fact-graph,evidence-view}/**`): a literal that copies `hostOrder`, or projects
 *    its `.sent` / `.done`, without reading `hostOrderStamp` (`malformed` then reads as `unstamped`).
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const KERNEL = 'src/server/kernel'
const FACT_GRAPH = `${KERNEL}/fact-graph/`
const EVIDENCE_VIEW = `${KERNEL}/evidence-view/`
const GUARD = 'hasRecordedRequestPlane'
const UNSEEN: ReadonlySet<string> = new Set(['unrecorded', 'unobserved'])

type Shape =
  | 'absent-from-unobserved'
  | 'header-plane-coalesce'
  | 'unguarded-header-spread'
  | 'decode-error-as-wire-failure'
  | 'arity-one-to-null'
  | 'host-order-stamp-dropped'
const REMEDY: Readonly<Record<Shape, string>> = {
  'absent-from-unobserved': 'an unseen value is `unobserved` / `unattested`, never `*_absent`',
  'header-plane-coalesce': `an unrecorded header plane is not an empty one: test \`${GUARD}\` first`,
  'unguarded-header-spread': `spread request headers only where \`${GUARD}\` holds`,
  'decode-error-as-wire-failure': 'undecodable bytes are an unobserved body, not a failed exchange',
  'arity-one-to-null': 'one value is a reading: only zero or several values are `null`',
  'host-order-stamp-dropped':
    'carry `hostOrderStamp` beside `hostOrder` (a malformed stamp is not unstamped)',
}

/** What a condition proves on its true (`whenTrue`) or false (`whenFalse`) side. */
type Side = 'whenTrue' | 'whenFalse' | null
const opposite = (s: Side): Side =>
  s === 'whenTrue' ? 'whenFalse' : s === 'whenFalse' ? 'whenTrue' : null

const isEq = (k: ts.SyntaxKind): boolean =>
  k === ts.SyntaxKind.EqualsEqualsEqualsToken || k === ts.SyntaxKind.EqualsEqualsToken
const isNotEq = (k: ts.SyntaxKind): boolean =>
  k === ts.SyntaxKind.ExclamationEqualsEqualsToken || k === ts.SyntaxKind.ExclamationEqualsToken
const isAnd = (k: ts.SyntaxKind): boolean => k === ts.SyntaxKind.AmpersandAmpersandToken
const isOr = (k: ts.SyntaxKind): boolean => k === ts.SyntaxKind.BarBarToken

/**
 * The side of `cond` on which an operand satisfying `test` holds. `mode: 'must'` (a guard) requires the fact on that
 * whole side; `mode: 'may'` (a collapse) reports the side as soon as one disjunct reaches it.
 */
function sideOf(cond: ts.Expression, mode: 'must' | 'may', test: (e: ts.Expression) => Side): Side {
  const e = unwrapExpression(cond)
  if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken)
    return opposite(sideOf(e.operand, mode, test))
  if (ts.isBinaryExpression(e) && (isAnd(e.operatorToken.kind) || isOr(e.operatorToken.kind))) {
    const sides = [sideOf(e.left, mode, test), sideOf(e.right, mode, test)]
    if (mode === 'may') return sides.find(s => s !== null) ?? null
    // One conjunct proves a true `&&`, one disjunct a false `||`; the other side needs both operands to agree.
    const proven: Side = isAnd(e.operatorToken.kind) ? 'whenTrue' : 'whenFalse'
    if (sides.includes(proven)) return proven
    return sides[0] === sides[1] ? sides[0]! : null
  }
  return test(e)
}

/** Equality of any operand with one matching `hit`. */
function equality(e: ts.Expression, hit: (operand: ts.Expression) => boolean): Side {
  if (!ts.isBinaryExpression(e)) return null
  const k = e.operatorToken.kind
  if (!isEq(k) && !isNotEq(k)) return null
  if (![e.left, e.right].some(o => hit(unwrapExpression(o)))) return null
  return isEq(k) ? 'whenTrue' : 'whenFalse'
}
const isNullish = (e: ts.Expression): boolean =>
  e.kind === ts.SyntaxKind.NullKeyword || (ts.isIdentifier(e) && e.text === 'undefined')
const unseenTest = (e: ts.Expression): Side =>
  equality(e, o => isNullish(o) || (ts.isStringLiteral(o) && UNSEEN.has(o.text)))
const decodeErrorTest = (e: ts.Expression): Side =>
  equality(e, o => ts.isStringLiteral(o) && o.text === 'decode_error')
const isLength = (e: ts.Expression): boolean =>
  ts.isPropertyAccessExpression(e) && e.name.text === 'length'
const arityOneTest = (e: ts.Expression): Side => {
  if (!ts.isBinaryExpression(e)) return null
  if (![e.left, e.right].some(o => isLength(unwrapExpression(o)))) return null
  return equality(e, o => ts.isNumericLiteral(o) && o.text === '1')
}

const propName = (p: ts.ObjectLiteralElementLike): string | null =>
  p.name && (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name)) ? p.name.text : null
/** `Object.freeze(x)` and transparent wrappers peeled. */
function valueOf(expr: ts.Expression): ts.Expression {
  const e = unwrapExpression(expr)
  return ts.isCallExpression(e) &&
    ts.isPropertyAccessExpression(e.expression) &&
    e.expression.name.text === 'freeze' &&
    e.arguments[0] !== undefined
    ? valueOf(e.arguments[0])
    : e
}
function isAbsentLiteral(expr: ts.Expression): boolean {
  const e = valueOf(expr)
  return (
    ts.isObjectLiteralExpression(e) &&
    e.properties.some(p => {
      if (!ts.isPropertyAssignment(p) || propName(p) !== 'kind') return false
      const v = unwrapExpression(p.initializer)
      return ts.isStringLiteral(v) && v.text.endsWith('_absent')
    })
  )
}
const isHeaderPlane = (expr: ts.Expression): boolean => {
  const e = unwrapExpression(expr)
  const name = ts.isIdentifier(e) ? e.text : ts.isPropertyAccessExpression(e) ? e.name.text : ''
  return name === 'headers' || name.endsWith('Headers')
}
const namesRequestHeaders = (expr: ts.Expression): boolean => {
  const e = unwrapExpression(expr)
  return (
    (ts.isIdentifier(e) && e.text === 'requestHeaders') ||
    (ts.isPropertyAccessExpression(e) && e.name.text === 'requestHeaders')
  )
}
const isEmptyLiteral = (expr: ts.Expression): boolean => {
  const e = valueOf(expr)
  return ts.isObjectLiteralExpression(e) && e.properties.length === 0
}
function some(n: ts.Node, hit: (n: ts.Node) => boolean): boolean {
  return hit(n) || ts.forEachChild(n, c => some(c, hit) || undefined) === true
}
const reads = (n: ts.Node, member: string): boolean =>
  some(n, c => ts.isPropertyAccessExpression(c) && c.name.text === member)
const failsExchange = (n: ts.Node): boolean =>
  some(
    n,
    c =>
      ts.isThrowStatement(c) ||
      (ts.isCallExpression(c) &&
        ts.isPropertyAccessExpression(c.expression) &&
        c.expression.name.text === 'fail'),
  )
/** The statement a one-statement block holds, else the statement itself. */
const soleStatement = (s: ts.Statement): ts.Statement =>
  ts.isBlock(s) && s.statements.length === 1 ? s.statements[0]! : s
const returned = (s: ts.Statement): ts.Expression | null => {
  const r = soleStatement(s)
  return ts.isReturnStatement(r) && r.expression !== undefined ? r.expression : null
}
const leaves = (s: ts.Statement): boolean => {
  const last = ts.isBlock(s) ? s.statements.at(-1) : s
  return (
    last !== undefined &&
    (ts.isReturnStatement(last) || ts.isThrowStatement(last) || ts.isContinueStatement(last))
  )
}

interface Hit {
  readonly line: number
  readonly shape: Shape
}

function fileHits(sf: ts.SourceFile, inFactGraph: boolean, inEvidence: boolean): Hit[] {
  const out: Hit[] = []
  const at = (n: ts.Node, shape: Shape): void =>
    void out.push({ line: sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1, shape })
  const absentConsts = new Set<string>()
  /** Locals holding a guard call, so `const recorded = hasRecordedRequestPlane(raw)` narrows like the call. */
  const guardLocals = new Set<string>()
  const isGuardCall = (e: ts.Expression): boolean =>
    ts.isCallExpression(e) && ts.isIdentifier(e.expression) && e.expression.text === GUARD
  const collect = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
      if (isAbsentLiteral(n.initializer)) absentConsts.add(n.name.text)
      if (isGuardCall(unwrapExpression(n.initializer))) guardLocals.add(n.name.text)
    }
    ts.forEachChild(n, collect)
  }
  collect(sf)

  const isAbsent = (expr: ts.Expression): boolean => {
    const e = unwrapExpression(expr)
    return isAbsentLiteral(e) || (ts.isIdentifier(e) && absentConsts.has(e.text))
  }
  const guardTest = (e: ts.Expression): Side =>
    isGuardCall(e) || (ts.isIdentifier(e) && guardLocals.has(e.text)) ? 'whenTrue' : null
  const guarded = (node: ts.Node): boolean => {
    for (let n = node; n.parent && !ts.isFunctionLike(n); n = n.parent) {
      const p = n.parent
      if (ts.isConditionalExpression(p) && n !== p.condition) {
        if (
          sideOf(p.condition, 'must', guardTest) === (n === p.whenTrue ? 'whenTrue' : 'whenFalse')
        )
          return true
      } else if (ts.isIfStatement(p) && n !== p.expression) {
        const side = n === p.thenStatement ? 'whenTrue' : 'whenFalse'
        if (sideOf(p.expression, 'must', guardTest) === side) return true
      } else if (ts.isBinaryExpression(p) && isAnd(p.operatorToken.kind) && n === p.right) {
        if (sideOf(p.left, 'must', guardTest) === 'whenTrue') return true
      } else if (ts.isBlock(p)) {
        for (const s of p.statements) {
          if (s === n) break
          if (
            ts.isIfStatement(s) &&
            leaves(s.thenStatement) &&
            sideOf(s.expression, 'must', guardTest) === 'whenFalse'
          )
            return true
        }
      }
    }
    return false
  }

  const visit = (n: ts.Node): void => {
    if (ts.isBinaryExpression(n)) {
      const k = n.operatorToken.kind
      if (k === ts.SyntaxKind.QuestionQuestionToken || isOr(k)) {
        if (isAbsent(n.right)) at(n, 'absent-from-unobserved')
        if (inFactGraph && isHeaderPlane(n.left) && isEmptyLiteral(n.right))
          at(n, 'header-plane-coalesce')
      }
    }
    if (ts.isConditionalExpression(n)) {
      const branch = (s: Side): ts.Expression | null => (s === null ? null : n[s])
      const unseen = branch(sideOf(n.condition, 'may', unseenTest))
      if (unseen !== null && isAbsent(unseen)) at(n, 'absent-from-unobserved')
      const one = inEvidence ? branch(sideOf(n.condition, 'must', arityOneTest)) : null
      if (one !== null && isNullish(unwrapExpression(one))) at(n, 'arity-one-to-null')
      const undecoded = branch(sideOf(n.condition, 'may', decodeErrorTest))
      if (undecoded !== null && failsExchange(undecoded)) at(n, 'decode-error-as-wire-failure')
    }
    if (ts.isIfStatement(n)) {
      const branch = (s: Side): ts.Statement | null =>
        s === null ? null : s === 'whenTrue' ? n.thenStatement : (n.elseStatement ?? null)
      const unseen = branch(sideOf(n.expression, 'may', unseenTest))
      const absent = unseen === null ? null : returned(unseen)
      if (absent !== null && isAbsent(absent)) at(n, 'absent-from-unobserved')
      const undecoded = branch(sideOf(n.expression, 'may', decodeErrorTest))
      if (undecoded !== null && failsExchange(undecoded)) at(n, 'decode-error-as-wire-failure')
      const one = inEvidence ? branch(sideOf(n.expression, 'must', arityOneTest)) : null
      const lone = one === null ? null : returned(one)
      if (lone !== null && isNullish(unwrapExpression(lone))) at(n, 'arity-one-to-null')
    }
    if (ts.isCaseBlock(n)) {
      // A label without statements falls through to the first later clause that has some.
      n.clauses.forEach((c, i) => {
        if (!ts.isCaseClause(c)) return
        const label = unwrapExpression(c.expression)
        if (!ts.isStringLiteral(label)) return
        const body = n.clauses.slice(i).find(x => x.statements.length > 0)
        if (body === undefined) return
        if (label.text === 'decode_error' && body.statements.some(failsExchange))
          at(c, 'decode-error-as-wire-failure')
        const value = UNSEEN.has(label.text) ? returned(body.statements[0]!) : null
        if (value !== null && isAbsent(value)) at(c, 'absent-from-unobserved')
      })
    }
    if (inFactGraph && ts.isSpreadAssignment(n)) {
      if (namesRequestHeaders(n.expression) && !guarded(n)) at(n, 'unguarded-header-spread')
    }
    if (inEvidence && ts.isObjectLiteralExpression(n)) {
      const copies = n.properties.some(p => propName(p) === 'hostOrder')
      const stamped = n.properties.some(p => propName(p) === 'hostOrderStamp')
      const spread = n.properties.some(ts.isSpreadAssignment)
      const projects = n.properties.some(
        p =>
          ts.isPropertyAssignment(p) &&
          (propName(p) === 'sent' || propName(p) === 'done') &&
          reads(p.initializer, 'hostOrder') &&
          !reads(p.initializer, 'hostOrderStamp'),
      )
      // `{ seq, hostOrder: hostOrderOf(sent, done) }` judges the raw stamps themselves; a fact literal copies a verdict.
      const isFact = n.properties.some(p => propName(p) === 'exchangeId')
      if (projects || (copies && isFact && !stamped && !spread)) at(n, 'host-order-stamp-dropped')
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

function check(ctx: RepoInvariantContext): string[] {
  return ctx
    .files(KERNEL)
    .filter(rel => rel.endsWith('.ts'))
    .flatMap(rel => {
      const inFactGraph = rel.startsWith(FACT_GRAPH)
      const hits = fileHits(
        ctx.sourceFile(rel),
        inFactGraph,
        inFactGraph || rel.startsWith(EVIDENCE_VIEW),
      )
      return hits.map(h => `${rel}:${h.line} ${h.shape}: ${REMEDY[h.shape]}`)
    })
}

const CLEAN_BUILDER = `
const ABSENT = Object.freeze({ kind: 'credential_absent' })
const UNATTESTED = Object.freeze({ kind: 'unattested' })
const custodyOf = c => {
  if (c === null) return UNATTESTED
  return c.atoms.length === 0 ? ABSENT : { kind: 'present' }
}
const sole = xs => (xs.length === 1 ? xs[0] : null)
const body = r => {
  switch (r.kind) {
    case 'decode_error':
      return { kind: 'unobserved' }
    default:
      return r
  }
}
const early = raw => {
  if (!hasRecordedRequestPlane(raw)) return null
  return { ...raw.requestHeaders }
}
const fact = raw => {
  const recorded = hasRecordedRequestPlane(raw)
  return {
    exchangeId: raw.exchangeId,
    hostOrder: hostOrderOf(raw.sentOrder, raw.doneOrder),
    hostOrderStamp: hostOrderStampOf(raw.sentOrder, raw.doneOrder),
    requestHeaders: recorded ? { ...raw.requestHeaders } : NONE,
  }
}
`
const CLEAN_SEAL = `
const input = f => ({
  sent: f.hostOrderStamp === 'malformed' ? MALFORMED : (f.hostOrder?.sent ?? null),
  done: f.hostOrderStamp === 'malformed' ? MALFORMED : (f.hostOrder?.done ?? null),
})
const arm = x => ({ seq: x.seq, hostOrder: hostOrderOf(x.sent, x.done) })
`
const VIOLATING_BUILDER = `
const ABSENT = Object.freeze({ kind: 'credential_absent' })
const custodyOf = c => {
  if (c === null) return ABSENT
  return c.found ?? { kind: 'header_absent' }
}
const plane = p => (p.kind === 'unrecorded' ? ABSENT : p)
const sole = xs => (xs.length === 1 ? null : xs)
const body = r => {
  if (r.kind === 'decode_error') throw new Error(r.message)
  return r
}
const fact = raw => ({
  exchangeId: raw.exchangeId,
  hostOrder: hostOrderOf(raw.sentOrder, raw.doneOrder),
  requestHeaders: { ...raw.requestHeaders },
  responseHeaders: raw.responseHeaders ?? {},
})
`
const VIOLATING_SEAL = `
const input = f => ({ sent: f.hostOrder?.sent ?? null, done: f.hostOrder?.done ?? null })
`

export const invariant: RepoInvariant = {
  id: 'no-absence-collapse',
  description:
    'kernel code never reads an unrecorded, unobserved or undecodable wire fact as an observed one',
  check,
  fixtures: {
    clean: {
      [`${FACT_GRAPH}builder.ts`]: CLEAN_BUILDER,
      [`${EVIDENCE_VIEW}seal.ts`]: CLEAN_SEAL,
    },
    violating: {
      [`${FACT_GRAPH}builder.ts`]: VIOLATING_BUILDER,
      [`${EVIDENCE_VIEW}seal.ts`]: VIOLATING_SEAL,
    },
  },
}
