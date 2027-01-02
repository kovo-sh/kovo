/**
 * c60-7ae2b573b2 (Leak 5, bug-hunt 3d455e64d): a `207 Multi-Status` (RFC 4918) carries its per-item statuses inside the
 * body, so a bare boolean `ok` read of `207` credits a batch whose items may have been refused, or reads a batch whose
 * items may have succeeded as a refusal / failed control. Three single-site patches (`isSemanticRefusal`,
 * `isExplicitDenial`, `isAccepted`) closed the same class before it leaked again through the prerequisite `refusal()`,
 * the step-up grace-opener veto (`sealedControlAccepted`) and the reauth `servedOnWire` credit.
 *
 * The protocol-state family reads 2xx through ONE typed status reading, `okReading`
 * (`src/server/kernel/support/protocol-state-arms-view.ts`, re-exported by `protocol-state-helpers.ts`):
 * `whole_ok` / `multi_status` / `not_ok`, so each reader states its polarity (credit refuses `multi_status`, veto /
 * refusal readers fail closed on it). Flagged in `src/server/kernel/{oracles,support}/protocol-state*.ts` (AST, comments
 * and strings ignored):
 *   - any reference to a bare 2xx reader (`isOk`, `outcomeIsOk`, `is2xx`, `isHttp2xx`, `isOk2xx`, `isSuccess`): a call
 *     (`H.isOk(...)`, `av.policy.isOk(...)`), a callback reference (`.filter(H.isOk)`), a re-export, or any local alias
 *     bound to one (`import { isOk as ok }`, `const ok = H.isOk`, `const { isOk: ok } = H`, transitively);
 *   - `foldStatus(...).kind` compared (`==` / `===` / `!=` / `!==`, or a `switch` `case`) against `'ok'`, also through a
 *     `const` bound to `foldStatus(...)` (`o.kind`) or to `foldStatus(...).kind`;
 *   - a collection holding `'ok'` asked `.includes(...)` / `.has(...)` of such a kind, or holding a 2xx status number
 *     (`200`..`299`) asked `.includes(...)` / `.has(...)` of anything: an array literal, `new Set([...])`, or a `const`
 *     bound to either;
 *   - a raw numeric status range: any `<` / `<=` / `>` / `>=` against a numeric literal in `199`..`300`
 *     (`s >= 200 && s < 300`, `299 >= s`).
 * The one allowed site is the `okReading` declaration itself. c60-ebbb1d7765 widened the rule from a callee-name list.
 *
 * c60-5f5dd12640 (Leak 6): the same class leaked laterally (self-role grant, resource-scoped RBAC, intra-tenant RBAC
 * readbacks, handle squat, stale privilege, effect typing, state witness) through `isSubstantiveSuccess`, `isHttp2xx`
 * and raw `s >= 200 && s < 300` credit. Those readers keep the any-2xx `isHttp2xx` for veto ("may have succeeded")
 * polarity, so the bare-reader ban cannot apply to them; instead every other kernel file that reads the typed
 * whole-request credit (`isWholeOkStatus` / `outcomeIsWholeOk`, auto-discovered: no file list) must not also read a
 * multi-status-blind raw status: a `<` / `<=` / `>` / `>=` against `199` / `200` / `299` / `300`, or a 2xx status
 * number collection asked `.includes(...)` / `.has(...)`.
 *
 * c60-aad491dbcf (Leak 7) closed the AST blind spots: a fold kind destructured (`const { kind } = foldStatus(s)`), an
 * aliased fold (`import { foldStatus as fs }`, `const f = foldStatus`), `let` / `var` bindings, the envelope folds
 * `foldOutcome` / `foldTranscriptEntryOutcome` (their `ok` is multi-status-blind; `foldSealedOutcome`'s `ok` already carries
 * the typed `payload: 'partial'` for any `207` / `208`, so it stays out), and the bare boolean served-data readers
 * `isSubstantiveSuccess` / `isSubstantiveVetoSuccess` in the protocol-state family. Veto tier (every kernel file, AST): a
 * helper whose TRUE result rejects (named, un-negated, in an `if` condition whose branch returns `reject(...)` /
 * `fail(...)` / `rejected(...)` / `no(...)` / `peerFail(...)` / `{ err }`) never reads credit polarity, directly or through
 * a scope-resolved local helper: `isSubstantiveSuccess`, `isWholeOkStatus`, `outcomeIsWholeOk`, or a polarity-typed reader
 * (`servesSubstantive` / `statusAdmitsOk` / `statusReadingAdmits`) asked `'credit'`. A `207` read that served the vetoing
 * fact must still veto (the resource-scoped RBAC `sharedContainer` leak).
 *
 * c60-94843e8634 (Leak 8): the sealed envelope reading tier (`../lib/no-bare-ok-envelope-tier.mts`).
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'
import * as envelope from '../lib/no-bare-ok-envelope-tier.mts'

const ROOT = 'src/server/kernel'
const SCOPE_DIRS = ['src/server/kernel/oracles/', 'src/server/kernel/support/'] as const
const READING_HOME = 'src/server/kernel/support/protocol-state-arms-view.ts'
const READING = 'okReading'
const BANNED_READERS: ReadonlySet<string> = new Set([
  'isOk',
  'outcomeIsOk',
  'is2xx',
  'isHttp2xx',
  'isOk2xx',
  'isSuccess',
  'isSubstantiveSuccess',
  'isSubstantiveVetoSuccess',
])
/** Folds whose `.kind === 'ok'` holds for a per-item `207` / `208` (each local alias joins them). */
const FOLDS: ReadonlySet<string> = new Set([
  'foldStatus',
  'foldOutcome',
  'foldTranscriptEntryOutcome',
])
const EQUALITY: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
])
const RELATIONAL: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.LessThanToken,
  ts.SyntaxKind.LessThanEqualsToken,
  ts.SyntaxKind.GreaterThanToken,
  ts.SyntaxKind.GreaterThanEqualsToken,
])
const MEMBERSHIP: ReadonlySet<string> = new Set(['includes', 'has'])
/** The numeric literals a 2xx range bound is written with (`>= 200`, `> 199`, `< 300`, `<= 299`). */
const [RANGE_LOW, RANGE_HIGH] = [199, 300] as const
/** Lateral tier: the exact 2xx range bounds (a `length >= 256` walk cap is no status read). */
const STATUS_BOUNDS: ReadonlySet<number> = new Set([RANGE_LOW, 200, 299, RANGE_HIGH])
/** The typed whole-request credit readers that opt a file in; their declaration home (the `207` / `208` set) is exempt. */
const WHOLE_OK_HOME = 'src/server/protocol/wire-outcome.ts'
const WHOLE_OK_READERS: ReadonlySet<string> = new Set(['isWholeOkStatus', 'outcomeIsWholeOk'])

const inScope = (rel: string): boolean =>
  SCOPE_DIRS.some(d => rel.startsWith(d) && rel.slice(d.length).startsWith('protocol-state')) &&
  rel.endsWith('.ts')

/** The member or identifier name an expression reads (`x`, `H.x`, `H['x']`); `null` for anything else. */
function refName(raw: ts.Expression): string | null {
  const n = unwrapExpression(raw)
  if (ts.isIdentifier(n)) return n.text
  if (ts.isPropertyAccessExpression(n)) return n.name.text
  if (ts.isElementAccessExpression(n) && ts.isStringLiteralLike(n.argumentExpression))
    return n.argumentExpression.text
  return null
}
const calleeName = (call: ts.CallExpression): string | null => refName(call.expression)
const isFoldCall = (raw: ts.Expression, foldFns: ReadonlySet<string>): boolean => {
  const n = unwrapExpression(raw)
  if (!ts.isCallExpression(n)) return false
  const name = calleeName(n)
  return name !== null && foldFns.has(name)
}
const isOkLiteral = (raw: ts.Expression): boolean => {
  const n = unwrapExpression(raw)
  return ts.isStringLiteralLike(n) && n.text === 'ok'
}
const numericValue = (raw: ts.Expression): number | null => {
  const n = unwrapExpression(raw)
  return ts.isNumericLiteral(n) ? Number(n.text) : null
}
const isRangeBound = (raw: ts.Expression): boolean => {
  const v = numericValue(raw)
  return v !== null && v >= RANGE_LOW && v <= RANGE_HIGH
}
const isStatusBound = (raw: ts.Expression): boolean => {
  const v = numericValue(raw)
  return v !== null && STATUS_BOUNDS.has(v)
}
const is2xxLiteral = (raw: ts.Expression): boolean => {
  const v = numericValue(raw)
  return v !== null && v >= 200 && v < 300
}

interface Bindings {
  /** Every multi-status-blind fold name ({@link FOLDS}) plus each local alias bound to one. */
  readonly foldFns: ReadonlySet<string>
  /** `const` / `let` / `var o = foldStatus(...)`. */
  readonly folds: ReadonlySet<string>
  /** `const k = foldStatus(...).kind`, `const { kind } = foldStatus(...)` (`let` / `var` too). */
  readonly kinds: ReadonlySet<string>
  /** Every banned 2xx reader name plus each local alias bound to one. */
  readonly readers: ReadonlySet<string>
  /** `const <name> = <initializer>` (module-wide; collection literals are resolved through it). */
  readonly consts: ReadonlyMap<string, ts.Expression>
}
/** `foldStatus(...).kind`, `<fold const>.kind`, or a `const` bound to `foldStatus(...).kind`. */
function isFoldKind(raw: ts.Expression, b: Pick<Bindings, 'foldFns' | 'folds' | 'kinds'>): boolean {
  const n = unwrapExpression(raw)
  if (ts.isIdentifier(n)) return b.kinds.has(n.text)
  if (!ts.isPropertyAccessExpression(n) || n.name.text !== 'kind') return false
  return isFoldValue(n.expression, b)
}
/** `foldStatus(...)` (any fold alias) or a binding of one. */
function isFoldValue(raw: ts.Expression, b: Pick<Bindings, 'foldFns' | 'folds'>): boolean {
  const n = unwrapExpression(raw)
  return isFoldCall(n, b.foldFns) || (ts.isIdentifier(n) && b.folds.has(n.text))
}
/** Locals a `{ kind }` / `{ kind: k }` / `{ ['kind']: k }` destructuring binds. */
const destructuredKinds = (pattern: ts.ObjectBindingPattern): string[] =>
  pattern.elements.flatMap(el => {
    const raw = el.propertyName ?? el.name
    const key = ts.isComputedPropertyName(raw) ? unwrapExpression(raw.expression) : raw
    const named = (ts.isIdentifier(key) || ts.isStringLiteralLike(key)) && key.text === 'kind'
    return named && ts.isIdentifier(el.name) ? [el.name.text] : []
  })

/** `[local, source]` alias edges: `import { source as local }`, `const local = <source ref>`, `const { source: local }`. */
function aliasEdge(n: ts.Node): readonly (readonly [string, string])[] {
  if (ts.isImportSpecifier(n)) return [[n.name.text, (n.propertyName ?? n.name).text]]
  if (!ts.isVariableDeclaration(n) || n.initializer === undefined) return []
  if (ts.isIdentifier(n.name)) {
    const src = refName(n.initializer)
    return src === null ? [] : [[n.name.text, src]]
  }
  if (!ts.isObjectBindingPattern(n.name)) return []
  return n.name.elements.flatMap(el => {
    const raw = el.propertyName ?? el.name
    const key = ts.isComputedPropertyName(raw) ? unwrapExpression(raw.expression) : raw
    return ts.isIdentifier(el.name) && (ts.isIdentifier(key) || ts.isStringLiteralLike(key))
      ? [[el.name.text, key.text] as const]
      : []
  })
}

/** `seed` plus every local transitively aliased to one of its names over `edges`. */
function aliasClosure(
  seed: ReadonlySet<string>,
  edges: readonly (readonly [string, string])[],
): Set<string> {
  const out = new Set(seed)
  // Each pass adds >= 1 local or stops, so it ends within `edges.length` passes.
  for (let grew = true; grew;) {
    grew = false
    for (const [local, src] of edges)
      if (out.has(src) && !out.has(local)) {
        out.add(local)
        grew = true
      }
  }
  return out
}

function bindingsOf(sf: ts.SourceFile): Bindings {
  const edges: (readonly [string, string])[] = []
  const decls: ts.VariableDeclaration[] = []
  const collect = (n: ts.Node): void => {
    edges.push(...aliasEdge(n))
    if (ts.isVariableDeclaration(n) && n.initializer !== undefined) decls.push(n)
    ts.forEachChild(n, collect)
  }
  collect(sf)
  const foldFns = aliasClosure(FOLDS, edges)
  const folds = new Set<string>()
  const kinds = new Set<string>()
  const consts = new Map<string, ts.Expression>()
  // Source order (a pre-order walk), so `const o = foldStatus(s)` binds before `const k = o.kind`.
  for (const n of decls) {
    const init = n.initializer!
    if (ts.isObjectBindingPattern(n.name)) {
      if (isFoldValue(init, { foldFns, folds }))
        for (const k of destructuredKinds(n.name)) kinds.add(k)
      continue
    }
    if (!ts.isIdentifier(n.name)) continue
    consts.set(n.name.text, init)
    if (isFoldCall(init, foldFns)) folds.add(n.name.text)
    else if (isFoldKind(init, { foldFns, folds, kinds })) kinds.add(n.name.text)
  }
  return { foldFns, folds, kinds, readers: aliasClosure(BANNED_READERS, edges), consts }
}

/** Elements of an array literal / `new Set([...])`, inline or through a `const` (`null` = not a collection literal). */
function collectionElements(
  raw: ts.Expression,
  consts: ReadonlyMap<string, ts.Expression>,
  seen: ReadonlySet<string> = new Set(),
): readonly ts.Expression[] | null {
  const n = unwrapExpression(raw)
  if (ts.isArrayLiteralExpression(n)) return n.elements
  if (ts.isNewExpression(n) && refName(n.expression) === 'Set') {
    const [arg] = n.arguments ?? []
    return arg === undefined ? null : collectionElements(arg, consts, seen)
  }
  if (!ts.isIdentifier(n) || seen.has(n.text)) return null
  const init = consts.get(n.text)
  return init === undefined ? null : collectionElements(init, consts, new Set([...seen, n.text]))
}

/** `<collection>.includes(x)` / `.has(x)` asking a fold kind of an `'ok'`-holding set, or anything of a 2xx-holding set. */
function isBareMembership(n: ts.CallExpression, b: Bindings): boolean {
  const callee = unwrapExpression(n.expression)
  if (!ts.isPropertyAccessExpression(callee) || !MEMBERSHIP.has(callee.name.text)) return false
  const xs = collectionElements(callee.expression, b.consts)
  const [arg] = n.arguments
  if (xs === null || arg === undefined) return false
  return xs.some(is2xxLiteral) || (xs.some(isOkLiteral) && isFoldKind(arg, b))
}

/** An identifier in a declaration-name / object-key slot (not a value read). */
function isDeclarationName(id: ts.Identifier): boolean {
  const p = id.parent
  return (
    ((ts.isVariableDeclaration(p) ||
      ts.isFunctionDeclaration(p) ||
      ts.isParameter(p) ||
      ts.isPropertyAssignment(p) ||
      ts.isPropertyDeclaration(p) ||
      ts.isPropertySignature(p) ||
      ts.isMethodDeclaration(p) ||
      ts.isBindingElement(p)) &&
      (p.name === id || (ts.isBindingElement(p) && p.propertyName === id))) ||
    ts.isImportSpecifier(p) ||
    ts.isImportClause(p) ||
    ts.isNamespaceImport(p)
  )
}

const isReadingDecl = (n: ts.Node, rel: string): boolean =>
  rel === READING_HOME &&
  (ts.isFunctionDeclaration(n) || ts.isVariableDeclaration(n)) &&
  n.name !== undefined &&
  ts.isIdentifier(n.name) &&
  n.name.text === READING

function bareReads(sf: ts.SourceFile, rel: string): number[] {
  const out = new Set<number>()
  const b = bindingsOf(sf)
  const at = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const visit = (n: ts.Node): void => {
    if (isReadingDecl(n, rel)) return
    if (ts.isIdentifier(n) && b.readers.has(n.text) && !isDeclarationName(n)) out.add(at(n))
    if (
      ts.isElementAccessExpression(n) &&
      ts.isStringLiteralLike(n.argumentExpression) &&
      b.readers.has(n.argumentExpression.text)
    )
      out.add(at(n))
    if (ts.isCallExpression(n) && isBareMembership(n, b)) out.add(at(n))
    if (ts.isBinaryExpression(n)) {
      const op = n.operatorToken.kind
      if (
        EQUALITY.has(op) &&
        ((isFoldKind(n.left, b) && isOkLiteral(n.right)) ||
          (isOkLiteral(n.left) && isFoldKind(n.right, b)))
      )
        out.add(at(n))
      if (RELATIONAL.has(op) && (isRangeBound(n.left) || isRangeBound(n.right))) out.add(at(n))
    }
    if (ts.isSwitchStatement(n) && isFoldKind(n.expression, b))
      for (const c of n.caseBlock.clauses)
        if (ts.isCaseClause(c) && isOkLiteral(c.expression)) out.add(at(c))
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return [...out].sort((x, y) => x - y)
}

/** A file reading the typed whole-request credit (any reference: import, call or callback). */
function readsWholeOk(sf: ts.SourceFile): boolean {
  let hit = false
  const visit = (n: ts.Node): void => {
    if (hit) return
    if (ts.isIdentifier(n) && WHOLE_OK_READERS.has(n.text)) hit = true
    else ts.forEachChild(n, visit)
  }
  visit(sf)
  return hit
}

/** Lateral tier: raw 2xx status ranges and 2xx status-number set membership (polarity-blind status reads). */
function rawStatusReads(sf: ts.SourceFile): number[] {
  const out = new Set<number>()
  const { consts } = bindingsOf(sf)
  const at = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n)) {
      const callee = unwrapExpression(n.expression)
      const xs =
        ts.isPropertyAccessExpression(callee) && MEMBERSHIP.has(callee.name.text)
          ? collectionElements(callee.expression, consts)
          : null
      if (xs?.some(is2xxLiteral)) out.add(at(n))
    }
    if (
      ts.isBinaryExpression(n) &&
      RELATIONAL.has(n.operatorToken.kind) &&
      (isStatusBound(n.left) || isStatusBound(n.right))
    )
      out.add(at(n))
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return [...out].sort((x, y) => x - y)
}

/** Veto tier: bare credit-polarity readers (a per-item `207` / `208` never satisfies them). */
const CREDIT_READERS: ReadonlySet<string> = new Set([
  'isSubstantiveSuccess',
  'isWholeOkStatus',
  'outcomeIsWholeOk',
])
/** Polarity-typed readers: credit polarity when a `'credit'` literal is among their arguments. */
const POLARITY_READERS: ReadonlySet<string> = envelope.POLARITY_TYPED_READERS
/** The kernel's rejection constructors (`return reject(...)`), besides an `{ err }` literal. */
const REJECTORS: ReadonlySet<string> = new Set(['reject', 'fail', 'rejected', 'no', 'peerFail'])

type FnLike = ts.FunctionDeclaration | ts.ArrowFunction | ts.FunctionExpression
const isFnLike = (n: ts.Node): n is FnLike =>
  ts.isFunctionDeclaration(n) || ts.isArrowFunction(n) || ts.isFunctionExpression(n)
/** A lexical scope a declaration lives in (its body block, or a function's parameter list). */
const isScope = (n: ts.Node): boolean =>
  ts.isSourceFile(n) || ts.isBlock(n) || ts.isModuleBlock(n) || isFnLike(n)
const scopeOf = (n: ts.Node): ts.Node => {
  let p = n.parent
  while (!isScope(p)) p = p.parent
  return p
}
const bindingNames = (name: ts.BindingName): string[] =>
  ts.isIdentifier(name)
    ? [name.text]
    : name.elements.flatMap(el => (ts.isOmittedExpression(el) ? [] : bindingNames(el.name)))

/**
 * A scope-resolved local: a helper, or `null` for any other binding shadowing the name. A value binding is never
 * followed: a value a credit predicate selected (`const p0 = xs.findLast(credited)`) carries no veto truth.
 */
type Local = FnLike | null
/** Scope-resolved locals: `scope -> name -> local` (the first non-`null` binding of a name in a scope wins). */
function localBindings(sf: ts.SourceFile): (id: ts.Identifier) => Local {
  const scopes = new Map<ts.Node, Map<string, Local>>()
  const bind = (scope: ts.Node, name: string, local: Local): void => {
    const m = scopes.get(scope) ?? new Map<string, Local>()
    if (!m.has(name) || (m.get(name) === null && local !== null)) m.set(name, local)
    scopes.set(scope, m)
  }
  const visit = (n: ts.Node): void => {
    if (ts.isFunctionDeclaration(n) && n.name) bind(scopeOf(n), n.name.text, n)
    if (ts.isVariableDeclaration(n)) {
      const init = n.initializer === undefined ? undefined : unwrapExpression(n.initializer)
      const local = init !== undefined && ts.isIdentifier(n.name) && isFnLike(init) ? init : null
      for (const name of bindingNames(n.name)) bind(scopeOf(n), name, local)
    }
    if (ts.isParameter(n) && isFnLike(n.parent))
      for (const name of bindingNames(n.name)) bind(n.parent, name, null)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return id => {
    for (let p: ts.Node | undefined = id.parent; p !== undefined; p = p.parent) {
      const hit = scopes.get(p)
      if (hit?.has(id.text)) return hit.get(id.text)!
    }
    return null
  }
}

/** An identifier read as a value (not a declaration name, object key or `.member` name). */
const isValueRead = (id: ts.Identifier): boolean => {
  const p = id.parent
  if (ts.isPropertyAccessExpression(p) && p.name === id) return false
  if (ts.isPropertyAssignment(p) && p.name === id) return false
  return !isDeclarationName(id)
}
const hasCreditLiteral = (call: ts.CallExpression): boolean =>
  call.arguments.some(a => {
    const n = unwrapExpression(a)
    return ts.isStringLiteralLike(n) && n.text === 'credit'
  })

/** A `return` of a rejection: `reject(...)` / `fail(...)` / ... or an object literal carrying `err`. */
function returnsRejection(stmt: ts.Statement): boolean {
  const first = ts.isBlock(stmt) ? stmt.statements[0] : stmt
  if (first === undefined || !ts.isReturnStatement(first) || first.expression === undefined)
    return false
  const e = unwrapExpression(first.expression)
  if (ts.isCallExpression(e))
    return ts.isIdentifier(e.expression) && REJECTORS.has(e.expression.text)
  return (
    ts.isObjectLiteralExpression(e) &&
    e.properties.some(
      pr => pr.name !== undefined && ts.isIdentifier(pr.name) && pr.name.text === 'err',
    )
  )
}

/** Number of logical `!` between `n` and the condition root `root` (even: the read's truth drives the rejection). */
function negations(n: ts.Node, root: ts.Node): number {
  let count = 0
  for (let p: ts.Node = n; ; p = p.parent) {
    if (ts.isPrefixUnaryExpression(p) && p.operator === ts.SyntaxKind.ExclamationToken) count++
    if (p === root) return count
  }
}

const returnsTrue = (stmt: ts.Statement): boolean => {
  const first = ts.isBlock(stmt) ? stmt.statements[0] : stmt
  return (
    first !== undefined &&
    ts.isReturnStatement(first) &&
    first.expression !== undefined &&
    unwrapExpression(first.expression).kind === ts.SyntaxKind.TrueKeyword
  )
}
/** An inline callback (`xs.filter(x => ...)`): its result flows into the call, judged where that call sits. */
const isInlineCallback = (f: FnLike): boolean =>
  ts.isCallExpression(f.parent) && f.parent.arguments.some(a => a === f)
const nearestFn = (n: ts.Node): FnLike | undefined => {
  let p = n.parent
  while (p !== undefined && !isFnLike(p)) p = p.parent
  return p
}
/**
 * The expression a read at `n` flows into as the RESULT of helper `owner` (`top` = its body): a `return` expression, an
 * expression body, or the condition of an `if` returning `true`; inline callbacks are transparent. `null` when the read
 * only steers control flow (an `if` returning anything else, a `?:` test, a local binding, a statement): a gap /
 * early-`false` helper reading credit stays fail-closed.
 */
function resultRoot(n: ts.Node, top: ts.Node, owner: FnLike): ts.Node | null {
  for (let child = n, p = n.parent; p !== undefined; child = p, p = p.parent) {
    if (child === top) return ts.isBlock(top) ? null : top
    if (ts.isReturnStatement(p) || (ts.isIfStatement(p) && p.expression === child)) {
      if (ts.isIfStatement(p) && !returnsTrue(p.thenStatement)) return null
      const f = nearestFn(p)
      if (f === owner) return child
      if (f === undefined || !isInlineCallback(f)) return null
      p = f
      continue
    }
    if (ts.isArrowFunction(p) && p.body === child && isInlineCallback(p)) continue
    if (
      (ts.isConditionalExpression(p) && p.condition === child) ||
      ts.isVariableDeclaration(p) ||
      ts.isExpressionStatement(p) ||
      isFnLike(p)
    )
      return null
  }
  return null
}

/** Veto tier: credit-polarity reads reached from an un-negated rejecting `if` condition. */
function creditInVeto(sf: ts.SourceFile): number[] {
  const resolve = localBindings(sf)
  const memo = new Map<ts.Node, boolean>()
  /** `n` is a credit-polarity read: a bare credit reader, a `'credit'` polarity call, or a crediting local helper. */
  const isCreditRead = (n: ts.Node): boolean => {
    if (ts.isIdentifier(n) && isValueRead(n)) {
      if (CREDIT_READERS.has(n.text)) return true
      const local = resolve(n)
      return local !== null && local !== n.parent && credits(local)
    }
    if (!ts.isCallExpression(n)) return false
    const name = calleeName(n)
    return name !== null && POLARITY_READERS.has(name) && hasCreditLiteral(n)
  }
  /** A helper whose RESULT rises with a credit read, un-negated in a {@link resultRoot}; cycles read as none. */
  const credits = (local: FnLike): boolean => {
    const known = memo.get(local)
    if (known !== undefined) return known
    memo.set(local, false)
    const top = local.body
    const visit = (n: ts.Node): boolean => {
      // A named nested helper counts only where it is referenced; an inline callback flows into its call.
      if (
        n !== top &&
        (ts.isFunctionDeclaration(n) || (isFnLike(n) && ts.isVariableDeclaration(n.parent)))
      )
        return false
      if (isCreditRead(n)) {
        const root = resultRoot(n, top!, local)
        if (root !== null && negations(n, root) % 2 === 0) return true
      }
      return ts.forEachChild(n, visit) ?? false
    }
    const hit = top !== undefined && visit(top)
    memo.set(local, hit)
    return hit
  }
  const out = new Set<number>()
  const at = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const scan = (cond: ts.Expression): void => {
    const visit = (n: ts.Node): void => {
      if (negations(n, cond) % 2 === 0 && isCreditRead(n)) out.add(at(n))
      ts.forEachChild(n, visit)
    }
    visit(cond)
  }
  const visit = (n: ts.Node): void => {
    if (ts.isIfStatement(n) && returnsRejection(n.thenStatement)) scan(n.expression)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return [...out].sort((x, y) => x - y)
}

const VETO_MESSAGE =
  `credit-polarity read inside a veto: this condition's TRUE result rejects, so a per-item \`207\` / \`208\` that ` +
  `served the vetoing fact must still count; read veto polarity (\`servesSubstantive(x, 'veto')\` / ` +
  `\`statusAdmitsOk(s, 'veto')\` / \`isHttp2xx\`, ${WHOLE_OK_HOME})`

const LATERAL_MESSAGE =
  `raw multi-status-blind 2xx read beside the typed whole-request credit: a per-item \`207\` / \`208\` is no whole ` +
  `success; credit asks \`isWholeOkStatus\` / \`outcomeIsWholeOk\`, a veto ("may have succeeded") asks the any-2xx ` +
  `\`isHttp2xx\` (${WHOLE_OK_HOME})`

const MESSAGE =
  `bare boolean 2xx read in the protocol-state family: a per-item \`207 Multi-Status\` is neither a whole success nor ` +
  `a refusal; ask the typed \`${READING}\` (${READING_HOME}) and handle \`multi_status\` by polarity (credit refuses ` +
  `it, veto / refusal readers fail closed on it)`

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  for (const rel of ctx.files(ROOT)) {
    if (!rel.endsWith('.ts')) continue
    const sf = ctx.sourceFile(rel)
    for (const line of creditInVeto(sf)) out.push(`${rel}:${line} ${VETO_MESSAGE}`)
    for (const line of envelope.retiredEnvelopeReaders(sf, inScope(rel)))
      out.push(`${rel}:${line} ${envelope.RETIRED_MESSAGE}`)
    for (const line of envelope.computedPolarityCalls(sf))
      out.push(`${rel}:${line} ${envelope.POLARITY_MESSAGE}`)
    if (inScope(rel)) {
      for (const line of bareReads(sf, rel)) out.push(`${rel}:${line} ${MESSAGE}`)
      continue
    }
    if (rel === WHOLE_OK_HOME || !readsWholeOk(sf)) continue
    for (const line of rawStatusReads(sf)) out.push(`${rel}:${line} ${LATERAL_MESSAGE}`)
  }
  return out
}

const CLEAN_HOME = [
  "import { foldStatus, outcomeIsOk, outcomeIsWholeOk } from './typed-outcome.ts'",
  "export type OkReading = 'whole_ok' | 'multi_status' | 'not_ok'",
  'export function okReading(status) {',
  '  const o = foldStatus(status)',
  "  if (outcomeIsWholeOk(o)) return 'whole_ok'",
  "  return outcomeIsOk(o) ? 'multi_status' : 'not_ok'",
  '}',
  '',
].join('\n')
const CLEAN_ORACLE = [
  "/** Doc comments may say isOk(status), xs.filter(isOk), s >= 200 && s < 300 or foldStatus(s).kind === 'ok'. */",
  "export const served = x => H.okReading(x.status) === 'whole_ok'",
  "export const vetoes = x => H.okReading(x.status) !== 'not_ok'",
  "export const refused = x => { const k = foldStatus(x.status).kind; return k === 'refused' }",
  'export const label = "isOk(x.status) && foldStatus(s).kind === \'ok\' && s >= 200"',
  "export const other = x => ['refused', 'forbidden'].includes(foldStatus(x.status).kind)",
  "const DENIALS = new Set(['unauthenticated', 'forbidden'])",
  'export const denied = x => DENIALS.has(foldStatus(x.status).kind)',
  'export const authDenied = x => new Set([401, 403]).has(x.status)',
  'const PENDING = 202',
  'export const pending = x => x.status === PENDING || x.status >= 500 || x.retries < 3',
  "export const elsewhere = o => o.kind === 'ok'",
  'export const record = { isOk: true, isSuccess: false }',
  'export const counted = xs => xs.filter(x => H.okReading(x.status) === "whole_ok").length',
  '',
].join('\n')
/** Each `// bare` line is one violation the rule must report (comments are ignored by the AST walk). */
const VIOLATING_CALLS = [
  'export const served = x => H.isOk(x.status) // bare',
  'export const policy = (av, x) => av.policy.isOk(x.status) // bare',
  'export const folded = x => outcomeIsOk(foldStatus(x.status)) // bare',
  "export const direct = x => foldStatus(x.status).kind === 'ok' // bare",
  'export function refusal(x) {',
  '  const k = foldStatus(x.status).kind',
  "  if (k !== 'ok') return 'refusal_not_semantic' // bare",
  '  const o = foldStatus(x.status)',
  "  return 'ok' === o.kind // bare",
  '}',
  "export const listed = x => ['ok', 'refused'].includes(foldStatus(x.status).kind) // bare",
  'export function sw(x) {',
  '  switch (foldStatus(x.status).kind) {',
  "    case 'ok': // bare",
  '      return 1',
  '  }',
  '}',
  '',
].join('\n')
const VIOLATING_REFERENCES = [
  "import { outcomeIsOk as good } from './typed-outcome.ts'",
  "import { isSuccess } from './elsewhere.ts'",
  'export const callback = xs => xs.filter(H.isOk).length // bare',
  'export const imported = xs => xs.some(good) // bare',
  'const alias = H.isOk // bare',
  'const second = alias // bare',
  'export const aliased = x => second(x.status) // bare',
  'const { isOk: destructured } = H',
  'export const viaBinding = x => destructured(x.status) // bare',
  "const { ['is2xx']: keyed } = H",
  'export const viaKey = x => keyed(x.status) // bare',
  'export const names = x => is2xx(x.status) || H.isHttp2xx(x.status) // bare',
  'export const more = x => H.isOk2xx(x.status) || isSuccess(x.status) // bare',
  "export const indexed = x => H['isOk'](x.status) // bare",
  'export { isSuccess } // bare',
  '',
].join('\n')
/** Lateral tier, clean: a whole-ok adopter keeps its any-2xx veto reader and non-status numeric bounds. */
const CLEAN_LATERAL = [
  "import { isHttp2xx } from '../fact-graph/predicates.ts'",
  "import { isWholeOkStatus } from '../support/typed-outcome.ts'",
  'export const credited = x => isWholeOkStatus(x.status) && x.semanticOutcome === "ok"',
  'export const vetoes = x => isHttp2xx(x.status)',
  'export const capped = xs => xs.length >= 256 || xs.length < 100',
  'export const denied = x => new Set([401, 403]).has(x.status) || x.status === 409',
  '/** Doc comments may say s >= 200 && s < 300. */',
  '',
].join('\n')
/** Lateral tier, violating: a whole-ok adopter also reading a raw, multi-status-blind status. */
const VIOLATING_LATERAL = [
  "import { outcomeIsWholeOk } from '../support/typed-outcome.ts'",
  'export const hop = o => outcomeIsWholeOk(o)',
  'export const range = s => typeof s === "number" && s >= 200 && s < 300 // bare',
  'export const reversed = s => 300 > s // bare',
  'const OK = [200, 201, 204]',
  'export const listed = s => OK.includes(s) // bare',
  'export const capped = xs => xs.length >= 256',
  '',
].join('\n')
const VIOLATING_STATUS = [
  'export const range = x => x.status >= 200 && x.status < 300 // bare',
  'export const reversed = s => 299 >= s // bare',
  'export const above = s => s > 199 // bare',
  'const OK_STATUSES = new Set([200, 201, 204])',
  'export const viaSet = x => OK_STATUSES.has(x.status) // bare',
  'export const inline = x => [200, 204].includes(x.status) // bare',
  "const OK_KINDS = new Set(['ok', 'redirect'])",
  'export const kindSet = x => OK_KINDS.has(foldStatus(x.status).kind) // bare',
  "const OK_LIST = ['ok']",
  'export const kindList = x => OK_LIST.includes(foldStatus(x.status).kind) // bare',
  '',
].join('\n')

/** c60-aad491dbcf: the Leak 7 AST blind spots in the protocol-state family. */
const VIOLATING_LEAK7 = [
  "import { foldStatus as fs, foldOutcome } from '../support/typed-outcome.ts'",
  'const fold = foldStatus',
  "export const viaImportAlias = x => fs(x.status).kind === 'ok' // bare",
  "export const viaConstAlias = x => fold(x.status).kind !== 'ok' // bare",
  'export function destructured(x) {',
  '  const { kind } = foldStatus(x.status)',
  "  return kind === 'ok' // bare",
  '}',
  'export function renamed(x) {',
  '  const { kind: k } = foldTranscriptEntryOutcome(x)',
  "  return k === 'ok' // bare",
  '}',
  'export function mutable(x) {',
  '  let o = foldOutcome(x)',
  "  return o.kind === 'ok' // bare",
  '}',
  'export function legacy(x) {',
  '  var k = foldStatus(x.status).kind',
  "  return 'ok' == k // bare",
  '}',
  'export const served = x => H.isSubstantiveSuccess(x) || isSubstantiveVetoSuccess(x) // bare',
  '',
].join('\n')
/** Veto tier, violating: a credit read reached from an un-negated rejecting condition (direct or through helpers). */
const VIOLATING_VETO = [
  "import { isWholeOkStatus, servesSubstantive } from '../fact-graph/predicates.ts'",
  "const granted = f => servesSubstantive(f, 'credit') && f.status !== 202",
  'function linked(g, id) {',
  '  const reads = e => g.exchanges.filter(x => x.isReadOperation && granted(x) && x.binds(e))',
  '  return reads(id).length > 0',
  '}',
  'export function verdict(g, ents, anon, x) {',
  "  if (ents.some(e => linked(g, e))) return { err: 'premise_resource_ancestry_linked' } // bare",
  "  if (isWholeOkStatus(anon.status)) return reject('anon_served') // bare",
  "  if (statusAdmitsOk(x.status, 'credit') && x.isSubstantive) return fail('served') // bare",
  '  if (x.ok || granted(x)) { // bare',
  "    return no('granted')",
  '  }',
  '  return { confirmed: true }',
  '}',
  '',
].join('\n')
/** Veto tier, clean: veto reads, negated credit, control-flow-only credit, selected values and non-rejecting ifs. */
const CLEAN_VETO = [
  "import { isSubstantiveSuccess, servesSubstantive } from '../fact-graph/predicates.ts'",
  "const granted = f => servesSubstantive(f, 'credit') && f.status !== 202",
  'function linked(g, id) {',
  "  const reads = e => g.exchanges.filter(x => x.isReadOperation && servesSubstantive(x, 'veto') && x.binds(e))",
  '  return reads(id).length > 0',
  '}',
  "function gap(f) { if (!isSubstantiveSuccess(f)) return 'not_allowed'; return null }",
  'function createdByOther(xs) {',
  '  for (const f of xs) if (granted(f)) return false',
  '  return true',
  '}',
  'export function verdict(g, ents, sup, x, xs) {',
  "  if (ents.some(e => linked(g, e))) return { err: 'premise_resource_ancestry_linked' }",
  "  if (!granted(sup) || !isSubstantiveSuccess(x)) return reject('priv_control_unbound')",
  "  if (gap(x) !== null || createdByOther(xs)) return reject('gap')",
  '  const p0 = xs.findLast(y => granted(y))',
  "  if (p0 && p0.seq > 3) return reject('order')",
  '  if (granted(x)) return { confirmed: true }',
  '  const shadow = granted => granted.length > 0',
  "  if (shadow(xs)) return reject('shadowed')",
  "  return reject('end')",
  '}',
  '',
].join('\n')

export const invariant: RepoInvariant = {
  id: 'no-bare-ok-in-protocol-state',
  description:
    'protocol-state oracle / support files read 2xx only through the typed okReading (whole_ok / multi_status / ' +
    'not_ok), never a bare 2xx reader (isOk / outcomeIsOk / is2xx / isHttp2xx / isOk2xx / isSuccess: called, passed ' +
    "as a callback or aliased), a foldStatus(...).kind === 'ok' compare, a 2xx / 'ok' set membership test or a raw " +
    'numeric 200..300 status range, so a per-item 207 Multi-Status is never read as a whole success or a refusal; ' +
    'any other kernel file reading the typed whole-request credit (isWholeOkStatus / outcomeIsWholeOk) never also ' +
    'reads a raw 2xx status range or 2xx status-number membership; no kernel veto (an un-negated rejecting if ' +
    'condition) reads credit polarity directly or through a scope-resolved local helper; no protocol-state file, nor ' +
    'any kernel file reading the sealed envelope reading (readEnvelope / envelopeReadingAdmits), names the retired ' +
    'isStructuredFailure / failureServesPartialData / isAccepted, and every polarity-typed reader is asked a ' +
    "'credit' / 'veto' literal or a forwarded polarity parameter",
  check,
  fixtures: {
    clean: {
      [READING_HOME]: CLEAN_HOME,
      'src/server/kernel/oracles/protocol-state-example.ts': CLEAN_ORACLE,
      'src/server/kernel/oracles/other-family.ts': VIOLATING_CALLS + VIOLATING_STATUS,
      'src/server/kernel/oracles/lateral-reader.ts': CLEAN_LATERAL,
      'src/server/kernel/oracles/other-leak7.ts': VIOLATING_LEAK7,
      'src/server/kernel/oracles/veto-reader.ts': CLEAN_VETO,
      'src/server/kernel/oracles/envelope-reader.ts': envelope.CLEAN_ENVELOPE,
      'src/server/kernel/oracles/unrelated-reader.ts': envelope.CLEAN_UNRELATED,
    },
    violating: {
      [READING_HOME]: CLEAN_HOME,
      'src/server/kernel/support/protocol-state-calls.ts': VIOLATING_CALLS,
      'src/server/kernel/oracles/protocol-state-references.ts': VIOLATING_REFERENCES,
      'src/server/kernel/support/protocol-state-status.ts': VIOLATING_STATUS,
      'src/server/kernel/invariants/lateral-reader.ts': VIOLATING_LATERAL,
      'src/server/kernel/oracles/protocol-state-leak7.ts': VIOLATING_LEAK7,
      'src/server/kernel/oracles/veto-reader.ts': VIOLATING_VETO,
      'src/server/kernel/oracles/envelope-reader.ts': envelope.VIOLATING_ENVELOPE,
      'src/server/kernel/support/protocol-state-retired.ts': envelope.VIOLATING_RETIRED,
    },
  },
}
