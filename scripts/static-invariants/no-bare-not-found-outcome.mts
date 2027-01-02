/**
 * QA c60-481b8fb72b (guard leak after c60-7c632de649), widened by QA-5A51-A (c60-d2fd53434a): the REST envelope decode
 * read `semanticOutcome: 'not_found'` / `'denied'` on a served `2xx` whose body still returned the record beside an
 * `error` / `errors[]` NOT_FOUND / UNAUTHENTICATED / FORBIDDEN member. Every bare reader of that decode then decided on
 * its own whether to also weigh status, substance or canary presence, and several credited a served record as refused
 * (an RBAC delete readback, a committed write read as refused, an anonymous-session witness, a pre-chain control).
 *
 * The refusal reading lives in ONE module, `src/server/kernel/fact-graph/predicates.ts`: credit polarity asks
 * `isRefusalOutcome` / `isAuthDenied` / `isNotFoundOutcome` (fact) or `typedOutcomeIsRefusal` (typed fold), veto / gate
 * polarity asks `decodesRefusal` / `decodesDenied` / `decodesNotFound`. Flagged under `src/` (AST, comments and strings
 * ignored):
 *   - any `==` / `===` / `!=` / `!==` comparison of a `semanticOutcome` member against a refusal literal (`denied`,
 *     `not_found`, `unauthenticated`, `forbidden`), and any such `case` of a `switch` over a `semanticOutcome` member;
 *   - any `foldTranscriptEntryOutcome(...).kind` read outside the predicates / typed-outcome modules, unless it is only
 *     compared against a non-refusal literal (`.kind === 'redirect'`); QA-4F35-A: the same for a local `const` bound to
 *     the fold (`const o = fold(...)` or `c ? fold(...) : foldStatus(s)`, then `o.kind`) and a destructured `kind`;
 *     the same for a `let` / `var` local initialized with or later assigned the fold, an import alias of the fold
 *     (`import { foldTranscriptEntryOutcome as fold }`) and a member-qualified call (`ns.foldTranscriptEntryOutcome`);
 *   - QA-4F35-A (c60-2983c82ba7): any negation (`!p(f)`, `p(f) === false`, `p(f) !== true`) of a refusal predicate
 *     (`isDeniedOrNotFoundFact`, `decodesRefusal` / `decodesDenied` / `decodesNotFound`, `isRefusalOutcome`,
 *     `isNotFoundOutcome`). A negated veto-polarity refusal reads a served 2xx beside a refusal member as "not served"
 *     or "not landed"; ask `servedRecord` / `servedWithoutRefusal` (predicates) or `mayHaveLanded` (fact-graph builder).
 *   - QA-7D42-A (c60-fdcd666e57): a CREDIT-polarity served reading inside a veto scope: a call to `served` /
 *     `servedWithoutRefusal` / `servedRecord`, an `outcomeAdmits(o, 'ok', 'credit')`, or a sealed fold's
 *     `foldSealedOutcome(...).kind` compared to `'ok'` (a `const` bound to the fold included), anywhere inside a
 *     declaration whose name has a `veto` / `vetoes` / `gate` / `gates` / `entitled` word, or `tookGrantEffect` /
 *     `servedOutsiders`. A served 2xx beside a refusal member (or an unsealed / ambiguous exchange) is no credit-polarity
 *     `ok`, so such a veto drops; veto scopes ask `sealedMayHaveLanded` (predicates, `MayHaveLanded`).
 */
import ts from 'typescript-v6'
import type { FileScan, RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { isTransparentExpressionWrapper, unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const ROOT = 'src'
const PREDICATES = 'src/server/kernel/fact-graph/predicates.ts'
const TYPED_OUTCOME = 'src/server/kernel/support/typed-outcome.ts'
const MEMBER = 'semanticOutcome'
const FOLD = 'foldTranscriptEntryOutcome'
const REFUSALS: ReadonlySet<string> = new Set([
  'denied',
  'not_found',
  'unauthenticated',
  'forbidden',
])
const NEGATION_BANNED: ReadonlySet<string> = new Set([
  'isDeniedOrNotFoundFact',
  'decodesRefusal',
  'decodesDenied',
  'decodesNotFound',
  'isRefusalOutcome',
  'isNotFoundOutcome',
])
const CREDIT_SERVED: ReadonlySet<string> = new Set([
  'served',
  'servedWithoutRefusal',
  'servedRecord',
])
const SEALED_FOLD = 'foldSealedOutcome'
const ADMITS = 'outcomeAdmits'
const VETO_WORDS: ReadonlySet<string> = new Set(['veto', 'vetoes', 'gate', 'gates', 'entitled'])
const VETO_NAMES: ReadonlySet<string> = new Set(['tookGrantEffect', 'servedOutsiders'])
/**
 * Credit-premise gates (`<file>#<name>`, shrink-only): a credit `ok` reading that keeps a premise CLOSED (an anonymous
 * control must be decisively served or wire-denied, so an unknown exchange never passes); never a veto that drops.
 */
const CREDIT_PREMISE_GATES: ReadonlySet<string> = new Set([
  'src/server/kernel/causal/adapters/temporal-revocation-adapter.ts#anonControlGate',
])
/**
 * Legacy veto-scope baseline (shrink-only): the exact pre-existing legacy files whose pre-QA-7D42-A credit reads in a
 * veto scope are grandfathered. Never add an entry; delete one once its file is fixed or retired.
 */
const LEGACY_VETO_BASELINE: ReadonlySet<string> = new Set([
  'src/server/kernel/support/tenancy-prior-grant-scope.ts',
])
const SOURCE_EXTS = ['.ts', '.tsx', '.mts', '.cts'] as const
const EQUALITY: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
])

const isOutcomeMember = (raw: ts.Expression): boolean => {
  const n = unwrapExpression(raw)
  if (ts.isPropertyAccessExpression(n)) return n.name.text === MEMBER
  if (ts.isElementAccessExpression(n))
    return ts.isStringLiteralLike(n.argumentExpression) && n.argumentExpression.text === MEMBER
  return ts.isIdentifier(n) && n.text === MEMBER
}
const literalOf = (raw: ts.Expression): string | null => {
  const n = unwrapExpression(raw)
  return ts.isStringLiteralLike(n) ? n.text : null
}
const isRefusalLiteral = (raw: ts.Expression): boolean => REFUSALS.has(literalOf(raw) ?? '')
/**
 * Per-file names the fold is callable by: `foldTranscriptEntryOutcome` itself, its import aliases
 * (`import { foldTranscriptEntryOutcome as fold }`), and the `assigned` identifiers a fold call is ever assigned to
 * (`let o; o = fold(e)`), so a binding counts by what it holds, never by `const`-ness.
 */
type FoldNames = { readonly callees: ReadonlySet<string>; readonly assigned: ReadonlySet<string> }

const isFoldCall = (raw: ts.Expression, names: FoldNames): boolean => {
  const call = unwrapExpression(raw)
  if (!ts.isCallExpression(call)) return false
  const callee = unwrapExpression(call.expression)
  if (ts.isIdentifier(callee)) return names.callees.has(callee.text)
  // A member-qualified call (`ns.foldTranscriptEntryOutcome(e)`, `mod.fold?.(e)`) reads the same fold.
  return ts.isPropertyAccessExpression(callee) && callee.name.text === FOLD
}
/** An initializer that may hold the fold: the call itself, or either arm of a conditional (`c ? fold() : s`). */
const mayHoldFold = (raw: ts.Expression, names: FoldNames): boolean => {
  const n = unwrapExpression(raw)
  return ts.isConditionalExpression(n)
    ? mayHoldFold(n.whenTrue, names) || mayHoldFold(n.whenFalse, names)
    : isFoldCall(n, names)
}
/** The fold's callable names in `sf` (module doc of `FoldNames`). */
function foldNamesOf(sf: ts.SourceFile): FoldNames {
  const callees = new Set([FOLD])
  for (const st of sf.statements) {
    const bindings = ts.isImportDeclaration(st) ? st.importClause?.namedBindings : undefined
    if (bindings !== undefined && ts.isNamedImports(bindings))
      for (const el of bindings.elements)
        if ((el.propertyName ?? el.name).text === FOLD) callees.add(el.name.text)
  }
  const assigned = new Set<string>()
  const names: FoldNames = { callees, assigned }
  const visit = (n: ts.Node): void => {
    if (
      ts.isBinaryExpression(n) &&
      n.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      ts.isIdentifier(n.left) &&
      mayHoldFold(n.right, names)
    )
      assigned.add(n.left.text)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return names
}
/** `foldTranscriptEntryOutcome(...).kind` (optional chain / parens / non-null / casts unwrapped). */
const isFoldKindRead = (n: ts.Node, names: FoldNames): n is ts.PropertyAccessExpression =>
  ts.isPropertyAccessExpression(n) && n.name.text === 'kind' && isFoldCall(n.expression, names)
/** `<local>.kind` where `<local>` is a binding that holds the fold in an enclosing scope. */
const isLocalFoldKindRead = (n: ts.Node, locals: ReadonlySet<string>): boolean => {
  if (!ts.isPropertyAccessExpression(n) || n.name.text !== 'kind') return false
  const base = unwrapExpression(n.expression)
  return ts.isIdentifier(base) && locals.has(base.text)
}
/** The callee name of a call to a refusal predicate (`p(f)` or `ns.p(f)`), else `null`. */
const bannedNegationCallee = (raw: ts.Expression): string | null => {
  const call = unwrapExpression(raw)
  if (!ts.isCallExpression(call)) return null
  const callee = unwrapExpression(call.expression)
  const name = ts.isIdentifier(callee)
    ? callee.text
    : ts.isPropertyAccessExpression(callee)
      ? callee.name.text
      : null
  return name !== null && NEGATION_BANNED.has(name) ? name : null
}
/** `!p(f)`, `p(f) === false` / `== false`, `p(f) !== true` / `!= true` (either operand order). */
const isNegatedRefusalPredicate = (n: ts.Node): boolean => {
  if (ts.isPrefixUnaryExpression(n) && n.operator === ts.SyntaxKind.ExclamationToken)
    return bannedNegationCallee(n.operand) !== null
  if (!ts.isBinaryExpression(n) || !EQUALITY.has(n.operatorToken.kind)) return false
  const negates =
    n.operatorToken.kind === ts.SyntaxKind.EqualsEqualsToken ||
    n.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken
      ? ts.SyntaxKind.FalseKeyword
      : ts.SyntaxKind.TrueKeyword
  const [l, r] = [unwrapExpression(n.left), unwrapExpression(n.right)]
  return (
    (r.kind === negates && bannedNegationCallee(l) !== null) ||
    (l.kind === negates && bannedNegationCallee(r) !== null)
  )
}
/** Scope nodes a binding is visible in (a block-scoped binding never escapes its block / function body). */
const isScope = (n: ts.Node): boolean =>
  ts.isSourceFile(n) ||
  ts.isBlock(n) ||
  ts.isModuleBlock(n) ||
  ts.isCaseBlock(n) ||
  ts.isFunctionLike(n)
/** The fold-kind read is only compared against a non-refusal literal (`.kind === 'redirect'`). */
const comparedToNonRefusal = (read: ts.Node): boolean => {
  let child: ts.Node = read
  let p = read.parent
  while (p && isTransparentExpressionWrapper(p)) [child, p] = [p, p.parent]
  if (!p || !ts.isBinaryExpression(p) || !EQUALITY.has(p.operatorToken.kind)) return false
  const other = p.left === child ? p.right : p.left
  const lit = literalOf(other)
  return lit !== null && !REFUSALS.has(lit)
}

type BareRead = {
  readonly line: number
  readonly kind: 'outcome' | 'fold' | 'negated' | 'credit_in_veto'
}

/** The identifier words of a camelCase / snake_case name (`tenancyVisibilityGateMiss` -> tenancy visibility gate miss). */
const wordsOf = (name: string): string[] =>
  name
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[\s_]+/)
/** The declared name of a function / method / variable / property declaration, else `null`. */
function declaredName(n: ts.Node): string | null {
  const named =
    ts.isFunctionDeclaration(n) ||
    ts.isMethodDeclaration(n) ||
    ts.isVariableDeclaration(n) ||
    ts.isPropertyDeclaration(n)
  return named && n.name !== undefined && ts.isIdentifier(n.name) ? n.name.text : null
}
/** A declaration whose result feeds a veto code: a veto / gate / entitlement name, or a named veto set. */
const isVetoName = (name: string): boolean =>
  VETO_NAMES.has(name) || wordsOf(name).some(w => VETO_WORDS.has(w))
const calleeName = (call: ts.CallExpression): string | null => {
  const callee = unwrapExpression(call.expression)
  if (ts.isIdentifier(callee)) return callee.text
  return ts.isPropertyAccessExpression(callee) ? callee.name.text : null
}
const isSealedFoldCall = (raw: ts.Expression): boolean => {
  const n = unwrapExpression(raw)
  return ts.isCallExpression(n) && calleeName(n) === SEALED_FOLD
}
/** `<fold or fold-bound const>.kind` compared (`==` / `===` / `!=` / `!==`) to `'ok'`, either operand order. */
function isSealedOkKindCompare(n: ts.Node, folds: ReadonlySet<string>): boolean {
  if (!ts.isBinaryExpression(n) || !EQUALITY.has(n.operatorToken.kind)) return false
  const isKindOfFold = (raw: ts.Expression): boolean => {
    const k = unwrapExpression(raw)
    if (!ts.isPropertyAccessExpression(k) || k.name.text !== 'kind') return false
    const base = unwrapExpression(k.expression)
    return isSealedFoldCall(base) || (ts.isIdentifier(base) && folds.has(base.text))
  }
  return (
    (isKindOfFold(n.left) && literalOf(n.right) === 'ok') ||
    (isKindOfFold(n.right) && literalOf(n.left) === 'ok')
  )
}
/** A credit-polarity served reading (module doc, QA-7D42-A). */
function isCreditServed(n: ts.Node, folds: ReadonlySet<string>): boolean {
  if (ts.isCallExpression(n)) {
    const name = calleeName(n)
    if (name !== null && CREDIT_SERVED.has(name)) return true
    const [, claim, polarity] = n.arguments
    return (
      name === ADMITS &&
      claim !== undefined &&
      polarity !== undefined &&
      literalOf(claim) === 'ok' &&
      literalOf(polarity) === 'credit'
    )
  }
  return isSealedOkKindCompare(n, folds)
}
/** Credit-polarity served readings inside veto scopes (module doc, QA-7D42-A). */
function creditInVeto(sf: ts.SourceFile, rel: string): BareRead[] {
  const out: BareRead[] = []
  const folds = new Set<string>()
  const collect = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer !== undefined)
      if (isSealedFoldCall(n.initializer)) folds.add(n.name.text)
    ts.forEachChild(n, collect)
  }
  collect(sf)
  const visit = (n: ts.Node, inVeto: boolean): void => {
    const name = declaredName(n)
    const premise = name !== null && CREDIT_PREMISE_GATES.has(`${rel}#${name}`)
    const veto = !premise && (inVeto || (name !== null && isVetoName(name)))
    if (veto && isCreditServed(n, folds))
      out.push({
        line: sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1,
        kind: 'credit_in_veto',
      })
    ts.forEachChild(n, c => visit(c, veto))
  }
  visit(sf, false)
  return out
}

/**
 * Identifier bindings declared directly in `scope` (nested scopes collect their own): `fold` holds the bindings that may
 * hold the fold (`const` / `let` / `var` initialized with it, or a variable a fold is assigned to), `other` every other
 * plain binding (a parameter or a non-fold variable shadows an outer fold local).
 */
function bindingsOf(
  scope: ts.Node,
  names: FoldNames,
): { readonly fold: string[]; readonly other: string[] } {
  const fold: string[] = []
  const other: string[] = []
  if (ts.isFunctionLike(scope))
    for (const prm of scope.parameters) if (ts.isIdentifier(prm.name)) other.push(prm.name.text)
  const visit = (n: ts.Node): void => {
    if (n !== scope && isScope(n)) return
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name)) {
      const isConst =
        ts.isVariableDeclarationList(n.parent) && (n.parent.flags & ts.NodeFlags.Const) !== 0
      const initHolds = n.initializer !== undefined && mayHoldFold(n.initializer, names)
      if (initHolds || (!isConst && names.assigned.has(n.name.text))) fold.push(n.name.text)
      else other.push(n.name.text)
    }
    ts.forEachChild(n, visit)
  }
  ts.forEachChild(scope, visit)
  return { fold, other }
}

function bareReads(sf: ts.SourceFile, foldScope: boolean, negScope: boolean): BareRead[] {
  const out: BareRead[] = []
  const at = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  let locals: ReadonlySet<string> = new Set()
  const names = foldNamesOf(sf)
  const visit = (n: ts.Node): void => {
    const outer = locals
    if (foldScope && isScope(n)) {
      const own = bindingsOf(n, names)
      if (own.fold.length > 0 || own.other.some(x => outer.has(x)))
        locals = new Set([...[...outer].filter(x => !own.other.includes(x)), ...own.fold])
    }
    if (negScope && isNegatedRefusalPredicate(n)) out.push({ line: at(n), kind: 'negated' })
    if (
      foldScope &&
      ts.isVariableDeclaration(n) &&
      ts.isObjectBindingPattern(n.name) &&
      n.initializer !== undefined &&
      mayHoldFold(n.initializer, names) &&
      n.name.elements.some(e => ((e.propertyName ?? e.name) as ts.Node).getText(sf) === 'kind')
    )
      out.push({ line: at(n), kind: 'fold' })
    if (foldScope && isLocalFoldKindRead(n, locals) && !comparedToNonRefusal(n))
      out.push({ line: at(n), kind: 'fold' })
    if (
      ts.isBinaryExpression(n) &&
      EQUALITY.has(n.operatorToken.kind) &&
      ((isOutcomeMember(n.left) && isRefusalLiteral(n.right)) ||
        (isRefusalLiteral(n.left) && isOutcomeMember(n.right)))
    )
      out.push({ line: at(n), kind: 'outcome' })
    if (ts.isSwitchStatement(n) && isOutcomeMember(n.expression))
      for (const clause of n.caseBlock.clauses)
        if (ts.isCaseClause(clause) && isRefusalLiteral(clause.expression))
          out.push({ line: at(clause), kind: 'outcome' })
    if (foldScope && isFoldKindRead(n, names) && !comparedToNonRefusal(n))
      out.push({ line: at(n), kind: 'fold' })
    ts.forEachChild(n, visit)
    locals = outer
  }
  visit(sf)
  return out
}

const MESSAGE: Readonly<Record<BareRead['kind'], string>> = {
  outcome:
    `bare \`${MEMBER}\` refusal read: a served 2xx may carry a refusal member beside its record; credit through ` +
    `isRefusalOutcome / isAuthDenied / isNotFoundOutcome(fact), veto / gate through decodesRefusal / decodesDenied / ` +
    `decodesNotFound(fact) (${PREDICATES})`,
  fold:
    `bare \`${FOLD}(...).kind\` read: classify the typed fold through typedOutcomeIsRefusal (${PREDICATES}) or ` +
    `the typed-outcome predicates, never a bare refusal kind (a local bound to the fold included)`,
  negated:
    `negated refusal predicate: a served 2xx beside a refusal member is refused under veto polarity, so its negation ` +
    `reads a served record as "not served" / "not landed"; ask servedRecord / servedWithoutRefusal (${PREDICATES}) ` +
    `or mayHaveLanded (src/server/kernel/fact-graph/builder.ts)`,
  credit_in_veto:
    `credit-polarity served reading inside a veto scope: a served 2xx beside a refusal member (or an unsealed / ` +
    `ambiguous exchange) is no credit \`ok\`, so the veto drops; ask sealedMayHaveLanded (${PREDICATES}, MayHaveLanded)`,
}

const fileReads: FileScan<BareRead[]> = (rel, text, sourceFile) => {
  const outcomeScope = text.includes(MEMBER) && [...REFUSALS].some(r => text.includes(r))
  const foldScope = rel !== TYPED_OUTCOME && text.includes(FOLD)
  const negScope = [...NEGATION_BANNED].some(p => text.includes(p))
  const vetoScope =
    rel !== TYPED_OUTCOME &&
    !LEGACY_VETO_BASELINE.has(rel) &&
    (text.includes('served') || text.includes(SEALED_FOLD) || text.includes(ADMITS))
  if (!outcomeScope && !foldScope && !negScope && !vetoScope) return []
  const sf = sourceFile()
  return [...bareReads(sf, foldScope, negScope), ...(vetoScope ? creditInVeto(sf, rel) : [])].sort(
    (a, b) => a.line - b.line,
  )
}

const check = (ctx: RepoInvariantContext): string[] =>
  ctx
    .files(ROOT)
    .filter(rel => SOURCE_EXTS.some(ext => rel.endsWith(ext)) && rel !== PREDICATES)
    .flatMap(rel =>
      ctx
        .scan(import.meta.url, 'bare-reads', rel, fileReads)
        .map(r => `${rel}:${r.line} ${MESSAGE[r.kind]}`),
    )

const CLEAN_ORACLE = [
  "import { isRefusalOutcome, decodesRefusal } from '../fact-graph/predicates.ts'",
  "/** Doc comments may say semanticOutcome === 'not_found' freely. */",
  'export const gone = f => isRefusalOutcome(f)',
  'export const veto = f => decodesRefusal(f)',
  "export const ok = f => f.semanticOutcome === 'ok'",
  'export const label = "f.semanticOutcome === \'denied\'"',
  "export const other = f => f.outcome.kind === 'not_found'",
  "export const bounce = e => foldTranscriptEntryOutcome(e).kind === 'redirect'",
  'export const served = f => servedRecord(f) && isDeniedOrNotFoundFact(f)',
  'export const local = e => {',
  '  const o = foldTranscriptEntryOutcome(e)',
  "  return o.kind === 'redirect' || outcomeIsNotFound(o)",
  '}',
  'export const tenancyGateMiss = (p, arm) => sealedMayHaveLanded(p, arm) && servedMayHold(p, arm)',
  'export const ownerCreate = (p, arm) => served(p, arm)',
  '',
].join('\n')
const VIOLATING_ORACLE = [
  "export const gone = f => f.semanticOutcome === 'not_found'",
  "export const kept = f => 'denied' !== (f.semanticOutcome as string)",
  'export function kind(f) {',
  '  switch (f.semanticOutcome) {',
  "    case 'not_found':",
  '      return 1',
  '  }',
  '}',
  "export const witness = e => foldTranscriptEntryOutcome(e).kind === 'forbidden'",
  'export const passed = e => classOf(foldTranscriptEntryOutcome(e).kind)',
  'export const served = f => !isDeniedOrNotFoundFact(f)',
  'export const local = e => {',
  '  const o = foldTranscriptEntryOutcome(e)',
  "  return o.kind === 'not_found'",
  '}',
  'export function tenancyGateMiss(p, arm) {',
  '  return !served(p, arm) ? null : 1',
  '}',
  "export const wireVeto = (p, x) => foldSealedOutcome(p.view, x.ref).kind === 'ok'",
  '',
].join('\n')

export const invariant: RepoInvariant = {
  id: 'no-bare-not-found-outcome',
  description:
    'decoded refusal outcomes (denied / not_found / unauthenticated / forbidden) are read only through the fact-graph ' +
    'refusal predicates, never a bare semanticOutcome compare or foldTranscriptEntryOutcome(...).kind read, and veto ' +
    'scopes read served-ness in veto polarity (sealedMayHaveLanded), never a credit-polarity served / ok reading',
  check,
  fixtures: {
    clean: {
      [PREDICATES]:
        "export const decodesNotFound = f => f.semanticOutcome === 'not_found'\n" +
        "export const decodesDenied = f => f.semanticOutcome === 'denied'\n",
      'src/server/kernel/oracles/readback.ts': CLEAN_ORACLE,
    },
    violating: { 'src/server/kernel/oracles/readback.ts': VIOLATING_ORACLE },
  },
}
