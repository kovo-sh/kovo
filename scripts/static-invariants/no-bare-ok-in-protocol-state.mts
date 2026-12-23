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
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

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
])
const FOLD = 'foldStatus'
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
const WHOLE_OK_HOME = 'src/server/kernel/support/typed-outcome.ts'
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
const isFoldCall = (raw: ts.Expression): boolean => {
  const n = unwrapExpression(raw)
  return ts.isCallExpression(n) && calleeName(n) === FOLD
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
  /** `const o = foldStatus(...)`. */
  readonly folds: ReadonlySet<string>
  /** `const k = foldStatus(...).kind`. */
  readonly kinds: ReadonlySet<string>
  /** Every banned 2xx reader name plus each local alias bound to one. */
  readonly readers: ReadonlySet<string>
  /** `const <name> = <initializer>` (module-wide; collection literals are resolved through it). */
  readonly consts: ReadonlyMap<string, ts.Expression>
}
/** `foldStatus(...).kind`, `<fold const>.kind`, or a `const` bound to `foldStatus(...).kind`. */
function isFoldKind(raw: ts.Expression, b: Pick<Bindings, 'folds' | 'kinds'>): boolean {
  const n = unwrapExpression(raw)
  if (ts.isIdentifier(n)) return b.kinds.has(n.text)
  if (!ts.isPropertyAccessExpression(n) || n.name.text !== 'kind') return false
  const base = unwrapExpression(n.expression)
  return isFoldCall(base) || (ts.isIdentifier(base) && b.folds.has(base.text))
}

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

function bindingsOf(sf: ts.SourceFile): Bindings {
  const folds = new Set<string>()
  const kinds = new Set<string>()
  const consts = new Map<string, ts.Expression>()
  const edges: (readonly [string, string])[] = []
  const visit = (n: ts.Node): void => {
    edges.push(...aliasEdge(n))
    if (
      ts.isVariableDeclaration(n) &&
      ts.isIdentifier(n.name) &&
      n.initializer !== undefined &&
      ts.isVariableDeclarationList(n.parent) &&
      (n.parent.flags & ts.NodeFlags.Const) !== 0
    ) {
      consts.set(n.name.text, n.initializer)
      if (isFoldCall(n.initializer)) folds.add(n.name.text)
      else if (isFoldKind(n.initializer, { folds, kinds })) kinds.add(n.name.text)
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  const readers = new Set(BANNED_READERS)
  // Transitive aliases: each pass adds >= 1 local or stops, so it ends within `edges.length` passes.
  for (let grew = true; grew;) {
    grew = false
    for (const [local, src] of edges)
      if (readers.has(src) && !readers.has(local)) {
        readers.add(local)
        grew = true
      }
  }
  return { folds, kinds, readers, consts }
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
    if (inScope(rel)) {
      for (const line of bareReads(ctx.sourceFile(rel), rel)) out.push(`${rel}:${line} ${MESSAGE}`)
      continue
    }
    const sf = ctx.sourceFile(rel)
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

export const invariant: RepoInvariant = {
  id: 'no-bare-ok-in-protocol-state',
  description:
    'protocol-state oracle / support files read 2xx only through the typed okReading (whole_ok / multi_status / ' +
    'not_ok), never a bare 2xx reader (isOk / outcomeIsOk / is2xx / isHttp2xx / isOk2xx / isSuccess: called, passed ' +
    "as a callback or aliased), a foldStatus(...).kind === 'ok' compare, a 2xx / 'ok' set membership test or a raw " +
    'numeric 200..300 status range, so a per-item 207 Multi-Status is never read as a whole success or a refusal; ' +
    'any other kernel file reading the typed whole-request credit (isWholeOkStatus / outcomeIsWholeOk) never also ' +
    'reads a raw 2xx status range or 2xx status-number membership',
  check,
  fixtures: {
    clean: {
      [READING_HOME]: CLEAN_HOME,
      'src/server/kernel/oracles/protocol-state-example.ts': CLEAN_ORACLE,
      'src/server/kernel/oracles/other-family.ts': VIOLATING_CALLS + VIOLATING_STATUS,
      'src/server/kernel/oracles/lateral-reader.ts': CLEAN_LATERAL,
    },
    violating: {
      [READING_HOME]: CLEAN_HOME,
      'src/server/kernel/support/protocol-state-calls.ts': VIOLATING_CALLS,
      'src/server/kernel/oracles/protocol-state-references.ts': VIOLATING_REFERENCES,
      'src/server/kernel/support/protocol-state-status.ts': VIOLATING_STATUS,
      'src/server/kernel/invariants/lateral-reader.ts': VIOLATING_LATERAL,
    },
  },
}
