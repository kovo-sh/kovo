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
 *   - any call to `isOk(...)` (`H.isOk`, `av.policy.isOk` included) or `outcomeIsOk(...)`;
 *   - `foldStatus(...).kind` compared (`==` / `===` / `!=` / `!==`, or a `switch` `case`) against `'ok'`, also through a
 *     `const` bound to `foldStatus(...)` (`o.kind`) or to `foldStatus(...).kind`, and an array literal holding `'ok'`
 *     asked `.includes(...)` of such a kind.
 * The one allowed site is the `okReading` declaration itself.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const ROOT = 'src/server/kernel'
const SCOPE_DIRS = ['src/server/kernel/oracles/', 'src/server/kernel/support/'] as const
const READING_HOME = 'src/server/kernel/support/protocol-state-arms-view.ts'
const READING = 'okReading'
const BANNED_CALLS: ReadonlySet<string> = new Set(['isOk', 'outcomeIsOk'])
const FOLD = 'foldStatus'
const EQUALITY: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
])

const inScope = (rel: string): boolean =>
  SCOPE_DIRS.some(d => rel.startsWith(d) && rel.slice(d.length).startsWith('protocol-state')) &&
  rel.endsWith('.ts')

const calleeName = (call: ts.CallExpression): string | null => {
  const callee = unwrapExpression(call.expression)
  if (ts.isIdentifier(callee)) return callee.text
  return ts.isPropertyAccessExpression(callee) ? callee.name.text : null
}
const isFoldCall = (raw: ts.Expression): boolean => {
  const n = unwrapExpression(raw)
  return ts.isCallExpression(n) && calleeName(n) === FOLD
}
const isOkLiteral = (raw: ts.Expression): boolean => {
  const n = unwrapExpression(raw)
  return ts.isStringLiteralLike(n) && n.text === 'ok'
}

interface Bindings {
  /** `const o = foldStatus(...)`. */
  readonly folds: ReadonlySet<string>
  /** `const k = foldStatus(...).kind`. */
  readonly kinds: ReadonlySet<string>
}
/** `foldStatus(...).kind`, `<fold const>.kind`, or a `const` bound to `foldStatus(...).kind`. */
function isFoldKind(raw: ts.Expression, b: Bindings): boolean {
  const n = unwrapExpression(raw)
  if (ts.isIdentifier(n)) return b.kinds.has(n.text)
  if (!ts.isPropertyAccessExpression(n) || n.name.text !== 'kind') return false
  const base = unwrapExpression(n.expression)
  return isFoldCall(base) || (ts.isIdentifier(base) && b.folds.has(base.text))
}
function bindingsOf(sf: ts.SourceFile): Bindings {
  const folds = new Set<string>()
  const kinds = new Set<string>()
  const visit = (n: ts.Node): void => {
    if (
      ts.isVariableDeclaration(n) &&
      ts.isIdentifier(n.name) &&
      n.initializer !== undefined &&
      ts.isVariableDeclarationList(n.parent) &&
      (n.parent.flags & ts.NodeFlags.Const) !== 0
    ) {
      if (isFoldCall(n.initializer)) folds.add(n.name.text)
      else if (isFoldKind(n.initializer, { folds, kinds })) kinds.add(n.name.text)
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return { folds, kinds }
}

/** `['ok', ...].includes(<fold kind>)`. */
function isOkIncludes(n: ts.CallExpression, b: Bindings): boolean {
  const callee = unwrapExpression(n.expression)
  if (!ts.isPropertyAccessExpression(callee) || callee.name.text !== 'includes') return false
  const list = unwrapExpression(callee.expression)
  const [arg] = n.arguments
  return (
    ts.isArrayLiteralExpression(list) &&
    list.elements.some(e => isOkLiteral(e)) &&
    arg !== undefined &&
    isFoldKind(arg, b)
  )
}

const isReadingDecl = (n: ts.Node, rel: string): boolean =>
  rel === READING_HOME &&
  (ts.isFunctionDeclaration(n) || ts.isVariableDeclaration(n)) &&
  n.name !== undefined &&
  ts.isIdentifier(n.name) &&
  n.name.text === READING

function bareReads(sf: ts.SourceFile, rel: string): number[] {
  const out: number[] = []
  const b = bindingsOf(sf)
  const at = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const visit = (n: ts.Node): void => {
    if (isReadingDecl(n, rel)) return
    if (ts.isCallExpression(n)) {
      const name = calleeName(n)
      if ((name !== null && BANNED_CALLS.has(name)) || isOkIncludes(n, b)) out.push(at(n))
    }
    if (
      ts.isBinaryExpression(n) &&
      EQUALITY.has(n.operatorToken.kind) &&
      ((isFoldKind(n.left, b) && isOkLiteral(n.right)) ||
        (isOkLiteral(n.left) && isFoldKind(n.right, b)))
    )
      out.push(at(n))
    if (ts.isSwitchStatement(n) && isFoldKind(n.expression, b))
      for (const c of n.caseBlock.clauses)
        if (ts.isCaseClause(c) && isOkLiteral(c.expression)) out.push(at(c))
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

const MESSAGE =
  `bare boolean 2xx read in the protocol-state family: a per-item \`207 Multi-Status\` is neither a whole success nor ` +
  `a refusal; ask the typed \`${READING}\` (${READING_HOME}) and handle \`multi_status\` by polarity (credit refuses ` +
  `it, veto / refusal readers fail closed on it)`

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  for (const rel of ctx.files(ROOT)) {
    if (!inScope(rel)) continue
    const text = ctx.read(rel)
    if (![...BANNED_CALLS, FOLD].some(t => text.includes(t))) continue
    for (const line of bareReads(ctx.sourceFile(rel), rel)) out.push(`${rel}:${line} ${MESSAGE}`)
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
  "/** Doc comments may say isOk(status) or foldStatus(s).kind === 'ok' freely. */",
  "export const served = x => H.okReading(x.status) === 'whole_ok'",
  "export const vetoes = x => H.okReading(x.status) !== 'not_ok'",
  "export const refused = x => { const k = foldStatus(x.status).kind; return k === 'refused' }",
  "export const label = \"isOk(x.status) && foldStatus(s).kind === 'ok'\"",
  "export const other = x => ['refused', 'forbidden'].includes(foldStatus(x.status).kind)",
  "export const elsewhere = o => o.kind === 'ok'",
  '',
].join('\n')
const VIOLATING_ORACLE = [
  'export const served = x => H.isOk(x.status)',
  'export const policy = (av, x) => av.policy.isOk(x.status)',
  'export const folded = x => outcomeIsOk(foldStatus(x.status))',
  "export const direct = x => foldStatus(x.status).kind === 'ok'",
  'export function refusal(x) {',
  '  const k = foldStatus(x.status).kind',
  "  if (k !== 'ok') return 'refusal_not_semantic'",
  '  const o = foldStatus(x.status)',
  "  return 'ok' === o.kind",
  '}',
  "export const listed = x => ['ok', 'refused'].includes(foldStatus(x.status).kind)",
  'export function sw(x) {',
  '  switch (foldStatus(x.status).kind) {',
  "    case 'ok':",
  '      return 1',
  '  }',
  '}',
  '',
].join('\n')

export const invariant: RepoInvariant = {
  id: 'no-bare-ok-in-protocol-state',
  description:
    'protocol-state oracle / support files read 2xx only through the typed okReading (whole_ok / multi_status / ' +
    'not_ok), never a bare isOk(...) / outcomeIsOk(...) call or a foldStatus(...).kind === \'ok\' compare, so a ' +
    'per-item 207 Multi-Status is never read as a whole success or a refusal',
  check,
  fixtures: {
    clean: {
      [READING_HOME]: CLEAN_HOME,
      'src/server/kernel/oracles/protocol-state-example.ts': CLEAN_ORACLE,
      'src/server/kernel/oracles/other-family.ts': VIOLATING_ORACLE,
    },
    violating: {
      [READING_HOME]: CLEAN_HOME,
      'src/server/kernel/support/protocol-state-example.ts': VIOLATING_ORACLE,
    },
  },
}
