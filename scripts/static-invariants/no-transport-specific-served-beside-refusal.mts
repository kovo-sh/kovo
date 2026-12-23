/**
 * QA-CF0E-A (c60-37a3d3f261, Leak 6): "did this response serve data beside its refusal?" was answered by one
 * transport-specific helper per reader: a REST-only `servesRecordBesideRefusal`, a tRPC-only `structuredResultOf` gate in
 * the canonical refusal, a GraphQL-only commit-window fallback, and none at all in `isAuthDenied` or the capability
 * lattice. Each reader that met a transport its helper did not know credited a served tRPC / JSON-RPC `result` or a
 * GraphQL root beside a typed refusal as a refusal, closed a commit window on it, or dropped a public-access veto.
 *
 * The reading now lives in ONE transport-independent primitive, `servedBesideRefusal(fact)` in
 * `src/server/kernel/fact-graph/predicates.ts` (every sealed reading, every batch member, cut bodies fail closed).
 * Flagged under `src/server/kernel/**` outside that module (AST; comments and strings ignored):
 *   - `transport-gated-served-reader`: a served / refusal reader (`structuredResultOf`, `restResponseServesRecord`,
 *     `decodesRefusal`, `decodesDenied`, `decodesNotFound`) called in the same `&&` chain as, or a conditional branch
 *     of, a `<x>.transport ===` / `!==` string-literal compare: a per-transport served-beside-refusal check;
 *   - `served-reader-outside-primitive`: a call to the per-transport served readers `structuredResultOf` /
 *     `restResponseServesRecord` outside the primitive, the reader's own definition module and the shrink-only legacy
 *     baseline below (a stale baseline entry, a listed file that no longer calls one, is flagged too);
 *   - `second-served-beside-refusal`: a declared `servedBesideRefusal` / `servesRecordBesideRefusal` (a second copy).
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const KERNEL = 'src/server/kernel'
const PRIMITIVE = `${KERNEL}/fact-graph/predicates.ts`
/** Readers whose answer depends on the response's served data or refusal decode. */
const SERVED_READERS: ReadonlySet<string> = new Set([
  'structuredResultOf',
  'restResponseServesRecord',
  'decodesRefusal',
  'decodesDenied',
  'decodesNotFound',
])
/** Per-transport served readers only the primitive calls. */
const TRANSPORT_SERVED_READERS: ReadonlySet<string> = new Set([
  'structuredResultOf',
  'restResponseServesRecord',
])
/** Modules declaring a per-transport served reader (their own definitions and internal calls are no copy). */
const DEFINITIONS: ReadonlySet<string> = new Set([`${KERNEL}/support/principal-planes.ts`])
/**
 * Legacy callers (shrink-only): the typed fold's REST `servedRefusal` reading and two served-data credit reads that
 * predate the primitive. Never add an entry; delete one once its file asks `servedBesideRefusal`.
 */
const LEGACY_CALLERS: ReadonlySet<string> = new Set([
  `${KERNEL}/support/typed-outcome.ts`,
  `${KERNEL}/support/clean-wire-refusal.ts`,
  `${KERNEL}/support/tenancy-visibility-defaults.ts`,
])
const SECOND_COPY_NAMES: ReadonlySet<string> = new Set([
  'servedBesideRefusal',
  'servesRecordBesideRefusal',
])
const SOURCE_EXTS = ['.ts', '.tsx', '.mts', '.cts'] as const
const EQUALITY: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
])

type Shape =
  | 'transport-gated-served-reader'
  | 'served-reader-outside-primitive'
  | 'second-served-beside-refusal'
  | 'stale-legacy-entry'
interface Hit {
  readonly line: number
  readonly shape: Shape
  readonly name: string
}

const calleeName = (call: ts.CallExpression): string | null => {
  const callee = unwrapExpression(call.expression)
  if (ts.isIdentifier(callee)) return callee.text
  return ts.isPropertyAccessExpression(callee) ? callee.name.text : null
}
const isTransportMember = (raw: ts.Expression): boolean => {
  const n = unwrapExpression(raw)
  if (ts.isPropertyAccessExpression(n)) return n.name.text === 'transport'
  return (
    ts.isElementAccessExpression(n) &&
    ts.isStringLiteralLike(n.argumentExpression) &&
    n.argumentExpression.text === 'transport'
  )
}
/** `<x>.transport === '<lit>'` (any equality operator, either operand order). */
function isTransportCompare(raw: ts.Expression): boolean {
  const n = unwrapExpression(raw)
  if (!ts.isBinaryExpression(n) || !EQUALITY.has(n.operatorToken.kind)) return false
  const [l, r] = [unwrapExpression(n.left), unwrapExpression(n.right)]
  return (
    (isTransportMember(l) && ts.isStringLiteralLike(r)) ||
    (isTransportMember(r) && ts.isStringLiteralLike(l))
  )
}
/** The operands of one flattened `&&` chain. */
function andOperands(raw: ts.Expression): ts.Expression[] {
  const n = unwrapExpression(raw)
  return ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken
    ? [...andOperands(n.left), ...andOperands(n.right)]
    : [n]
}
/** The first served reader called anywhere inside `root`, else `null`. */
function servedReaderIn(root: ts.Node): string | null {
  let found: string | null = null
  const visit = (n: ts.Node): void => {
    if (found !== null) return
    if (ts.isCallExpression(n)) {
      const name = calleeName(n)
      if (name !== null && SERVED_READERS.has(name)) {
        found = name
        return
      }
    }
    ts.forEachChild(n, visit)
  }
  visit(root)
  return found
}
/** The reader a transport-gated chain / conditional calls, else `null` (module doc). */
function gatedReader(n: ts.Node): string | null {
  if (ts.isConditionalExpression(n) && isTransportCompare(n.condition))
    return servedReaderIn(n.whenTrue) ?? servedReaderIn(n.whenFalse)
  if (!ts.isBinaryExpression(n) || n.operatorToken.kind !== ts.SyntaxKind.AmpersandAmpersandToken)
    return null
  // Only the outermost `&&` of a chain reports (its parent is no `&&`), so one chain yields one hit.
  const p = n.parent
  if (ts.isBinaryExpression(p) && p.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken)
    return null
  const ops = andOperands(n)
  if (!ops.some(isTransportCompare)) return null
  for (const op of ops) {
    const name = servedReaderIn(op)
    if (name !== null) return name
  }
  return null
}
function declaredName(n: ts.Node): string | null {
  if (ts.isFunctionDeclaration(n) && n.name) return n.name.text
  return ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) ? n.name.text : null
}

function hitsIn(sf: ts.SourceFile, rel: string): Hit[] {
  const out: Hit[] = []
  const at = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const outsideAllowed = !DEFINITIONS.has(rel) && !LEGACY_CALLERS.has(rel)
  const visit = (n: ts.Node): void => {
    const gated = gatedReader(n)
    if (gated !== null)
      out.push({ line: at(n), shape: 'transport-gated-served-reader', name: gated })
    if (ts.isCallExpression(n) && outsideAllowed) {
      const name = calleeName(n)
      if (name !== null && TRANSPORT_SERVED_READERS.has(name))
        out.push({ line: at(n), shape: 'served-reader-outside-primitive', name })
    }
    const declared = declaredName(n)
    if (declared !== null && SECOND_COPY_NAMES.has(declared))
      out.push({ line: at(n), shape: 'second-served-beside-refusal', name: declared })
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}
/** A legacy file that no longer calls a per-transport served reader is a stale baseline entry. */
function callsTransportReader(sf: ts.SourceFile): boolean {
  let found = false
  const visit = (n: ts.Node): void => {
    if (found) return
    if (ts.isCallExpression(n)) {
      const name = calleeName(n)
      if (name !== null && TRANSPORT_SERVED_READERS.has(name)) found = true
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return found
}

const MESSAGE: Readonly<Record<Shape, string>> = {
  'transport-gated-served-reader':
    'a served / refusal reader gated on one transport is a per-transport served-beside-refusal check; ask the ONE ' +
    `transport-independent servedBesideRefusal(fact) (${PRIMITIVE})`,
  'served-reader-outside-primitive':
    'a per-transport served reader called outside the primitive; ask servedBesideRefusal(fact) ' +
    `(${PRIMITIVE}: every sealed reading, every batch member, cut bodies fail closed)`,
  'second-served-beside-refusal': `a second served-beside-refusal declaration beside ${PRIMITIVE}`,
  'stale-legacy-entry':
    'legacy baseline entry no longer calls a per-transport served reader: delete it from LEGACY_CALLERS ' +
    '(scripts/static-invariants/no-transport-specific-served-beside-refusal.mts)',
}

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  for (const rel of ctx.files(KERNEL)) {
    if (!SOURCE_EXTS.some(ext => rel.endsWith(ext)) || rel === PRIMITIVE) continue
    const text = ctx.read(rel)
    const scoped =
      [...SERVED_READERS].some(r => text.includes(r)) ||
      [...SECOND_COPY_NAMES].some(r => text.includes(r))
    if (!scoped) continue
    const sf = ctx.sourceFile(rel)
    for (const h of hitsIn(sf, rel).sort((a, b) => a.line - b.line))
      out.push(`${rel}:${h.line} [${h.shape}] ${h.name}: ${MESSAGE[h.shape]}`)
  }
  for (const rel of LEGACY_CALLERS)
    if (ctx.exists(rel) && !callsTransportReader(ctx.sourceFile(rel)))
      out.push(`${rel}:1 [stale-legacy-entry] ${MESSAGE['stale-legacy-entry']}`)
  return out
}

const CLEAN_ORACLE = [
  "import { servedBesideRefusal, decodesRefusal } from '../fact-graph/predicates.ts'",
  "/** Docs may say f.transport === 'trpc' && structuredResultOf(f) freely. */",
  'export const refused = f => decodesRefusal(f) && !servedBesideRefusal(f)',
  "export const gql = f => f.transport === 'graphql' && gqlPartialSurvivingData(f.responseJson) !== null",
  'export const label = "f.transport === \'rest\' && decodesRefusal(f)"',
  '',
].join('\n')
const VIOLATING_ORACLE = [
  "export const a = f => f.transport === 'rest' && decodesRefusal(f) && restResponseServesRecord(f, f)",
  "export const b = (f, p) => two && f.transport === 'trpc' && structuredResultOf(f, p) !== 'none'",
  "export const c = f => (f.transport !== 'jsonrpc' ? decodesDenied(f) : false)",
  'export const servesRecordBesideRefusal = f => false',
  '',
].join('\n')

export const invariant: RepoInvariant = {
  id: 'no-transport-specific-served-beside-refusal',
  description:
    'kernel readers ask the ONE transport-independent servedBesideRefusal(fact) (fact-graph predicates) whether data ' +
    'was served beside a refusal, never a transport-gated served / refusal reader, a per-transport served reader ' +
    'outside the primitive, or a second served-beside-refusal declaration',
  check,
  fixtures: {
    clean: {
      [PRIMITIVE]:
        "export const servedBesideRefusal = f => f.transport === 'rest' && decodesRefusal(f)\n",
      [`${KERNEL}/oracles/readback.ts`]: CLEAN_ORACLE,
    },
    violating: { [`${KERNEL}/oracles/readback.ts`]: VIOLATING_ORACLE },
  },
}
