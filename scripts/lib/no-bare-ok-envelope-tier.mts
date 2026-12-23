/**
 * c60-94843e8634 (Leak 8) tier of `scripts/static-invariants/no-bare-ok-in-protocol-state.mts`: the protocol-state
 * family reads a whole-`2xx` JSON body through ONE sealed envelope reading, `readEnvelope`
 * (`src/server/kernel/support/protocol-state-arms-view.ts`: `clean` / `whole_failure` / `partial_data` / `ambiguous`),
 * under an explicit polarity (`envelopeReadingAdmits(r, 'credit' | 'veto')`, the helpers' `accepted(ex, polarity)`).
 *
 * Two AST rules (comments and strings ignored), each auto-discovered (no file list):
 *   - adoption: a kernel file that reads the sealed reading (`readEnvelope` / `envelopeReadingAdmits`) never also reads
 *     the deprecated polarity-free booleans (`isStructuredFailure`, `failureServesPartialData`, `isAccepted`), except
 *     inside a deprecated reader's own declaration (its body is the Hop 2 compatibility wrapper) and the reading's home;
 *   - explicit polarity: every polarity-typed reader call (`envelopeReadingAdmits`, `servesSubstantive`,
 *     `statusAdmitsOk`, `statusReadingAdmits`) passes its polarity as a `'credit'` / `'veto'` literal, or forwards a
 *     parameter of the enclosing function (a polarity-typed wrapper), never a computed or captured value.
 */
import ts from 'typescript-v6'
import { unwrapExpression } from './ts-unwrap-expression.mts'

export const ENVELOPE_READING_HOME = 'src/server/kernel/support/protocol-state-arms-view.ts'
/** The sealed envelope reading: a file reading one of these has adopted it. */
const SEALED_READERS: ReadonlySet<string> = new Set(['readEnvelope', 'envelopeReadingAdmits'])
/** Deprecated polarity-free booleans (kept for Hop 2's unmigrated callers only). */
const DEPRECATED_READERS: ReadonlySet<string> = new Set([
  'isStructuredFailure',
  'failureServesPartialData',
  'isAccepted',
])
/** Polarity-typed readers whose polarity is their last argument. */
export const POLARITY_TYPED_READERS: ReadonlySet<string> = new Set([
  'envelopeReadingAdmits',
  'servesSubstantive',
  'statusAdmitsOk',
  'statusReadingAdmits',
])
const POLARITIES: ReadonlySet<string> = new Set(['credit', 'veto'])

export const ADOPTION_MESSAGE =
  'deprecated polarity-free envelope boolean beside the sealed envelope reading: a case-variant, errors-map or ' +
  "object-wrapped batch body reads two ways; ask readEnvelope through envelopeReadingAdmits(r, 'credit' | 'veto') " +
  `(${ENVELOPE_READING_HOME}) or the helpers' accepted(ex, polarity)`
export const POLARITY_MESSAGE =
  "polarity-typed reader asked a computed polarity: pass a 'credit' / 'veto' literal (or forward the enclosing " +
  "function's own polarity parameter) so every caller declares whether a 207 / partial / ambiguous body credits"

/** The identifier or member name an expression reads (`x`, `H.x`, `H['x']`); `null` for anything else. */
function nameOf(raw: ts.Expression): string | null {
  const n = unwrapExpression(raw)
  if (ts.isIdentifier(n)) return n.text
  if (ts.isPropertyAccessExpression(n)) return n.name.text
  if (ts.isElementAccessExpression(n) && ts.isStringLiteralLike(n.argumentExpression))
    return n.argumentExpression.text
  return null
}

/** A value read of `id`: not a declaration / specifier name, a property key, or a member name being accessed. */
function isValueRead(id: ts.Identifier): boolean {
  const p = id.parent
  if (ts.isImportSpecifier(p) || ts.isExportSpecifier(p) || ts.isImportClause(p)) return false
  if (ts.isNamespaceImport(p) || ts.isTypeReferenceNode(p) || ts.isQualifiedName(p)) return false
  if (ts.isPropertyAccessExpression(p) && p.name === id) return true
  if ((ts.isPropertyAssignment(p) || ts.isPropertySignature(p)) && p.name === id) return false
  if (
    (ts.isVariableDeclaration(p) || ts.isFunctionDeclaration(p) || ts.isParameter(p)) &&
    p.name === id
  )
    return false
  return !(ts.isBindingElement(p) && (p.name === id || p.propertyName === id))
}

/** Inside the declaration of a deprecated reader (its own compatibility body). */
function insideDeprecatedDeclaration(n: ts.Node): boolean {
  for (let p: ts.Node | undefined = n.parent; p; p = p.parent) {
    if (
      (ts.isVariableDeclaration(p) || ts.isFunctionDeclaration(p)) &&
      p.name &&
      ts.isIdentifier(p.name)
    )
      if (DEPRECATED_READERS.has(p.name.text)) return true
  }
  return false
}

const lineOf = (sf: ts.SourceFile, n: ts.Node): number =>
  sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1

/** Adoption rule: deprecated-boolean reads in a file that reads the sealed envelope reading. */
export function deprecatedEnvelopeReads(sf: ts.SourceFile, rel: string): number[] {
  if (rel === ENVELOPE_READING_HOME) return []
  const reads: { id: ts.Identifier; name: string }[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isIdentifier(n) && isValueRead(n)) reads.push({ id: n, name: n.text })
    ts.forEachChild(n, visit)
  }
  visit(sf)
  if (!reads.some(r => SEALED_READERS.has(r.name))) return []
  return reads
    .filter(r => DEPRECATED_READERS.has(r.name) && !insideDeprecatedDeclaration(r.id))
    .map(r => lineOf(sf, r.id))
}

/** The nearest enclosing function-like node's own parameter names. */
function enclosingParams(n: ts.Node): ReadonlySet<string> {
  for (let p: ts.Node | undefined = n.parent; p; p = p.parent)
    if (ts.isFunctionLike(p))
      return new Set(p.parameters.flatMap(q => (ts.isIdentifier(q.name) ? [q.name.text] : [])))
  return new Set()
}

/** Explicit-polarity rule: a polarity-typed reader call whose last argument is neither a literal nor a forwarded parameter. */
export function computedPolarityCalls(sf: ts.SourceFile): number[] {
  const out: number[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n) && n.arguments.length >= 2) {
      const name = nameOf(n.expression)
      if (name !== null && POLARITY_TYPED_READERS.has(name)) {
        const arg = unwrapExpression(n.arguments[n.arguments.length - 1]!)
        const literal = ts.isStringLiteralLike(arg) && POLARITIES.has(arg.text)
        const forwarded = ts.isIdentifier(arg) && enclosingParams(n).has(arg.text)
        if (!literal && !forwarded) out.push(lineOf(sf, n))
      }
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

/** Clean: an adopter reading the sealed reading by literal polarity, a forwarding wrapper and a deprecated body. */
export const CLEAN_ENVELOPE = [
  "import { envelopeReadingAdmits, isStructuredFailure, readEnvelope } from '../support/protocol-state-arms-view.ts'",
  "import { statusReadingAdmits } from '../support/typed-outcome.ts'",
  '/** @deprecated Hop 2: isStructuredFailure(json) stays legal inside the wrapper itself. */',
  'export const isAccepted = ex => ex.status === 200 && !isStructuredFailure(ex.responseJson)',
  'export function accepted(ex, polarity) {',
  '  return statusReadingAdmits(ex.reading, polarity) && envelopeReadingAdmits(readEnvelope(ex.json), polarity)',
  '}',
  "export const credited = ex => accepted(ex, 'credit')",
  "export const vetoes = ex => envelopeReadingAdmits(readEnvelope(ex.json), 'veto')",
  'export { isStructuredFailure }',
  '',
].join('\n')
/** Violating: an adopter reading a deprecated boolean, and polarity-typed reads asked a computed polarity. */
export const VIOLATING_ENVELOPE = [
  "import { envelopeReadingAdmits, readEnvelope } from '../support/protocol-state-arms-view.ts'",
  "export const sealed = ex => envelopeReadingAdmits(readEnvelope(ex.json), 'credit')",
  'export const stale = ex => !H.isStructuredFailure(ex.json) // bare',
  'export const partial = ex => failureServesPartialData(ex.json) // bare',
  'export const legacy = xs => xs.filter(H.isAccepted) // bare',
  "const mode = globalThis.side ? 'credit' : 'veto'",
  'export const computed = ex => envelopeReadingAdmits(readEnvelope(ex.json), mode) // bare',
  'export function captured(ex) {',
  "  const p = ex.side === 'probe' ? 'credit' : 'veto'",
  '  return servesSubstantive(ex, p) // bare',
  '}',
  '',
].join('\n')
