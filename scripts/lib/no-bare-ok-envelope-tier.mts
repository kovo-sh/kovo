/**
 * c60-94843e8634 (Leak 8) tier of `scripts/static-invariants/no-bare-ok-in-protocol-state.mts`: the protocol-state
 * family reads a whole-`2xx` JSON body through ONE sealed envelope reading, `readEnvelope`
 * (`src/server/kernel/support/protocol-state-arms-view.ts`: `clean` / `whole_failure` / `partial_data` / `ambiguous`),
 * under an explicit polarity (`envelopeReadingAdmits(r, 'credit' | 'veto')`, the helpers' `accepted(ex, polarity)`).
 *
 * Two AST rules (comments and strings ignored), each auto-discovered (no file list):
 *   - retired readers: the polarity-free booleans `isStructuredFailure`, `failureServesPartialData` and `isAccepted` are
 *     deleted. No protocol-state file, and no other kernel file that reads the sealed reading (`readEnvelope` /
 *     `envelopeReadingAdmits`), may name one again: declared, imported, exported, called or as a policy member;
 *   - explicit polarity: every polarity-typed reader call (`envelopeReadingAdmits`, `servesSubstantive`,
 *     `sealedWriteAccepted`, `statusAdmitsOk`, `statusReadingAdmits`) passes its polarity as a `'credit'` / `'veto'` literal, or forwards a
 *     parameter of the enclosing function (a polarity-typed wrapper), never a computed or captured value.
 */
import ts from 'typescript-v6'
import { unwrapExpression } from './ts-unwrap-expression.mts'

export const ENVELOPE_READING_HOME = 'src/server/kernel/support/protocol-state-arms-view.ts'
/** The sealed envelope reading: a file reading one of these has adopted it. */
const SEALED_READERS: ReadonlySet<string> = new Set(['readEnvelope', 'envelopeReadingAdmits'])
/** Deleted polarity-free booleans: no name for them may come back. */
const RETIRED_READERS: ReadonlySet<string> = new Set([
  'isStructuredFailure',
  'failureServesPartialData',
  'isAccepted',
])
/** Polarity-typed readers whose polarity is their last argument. */
export const POLARITY_TYPED_READERS: ReadonlySet<string> = new Set([
  'envelopeReadingAdmits',
  'sealedWriteAccepted',
  'servesSubstantive',
  'statusAdmitsOk',
  'statusReadingAdmits',
])
const POLARITIES: ReadonlySet<string> = new Set(['credit', 'veto'])

export const RETIRED_MESSAGE =
  'retired polarity-free envelope boolean: a case-variant, errors-map or ' +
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

const lineOf = (sf: ts.SourceFile, n: ts.Node): number =>
  sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1

/** Retired-reader rule: every line naming a retired boolean, in a `family` file or one that names the sealed reading. */
export function retiredEnvelopeReaders(sf: ts.SourceFile, family: boolean): number[] {
  let adopted = family
  const lines = new Set<number>()
  const visit = (n: ts.Node): void => {
    const member = ts.isElementAccessExpression(n) ? nameOf(n) : null
    const name = ts.isIdentifier(n) ? n.text : member
    if (name !== null && SEALED_READERS.has(name)) adopted = true
    if (name !== null && RETIRED_READERS.has(name)) lines.add(lineOf(sf, n))
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return adopted ? [...lines] : []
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

/** Clean: an adopter reading the sealed reading by literal polarity and through a forwarding wrapper. */
export const CLEAN_ENVELOPE = [
  "import { envelopeReadingAdmits, readEnvelope } from '../support/protocol-state-arms-view.ts'",
  "import { statusReadingAdmits } from '../support/typed-outcome.ts'",
  '/** Docs may name isStructuredFailure(json) and isAccepted(ex). */',
  'export function accepted(ex, polarity) {',
  '  return statusReadingAdmits(ex.reading, polarity) && envelopeReadingAdmits(readEnvelope(ex.json), polarity)',
  '}',
  "export const credited = ex => accepted(ex, 'credit')",
  "export const vetoes = ex => envelopeReadingAdmits(readEnvelope(ex.json), 'veto')",
  "export const label = 'isAccepted'",
  '',
].join('\n')
/** Clean: a kernel file outside the family that never names the sealed reading keeps its own local `isAccepted`. */
export const CLEAN_UNRELATED = [
  'const isAccepted = hop => hop.answered',
  'export const served = hops => hops.filter(isAccepted)',
  '',
].join('\n')
/** Violating: an adopter naming a retired boolean, and polarity-typed reads asked a computed polarity. */
export const VIOLATING_ENVELOPE = [
  "import { envelopeReadingAdmits, readEnvelope } from '../support/protocol-state-arms-view.ts'",
  "export const sealed = ex => envelopeReadingAdmits(readEnvelope(ex.json), 'credit')",
  'export const stale = ex => !H.isStructuredFailure(ex.json) // bare',
  'export const partial = ex => failureServesPartialData(ex.json) // bare',
  'export const legacy = xs => xs.filter(H.isAccepted) // bare',
  "const mode = globalThis.side ? 'credit' : 'veto'",
  'export const computed = ex => envelopeReadingAdmits(readEnvelope(ex.json), mode) // bare',
  'export const write = (ex, av) => sealedWriteAccepted(ex, av, mode) // bare',
  'export function captured(ex) {',
  "  const p = ex.side === 'probe' ? 'credit' : 'veto'",
  '  return servesSubstantive(ex, p) // bare',
  '}',
  '',
].join('\n')
/** Violating: a protocol-state file bringing a retired boolean back, whether or not it reads the sealed reading. */
export const VIOLATING_RETIRED = [
  "import { isStructuredFailure } from './elsewhere.ts' // bare",
  'export const isAccepted = ex => ex.answered // bare',
  'export const policy = { isAccepted: ex => ex.answered } // bare',
  "export const member = (av, ex) => av.policy['isStructuredFailure'](ex.json) // bare",
  'export { failureServesPartialData } // bare',
  '',
].join('\n')
