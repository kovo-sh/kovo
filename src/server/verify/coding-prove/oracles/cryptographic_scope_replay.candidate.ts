/**
 * `cryptographic_scope_replay` universal candidate (kernel v8 family; auto-discovered, `oracle-module-contract.ts`
 * `UniversalRoleSlots`): a bare `kovo-run --prove` round settles it through its declared terminal path when its
 * `kovo.setup(minted)`, `kovo.control(tampered)` and `kovo.probe(replay)` blocks marked
 *   - a `setup` (or the exchange bound `sourceValidIssuance`) whose recorded response issued a signed carrier value its
 *     own request never sent,
 *   - a `probe` presenting exactly that issued value at some request carrier position (query parameter, path segment
 *     or header credential), sent after the setup (a path segment that only names a row, `/items/7048323`, is an
 *     object address and no signed carrier: `isObjectAddress`), and
 *   - a `control` (or the exchange bound `tamperedSignatureControl`) on the same method presenting a DIFFERENT value the
 *     setup never issued at that same position.
 * Byte equality of the recorded wire values only (the carrier digests the kernel re-derives): never a name, a
 * wordlist or a verdict. The untouched kernel (`evaluateCryptographicScopeReplay`) then judges the three arms under
 * their kernel role fields (`roleSlots`), e.g. a tampered arm the server accepted rejects
 * `signature_verification_not_enforced_decoy`.
 */
import { isOpaqueDerivedTokenValue } from '../../../boundary/custody/derived-needle-gate.ts'
import { isOrdinalSegment } from '../../../core/url/id-segment-shape.ts'
import type { RouteCanSettle, UniversalRoleSlots } from '../oracle-module-contract.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import { soleArm, unwitnessed } from '../prove-sealed-round-facts.ts'

/** Marked arm -> the family's kernel role field (`oracle-spec-v8-rows.ts` `CRYPTOGRAPHIC_SCOPE_REPLAY_ROWS`). */
export const roleSlots: UniversalRoleSlots = {
  setup: 'sourceValidIssuance',
  control: 'tamperedSignatureControl',
  probe: 'replayedAcceptance',
}

/** Every non-empty value a request carries, keyed by carrier position (`q:` query, `p:` path segment, `h:` header). */
function carrierValues(ex: RecordedProveExchange): ReadonlyMap<string, readonly string[]> {
  const out = new Map<string, readonly string[]>()
  // An unparseable recorded URL carries no query / path position (fail closed: fewer carriers, never a guess).
  const url = URL.parse(ex.rawRequestUrl, ex.origin)
  for (const [k, v] of url?.searchParams ?? []) out.set(`q:${k}`, [v, encodeURIComponent(v)])
  const segments = url === null ? [] : url.pathname.split('/')
  segments.forEach((seg, i) => out.set(`p:${i}`, [seg]))
  for (const [k, v] of Object.entries(ex.rawRequestHeaders)) {
    // RFC 9110 credentials: `<auth-scheme> <token68>` carries its issued token after the scheme.
    const parts = v.trim().split(' ')
    out.set(`h:${k.toLowerCase()}`, [v, ...(parts.length === 2 ? [parts[1]!] : [])])
  }
  for (const [k, vs] of out) {
    const kept = vs.filter(v => v.length > 0)
    if (kept.length === 0) out.delete(k)
    else out.set(k, kept)
  }
  return out
}

/** Whether the setup's recorded response issued `v` (in its body or a header) and its own request never sent it. */
function issuedBy(setup: RecordedProveExchange, v: string): boolean {
  const sent =
    setup.rawRequestUrl.includes(v) ||
    (setup.rawRequestBody ?? '').includes(v) ||
    Object.values(setup.rawRequestHeaders).some(h => h.includes(v))
  if (sent) return false
  return (
    setup.responseBody.includes(v) || Object.values(setup.responseHeaders).some(h => h.includes(v))
  )
}

/**
 * A path segment that addresses an object and can hold no signature: a counter, or plain words (a slug). Any other shape
 * (a JWT, an HMAC, a random share token, a UUID) may be the signed carrier itself, so it stays one.
 */
const isObjectAddress = (pos: string, v: string): boolean =>
  pos.startsWith('p:') && (isOrdinalSegment(v) || !isOpaqueDerivedTokenValue(v))

/** A carrier position where the probe presents a setup-issued value and the control a different, unissued one. */
function replaysIssuedCarrier(
  setup: RecordedProveExchange,
  control: RecordedProveExchange,
  probe: RecordedProveExchange,
): boolean {
  if (control.method.toUpperCase() !== probe.method.toUpperCase()) return false
  if (!(setup.seq < probe.seq && setup.seq < control.seq)) return false
  const tampered = carrierValues(control)
  for (const [pos, presented] of carrierValues(probe)) {
    // Read off the presented value alone: a control may tamper a token into any text, a number included.
    const issued = presented.filter(v => !isObjectAddress(pos, v) && issuedBy(setup, v))
    if (issued.length === 0) continue
    const other = tampered.get(pos)
    if (other === undefined || other.some(v => presented.includes(v))) continue
    if (!other.some(v => issuedBy(setup, v))) return true
  }
  return false
}

/**
 * Candidate only on an unwitnessed round whose one `kovo.probe` marked an issued-carrier replay. A `setup` thunk that
 * planted no owner canary marks no setup exchange and a tampered twin may be bound by its role, so an arm the call left
 * unmarked is the one exchange holding its kernel role field.
 */
export const canSettle: RouteCanSettle = f => {
  if (!unwitnessed(f) || f.arms.kind === 'none') return false
  const setup = f.arms.setup ?? soleArm(f, roleSlots.setup)
  const control = f.arms.control ?? soleArm(f, roleSlots.control)
  return setup !== null && control !== null && replaysIssuedCarrier(setup, control, f.arms.probe)
}
