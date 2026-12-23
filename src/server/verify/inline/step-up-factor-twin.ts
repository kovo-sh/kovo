/**
 * Host attestation of the `step_up_bypass` factor tags (`layer: verify`). The kernel trusts the wrong-factor control's
 * `stepUpFactor: 'invalid'` and the probe's `'omitted'`, so those tags are never relayed from script role tags: they
 * hold only when the recorded wire shows the control IS the probe's own request plus extra factor field(s). Same
 * method, path and non-framing header names; every probe query / decoded body leaf present unchanged (leaf paths encode
 * the container kind, so an array re-sent as an index-keyed object is a difference); and the presented factor is EITHER
 * exactly one extra non-empty scalar field the probe omits (a named body field outside any array, or a query parameter
 * the probe never sends) OR exactly one factor header (absent or empty on the probe, non-empty on the control) with
 * query / body unchanged. A factor header is never a principal credential (the
 * kernel's exact forwarding vocabulary plus the names the broker attested on either arm's wire, no name stems) nor an
 * anti-forgery / request-shaping header (`core/http/credential-headers.ts`), and it is a factor only when the target's
 * own refusal challenges for it ({@link refusalChallengesCarrier}): a refused tenant selector (`X-Team-Id`) is the same
 * request shape, so a header name alone proves no factor gate. A refusal of any other request (malformed body, a
 * dropped probe field, an added conditional header) is not a factor refusal, so attestation fails closed.
 */
import { isNonCredentialShapingHeader } from '../../core/http/credential-headers.ts'
import { headerCI } from '../../core/http/header-read.ts'
import type { WireCredentialProvenance } from '../../core/ports/kernel-host-ports.ts'
import { safeJsonParse } from '../../core/ports/store-primitives.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { assertNever } from '../../run-status.ts'
import {
  exchangeAuthHeaderPredicate,
  isMaskedWireValue,
} from '../../kernel/support/request-credentials.ts'
import { decodeFormBody, requestMediaTypeOf } from './race-twin-request-identity.ts'

/** The recorded wire the attestation reads (nothing script-declared). */
type Fact = Readonly<
  Pick<
    HostExchangeFact,
    'method' | 'pathAndQuery' | 'requestHeaders' | 'rawRequestBody' | 'responseHeaders'
  > & {
    /** Broker-attested auth header names on this wire (absent = none attested). */
    wireCredentialProvenance?: Readonly<Pick<WireCredentialProvenance, 'headerNames'>>
  }
>

export const STEP_UP_FACTOR_TWIN_GAP =
  "role:'wrongFactor' must be the role:'probe' request plus the wrong factor: same method, path and headers, every " +
  'probe query / body field unchanged (same container types), and exactly one extra non-empty factor field the ' +
  'probe omits (a named JSON / form body field outside any array, or a new query parameter) or one non-credential ' +
  'factor header the probe omits or sends empty, which counts only when the wrongFactor refusal itself challenges for ' +
  'it with a response header of the same name (e.g. `X-OTP: required`) that the probe response does not carry; a refusal of any other request (malformed body, missing or ' +
  'retyped field, added array element, added auth / CSRF / conditional header) never attests the factor'

/** Body framing headers: they follow the body bytes, so a factor field may change them. */
const isFramingHeader = (lowerName: string): boolean =>
  lowerName === 'content-length' || lowerName === 'content-type'

const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

const splitPathAndQuery = (f: Fact): readonly [string, string] => {
  const q = f.pathAndQuery.indexOf('?')
  return q < 0 ? [f.pathAndQuery, ''] : [f.pathAndQuery.slice(0, q), f.pathAndQuery.slice(q + 1)]
}

const pointerSegment = (k: string): string => k.replaceAll('~', '~0').replaceAll('/', '~1')

/** Body path segments carry their container kind: `o:<key>` for an object key, `a:<index>` for an array index. */
const keySegment = (k: string): string => `o:${pointerSegment(k)}`
const indexSegment = (i: number): string => `a:${i}`

/** Decoded request body (`{}` when empty); `null` = a body that does not decode to a JSON / form object. */
function decodedBody(f: Fact): Readonly<Record<string, unknown>> | null {
  const raw = f.rawRequestBody ?? ''
  if (raw === '') return {}
  const body =
    requestMediaTypeOf(f.requestHeaders) === 'application/x-www-form-urlencoded'
      ? decodeFormBody(raw)
      : safeJsonParse<unknown>(raw, undefined)
  return isRecord(body) ? body : null
}

/**
 * Carrier leaves of a request: `q/<name>/<i>` query values plus `b/<segment>...` decoded body leaves whose segments
 * encode the container kind (`{"0":x}` and `[x]` never share a path; nested empty objects and arrays are leaves too, so
 * a container change is a difference). Iterative: nesting depth never throws.
 */
function carrierLeaves(f: Fact): Map<string, unknown> | null {
  const body = decodedBody(f)
  if (body === null) return null
  const out = new Map<string, unknown>()
  const query = new URLSearchParams(splitPathAndQuery(f)[1])
  for (const k of new Set(query.keys()))
    query.getAll(k).forEach((v, i) => out.set(`q/${pointerSegment(k)}/${i}`, v))
  const stack = Object.entries(body).map(([k, x]): [string, unknown] => [`b/${keySegment(k)}`, x])
  for (let next = stack.pop(); next; next = stack.pop()) {
    const [at, v] = next
    const entries = Array.isArray(v) ? v.map((x, i) => [indexSegment(i), x] as const) : null
    const fields =
      entries ??
      (isRecord(v) ? Object.entries(v).map(([k, x]) => [keySegment(k), x] as const) : null)
    if (fields === null || fields.length === 0) out.set(at, v)
    else for (const [seg, x] of fields) stack.push([`${at}/${seg}`, x])
  }
  return out
}

/**
 * A leaf `wrong` adds is a named factor field only when it creates no new element in a probe container: a body field
 * reached through object keys alone (an added array element is a list change), or the first value of a query parameter
 * the probe never sends (an extra repeat of a probe parameter is a list change).
 */
function isAddedFieldLeaf(path: string, probeLeaves: ReadonlyMap<string, unknown>): boolean {
  const [carrier, ...segments] = path.split('/')
  if (carrier === 'b') return segments.every(s => s.startsWith('o:'))
  const [name, index] = segments
  return index === '0' && ![...probeLeaves.keys()].some(k => k.startsWith(`q/${name}/`))
}

const headerNames = (f: Fact): ReadonlySet<string> =>
  new Set(
    Object.keys(f.requestHeaders)
      .map(k => k.toLowerCase())
      .filter(k => !isFramingHeader(k)),
  )

/** Case-insensitive request header lookup over the recorded wire (`''` when absent). */
const headerValue = (f: Fact, lower: string): string => headerCI(f.requestHeaders, lower)

/** A presented factor value: a non-empty string or a finite number. */
const isFactorValue = (v: unknown): boolean =>
  (typeof v === 'string' && v.trim() !== '') || (typeof v === 'number' && Number.isFinite(v))

/**
 * A header that may carry a step-up factor: never anti-forgery / request-shaping, and never a principal credential on
 * either arm (`exchangeAuthHeaderPredicate` over that arm's broker-attested header names; exact names, no stems).
 */
const isFactorCarrierHeader = (lower: string, ...arms: readonly Fact[]): boolean =>
  !isNonCredentialShapingHeader(lower) &&
  arms.every(
    f =>
      !exchangeAuthHeaderPredicate({
        attestedAuthHeaders: f.wireCredentialProvenance?.headerNames ?? [],
      })(lower),
  )

/**
 * The route-gate proof of a header-carried factor: the refusal of `wrong` answers with a challenge field of the
 * carrier's own name (`X-OTP: required; app`), which the accepted probe's response does not carry. A refused tenant or
 * mode selector gets no such challenge. Never a challenge: an echo of the presented value, a masked value, or a field
 * the route also stamps on the probe's response (a resolved-tenant header). Without it the pair reads the same as a
 * selector refusal, so it fails closed.
 */
function refusalChallengesCarrier(wrong: Fact, probe: Fact, lower: string): boolean {
  const [challenge, presented] = [headerCI(wrong.responseHeaders, lower), headerValue(wrong, lower)]
  if (challenge === '' || [challenge, presented].some(isMaskedWireValue)) return false
  if (Object.keys(probe.responseHeaders).some(k => k.trim().toLowerCase() === lower)) return false
  return !challenge.toLowerCase().includes(presented.toLowerCase())
}

/**
 * Non-framing headers `wrong` presents with a non-empty value that `probe` omits or sends empty; `null` when `probe`
 * sends a header `wrong` drops (a dropped probe header is never a factor presentation).
 */
function presentedHeaders(wrong: Fact, probe: Fact): readonly string[] | null {
  const [wh, ph] = [headerNames(wrong), headerNames(probe)]
  if ([...ph].some(k => !wh.has(k))) return null
  return [...wh].filter(
    k => isFactorValue(headerValue(wrong, k)) && !isFactorValue(headerValue(probe, k)),
  )
}

/**
 * Residual factor on the probe: the twin attests omission only in the carrier `wrong` adds, so a probe that already
 * presents a factor elsewhere (a factor-capable header, or a query / body leaf in the wrong factor's format) explains
 * its own acceptance (an app reading several carriers, or a strict schema refusing the added key). Fail closed: any
 * non-empty factor-capable probe header, or any probe leaf whose scalar text has the wrong factor's length.
 */
function probePresentsResidualFactor(
  wrong: Fact,
  probe: Fact,
  probeLeaves: ReadonlyMap<string, unknown>,
  factor: unknown,
): boolean {
  if (
    [...headerNames(probe)].some(
      k => isFactorValue(headerValue(probe, k)) && isFactorCarrierHeader(k, wrong, probe),
    )
  )
    return true
  const width = String(factor).trim().length
  return [...probeLeaves.values()].some(v => isFactorValue(v) && String(v).trim().length === width)
}

/**
 * The wire-attested factor carrier of a `wrong` / `probe` twin: `unattested` (not the probe's factor twin), a `field`
 * (one added query / body leaf), or one lowercase factor `header` the probe omits or sends empty. The `header` name is
 * the custody the kernel reads as the control's one attested extra carrier (`ProtocolReadArm.attestedFactorHeaders`).
 */
type StepUpFactorTwin =
  | { readonly kind: 'unattested' }
  | { readonly kind: 'field' }
  | { readonly kind: 'header'; readonly name: string }

const UNATTESTED: StepUpFactorTwin = Object.freeze({ kind: 'unattested' })

/**
 * {@link StepUpFactorTwin} of `wrong` against `probe`: attested iff the wire shows `wrong` presented a factor that
 * `probe` omitted, and that is their only difference.
 */
export function stepUpFactorTwinOf(wrong: Fact, probe: Fact): StepUpFactorTwin {
  if (wrong.method.toUpperCase() !== probe.method.toUpperCase()) return UNATTESTED
  if (splitPathAndQuery(wrong)[0] !== splitPathAndQuery(probe)[0]) return UNATTESTED
  const presented = presentedHeaders(wrong, probe)
  if (presented === null || presented.length > 1) return UNATTESTED
  const [wh, ph] = [headerNames(wrong), headerNames(probe)]
  const added = [...wh].filter(k => !ph.has(k))
  if (added.some(k => !presented.includes(k))) return UNATTESTED
  const bodied = [wrong, probe].every(f => (f.rawRequestBody ?? '') !== '')
  if (
    bodied &&
    requestMediaTypeOf(wrong.requestHeaders) !== requestMediaTypeOf(probe.requestHeaders)
  )
    return UNATTESTED
  const [w, p] = [carrierLeaves(wrong), carrierLeaves(probe)]
  if (!w || !p) return UNATTESTED
  for (const [k, v] of p)
    if (!w.has(k) || JSON.stringify(w.get(k)) !== JSON.stringify(v)) return UNATTESTED
  const factor = [...w].filter(([k]) => !p.has(k))
  const [header] = presented
  const values = header !== undefined ? [headerValue(wrong, header)] : factor.map(([, v]) => v)
  if (values.some(v => probePresentsResidualFactor(wrong, probe, p, v))) return UNATTESTED
  if (header !== undefined)
    return factor.length === 0 &&
      isFactorCarrierHeader(header, wrong, probe) &&
      refusalChallengesCarrier(wrong, probe, header)
      ? { kind: 'header', name: header }
      : UNATTESTED
  return factor.length === 1 && factor.every(([k, v]) => isFactorValue(v) && isAddedFieldLeaf(k, p))
    ? { kind: 'field' }
    : UNATTESTED
}

/** A wire-attested factor twin (a `field` or one `header` carrier). */
type AttestedStepUpFactorTwin = Exclude<StepUpFactorTwin, { readonly kind: 'unattested' }>

/** Host factor tag of one step-up arm: the attested wrong-factor control, the factorless probe, or untagged. */
export type StepUpFactorTag =
  | { readonly kind: 'untagged' }
  | { readonly kind: 'omitted' }
  | { readonly kind: 'invalid'; readonly twin: AttestedStepUpFactorTwin }

export const UNTAGGED_STEP_UP_ARM: StepUpFactorTag = Object.freeze({ kind: 'untagged' })

/**
 * The kernel arm fields one host factor tag stamps: `stepUpFactor`, plus a header twin's one attested factor carrier
 * (`attestedFactorHeaders`, the only extra header the kernel lets that denied control add beside the probe's).
 */
export function stepUpFactorFields(tag: StepUpFactorTag): {
  readonly stepUpFactor?: 'invalid' | 'omitted'
  readonly attestedFactorHeaders?: readonly string[]
} {
  switch (tag.kind) {
    case 'untagged':
      return {}
    case 'omitted':
      return { stepUpFactor: 'omitted' }
    case 'invalid':
      return tag.twin.kind === 'header'
        ? { stepUpFactor: 'invalid', attestedFactorHeaders: [tag.twin.name] }
        : { stepUpFactor: 'invalid' }
    default:
      return assertNever(tag, 'step-up factor tag')
  }
}
