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
 * anti-forgery / request-shaping header (`core/http/credential-headers.ts`). Either carrier is a factor only when the
 * target itself shows it ({@link FactorAttestation}): its refusal challenges for the carrier by name
 * ({@link refusalChallengesCarrier}), or it accepts the persona's valid code there and refused a wrong one
 * ({@link hostCodesContrast}). A refused tenant selector
 * (`X-Team-Id`, `{"teamId":"t-999"}`) is the same request shape, so a carrier name alone proves no factor gate. A refusal of any other request (malformed body, a
 * dropped probe field, an added conditional header) is not a factor refusal, so attestation fails closed.
 */
import { isNonCredentialShapingHeader } from '../../core/http/credential-headers.ts'
import { hasMediaType, headerCI } from '../../core/http/header-read.ts'
import type { WireCredentialProvenance } from '../../core/ports/kernel-host-ports.ts'
import {
  hasRecordedRequestPlane,
  type HostExchangeFact,
  type WithRecordedRequestPlane,
} from '../../host-fact-log.ts'
import { requestPayloadOf } from '../../protocol/wire-payload.ts'
import { assertNever } from '../../run-status.ts'
import { namedChallengeOf } from '../../kernel/support/factor-challenge.ts'
import {
  exchangeAuthHeaderPredicate,
  isMaskedWireValue,
} from '../../kernel/support/request-credentials.ts'
import { decodeFormBody, requestMediaTypeOf } from './race-twin-request-identity.ts'

/** The recorded wire the attestation reads (nothing script-declared). */
type FactInput = Readonly<
  Pick<
    HostExchangeFact,
    'method' | 'pathAndQuery' | 'requestHeaders' | 'rawRequestBody' | 'responseHeaders'
  > & {
    /** Broker-attested auth header names on this wire (absent = none attested). */
    wireCredentialProvenance?: Readonly<Pick<WireCredentialProvenance, 'headerNames'>>
  }
>
/** A twin arm whose request header plane was recorded (the only arm the attestation reads). */
type Fact = WithRecordedRequestPlane<FactInput>

export const STEP_UP_FACTOR_TWIN_GAP =
  "role:'wrongFactor' must be the role:'probe' request plus the wrong factor: same method, path and headers, every " +
  'probe query / body field unchanged (same container types), and exactly one extra non-empty factor field the ' +
  'probe omits (a named JSON / form body field outside any array, or a new query parameter) or one non-credential ' +
  'factor header the probe omits or sends empty. Either one counts only when the wrongFactor refusal itself challenges ' +
  'for it with a response header of the same name (`X-OTP: required` for header X-OTP, `otp: required` for field otp) ' +
  'that is no echo of the sent value and that the probe response does not carry, or (session_elevation only) when the ' +
  "host's own codes tell it apart: send kovo.mint('stepUpFactor', { persona, decoy: true }) as the wrongFactor code " +
  'and, after afterRead, repeat beforeRead > probe > afterRead on a new kovo.jar() with the valid ' +
  "kovo.mint('stepUpFactor', { persona }) code in that field, sent nowhere else; a refused selector field (a team or " +
  'tenant id) is not a factor, and a refusal of any other request (malformed body, missing or ' +
  'retyped field, added array element, added auth / CSRF / conditional header) never attests the factor. ' +
  'A target that hands the code out (session_elevation only): the probe may send, in the field of the wrong code, the ' +
  'code that the answer to an earlier kovo.users.anon request of this round issued; that request may send only the ' +
  'account identifier, in the field where the wrongFactor request names the account, and no headers of its own'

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

/**
 * Decoded request body (`{}` when empty); `null` = a body with no single JSON / form object reading (a repeated JSON key
 * or a malformed form escape included: a last-wins or lenient fold could hide a second difference between the arms).
 */
function decodedBody(f: Fact): Readonly<Record<string, unknown>> | null {
  const raw = f.rawRequestBody ?? ''
  if (raw === '') return {}
  if (hasMediaType(f.requestHeaders, 'application/x-www-form-urlencoded'))
    return decodeFormBody(raw)
  const payload = requestPayloadOf(raw)
  return payload.kind === 'json_unique' && isRecord(payload.wire.value) ? payload.wire.value : null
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

/** The field name of an added leaf ({@link isAddedFieldLeaf}): its query parameter or innermost object key. */
function addedFieldName(path: string): string {
  const [carrier, ...segments] = path.split('/')
  const segment = carrier === 'b' ? (segments.at(-1) ?? '').slice('o:'.length) : (segments[0] ?? '')
  return segment.replaceAll('~1', '/').replaceAll('~0', '~')
}

/**
 * The RFC 6901 pointer of an added body leaf ({@link isAddedFieldLeaf}: object keys only, already pointer-escaped);
 * `null` for a query parameter (the kernel binds the query plane exactly, so a query factor never binds there).
 */
function addedFieldPointer(path: string): string | null {
  const [carrier, ...segments] = path.split('/')
  return carrier === 'b' ? `/${segments.map(s => s.slice('o:'.length)).join('/')}` : null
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
 * Response fields HTTP itself defines: a refusal carries them for the protocol's own reasons (`Location` on a login
 * redirect, `Retry-After` on a throttle), so one sharing a body field's name is never a challenge for that field.
 */
// @syntactic-regex: wire-grammar RFC 9110 §7-§15, RFC 9111 §5, RFC 9112, RFC 8288, RFC 6265: response field names
const PROTOCOL_RESPONSE_FIELDS: ReadonlySet<string> = new Set([
  'accept-ranges',
  'age',
  'allow',
  'cache-control',
  'connection',
  'content-encoding',
  'content-language',
  'content-length',
  'content-location',
  'content-range',
  'content-type',
  'date',
  'etag',
  'expires',
  'keep-alive',
  'last-modified',
  'link',
  'location',
  'pragma',
  'proxy-authenticate',
  'retry-after',
  'server',
  'set-cookie',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'vary',
  'via',
  'warning',
  'www-authenticate',
])

/** Echo comparison: caseless, digit runs by numeric value (no leading zeros), punctuation ignored. */
const ECHO_COLLATOR = new Intl.Collator('en', {
  usage: 'search',
  sensitivity: 'accent',
  numeric: true,
  ignorePunctuation: true,
})

// @syntactic-regex: wire-grammar RFC 9110 §5.6 (whitespace, list, parameter and quoted-string delimiters)
const FIELD_VALUE_DELIMITERS = /[\s;,="]+/

/**
 * Whether `challenge` restates the `presented` value: verbatim inside it, or as the whole field or one of its tokens
 * once the server normalized it (`00042` answered `42`, `T_999` answered `t-999`).
 */
function echoesPresented(challenge: string, presented: string): boolean {
  if (challenge.toLowerCase().includes(presented.toLowerCase())) return true
  return [challenge, ...challenge.split(FIELD_VALUE_DELIMITERS)].some(
    token =>
      token !== '' &&
      (ECHO_COLLATOR.compare(token, presented) === 0 || Number(token) === Number(presented)),
  )
}

/**
 * The route-gate proof of a presented factor: the refusal of `wrong` answers with a challenge field of the carrier's
 * own name (`X-OTP: required; app` for that header, `otp: required` for that body / query field), which the accepted
 * probe's response does not carry. A refused tenant or mode selector gets no such challenge. Never a challenge: an
 * echo of the presented value (also normalized), a masked value, a field HTTP itself defines, or a field the route
 * also stamps on the probe's response (a resolved-tenant header). A response body naming the field is no challenge
 * either: a validation error names a refused selector the same way. Without it the pair reads the same as a selector
 * refusal, so it fails closed.
 */
function refusalChallengesCarrier(
  wrong: Fact,
  probe: Fact,
  carrier: { readonly name: string; readonly presented: string },
): boolean {
  const presented = carrier.presented.trim()
  const name = carrier.name.trim().toLowerCase()
  if (PROTOCOL_RESPONSE_FIELDS.has(name) || isMaskedWireValue(presented)) return false
  const challenge = namedChallengeOf(wrong.responseHeaders, probe.responseHeaders, name)
  if (challenge === null) return false
  return !echoesPresented(challenge, presented)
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
  /** `bodyPointer`: the added body field's RFC 6901 pointer (`ProtocolReadArm.attestedFactorFields`); `null` = query. */
  | { readonly kind: 'field'; readonly bodyPointer: string | null }
  | { readonly kind: 'header'; readonly name: string }

const UNATTESTED: StepUpFactorTwin = Object.freeze({ kind: 'unattested' })

/** The codes the host put on the wire for one persona's enrolled factor, by validity (never script values). */
export interface HostFactorCodes {
  readonly decoy: ReadonlySet<string>
  readonly derived: ReadonlySet<string>
}

/**
 * What shows that the added carrier is a factor gate:
 *  - `named_challenge`: the refusal of `wrong` names the carrier in a response header;
 *  - `host_code_contrast`: `wrong` sent a host-drawn wrong code there, and `valid`, the same request with the persona's
 *    valid code there, was accepted. The caller proves the acceptance, and that `valid` was sent after the probe.
 */
export type FactorAttestation =
  | { readonly kind: 'named_challenge' }
  | {
      readonly kind: 'host_code_contrast'
      readonly valid: FactInput
      readonly codes: HostFactorCodes
    }

const NAMED_CHALLENGE: FactorAttestation = Object.freeze({ kind: 'named_challenge' })

/** The one carrier an arm adds to the probe's request, and the value it sends there. */
type AddedCarrier = {
  readonly name: string
  readonly presented: string
  readonly twin: AttestedStepUpFactorTwin
}

/**
 * Whether the wrong code and the valid code of one factor rode the same carrier. Both are random codes of one format, so
 * a selector (a team or tenant id) cannot refuse the one and accept the other.
 */
function hostCodesContrast(
  wrong: AddedCarrier,
  probe: Fact,
  { valid, codes }: Extract<FactorAttestation, { readonly kind: 'host_code_contrast' }>,
): boolean {
  if (!hasRecordedRequestPlane(valid)) return false
  const accepted = addedCarrierOf(valid, probe)
  return (
    accepted !== null &&
    accepted.name === wrong.name &&
    JSON.stringify(accepted.twin) === JSON.stringify(wrong.twin) &&
    codes.decoy.has(wrong.presented) &&
    codes.derived.has(accepted.presented)
  )
}

/**
 * {@link StepUpFactorTwin} of `wrong` against `probe`: attested iff the wire shows `wrong` presented a factor that
 * `probe` omitted, and that is their only difference.
 */
export function stepUpFactorTwinOf(
  wrong: FactInput,
  probe: FactInput,
  attestation: FactorAttestation = NAMED_CHALLENGE,
): StepUpFactorTwin {
  // systemic-7f3a7c1298: an unrecorded request header plane never attests a factor twin.
  if (!hasRecordedRequestPlane(wrong) || !hasRecordedRequestPlane(probe)) return UNATTESTED
  const carrier = addedCarrierOf(wrong, probe)
  if (carrier === null) return UNATTESTED
  switch (attestation.kind) {
    case 'named_challenge':
      return refusalChallengesCarrier(wrong, probe, carrier) ? carrier.twin : UNATTESTED
    case 'host_code_contrast':
      return hostCodesContrast(carrier, probe, attestation) ? carrier.twin : UNATTESTED
    default:
      return assertNever(attestation, 'factor attestation')
  }
}

/** The body field where the probe sent a code of its own, and that code. */
interface ReplacedFactor {
  readonly twin: Extract<AttestedStepUpFactorTwin, { readonly kind: 'field' }>
  readonly path: readonly string[]
  readonly code: string
}

/** The headers a twin must repeat with their values (the body bytes set the framing ones). */
const boundHeaders = (f: Fact): string =>
  JSON.stringify([...headerNames(f)].sort().map(k => [k, headerValue(f, k)]))

/**
 * The factor field of a login probe that sends some other code there: `wrong`, `probe` and `valid` are one request but
 * for the value of one body field, which held a wrong code of the host (refused), the probe's code, and the user's valid
 * code (accepted). The two host codes show that the field is the factor gate, exactly as in {@link hostCodesContrast};
 * a form token or a tenant selector in that field would not accept the user's own code. `null` = anything else.
 */
export function replacedFactorOf(
  wrong: FactInput,
  probe: FactInput,
  { valid, codes }: Extract<FactorAttestation, { readonly kind: 'host_code_contrast' }>,
): ReplacedFactor | null {
  if (!hasRecordedRequestPlane(wrong) || !hasRecordedRequestPlane(probe)) return null
  if (!hasRecordedRequestPlane(valid)) return null
  const shapeOf = (f: Fact): string =>
    JSON.stringify([
      f.method.toUpperCase(),
      f.pathAndQuery,
      requestMediaTypeOf(f.requestHeaders),
      boundHeaders(f),
    ])
  if (new Set([wrong, probe, valid].map(shapeOf)).size !== 1) return null
  const [w, p, v] = [carrierLeaves(wrong), carrierLeaves(probe), carrierLeaves(valid)]
  if (!w || !p || !v || w.size !== p.size || v.size !== p.size) return null
  const same = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b)
  const moved = [...p.keys()].filter(
    k => !w.has(k) || !v.has(k) || !same(w.get(k), p.get(k)) || !same(v.get(k), p.get(k)),
  )
  const [at, ...others] = moved
  if (at === undefined || others.length > 0) return null
  const [carrier, ...segments] = at.split('/')
  const bodyPointer = addedFieldPointer(at)
  if (carrier !== 'b' || bodyPointer === null || !segments.every(s => s.startsWith('o:')))
    return null
  const code = p.get(at)
  if (!isFactorValue(code)) return null
  if (!codes.decoy.has(String(w.get(at))) || !codes.derived.has(String(v.get(at)))) return null
  return {
    twin: { kind: 'field', bodyPointer },
    path: segments.map(s => s.slice('o:'.length).replaceAll('~1', '/').replaceAll('~0', '~')),
    code: String(code).trim(),
  }
}

/** The one factor-capable carrier `wrong` adds to `probe`'s otherwise unchanged request; `null` = any other difference. */
function addedCarrierOf(wrong: Fact, probe: Fact): AddedCarrier | null {
  if (wrong.method.toUpperCase() !== probe.method.toUpperCase()) return null
  if (splitPathAndQuery(wrong)[0] !== splitPathAndQuery(probe)[0]) return null
  const presented = presentedHeaders(wrong, probe)
  if (presented === null || presented.length > 1) return null
  const [wh, ph] = [headerNames(wrong), headerNames(probe)]
  const added = [...wh].filter(k => !ph.has(k))
  if (added.some(k => !presented.includes(k))) return null
  const bodied = [wrong, probe].every(f => (f.rawRequestBody ?? '') !== '')
  if (
    bodied &&
    requestMediaTypeOf(wrong.requestHeaders) !== requestMediaTypeOf(probe.requestHeaders)
  )
    return null
  const [w, p] = [carrierLeaves(wrong), carrierLeaves(probe)]
  if (!w || !p) return null
  for (const [k, v] of p)
    if (!w.has(k) || JSON.stringify(w.get(k)) !== JSON.stringify(v)) return null
  const factor = [...w].filter(([k]) => !p.has(k))
  const [header] = presented
  const values = header !== undefined ? [headerValue(wrong, header)] : factor.map(([, v]) => v)
  if (values.some(v => probePresentsResidualFactor(wrong, probe, p, v))) return null
  if (header !== undefined) {
    if (factor.length > 0 || !isFactorCarrierHeader(header, wrong, probe)) return null
    const twin = { kind: 'header', name: header } as const
    return { name: header, presented: headerValue(wrong, header), twin }
  }
  const [leaf, ...others] = factor
  if (leaf === undefined || others.length > 0) return null
  const [path, value] = leaf
  if (!isFactorValue(value) || !isAddedFieldLeaf(path, p)) return null
  const twin = { kind: 'field', bodyPointer: addedFieldPointer(path) } as const
  return { name: addedFieldName(path), presented: String(value), twin }
}

/**
 * Whether `request`, sent to another action, presents no code: nothing in it could be the factor that `wrong` adds to
 * `probe` ({@link probePresentsResidualFactor}). An unrecorded or undecodable request is never read as sending none.
 */
export function sendsNoFactor(request: FactInput, wrong: FactInput, probe: FactInput): boolean {
  if (![request, wrong, probe].every(hasRecordedRequestPlane)) return false
  const [r, w] = [request as Fact, wrong as Fact]
  const carrier = addedCarrierOf(w, probe as Fact)
  const leaves = carrierLeaves(r)
  if (carrier === null || leaves === null) return false
  return !probePresentsResidualFactor(w, r, leaves, carrier.presented)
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
  readonly attestedFactorFields?: readonly string[]
} {
  switch (tag.kind) {
    case 'untagged':
      return {}
    case 'omitted':
      return { stepUpFactor: 'omitted' }
    case 'invalid':
      if (tag.twin.kind === 'header')
        return { stepUpFactor: 'invalid', attestedFactorHeaders: [tag.twin.name] }
      return tag.twin.bodyPointer === null
        ? { stepUpFactor: 'invalid' }
        : { stepUpFactor: 'invalid', attestedFactorFields: [tag.twin.bodyPointer] }
    default:
      return assertNever(tag, 'step-up factor tag')
  }
}
