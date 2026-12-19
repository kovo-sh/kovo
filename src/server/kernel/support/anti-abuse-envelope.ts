/**
 * C107 W0 (R3-05, k2): the `anti_abuse_parity` transport-envelope plane. Three pure reads over sealed arms; each only
 * ever admits a confirmation on host-attested wire structure and fails closed (no credit) on any doubt.
 *
 * 1. Typed-code `2xx` denial: a burst arm answering `2xx` counts as an auth failure only when its sealed codec reading
 *    is a denial resting on an exact structured auth-denial code (`AUTH_DENIAL_CODE_KINDS` key). Message phrasing,
 *    status hints and opaque numeric codes (`40022`) never type a denial (C107-SIGNOFF: a). The control must then flip
 *    to a sealed substantive `ok`.
 * 2. Self-churn masking: a burst string leaf that varies is masked only when it churns on both control populations
 *    (every burst response AND the valid control carry it, all values pairwise distinct), keeps an invariant framing
 *    (one length, one punctuation skeleton, no constant alphanumeric position, no decimal numeral: counters, timers,
 *    no decoding to printable text: encoded countdowns), and no value is ever echoed (inside any request, or inside
 *    any other response: challenge nonces).
 *    Masked leaves are dropped from every document before comparing (own members only, `__proto__` included), so
 *    masking only turns `shifted` into `same`.
 * 3. Body-token liveness: a fresh JSON-body token minted on the control, absent from every burst document, unseen in
 *    any earlier wire plane, credits liveness only when a later sealed readback carrying it as its sole credential
 *    answers a substantive `ok` naming the fixed host-attested principal AND the host liveness bracket holds
 *    (`anti-abuse-readback-control.ts`): the negative control (the exact same request with only the token slot
 *    swapped for an unissued shape-alike one) answers a typed credential denial, and the later liveness replay (the
 *    readback resent byte-identical) answers a substantive `ok` naming the same principal. A token-ignoring route (a
 *    public profile, an echo of the principal or a control id in any spelling) answers the control alike, and a
 *    per-client block refuses the liveness replay too, so neither credits: provenance, never spelling enumeration. A
 *    token whose own decoded segments carry the principal (a JWT claim a claims-echo route could replay) never credits.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import {
  attestPrincipalValue,
  type AuthCustodyRoute,
  type ObservedAuthCustodyFacts,
} from '../../core/http/auth-custody-facts.ts'
import { AUTH_DENIAL_CODE_KINDS } from '../../core/http/next-flight.ts'
import { decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import {
  livenessReplaysReadback,
  negativeControlRefuses,
  type ReadbackBracket,
  type ReadbackCredential,
  type TokenReadback,
} from './anti-abuse-readback-control.ts'
import { requestPlaneViewsWitnessAbsence } from './decoded-request-plane.ts'
import { repeatsJsonKey } from './json-leaves.ts'
import { foldSealedOutcome, foldStatus, outcomeAdmits, outcomeIsOk } from './typed-outcome.ts'

type Obj = Record<string, unknown>
const isObj = (v: unknown): v is Obj => v !== null && typeof v === 'object' && !Array.isArray(v)

/** The sealed `2xx` exchange is a codec denial on an exact structured auth-denial code (never prose or a number). */
export function typedEnvelopeDenial(view: EvidenceView, ref: AttestedExchangeRef): boolean {
  const sealed = foldSealedOutcome(view, ref)
  if (!(sealed.kind === 'denied' && sealed.basis === 'envelope')) return false // positive typed denial only
  const status = view.read(view.status(ref))
  if (!outcomeIsOk(foldStatus(status))) return false // a 2xx wire class only: never a REST 400 / 422 re-label
  const op = view.decodedOperation(ref)
  const text = view.rawBodyText(ref, 'response')
  const json = view.responseJson(ref)
  const type = view.wireHeaders(ref, 'response', 'content-type')
  if (!op.ok || 'kind' in text || 'kind' in json || 'kind' in type || type.length > 1) return false
  if (repeatsJsonKey(view.read(text))) return false // a last-wins fold hides a reading
  const decoded = decodeProtocolResponse(op.value, {
    status,
    headers: type.length === 1 ? { 'content-type': view.read(type[0]!) } : {},
    body: view.read(text),
    json: view.read(json),
  })
  const code = decoded.denialReason
  return (
    decoded.outcome === 'denied' &&
    typeof code === 'string' &&
    Object.hasOwn(AUTH_DENIAL_CODE_KINDS, code)
  )
}

/** The sealed control reads as a substantive `ok` (a partial, empty, denied or unsealed reading never credits). */
export const controlFlipsToOk = (view: EvidenceView, ref: AttestedExchangeRef): boolean =>
  outcomeAdmits(foldSealedOutcome(view, ref), 'ok', 'credit')

/** String leaves reached through object members only (`[path, value]`; `null` = depth exceeded, fail closed). */
function stringLeaves(doc: unknown, maxDepth: number): Map<string, string> | null {
  const out = new Map<string, string>()
  const walk = (node: unknown, path: readonly string[]): boolean => {
    if (path.length > maxDepth) return false
    if (typeof node === 'string' && path.length > 0) out.set(JSON.stringify(path), node)
    if (!isObj(node)) return true
    return Object.entries(node).every(([k, v]) => walk(v, [...path, k]))
  }
  return walk(doc, []) ? out : null
}

/** Every scalar leaf of a JSON document (objects and arrays), stringified. */
function scalarLeaves(doc: unknown, maxDepth: number, out: Set<string> = new Set()): Set<string> {
  if (maxDepth < 0) return out
  if (doc !== null && typeof doc === 'object')
    for (const v of Object.values(doc)) scalarLeaves(v, maxDepth - 1, out)
  else if (typeof doc === 'string' || typeof doc === 'number') out.add(String(doc))
  return out
}

const isAlnum = (c: number): boolean =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
const allChars = (s: string, ok: (c: number) => boolean): boolean => {
  for (let i = 0; i < s.length; i += 1) if (!ok(s.charCodeAt(i))) return false
  return true
}
const isHex = (c: number): boolean =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102)
const isB64 = (c: number): boolean => isAlnum(c) || c === 43 || c === 47
const isB64Url = (c: number): boolean => isAlnum(c) || c === 45 || c === 95
const isPrintable = (c: number): boolean => (c >= 32 && c <= 126) || c === 9 || c === 10 || c === 13

/** Byte planes a universal decoder would read off `v` (standard / URL-safe base64, hex). */
function decodedPlanes(v: string): Buffer[] {
  const planes: Buffer[] = []
  const body = v.endsWith('==') ? v.slice(0, -2) : v.endsWith('=') ? v.slice(0, -1) : v
  if (v.length % 4 === 0 && body.length > 0 && allChars(body, isB64))
    planes.push(Buffer.from(v, 'base64'))
  if (v.length % 4 !== 1 && v.length > 0 && allChars(v, isB64Url))
    planes.push(Buffer.from(v, 'base64url'))
  if (v.length % 2 === 0 && v.length > 0 && allChars(v, isHex)) planes.push(Buffer.from(v, 'hex'))
  return planes
}

/** One framing for every value: equal length, identical punctuation skeleton, every alphanumeric position churns. */
function invariantFraming(values: readonly string[]): boolean {
  const first = values[0]!
  if (first.length === 0 || !values.every(v => v.length === first.length)) return false
  for (let i = 0; i < first.length; i += 1) {
    const c = first.charCodeAt(i)
    const same = values.every(v => v.charCodeAt(i) === c)
    if (isAlnum(c) ? same : !same) return false
    if (!values.every(v => isAlnum(v.charCodeAt(i)) === isAlnum(c))) return false
  }
  return true
}

/** Every alphanumeric run is decimal digits: the value reads as a number (a counter, a `mm:ss` timer). */
const numeral = (v: string): boolean => allChars(v, c => !isAlnum(c) || (c >= 48 && c <= 57))

/** No value is a numeral or decodes to printable text (a counter or encoded countdown reads back as a quantity). */
const opaqueValues = (values: readonly string[]): boolean =>
  values.every(
    v =>
      !numeral(v) &&
      decodedPlanes(v).every(bytes => bytes.length === 0 || !bytes.every(isPrintable)),
  )

/** One arm of the self-churn mask: its sealed response document / text and every request-plane string it sent. */
export interface ChurnArm {
  readonly doc: unknown
  readonly responseText: string | null
  readonly requestPlanes: readonly string[]
}
export interface ChurnMask {
  /** Masked leaf paths (JSON-encoded member paths), empty when nothing qualified. */
  readonly paths: readonly string[]
  readonly burst: readonly unknown[]
  readonly control: unknown
}

/**
 * Rebuilds `doc` without the masked leaf paths. Members are defined as own data properties (`Object.fromEntries`), never
 * assigned: assigning a JSON member named `__proto__` would hit the prototype setter and silently drop it (or re-parent
 * the object), so burst state under that member would vanish from every masked document.
 */
function dropPaths(
  doc: unknown,
  paths: ReadonlySet<string>,
  prefix: readonly string[] = [],
): unknown {
  if (!isObj(doc)) return doc
  return Object.fromEntries(
    Object.entries(doc).flatMap(([k, v]) => {
      const path = [...prefix, k]
      return paths.has(JSON.stringify(path)) ? [] : [[k, dropPaths(v, paths, path)] as const]
    }),
  )
}

/**
 * Masks every burst string leaf whose variance is observed self-churn (see the module doc). Leaves at the same path
 * that are equal across the burst stay untouched; a leaf that fails any witness stays and keeps the burst shifted.
 */
export function maskSelfChurn(
  burst: readonly ChurnArm[],
  control: ChurnArm,
  maxDepth: number,
): ChurnMask {
  const unmasked: ChurnMask = { paths: [], burst: burst.map(a => a.doc), control: control.doc }
  const arms = [...burst, control]
  const leaves = arms.map(a => stringLeaves(a.doc, maxDepth))
  if (burst.length < 2 || leaves.some(l => l === null)) return unmasked
  const maps = leaves as Map<string, string>[]
  const masked = new Set<string>()
  for (const path of maps[0]!.keys()) {
    const values = maps.map(m => m.get(path))
    if (!values.every((v): v is string => v !== undefined)) continue
    const burstValues = values.slice(0, -1)
    if (burstValues.every(v => v === burstValues[0])) continue
    if (new Set(values).size !== values.length) continue
    if (!invariantFraming(values) || !opaqueValues(values)) continue
    const echoed = values.some((v, i) =>
      arms.some(
        (arm, j) =>
          arm.requestPlanes.some(p => p.includes(v)) ||
          (j !== i && (arm.responseText ?? '').includes(v)),
      ),
    )
    if (!echoed) masked.add(path)
  }
  if (masked.size === 0) return unmasked
  return {
    paths: [...masked].sort(),
    burst: burst.map(a => dropPaths(a.doc, masked)),
    control: dropPaths(control.doc, masked),
  }
}

export interface BodyTokenArms {
  readonly view: EvidenceView
  /** The login target operation the burst and control share. */
  readonly target: AuthCustodyRoute
  readonly custody: ObservedAuthCustodyFacts
  readonly burst: readonly ChurnArm[]
  /** The control arm plus its decoded request fields (the fixed principal is an attested field value). */
  readonly control: ChurnArm & { readonly fields: ReadonlyMap<string, string> }
}

/** The readback's one sealed credential: a bearer `authorization` or one custody header carrier, and no cookie. */
function readbackCredential(
  view: EvidenceView,
  ref: AttestedExchangeRef,
  carriers: readonly string[],
): ReadbackCredential | null {
  const found: ReadbackCredential[] = []
  const names = ['cookie', 'authorization', ...carriers]
  for (const [i, name] of names.entries()) {
    if (names.indexOf(name) !== i) continue
    const values = view.wireHeaders(ref, 'request', name)
    if ('kind' in values || values.length > 1) return null
    if (values.length === 0) continue
    if (name === 'cookie') return null
    const raw = view.read(values[0]!).trim()
    const sp = raw.indexOf(' ')
    if (name !== 'authorization') found.push({ name, token: raw, header: raw })
    else if (sp > 0 && raw.slice(0, sp).toLowerCase() === 'bearer')
      found.push({ name, token: raw.slice(sp + 1).trim(), header: raw })
    else return null
  }
  return found.length === 1 && found[0]!.token ? found[0]! : null
}

/** NFKC case fold: a request that names a value in another case or compatibility form still names it. */
const fold = (s: string): string => s.normalize('NFKC').toLowerCase()

/**
 * Raw readback request planes (the raw request target, every value of every header but the credential one, raw body text),
 * or `null` when the query, a header or the body is unreadable or ambiguous. The shared decoder reads every escape
 * layer of each raw plane, so no pre-decoded reading (query pairs, JSON leaves) is needed.
 */
function readbackPlanes(
  view: EvidenceView,
  rb: TokenReadback,
  credentialName: string,
): string[] | null {
  if (!view.queryPairs(rb.ref).ok) return null
  const planes = [rb.wire.target]
  for (const name of new Set(rb.headerNames)) {
    if (name === credentialName) continue
    const values = view.wireHeaders(rb.ref, 'request', name)
    if ('kind' in values) return null
    planes.push(...values.map(v => view.read(v)))
  }
  const body = view.rawBodyText(rb.ref, 'request')
  if ('kind' in body && body.suffix !== 'envelope_absent') return null
  if (!('kind' in body)) {
    if (repeatsJsonKey(view.read(body))) return null
    planes.push(view.read(body))
  }
  return planes
}

const sameRoute = (a: AuthCustodyRoute, b: AuthCustodyRoute): boolean =>
  a.origin === b.origin && a.path === b.path

/** The fixed principals a sealed substantive `ok` answer owns as JSON scalar leaves (`null`: no such answer). */
function principalsNamed(
  view: EvidenceView,
  ref: AttestedExchangeRef,
  principals: readonly string[],
  maxDepth: number,
): string[] | null {
  if (!controlFlipsToOk(view, ref)) return null
  const text = view.rawBodyText(ref, 'response')
  const answer = view.responseJson(ref)
  if ('kind' in text || 'kind' in answer || repeatsJsonKey(view.read(text))) return null
  const owned = scalarLeaves(view.read(answer), maxDepth)
  return principals.filter(p => owned.has(p))
}

/** Body-token liveness (module doc, read 3): `false` on any missing witness (`bracket` = `null`: no ordered bracket). */
export function bodyTokenLive(
  arms: BodyTokenArms,
  bracket: ReadbackBracket | null,
  maxDepth: number,
): boolean {
  const { view, custody, control } = arms
  const rb = bracket?.readback
  if (!bracket || !rb || rb.route.origin !== arms.target.origin) return false
  if ([...custody.verifiedLoginTargets, ...custody.publicRoutes].some(r => sameRoute(r, rb.route)))
    return false
  const carriers = custody.authLifecycleNamespaces.flatMap(n =>
    n.startsWith('header:') ? [n.slice('header:'.length)] : [],
  )
  const credential = readbackCredential(view, rb.ref, carriers)
  const foreign = readbackCredential(view, bracket.negativeControl.ref, carriers)
  const leaves = stringLeaves(control.doc, maxDepth)
  if (!credential || !foreign || foreign.name !== credential.name) return false
  if (!isObj(control.doc) || !leaves) return false
  const tokenPaths = [...leaves].filter(([, v]) => v === credential.token).map(([p]) => p)
  if (tokenPaths.length !== 1) return false
  const burstLeaves = arms.burst.map(a => stringLeaves(a.doc, maxDepth))
  if (burstLeaves.some(m => m === null || m.has(tokenPaths[0]!))) return false
  const prior = [
    ...arms.burst.flatMap(a => [...a.requestPlanes, a.responseText ?? '']),
    ...control.requestPlanes,
  ]
  if (prior.some(p => p.includes(credential.token))) return false
  const principals = [...control.fields.values()].filter(v =>
    custody.attestedPrincipalValues.includes(attestPrincipalValue(v)),
  )
  // Every decoded view (shared decoder, every encoded run, to its registered fixpoint ceiling) of the token must not
  // name the principal: a token carrying it (a JWT claim) lets a claims-echo route name it without any session.
  const folded = principals.map(fold)
  const naming = (v: string): boolean => folded.some(p => fold(v).includes(p))
  if (!requestPlaneViewsWitnessAbsence([credential.token], 'every', naming)) return false
  const named = principalsNamed(view, rb.ref, principals, maxDepth)
  const text = view.rawBodyText(rb.ref, 'response')
  if (!named || named.length === 0 || 'kind' in text) return false
  // Causal provenance: the exact same request with only the token slot swapped for an unissued stand-in must be
  // refused with a typed credential denial. This alone closes every token-ignoring readback (any spelling of the
  // principal or a control id, a public profile).
  const planes = readbackPlanes(view, rb, credential.name)
  if (planes === null) return false
  const priorWire = [...prior, control.responseText ?? '', ...planes, view.read(text)]
  if (!negativeControlRefuses(view, bracket, credential, foreign, planes, priorWire)) return false
  // Positive liveness after the control: the readback resent byte-identical still answers the same principal, so the
  // control's denial is not a per-client block or a revoked session that also refuses the real token.
  if (!livenessReplaysReadback(view, bracket)) return false
  const again = principalsNamed(view, bracket.livenessReplay.ref, principals, maxDepth)
  if (!again || !named.every(p => again.includes(p))) return false
  // Defense in depth: no plane names the full principal in any decoded view (a hit or an exhausted decode vetoes).
  return requestPlaneViewsWitnessAbsence(planes, 'every', naming)
}
