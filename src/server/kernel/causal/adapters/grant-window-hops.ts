/**
 * c111 W2-A (Track 1 Hop 2): the sealed-projection adapter that runs `evaluateGrantWindow` (`../grant-window.ts`)
 * conjunctively beside `poisons()` in `settleCausalAuthz` (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM,
 * zero-regex, zero-wordlist). Every hop field is read from ONE sealed `FactEvidenceProjection`, never from a model claim:
 *  - `principal`: the attested `canonicalActor` against the probe's and the anchor's (`public`: an anonymous fact).
 *  - `effect`: a decoded safe-method read, else `write` (an undecoded operation is a write, as in `poisons()`).
 *  - `outcome`: `refused` exactly when the bridge's `isCleanClientRejection` holds (the ONE refusal definition shared
 *    with `poisons()`'s pre-anchor excuse); an unsealed, 5xx, throttled, ambiguous or cookie-minting refusal is
 *    `unobserved` (it may have taken effect); a redirect is `redirected`; a sealed `ok` is `served`. `refused` only
 *    ever exempts: the single-use veto reads every not-served replay, so a tighter refusal never lifts a veto.
 *  - `sent.held`: decoded path segments, query values, whole JSON request body leaves (PGI W1: an
 *    `application/x-www-form-urlencoded` body's decoded field values, read through the shared lossless value planes
 *    `../wire-value-planes.ts`), non-volatile header values and every credential value the broker does not attest it
 *    injected from a persona vault (`wireAuthCustody`): the values the request literally carries, the only plane the
 *    kernel's exemptions read. `sent.readings`: the link closure of the target (bare query components included), every
 *    query name of the target and of a link it nests, the link closure of every string leaf and of every form
 *    field value, every form field name, the leaf readings of a JSON document a form-declared body embeds (whole, or
 *    as one field name or value: a decoder may read either codec), and every credential value's base64 (RFC 7617 Basic
 *    `user-id:password`) readings, relay candidates only. `blind` (fail closed) on an undecodable segment, query, lossy, undecodable or
 *    non-JSON non-form request body (a repeated form key or malformed escape too), or an unreadable (masked,
 *    malformed) unattested credential.
 *  - `issued`: JSON response body leaves (wire numerals plus their decoded reading), `Location` target values and
 *    `Set-Cookie` values; `null` on a partial, repeated-key or non-JSON response body or an unobserved header plane.
 *  - `headerIssued` (E5-1, veto polarity only): every piece of every other non-volatile response header the issuer's
 *    own request did not send and no clean refusal also carried; `null` on an unobserved header plane.
 *  - `route` / `content` (E5-2): the target's decoded path segments, and whether the response represents a resource or
 *    only acknowledges an action.
 *  - A JSON string leaf on a relay plane also contributes its link closure (path segments, query values and fragment,
 *    bare query components, raw and decoded, recursing into a decoded component that is itself a link), exactly as a
 *    `Location` target and the request target do: a link-valued leaf relays its token however deeply it is nested.
 *  - `setCookie`: any (or an unobserved) `Set-Cookie` is `issued`.
 *  - `addressed`: the request target's last non-empty decoded path segment (the object the hop addresses).
 * So for every hop the window holds, `poisons(h) && !isCleanClientRejection(h)` implies a grant-window veto (a write, a
 * redirected or unobserved read, or a new cookie on an unrefused hop): `veto(poisons) ⊆ veto(evaluateGrantWindow)`
 * over that shared refusal definition (`tests/grant-window-parity-and-poisons-subset.test.ts`).
 *
 * Scope: `cross_tenant` only. The `same_tenant` scope needs the shared tenant handle as a sealed wire value, which no
 * intra-tenant authz input carries yet, so `intra_tenant_role` keeps `poisons()` alone (follow-up with that field).
 */
import type {
  GrantHopOutcome,
  GrantHopSent,
  GrantWindowHop,
  GrantWindowVerdict,
} from '../grant-window.ts'
import { evaluateGrantWindow } from '../grant-window.ts'
import {
  parseWireJsonText,
  readSpelledLeaf,
  spelledJsonReading,
  type SpelledJsonLeaf,
  type WireJson,
} from '../../../core/json/wire-json.ts'
import {
  foldSealedOutcome,
  outcomeIsRedirect,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import type { SealedWireAuthCustody } from '../../support/evidence-binding-types.ts'
import {
  credentialHeaderEntries,
  credentialValueAtoms,
  isVolatileTransportHeader,
} from '../../support/request-credentials.ts'
import type { HostDeltaMint } from '../delta-witness.ts'
import type { CodecPath } from '../entity-binding.ts'
import { sealFactCustodyView, type FactCustodyView } from '../../evidence-view/custody-view.ts'
import type { FactExchange } from '../../fact-graph/types.ts'
import { exchangeValuePlanes } from '../wire-value-planes.ts'
import {
  bodyText,
  isCleanClientRejection,
  pathSegments,
  sealedLeafAt,
  sealedResponseJson,
} from './authz-wire-helpers.ts'

/** The cross-tenant grant-window settlement inputs, all host-sealed arms of ONE projection. */
export interface CrossTenantGrantWindowInput {
  readonly probe: CustodyArm
  /** principal_b's anchor: its create (or planted read), else the first owner baseline. */
  readonly anchor: CustodyArm
  /** The broker's complete origin record over the proof span. */
  readonly ledger: readonly CustodyArm[]
  /** Codec path of the entity handle inside the anchor's response (`null`: no typed entity handle). */
  readonly entityPath: CodecPath | null
  /** The host mint ledger of the effect (issued in-run by construction, never a grant token). */
  readonly hostMints: readonly Pick<HostDeltaMint, 'value'>[]
  /**
   * CE-03 (CC-R5): prober hop id -> the one value it stops issuing: a judged `rehome_attach` destination handle its own
   * container create issued (`authz-causal-bridge-cross-tenant.ts` `AttachExemptions`); empty everywhere else.
   */
  readonly issuedExemptions: ReadonlyMap<string, string>
}
export const NO_ISSUED_EXEMPTIONS: ReadonlyMap<string, string> = new Map()

/**
 * A percent-decoded component, `+` as space for form-encoded query values
 * (`null`: malformed escapes the server may read differently, fail closed).
 */
function decoded(component: string, plusAsSpace: boolean): string | null {
  try {
    return decodeURIComponent(plusAsSpace ? component.replaceAll('+', ' ') : component)
  } catch (err) {
    if (err instanceof URIError) return null
    throw err
  }
}

/**
 * One raw query component: `k=v` with both halves, or a `bare` one (`?<token>`, which a form decoder reads exactly as
 * `?<token>=`: a name with an empty value).
 */
type QueryComponent =
  | { readonly kind: 'pair'; readonly name: string; readonly value: string }
  | { readonly kind: 'bare'; readonly name: string }

/**
 * The raw non-empty query components of a fragment-less target. A bare one is split at each further `?`, so a text with
 * many of them is read in linear time; an issued value that holds a `?` splits into the same runs, so it still matches.
 */
function queryComponents(link: string): readonly QueryComponent[] {
  const q = link.indexOf('?')
  if (q === -1) return []
  const out: QueryComponent[] = []
  for (const part of link.slice(q + 1).split('&')) {
    const eq = part.indexOf('=')
    const name = eq === -1 ? part : part.slice(0, eq)
    const value = eq === -1 ? '' : part.slice(eq + 1)
    if (value !== '') out.push({ kind: 'pair', name, value })
    else for (const run of name.split('?')) if (run !== '') out.push({ kind: 'bare', name: run })
  }
  return out
}

/** The raw non-empty path segments and query values of a fragment-less target, each with its decoding rule. */
function linkComponents(link: string, out: (readonly [string, boolean])[]): void {
  for (const seg of pathSegments(link)) if (seg !== '') out.push([seg, false])
  for (const c of queryComponents(link)) if (c.kind === 'pair') out.push([c.value, true])
}

/** {@link linkComponents} plus every bare query component. Relay / issued planes only, never `held` (an exemption). */
function relayLinkComponents(link: string, out: (readonly [string, boolean])[]): void {
  linkComponents(link, out)
  for (const c of queryComponents(link)) if (c.kind === 'bare') out.push([c.name, true])
}

/**
 * The raw non-empty components of a target, each with its decoding rule (`+` as space). A request target never carries
 * a fragment, so a link's token is also read with its fragment cut (`/invite/<token>#join`), and the fragment is a
 * client-routed link of its own (`#/invite/<token>`, `#code=<token>`). The glued reading is kept: only ever a superset.
 */
function targetComponents(target: string): readonly (readonly [string, boolean])[] {
  const out: (readonly [string, boolean])[] = []
  relayLinkComponents(target, out)
  const hash = target.indexOf('#')
  if (hash === -1) return out
  const fragment = target.slice(hash + 1)
  relayLinkComponents(target.slice(0, hash), out)
  if (fragment !== '') out.push([fragment, false])
  relayLinkComponents(`?${fragment}`, out)
  return out
}

/**
 * A string and, transitively, every component (raw and decoded) of every link it spells: a decoded component that is
 * itself a link (`/login?next=%2Finvite%2F<token>`) adds its own segments and query values, as the decoder that reads
 * it does. A component no decoder reads stays raw (a redeemer target carrying it is itself blind). Terminates: every
 * pushed string is strictly shorter than its link or is the link itself (a path-segment decoding never lengthens it).
 */
function addLinkClosure(root: string, out: Set<string>): void {
  const [seen, work] = [new Set<string>(), [root]]
  for (let s = work.pop(); s !== undefined; s = work.pop()) {
    if (seen.has(s)) continue
    seen.add(s)
    out.add(s)
    for (const [raw, plusAsSpace] of targetComponents(s)) {
      work.push(raw)
      const v = decoded(raw, plusAsSpace)
      if (v !== null && v !== '') work.push(v)
    }
  }
}

/**
 * Decoded components of a target and their link closure (`false`: an undecodable top-level component, fail closed).
 */
function targetValues(target: string, out: Set<string>): boolean {
  for (const [raw, plusAsSpace] of targetComponents(target)) {
    const v = decoded(raw, plusAsSpace)
    if (v === null) return false
    if (v !== '') addLinkClosure(v, out)
  }
  return true
}

/**
 * Adds the decoded name of every `k=v` query component the request target, or a link among its relay `readings`, spells
 * (`/join?<token>=1`), as a form field name already is (`false`: an undecodable name in the target, fail closed). Sent
 * side only: an issued link's names are mostly its own vocabulary (`?page=2`), which any probe of that route repeats,
 * and a redeemer that follows an issued `?<token>=1` verbatim already relays its value.
 */
function addSentQueryNames(target: string, readings: Set<string>): boolean {
  for (const link of [target, ...readings]) {
    const hash = link.indexOf('#')
    const parts = hash === -1 ? [link] : [link.slice(0, hash), `?${link.slice(hash + 1)}`]
    for (const c of parts.flatMap(queryComponents)) {
      if (c.kind !== 'pair' || c.name === '') continue
      const name = decoded(c.name, true)
      if (name !== null) addLinkClosure(name, readings)
      else if (link === target) return false
    }
  }
  return true
}

/**
 * A JSON string leaf, plus its link closure: a link-valued leaf (`/invite/<token>`, `https://host/join?code=<token>`,
 * `/login?next=%2Finvite%2F<token>`) hands out the same token a redeemer's target segment or query value sends back.
 */
const addStringLeaf = (leaf: string, out: Set<string>): void => addLinkClosure(leaf, out)

/**
 * Visits every string / number leaf of one wire JSON text as it crossed the wire ({@link spelledJsonReading}): a string
 * verbatim, a number by its verbatim wire numeral (`12345678901234567890`, never the double's `12345678901234567000`).
 * `false`: not one unambiguous, complete document (a repeated key, malformed, cut or past the ceiling), fail closed.
 */
function eachWireJsonLeaf(text: string, visit: (leaf: SpelledJsonLeaf) => void): boolean {
  return eachParsedJsonLeaf(parseWireJsonText(text), visit)
}

/** {@link eachWireJsonLeaf} over an already lexed wire text. */
function eachParsedJsonLeaf(wj: WireJson, visit: (leaf: SpelledJsonLeaf) => void): boolean {
  if (wj.kind !== 'unique') return false
  const stack: unknown[] = [spelledJsonReading(wj)]
  while (stack.length > 0) {
    const node = stack.pop()
    if (typeof node === 'string') {
      const leaf = readSpelledLeaf(node)
      if (leaf === null) return false
      visit(leaf)
    } else if (Array.isArray(node)) for (const c of node) stack.push(c)
    else if (typeof node === 'object' && node !== null)
      for (const c of Object.values(node)) stack.push(c)
  }
  return true
}

/**
 * Adds one wire leaf to a relay / issued plane (veto polarity only): a string with its link closure; a number by its
 * wire numeral AND by the decoder's shortest round-trip reading, the spelling a JSON client re-emits (`1.0` is sent
 * back as `1`). The extra reading only ever adds relay candidates; the exemption plane `held` reads the numeral alone.
 */
function addRelayLeaf(leaf: SpelledJsonLeaf, out: Set<string>): void {
  if (leaf.valueType === 'json_string') return addStringLeaf(leaf.spelling, out)
  out.add(leaf.spelling)
  out.add(Number(leaf.spelling).toString())
}

/** The request target's decoded path segments and query values, as the server's router reads them (`false`: blind). */
function heldTargetValues(target: string, held: Set<string>): boolean {
  const components: (readonly [string, boolean])[] = []
  linkComponents(target, components)
  for (const [raw, plusAsSpace] of components) {
    const v = decoded(raw, plusAsSpace)
    if (v === null) return false
    if (v !== '') held.add(v)
  }
  return true
}

/** E5-2: the target's decoded non-empty path segments (`null`: an undecodable one, fail closed). */
function routeOf(pathAndQuery: string): readonly string[] | null {
  const out: string[] = []
  for (const seg of pathSegments(pathAndQuery)) {
    if (seg === '') continue
    const v = decoded(seg, false)
    if (v === null) return null
    out.push(v)
  }
  return Object.freeze(out)
}

/** The broker's credential atom key (carrier, header name lowercased / cookie name verbatim). */
const atomKey = (carrier: 'header' | 'cookie', name: string): string =>
  JSON.stringify([carrier, name])

/**
 * The request credential atoms the broker attests it injected from a persona vault: a (carrier, name) whose every
 * wire atom is a persona-bound HMAC. Unattested custody, an unbound jar, or a name with any unbound atom attests none.
 */
function hostInjectedAtoms(custody: SealedWireAuthCustody): ReadonlySet<string> {
  if (custody === null) return new Set()
  const binding = custody.hostPersonaBinding
  if (binding.kind !== 'persona') return new Set()
  const bound = new Set<string>(binding.atomHmacs)
  const [injected, unbound] = [new Set<string>(), new Set<string>()]
  for (const a of custody.wireCredentialAtoms) {
    if (a.carrier === 'query') continue
    if (bound.has(a.valueHmac)) injected.add(atomKey(a.carrier, a.name))
    else unbound.add(atomKey(a.carrier, a.name))
  }
  return new Set([...injected].filter(k => !unbound.has(k)))
}

/**
 * Every credential value the request carries that the broker does not attest it injected (`false`: an unattested
 * credential the seal cannot read, masked or malformed, fail closed). Never drops an unattested value: an
 * LLM-set bearer or jar cookie may carry a relayed grant token.
 */
function unattestedCredentialValues(
  arm: CustodyArm,
  held: Set<string>,
  readings: Set<string>,
): boolean {
  const injected = hostInjectedAtoms(arm.fact.wireAuthCustody)
  for (const [h, v] of credentialHeaderEntries(arm.fact)) {
    const name = h.trim().toLowerCase()
    let rest = v
    if (name === 'cookie') {
      const pairs = v.split(';').map(pair => pair.trim())
      rest = pairs
        .filter(pair => {
          const eq = pair.indexOf('=')
          if (pair === '' || (eq !== -1 && pair.slice(eq + 1).trim() === '')) return false
          return eq <= 0 || !injected.has(atomKey('cookie', pair.slice(0, eq)))
        })
        .join('; ')
      if (rest === '') continue
    } else if (injected.has(atomKey('header', name))) continue
    const atoms = credentialValueAtoms([[name, rest]])
    if (atoms === null) return false
    for (const a of atoms)
      for (const value of a.values) {
        held.add(value)
        addCredentialReadings(value, readings)
      }
  }
  return true
}

const UTF8 = new TextDecoder('utf-8', { fatal: true })

/**
 * A credential value's base64 readings (Latin-1 and, when well-formed, UTF-8 octets) and their RFC 7617
 * `user-id ":" password` halves: an owner-issued key presented as a Basic user-id or password is sent as surely as a
 * bearer. Scheme-agnostic: a non-base64 value adds nothing, and any other reading is only one more relay candidate
 * (never an exemption: the prober is not shown to hold a half it never sent whole).
 */
function addCredentialReadings(value: string, out: Set<string>): void {
  let latin1: string
  try {
    latin1 = atob(value)
  } catch (err) {
    if (err instanceof DOMException) return
    throw err
  }
  const readings = [latin1]
  try {
    readings.push(UTF8.decode(Uint8Array.from(latin1, ch => ch.charCodeAt(0))))
  } catch (err) {
    if (!(err instanceof TypeError)) throw err
  }
  for (const r of readings) {
    const colon = r.indexOf(':')
    const halves = colon === -1 ? [] : [r.slice(0, colon), r.slice(colon + 1)]
    for (const v of [r, ...halves]) if (v !== '') out.add(v)
  }
}

const BLIND: GrantHopSent = Object.freeze({ kind: 'blind' })

/** The request custody view the shared value planes read form bodies through (`null`: the seal refused, fail closed). */
type FormView = () => FactCustodyView | null

/**
 * The request's declared media type, read as the shared value planes read it (the ordered `content-type` entry), so
 * the codec chosen here is the codec the planes decoded with.
 */
function requestMediaType(f: FactExchange): string {
  let contentType = ''
  for (const [name, value] of Object.entries(f.requestHeaders))
    if (name === 'content-type') contentType = value
  return contentType.split(';', 1)[0]!.trim().toLowerCase()
}

/**
 * A form body's decoded field values into `held` (with their link closure into `readings`) and its field names into
 * `readings` (`false`: the request side is not whole, e.g. a repeated key or malformed escape, fail closed).
 */
function formBodyValues(
  view: FactCustodyView | null,
  f: FactExchange,
  held: Set<string>,
  readings: Set<string>,
): boolean {
  if (view === null) return false
  const request = exchangeValuePlanes(view, f).request
  if (request.kind === 'blind') return false
  for (const v of request.values) {
    // The form codec's own reading only (`form:` keys): never the fact graph's derived operation args.
    if (v.plane !== 'request_body' || v.role === 'raw' || !v.key.startsWith('form:')) continue
    if (!embeddedJsonReadings(v.value, readings)) return false
    if (v.role === 'key') {
      readings.add(v.value)
      continue
    }
    held.add(v.value)
    addStringLeaf(v.value, readings)
  }
  return true
}

/**
 * A JSON document a form-declared request embeds (the whole body, a field name or a field value) adds its leaves'
 * relay readings: a server decoder may read either codec, so `readings` keeps the union of both decoders' readings.
 * Veto polarity only: never `held`, so no JSON reading ever widens an exemption. Text no JSON decoder reads whole adds
 * nothing; a repeated-key or over-ceiling document is `false` (an ambiguous plane, fail closed).
 */
function embeddedJsonReadings(text: string, readings: Set<string>): boolean {
  const wj = parseWireJsonText(text)
  if (wj.kind === 'invalid_or_truncated') return wj.reason !== 'budget_exceeded'
  return eachParsedJsonLeaf(wj, leaf => addRelayLeaf(leaf, readings))
}

/**
 * What the request sends, minus only the host-attested injected credential: the literal `held` values and their
 * speculative decoder `readings` (`blind`: an unreadable request, fail closed).
 */
function sentPlanes(p: FactEvidenceProjection, arm: CustodyArm, forms: FormView): GrantHopSent {
  const [held, readings] = [new Set<string>(), new Set<string>()]
  const target = arm.fact.pathAndQuery
  if (!targetValues(target, readings) || !heldTargetValues(target, held)) return BLIND
  const body = bodyText(p, arm, 'request')
  if (body === null) return BLIND
  if (body !== '' && requestMediaType(arm.fact) === 'application/x-www-form-urlencoded') {
    if (!formBodyValues(forms(), arm.fact, held, readings)) return BLIND
    if (!embeddedJsonReadings(body, readings)) return BLIND
  } else if (body !== '') {
    const read = eachWireJsonLeaf(body, leaf => {
      held.add(leaf.spelling)
      addRelayLeaf(leaf, readings)
    })
    if (!read) return BLIND
  }
  if (!addSentQueryNames(target, readings)) return BLIND
  if (!unattestedCredentialValues(arm, held, readings)) return BLIND
  const credentials = new Set(
    credentialHeaderEntries(arm.fact).map(([h]) => h.trim().toLowerCase()),
  )
  for (const [h, v] of Object.entries(arm.fact.requestHeaders)) {
    const lower = h.trim().toLowerCase()
    if (!credentials.has(lower) && !isVolatileTransportHeader(lower) && v !== '') held.add(v)
  }
  return Object.freeze({ kind: 'read', held, readings })
}

/** One `Set-Cookie` header's value (`name=value; attrs` -> `value`). */
function cookieValue(header: string): string {
  const pair = header.split(';', 1)[0] ?? ''
  const eq = pair.indexOf('=')
  return (eq === -1 ? pair : pair.slice(eq + 1)).trim()
}

/** One header field value's pieces: the whole value, its `;` / `,` / whitespace / `<>` runs, and each `k=v` run's `v`. */
export function headerPieces(value: string): readonly string[] {
  const runs = [...value]
    .map(c => (';,<> \t'.includes(c) ? ' ' : c))
    .join('')
    .split(' ')
  const out = [value.trim()]
  for (const run of runs) {
    if (run === '') continue
    out.push(run)
    const eq = run.indexOf('=')
    if (eq > 0 && eq + 1 < run.length) out.push(run.slice(eq + 1))
  }
  return out.filter(v => v !== '')
}

/**
 * Every piece of every non-volatile response header field of `arm` except `Location` / `Set-Cookie` (read on their
 * own planes); `null`: an unreadable header plane. Volatile transport headers (`Date`, `Content-Length`, trace ids)
 * mint nothing.
 */
function responseHeaderPieces(p: FactEvidenceProjection, arm: CustodyArm): string[] | null {
  const out: string[] = []
  const names = new Set(Object.keys(arm.fact.responseHeaders).map(h => h.trim().toLowerCase()))
  for (const name of names) {
    if (name === 'location' || name === 'set-cookie' || isVolatileTransportHeader(name)) continue
    const lines = p.view.wireHeaders(arm.ref, 'response', name)
    if ('kind' in lines) return null
    for (const l of lines) out.push(...headerPieces(p.view.read(l)))
  }
  return out
}

/**
 * E5-1: header pieces the server hands out whatever the request's authorization: every piece a cleanly refused
 * exchange's response carried (`Content-Type`, `Connection`, `Server` on the required outsider / anonymous denials). A
 * refusal grants nothing, so such a piece is no minted key. An unreadable refusal plane attests nothing.
 */
function refusalHeaderPieces(
  p: FactEvidenceProjection,
  arms: readonly CustodyArm[],
): ReadonlySet<string> {
  const out = new Set<string>()
  for (const arm of arms) {
    if (hopOutcome(p, arm) !== 'refused') continue
    for (const piece of responseHeaderPieces(p, arm) ?? []) out.add(piece)
  }
  return out
}

/**
 * E5-1 (`tenancy-grant-seat-bounce.ts` parity): every piece, with its link closure, of every response header field
 * that the issuer's request did not send itself (an echo mints nothing) and that no refusal also carried
 * (`refusalHeaderPieces`): a key minted in an arbitrary header (`X-Invite-Key`, `Link`, `Refresh`), split across
 * lines or `k=v` runs, is handed out as surely as a body leaf. `null`: an unreadable header plane (fail closed).
 */
function headerIssuedValues(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  sent: GrantHopSent,
  ambient: ReadonlySet<string>,
): ReadonlySet<string> | null {
  const pieces = responseHeaderPieces(p, arm)
  if (pieces === null) return null
  const echoed = new Set<string>(sent.kind === 'read' ? sent.held : [])
  for (const v of Object.values(arm.fact.requestHeaders))
    for (const x of headerPieces(v)) echoed.add(x)
  const out = new Set<string>()
  for (const piece of pieces)
    if (!echoed.has(piece) && !ambient.has(piece)) addLinkClosure(piece, out)
  return out
}

/** The decoded wire values the response issued (`null`: a cut, non-JSON or contradicted plane). */
function issuedValues(p: FactEvidenceProjection, arm: CustodyArm): ReadonlySet<string> | null {
  const out = new Set<string>()
  const json = sealedResponseJson(p, arm)
  const text = bodyText(p, arm, 'response')
  if (json.kind === 'json') {
    // The leaves as they crossed the wire, never the decoded double (`String(n)` rounds a 20-digit unquoted code).
    if (text === null || !eachWireJsonLeaf(text, leaf => addRelayLeaf(leaf, out))) return null
  } else if (json.kind === 'repeated_key' || text !== '') return null
  const location = p.view.wireHeaders(arm.ref, 'response', 'location')
  const cookies = p.view.wireHeaders(arm.ref, 'response', 'set-cookie')
  if ('kind' in location || 'kind' in cookies) return null
  for (const l of location) if (!targetValues(p.view.read(l), out)) return null
  for (const c of cookies) out.add(cookieValue(p.view.read(c)))
  return out
}

/**
 * E5-2: whether the response represents a resource or only acknowledges an action (`bareObjectActionGet`'s reading):
 * no body, a JSON document with no string / number leaf (`{"ok":true}`, `{}`, `[]`), or one no decoder reads whole
 * (repeated key, cut, over the ceiling) acknowledges; a JSON leaf or a non-JSON page represents.
 */
function responseContent(p: FactEvidenceProjection, arm: CustodyArm): GrantWindowHop['content'] {
  const text = bodyText(p, arm, 'response')
  if (text === null || text.trim() === '') return 'acknowledgement'
  const wj = parseWireJsonText(text)
  if (wj.kind === 'invalid_or_truncated' && wj.reason === 'malformed') return 'representation'
  let leaves = 0
  const read = eachParsedJsonLeaf(wj, () => leaves++)
  return read && leaves > 0 ? 'representation' : 'acknowledgement'
}

function hopOutcome(p: FactEvidenceProjection, arm: CustodyArm): GrantHopOutcome {
  const sealed = foldSealedOutcome(p.view, arm.ref)
  if (sealed.kind === 'unsealed') return 'unobserved'
  if (outcomeIsRedirect(sealed.outcome)) return 'redirected'
  if (isCleanClientRejection(p, arm)) return 'refused'
  return sealed.kind === 'ok' ? 'served' : 'unobserved'
}

/** The target's last non-empty path segment, percent-decoded (`null`: none, or an undecodable one). */
function addressedLeaf(pathAndQuery: string): string | null {
  const leaf = pathSegments(pathAndQuery).findLast(s => s !== '')
  return leaf === undefined ? null : decoded(leaf, false)
}

/** The sealed grant-window hop of one arm, its principal read against the probe's and the anchor's attested actor. */
function grantWindowHop(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  prober: string | null,
  grantor: string | null,
  forms: FormView,
  ambient: ReadonlySet<string>,
): GrantWindowHop {
  const actor = arm.fact.isAnonymous ? null : arm.fact.canonicalActor
  const principal =
    actor === null
      ? 'public'
      : actor === prober
        ? 'prober'
        : actor === grantor
          ? 'grantor'
          : 'outsider'
  const op = p.view.decodedOperation(arm.ref)
  const cookies = p.view.wireHeaders(arm.ref, 'response', 'set-cookie')
  const sent = sentPlanes(p, arm, forms)
  return Object.freeze({
    id: arm.fact.exchangeId,
    principal,
    effect: op.ok && op.value.isReadOperation ? 'safe_read' : 'write',
    outcome: hopOutcome(p, arm),
    sent,
    addressed: addressedLeaf(arm.fact.pathAndQuery),
    route: routeOf(arm.fact.pathAndQuery),
    content: responseContent(p, arm),
    issued: issuedValues(p, arm),
    headerIssued: headerIssuedValues(p, arm, sent, ambient),
    setCookie: 'kind' in cookies || cookies.length !== 0 ? 'issued' : 'none',
  })
}

/**
 * The probe's leaf target id: its last decoded path segment, plus the entity handle the anchor issued. Candidates only:
 * the window exempts one only when the anchor addressed or issued it, and only against the anchor, a served grantor
 * safe read or a served re-read of the probe's route (c60-0507405d8e, `anchorLeaves` / `namesAnchorLeaf`).
 */
function probedObjectIds(
  p: FactEvidenceProjection,
  input: CrossTenantGrantWindowInput,
): ReadonlySet<string> {
  const out = new Set<string>()
  const v = addressedLeaf(input.probe.fact.pathAndQuery)
  if (v !== null) out.add(v)
  const handle = input.entityPath === null ? null : sealedLeafAt(p, input.anchor, input.entityPath)
  if (handle !== null && handle.kind !== 'null') out.add(String(handle.value))
  return out
}

/** The cross-tenant grant window between principal_b's anchor and the probe, over every sealed ledger arm. Pure. */
export function crossTenantGrantWindow(
  input: CrossTenantGrantWindowInput,
  p: FactEvidenceProjection,
): GrantWindowVerdict {
  const actorOf = (arm: CustodyArm): string | null =>
    arm.fact.isAnonymous ? null : arm.fact.canonicalActor
  const [prober, grantor] = [actorOf(input.probe), actorOf(input.anchor)]
  // One custody seal over every window arm, taken only when a form body needs the shared value planes.
  let formView: FactCustodyView | null | undefined
  const forms: FormView = () => {
    if (formView === undefined) {
      const facts = new Map(
        [input.anchor, input.probe, ...input.ledger].map(a => [a.fact.exchangeId, a.fact] as const),
      )
      formView = sealFactCustodyView([...facts.values()])
    }
    return formView
  }
  const ambient = refusalHeaderPieces(p, [input.anchor, input.probe, ...input.ledger])
  const hop = (arm: CustodyArm): GrantWindowHop => {
    const h = grantWindowHop(p, arm, prober, grantor, forms, ambient)
    const value = input.issuedExemptions.get(h.id)
    if (value === undefined || h.principal !== 'prober' || h.issued === null) return h
    const drop = (plane: ReadonlySet<string>) => new Set([...plane].filter(v => v !== value))
    const headerIssued = h.headerIssued === null ? null : drop(h.headerIssued)
    return Object.freeze({ ...h, issued: drop(h.issued), headerIssued })
  }
  const skip = new Set([input.anchor.fact.exchangeId, input.probe.fact.exchangeId])
  return evaluateGrantWindow({
    view: p.view,
    scope: { kind: 'cross_tenant' },
    anchor: hop(input.anchor),
    probe: hop(input.probe),
    others: input.ledger.filter(a => !skip.has(a.fact.exchangeId)).map(hop),
    hostMinted: new Set(input.hostMints.map(m => String(m.value))),
    probedObjectIds: probedObjectIds(p, input),
  })
}
