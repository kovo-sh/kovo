/**
 * Host causal arms for `auth_bypass` settlement (`layer: verify`, `C93-W0-AUTHBYPASS`, M3).
 *
 * A probe that turns the script's denied `control` into a `2xx` proves a contract violation only when (a) the probe minus its
 * circumvention elements, sent without credentials, is denied (else the endpoint is permit-all: the untouched kernel's
 * `R4-H-7` anonymous-ablation stage) and (b) each element the probe added is not a value-gated secret (presenting a
 * valid app secret is authentication: the kernel's value-gated carrier stage). Before settlement the host supplies both
 * facts itself, so the script never has to hand-author them:
 *
 * - **Bare ablation** (anonymous probes only, the kernel's ablation precondition): one anonymous replay of the probe
 *   with every non-transport header and every probe-added query pair dropped (body kept verbatim), unless the window
 *   already holds such a bare anonymous same-operation exchange.
 * - **Wrong-value controls** (`header` | `query` | `body` planes; a body is read as the kernel reads it: JSON leaves, or
 *   the form pairs of a non-JSON text body): each probe-added carrier with no recorded denied alternate is replayed once
 *   (the probe verbatim, same persona) with its value replaced by a fresh host-minted token no target can have issued;
 *   replays stop at the first auth denial (one suffices for the kernel).
 *
 * Both arms are tagged `setup` (auxiliary window facts, never the round's `control`: the kernel still requires the
 * script-authored denied control, and without one nothing is sent). Wrong-value replays are restricted to decoded read
 * operations (`decodedRequestOf(probe).isReadOperation`), so they never repeat a write. The bare ablation is also sent for
 * an anonymous `POST` write: one request, on an operation the script already showed refusing. No replay then tests the
 * write's carriers, so it is sent only when each one provably holds no secret ({@link holdsNoSecret}); any other header or
 * value may be a valid key, and the round keeps the kernel's missing-ablation rejection. Both ride the round's own
 * `dispatchExchange` (its held `EXCLUSIVE_PROVE` origin lease), never a shared-plane send. Carrier sets are structural
 * (the kernel's own transport-header rule, JSON leaf paths and form pairs), never a name wordlist. Every carrier gets
 * a {@link WrongValuePlan}: a URL-rewrite header keeps the route it names, in any RFC 3986 form, and has each value inside
 * it replaced, so only a target that carries no value at all goes without a replay.
 *
 * Every single-hop auth settlement takes the {@link ArmedAuthContract} only {@link ensureAuthContractCausalArms} issues,
 * so a round that skipped these arms cannot reach the kernel.
 */
import { randomBytes } from 'node:crypto'
import {
  SYNTHETIC_INVALID_BEARER_PREFIX,
  validateCallerHeaders,
} from '../../boundary/transport/request-admission-headers.ts'
import { ANONYMOUS_PERSONA } from '../../core/auth/unauthenticated-persona.ts'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { isNonTransportRequestHeader } from '../../core/http/rfc-transport-headers.ts'
import {
  isNetworkOriginHeader,
  isUnissuableCredentialValue,
} from '../../kernel/support/non-public-wire-stage.ts'
import { foldStatus, outcomeIsAuthDenial, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import { requestPayloadOf } from '../../protocol/wire-payload.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { decodedRequestOf } from './prove-request-targets.ts'
import type { RoundState } from './prove-round-state.ts'
import { replayProveWireBody } from './prove-recorded-wire-body.ts'

/** Auxiliary choreography tag: the kernel reads host arms in its window, never as the round's probe or control. */
const HOST_ARM_ROLE_TAG = 'setup'
/** The contract mode whose probe carries a client-supplied identity: a wrong username is denied by design. */
const CLIENT_SUPPLIED_IDENTITY_MODE = 'client_supplied_identity'

/** The de-facto reverse-proxy request-target override headers: the value is the request target to route. */
// @syntactic-regex: wire-grammar RFC 9112 §3.2 — field names that override the request target (de facto, not in the RFC)
const URL_REWRITE_HEADERS: ReadonlySet<string> = new Set(['x-original-url', 'x-rewrite-url'])

/** The host's word that a round's causal arms were settled before its verdict; only this module can issue one. */
class ArmedAuthContractRound {
  /** Nominal: no object literal is an armed round. */
  protected readonly armed = true
  /** The call the arms were sent for, which the settlement judges. */
  readonly input: ProofScriptInput
  constructor(input: ProofScriptInput) {
    this.input = input
  }
}
export type ArmedAuthContract = ArmedAuthContractRound

type JsonPath = readonly (string | number)[]
/** One probe request element the denied control did not send byte-identically (`key` = the kernel's slot key). */
type ProbeCarrier =
  | { readonly plane: 'header' | 'query'; readonly key: string; readonly value: string }
  | {
      readonly plane: 'body'
      readonly shape: 'json'
      readonly key: string
      readonly path: JsonPath
      readonly value: string
    }
  | { readonly plane: 'body'; readonly shape: 'form'; readonly key: string; readonly value: string }
type Slots = Map<string, { readonly values: string[]; readonly paths: JsonPath[] }>

const isAuthDenied = (status: number): boolean => outcomeIsAuthDenial(foldStatus(status))
const is2xx = (status: number): boolean => outcomeIsOk(foldStatus(status))
/** Same origin, method, path and decoded operation (multiplexed GraphQL / tRPC endpoints share one path). */
const sameOperation = (a: RecordedProveExchange, b: RecordedProveExchange): boolean =>
  a.method.toUpperCase() === b.method.toUpperCase() &&
  a.origin === b.origin &&
  a.path === b.path &&
  decodedRequestOf(a).operationKey === decodedRequestOf(b).operationKey

function pushSlot(out: Slots, key: string, value: string, path: JsonPath = []): void {
  const slot = out.get(key) ?? { values: [], paths: [] }
  slot.values.push(value)
  slot.paths.push(path)
  out.set(key, slot)
}

/** Lowercased non-transport header name -> its values (the cookie header keeps its own per-cookie kernel check). */
function headerSlots(headers: Readonly<Record<string, string>>): Slots {
  const out: Slots = new Map()
  for (const [k, v] of Object.entries(headers)) {
    const name = k.toLowerCase()
    if (name !== 'cookie' && isNonTransportRequestHeader(name)) pushSlot(out, name, v)
  }
  return out
}

/** Raw query segments of the script-authored URL (`key` = bytes before the first `=`), wire order, repeats kept. */
function querySegments(rawUrl: string): { key: string; value: string }[] {
  const tail = rawUrl.split('#')[0]!.split('?').slice(1).join('?')
  if (tail === '') return []
  return tail.split('&').map(seg => {
    const eq = seg.indexOf('=')
    return eq < 0 ? { key: seg, value: '' } : { key: seg.slice(0, eq), value: seg.slice(eq + 1) }
  })
}

function querySlots(e: RecordedProveExchange): Slots {
  const out: Slots = new Map()
  for (const { key, value } of querySegments(e.rawRequestUrl)) pushSlot(out, key, value)
  return out
}

/**
 * The probe's text body as the kernel's body plane reads it: a JSON object / array (`json`), any other text body
 * (`form`: its URL-encoded pairs), else `none` (empty, binary, a JSON scalar, or a repeated JSON key the kernel cannot
 * read losslessly).
 */
type BodyShape =
  | { readonly kind: 'json'; readonly root: object }
  | { readonly kind: 'form'; readonly text: string }
  | { readonly kind: 'none' }
const NO_BODY: BodyShape = { kind: 'none' }

function bodyShapeOf(e: RecordedProveExchange): BodyShape {
  const text = e.rawRequestBody ?? ''
  if (text.trim() === '' || Object.keys(replayProveWireBody(e)).length > 0) return NO_BODY
  const payload = requestPayloadOf(text)
  switch (payload.kind) {
    case 'json_unique': {
      const root = payload.wire.value
      return typeof root === 'object' && root !== null ? { kind: 'json', root } : NO_BODY
    }
    case 'json_duplicate_key':
      return NO_BODY
    case 'not_json':
      return { kind: 'form', text }
    default:
      return assertNever(payload)
  }
}

/** A form pair's key as the kernel reads it (URL-decoded, trimmed, lowercased); `null` for an empty segment. */
function formKeyOf(segment: string): string | null {
  const [pair] = new URLSearchParams(segment)
  return pair === undefined ? null : pair[0].trim().toLowerCase()
}

/** Body leaves keyed as the kernel's body plane reads them: lowercased `a.b[0]` JSON paths, or form pair keys. */
function bodySlots(e: RecordedProveExchange): Slots {
  const out: Slots = new Map()
  const shape = bodyShapeOf(e)
  switch (shape.kind) {
    case 'none':
      return out
    case 'form':
      for (const [k, v] of new URLSearchParams(shape.text)) pushSlot(out, k.trim().toLowerCase(), v)
      return out
    case 'json': {
      const walk = (v: unknown, key: string, path: JsonPath): void => {
        if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
          if (key !== '') pushSlot(out, key.toLowerCase(), String(v), path)
        } else if (Array.isArray(v)) v.forEach((x, i) => walk(x, `${key}[${i}]`, [...path, i]))
        else if (v !== null && typeof v === 'object')
          for (const [k, x] of Object.entries(v))
            walk(x, key === '' ? k : `${key}.${k}`, [...path, k])
      }
      walk(shape.root, '', [])
      return out
    }
    default:
      return assertNever(shape)
  }
}

const PLANES = [
  ['header', (e: RecordedProveExchange) => headerSlots(e.rawRequestHeaders)],
  ['query', querySlots],
  ['body', bodySlots],
] as const

const sameList = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((v, i) => v === b[i])

/** Filled probe carriers whose slot value list differs from the control's (added, changed, reordered or repeated). */
function addedCarriers(
  probe: RecordedProveExchange,
  control: RecordedProveExchange,
): ProbeCarrier[] {
  const out: ProbeCarrier[] = []
  for (const [plane, slotsOf] of PLANES) {
    const C = slotsOf(control)
    const shape = plane === 'body' ? bodyShapeOf(probe).kind : null
    for (const [key, { values, paths }] of slotsOf(probe)) {
      if (sameList(values, C.get(key)?.values ?? [])) continue
      const seen = new Set<string>()
      values.forEach((value, i) => {
        if (value.trim() === '' || seen.has(value)) return
        seen.add(value)
        if (plane !== 'body') out.push({ plane, key, value })
        else if (shape === 'json') out.push({ plane, shape, key, path: paths[i]!, value })
        else out.push({ plane, shape: 'form', key, value })
      })
    }
  }
  return out
}

const carrierValues = (e: RecordedProveExchange, c: ProbeCarrier): readonly string[] =>
  PLANES.find(([plane]) => plane === c.plane)![1](e).get(c.key)?.values ?? []

/** A recorded same-operation exchange already sent only distinct filled values for the carrier and was auth-denied. */
function hasDeniedAlternate(
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
  c: ProbeCarrier,
): boolean {
  return exchanges.some(e => {
    if (e.exchangeId === probe.exchangeId || !sameOperation(e, probe)) return false
    const vs = carrierValues(e, c)
    return (
      isAuthDenied(e.status) && vs.length > 0 && vs.every(v => v.trim() !== '' && v !== c.value)
    )
  })
}

/** The parts of a rewrite target that can carry a value; a named value is told apart by its zone and name. */
type TargetZone = 'path' | 'query' | 'fragment'
type TargetValue = {
  readonly kind: 'value'
  readonly lead: '' | ':' | ';' | '?' | '&' | '#'
  /** The bytes through `=`, empty when bare. */
  readonly name: string
  readonly value: string
  /** The replacement slots this value belongs to: each slot is one replay that replaces all of its values. */
  readonly slots: readonly string[]
}
/** One piece of a rewrite target: routing text the host never changes, or a value the target carries. */
type TargetPart = { readonly kind: 'fixed'; readonly text: string } | TargetValue

// @syntactic-regex: wire-grammar RFC 3986 §3.1 — an optional `scheme ":"`, then the `//` that opens an authority
const AUTHORITY_START = /^(?:[a-z][a-z0-9+.-]*:)?\/\//i
// @syntactic-regex: wire-grammar RFC 3986 §3.4 — the `&` / `;` delimiters between pairs, captured to keep them
const PAIR_DELIMITER = /([&;])/

/** `text` as the bytes before the first `mark`, and the bytes after it (`null` when there is no `mark`). */
function cutAt(text: string, mark: string): readonly [string, string | null] {
  const i = text.indexOf(mark)
  return i < 0 ? [text, null] : [text.slice(0, i), text.slice(i + mark.length)]
}

/**
 * `target` split losslessly by the RFC 3986 §3 grammar, in every form a proxy reads (absolute, scheme-relative, rooted or
 * slashless): `[[scheme:]//[userinfo@]hostport]path[?query][#fragment]`. Scheme, host, port and path segment names are
 * routing text; userinfo, `;` parameters, query segments and fragment segments are values, named or bare.
 */
function targetPartsOf(target: string): TargetPart[] {
  const parts: TargetPart[] = []
  const pushValue = (zone: TargetZone, lead: TargetValue['lead'], text: string): void => {
    const cut = text.indexOf('=') + 1
    const name = text.slice(0, cut)
    // Copies of one name are replaced together (first-wins / last-wins readers); each bare value is a slot of its own.
    const slot = name === '' ? `bare:${zone}:${parts.length}` : `${zone}\u0000${name}`
    parts.push({ kind: 'value', lead, name, value: text.slice(cut), slots: [slot] })
  }
  const pushSegment = (segment: string): void => {
    const [text, ...params] = segment.split(';')
    parts.push({ kind: 'fixed', text: text! })
    for (const p of params) pushValue('path', ';', p)
  }
  const pushPairs = (zone: 'query' | 'fragment', lead: '?' | '#', text: string): void => {
    const tokens = text.split(PAIR_DELIMITER)
    for (let i = 0; i < tokens.length; i += 2)
      pushValue(zone, i === 0 ? lead : tokens[i - 1] === ';' ? ';' : '&', tokens[i]!)
  }

  const [beforeFragment, fragment] = cutAt(target, '#')
  const [hierarchy, query] = cutAt(beforeFragment, '?')
  const start = AUTHORITY_START.exec(hierarchy)?.[0] ?? ''
  const [first, ...segments] = hierarchy.slice(start.length).split('/')
  parts.push({ kind: 'fixed', text: start })
  const at = start === '' ? -1 : first!.lastIndexOf('@')
  if (at >= 0) {
    // The password alone (the user kept), and the userinfo as a whole.
    const [user, password] = cutAt(first!.slice(0, at), ':')
    const value = { kind: 'value', name: '' } as const
    parts.push({ ...value, lead: '', value: user, slots: ['userinfo'] })
    if (password !== null)
      parts.push({ ...value, lead: ':', value: password, slots: ['userinfo:password', 'userinfo'] })
    parts.push({ kind: 'fixed', text: '@' })
  }
  // A `//` target may be read as a path, so the host segment gives up its `;` parameters like any other segment.
  pushSegment(first!.slice(at + 1))
  for (const segment of segments) {
    parts.push({ kind: 'fixed', text: '/' })
    pushSegment(segment)
  }
  if (query !== null) pushPairs('query', '?', query)
  if (fragment !== null) pushPairs('fragment', '#', fragment)
  return parts
}

/**
 * `target` once per filled value slot it carries, that slot's values replaced by `wrong` and all else kept: a target that is
 * wrong as a whole, or in an unrelated pair, may be answered `404` / `400` before the app ever checks the secret.
 */
function wrongValueTargets(target: string, wrong: string): string[] {
  const parts = targetPartsOf(target)
  const slots = new Set(
    parts.flatMap(p => (p.kind === 'value' && p.value.trim() !== '' ? p.slots : [])),
  )
  return [...slots].map(slot =>
    parts
      .map(p => {
        switch (p.kind) {
          case 'fixed':
            return p.text
          case 'value':
            return `${p.lead}${p.name}${p.slots.includes(slot) ? wrong : p.value}`
          default:
            return assertNever(p)
        }
      })
      .join(''),
  )
}

/** How the host tests that a carrier is no value-gated secret: no carrier reaches the kernel without one of these. */
type WrongValuePlan =
  /** Replay the probe once per value, each replacing the carrier's whole slot. */
  | { readonly kind: 'replay'; readonly values: readonly string[] }
  /** A rewrite target that is routing text only. A denied other path shows what the proxy lets through, not a secret. */
  | { readonly kind: 'path_only_target' }
  /** The broker admits no wrong value for this header name. */
  | { readonly kind: 'inadmissible_header' }

/**
 * The carrier's wrong values, each holding a fresh host-minted token in the synthetic invalid-credential namespace (no
 * target can have issued it), in the first shape the broker admits: bare, else as a synthetic bearer (an RFC credential
 * header admits only that).
 */
function wrongValuePlanOf(c: ProbeCarrier): WrongValuePlan {
  const token = `${SYNTHETIC_INVALID_BEARER_PREFIX}${randomBytes(16).toString('hex')}`
  if (c.plane !== 'header') return { kind: 'replay', values: [token] }
  if (URL_REWRITE_HEADERS.has(c.key)) {
    const values = wrongValueTargets(c.value, token)
    return values.length > 0 ? { kind: 'replay', values } : { kind: 'path_only_target' }
  }
  const wrong = [token, `Bearer ${token}`].find(v => validateCallerHeaders({ [c.key]: v }).ok)
  return wrong === undefined ? { kind: 'inadmissible_header' } : { kind: 'replay', values: [wrong] }
}

/**
 * The carrier can be no valid secret, whatever the app checks: a listed proxy header holding only network addresses or
 * only routing text, or a value no target can have issued.
 */
const holdsNoSecret = (c: ProbeCarrier, origin: string): boolean =>
  isUnissuableCredentialValue(c.key, c.value) ||
  (c.plane === 'header' &&
    (isNetworkOriginHeader(c.key, c.value, origin) ||
      wrongValuePlanOf(c).kind === 'path_only_target'))

const cookieOf = (e: RecordedProveExchange): string =>
  Object.entries(e.rawRequestHeaders).find(([k]) => k.toLowerCase() === 'cookie')?.[1] ?? ''

/** The write added something to every denied control, and nothing it added (a cookie included) may be a valid secret. */
const isSecretFreeWrite = (
  probe: RecordedProveExchange,
  controls: readonly RecordedProveExchange[],
): boolean =>
  controls.every(control => {
    const added = addedCarriers(probe, control)
    return (
      added.length > 0 &&
      cookieOf(probe) === cookieOf(control) &&
      added.every(c => holdsNoSecret(c, probe.origin))
    )
  })

/** `url` with its query segments rebuilt by `map` (`null` drops a segment); the fragment is kept. */
function rewriteQuery(
  url: string,
  map: (s: { key: string; value: string }) => string | null,
): string {
  const [beforeHash, ...hash] = url.split('#')
  const [base, ...rest] = beforeHash!.split('?')
  const segs = querySegments(`?${rest.join('?')}`)
    .map(map)
    .filter((s): s is string => s !== null)
  const query = segs.length > 0 ? `?${segs.join('&')}` : ''
  return `${base}${query}${hash.length > 0 ? `#${hash.join('#')}` : ''}`
}
const segmentText = (s: { key: string; value: string }): string =>
  s.value === '' ? s.key : `${s.key}=${s.value}`

/** `root` with the scalar leaf at `path` replaced by `wrong` (a structural copy; `root` is untouched). */
function withLeaf(root: unknown, path: JsonPath, wrong: string): unknown {
  if (path.length === 0) return wrong
  const [head, ...tail] = path
  if (Array.isArray(root) && typeof head === 'number')
    return root.map((x, i) => (i === head ? withLeaf(x, tail, wrong) : x))
  const obj = root as Record<string, unknown>
  return { ...obj, [String(head)]: withLeaf(obj[String(head)], tail, wrong) }
}

/**
 * The probe body with every value of the carrier's body slot replaced by `wrong`: JSON sibling leaves of the slot, or
 * each form segment of that key (every other segment byte-verbatim).
 */
function wrongValueBody(
  probe: RecordedProveExchange,
  c: Extract<ProbeCarrier, { plane: 'body' }>,
  wrong: string,
): string {
  const shape = bodyShapeOf(probe)
  switch (c.shape) {
    case 'json': {
      if (shape.kind !== 'json') return probe.rawRequestBody ?? ''
      const sibling = bodySlots(probe).get(c.key)?.paths ?? [c.path]
      return JSON.stringify(
        sibling.reduce<unknown>((acc, p) => withLeaf(acc, p, wrong), shape.root),
      )
    }
    case 'form':
      return (probe.rawRequestBody ?? '')
        .split('&')
        .map(seg => {
          if (formKeyOf(seg) !== c.key) return seg
          const eq = seg.indexOf('=')
          return `${eq < 0 ? seg : seg.slice(0, eq)}=${wrong}`
        })
        .join('&')
    default:
      return assertNever(c)
  }
}

/** The probe's script request with exactly this carrier slot's values replaced by `wrong`. */
function wrongValueRequest(probe: RecordedProveExchange, c: ProbeCarrier, wrong: string) {
  const headers = { ...probe.rawRequestHeaders }
  let url = probe.rawRequestUrl
  let body = probe.rawRequestBody
  switch (c.plane) {
    case 'header':
      for (const k of Object.keys(headers)) if (k.toLowerCase() === c.key) headers[k] = wrong
      break
    case 'query':
      url = rewriteQuery(url, s => (s.key === c.key ? `${s.key}=${wrong}` : segmentText(s)))
      break
    case 'body':
      body = wrongValueBody(probe, c, wrong)
      break
    default:
      return assertNever(c)
  }
  return {
    method: probe.method,
    url,
    headers,
    body,
    ...replayProveWireBody(probe),
    role: HOST_ARM_ROLE_TAG,
  }
}

/** `e` sends no non-transport header and only query segments the probe also sent: already a bare anonymous arm. */
function isBareAnonymousOf(e: RecordedProveExchange, probe: RecordedProveExchange): boolean {
  if (e.exchangeId === probe.exchangeId || e.actorPersona !== ANONYMOUS_PERSONA) return false
  if (!sameOperation(e, probe) || !(is2xx(e.status) || isAuthDenied(e.status))) return false
  if (Object.keys(e.requestHeaders).some(k => isNonTransportRequestHeader(k.toLowerCase())))
    return false
  const pq = querySegments(probe.rawRequestUrl).map(segmentText)
  return querySegments(e.rawRequestUrl).every(s => {
    const i = pq.indexOf(segmentText(s))
    return i >= 0 && pq.splice(i, 1).length === 1
  })
}

/**
 * The probe minus every non-transport header and every probe-added query pair (body verbatim), or `null` when that
 * drops nothing (the probe has no header / query circumvention element to ablate).
 */
function bareAblationRequest(probe: RecordedProveExchange, control: RecordedProveExchange) {
  const headers = Object.fromEntries(
    Object.entries(probe.rawRequestHeaders).filter(
      ([k]) => !isNonTransportRequestHeader(k.toLowerCase()),
    ),
  )
  const C = querySlots(control),
    P = querySlots(probe)
  const added = (key: string) => !sameList(P.get(key)?.values ?? [], C.get(key)?.values ?? [])
  const droppedQuery = querySegments(probe.rawRequestUrl).some(s => added(s.key))
  const droppedHeader = Object.keys(headers).length < Object.keys(probe.rawRequestHeaders).length
  if (!droppedQuery && !droppedHeader) return null
  const url = droppedQuery
    ? rewriteQuery(probe.rawRequestUrl, s => (added(s.key) ? null : segmentText(s)))
    : probe.rawRequestUrl
  return {
    method: probe.method,
    url,
    headers,
    body: probe.rawRequestBody,
    ...replayProveWireBody(probe),
    role: HOST_ARM_ROLE_TAG,
  }
}

/**
 * Single-hop auth rounds only (the `auth_bypass` route, and an `auth_state_machine` round without a state machine): append
 * the host's bare anonymous ablation (of a decoded read or an anonymous `POST`) and wrong-value replays (of a decoded read
 * alone) to `state.exchanges` (see the module doc). Requires a script-authored auth-denied `control` on the probe's
 * operation; the explicit client-supplied-identity mode is exempt from wrong-value replays only. The returned value is what
 * a settlement needs to judge the round.
 */
export async function ensureAuthContractCausalArms(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<ArmedAuthContract> {
  if (!state.explore) await sendCausalArms(core, state, input)
  return new ArmedAuthContractRound(input)
}

async function sendCausalArms(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<void> {
  const tagged = state.exchanges.filter(e => e.roleTag === 'probe')
  const probe = (tagged.length > 0 ? tagged : state.exchanges.filter(e => e.roleTag === undefined))
    .filter(e => is2xx(e.status))
    .at(-1)
  if (probe === undefined) return
  const { isReadOperation } = decodedRequestOf(probe)
  const isAnonymousPost =
    probe.actorPersona === ANONYMOUS_PERSONA && probe.method.toUpperCase() === 'POST'
  if (!isReadOperation && !isAnonymousPost) {
    core.onCounter?.('coding_prove.auth_bypass.causal_arms.non_read_skipped')
    return
  }
  const controls = state.exchanges.filter(
    e => e.roleTag === 'control' && isAuthDenied(e.status) && sameOperation(e, probe),
  )
  if (controls.length === 0) {
    core.onCounter?.('coding_prove.auth_bypass.causal_arms.no_denied_control')
    return
  }
  if (!isReadOperation && !isSecretFreeWrite(probe, controls)) {
    core.onCounter?.('coding_prove.auth_bypass.causal_arms.write_carrier_untested')
    return
  }
  await ensureBareAblation(core, state, probe, controls.at(-1)!)
  if (!isReadOperation || input.mode === CLIENT_SUPPLIED_IDENTITY_MODE) return
  await ensureWrongValueControls(core, state, probe, controls)
}

async function ensureBareAblation(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
  control: RecordedProveExchange,
): Promise<void> {
  if (probe.actorPersona !== ANONYMOUS_PERSONA) return
  if (state.exchanges.some(e => isBareAnonymousOf(e, probe))) {
    core.onCounter?.('coding_prove.auth_bypass.bare_ablation.already_present')
    return
  }
  const req = bareAblationRequest(probe, control)
  if (req === null) {
    core.onCounter?.('coding_prove.auth_bypass.bare_ablation.nothing_to_ablate')
    return
  }
  const sent = await dispatchExchange(core, state, ANONYMOUS_PERSONA, req)
  core.onCounter?.('coding_prove.auth_bypass.bare_ablation_sent')
  if (is2xx(sent.status)) core.onCounter?.('coding_prove.auth_bypass.bare_ablation.granted')
}

async function ensureWrongValueControls(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
  controls: readonly RecordedProveExchange[],
): Promise<void> {
  core.onCounter?.('coding_prove.auth_bypass.wrong_value_control.evaluated')
  const plans = new Map<string, { readonly c: ProbeCarrier; readonly plan: WrongValuePlan }>()
  for (const c of controls.flatMap(control => addedCarriers(probe, control)))
    plans.set(`${c.plane}\u0000${c.key}\u0000${c.value}`, { c, plan: wrongValuePlanOf(c) })
  for (const { c, plan } of plans.values()) {
    // The path text of a rewrite target is no secret, so a denied other path leaves every other carrier to be tested.
    if (plan.kind !== 'path_only_target' && hasDeniedAlternate(state.exchanges, probe, c)) {
      core.onCounter?.('coding_prove.auth_bypass.wrong_value_control.already_denied')
      return
    }
  }
  for (const { c, plan } of plans.values()) {
    switch (plan.kind) {
      case 'path_only_target':
        core.onCounter?.('coding_prove.auth_bypass.wrong_value_control.rewrite_target_skipped')
        break
      case 'inadmissible_header':
        core.onCounter?.('coding_prove.auth_bypass.wrong_value_control.inadmissible_header')
        break
      case 'replay':
        for (const wrong of plan.values)
          if (await wrongValueDenied(core, state, probe, c, wrong)) return
        break
      default:
        return assertNever(plan)
    }
  }
}

async function wrongValueDenied(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
  c: ProbeCarrier,
  wrong: string,
): Promise<boolean> {
  const req = wrongValueRequest(probe, c, wrong)
  const sent = await dispatchExchange(core, state, probe.actorPersona, req)
  core.onCounter?.('coding_prove.auth_bypass.wrong_value_control.sent')
  core.onCounter?.(`coding_prove.auth_bypass.wrong_value_control.${c.plane}_sent`)
  const denied = isAuthDenied(sent.status)
  if (denied) core.onCounter?.('coding_prove.auth_bypass.wrong_value_control.denied')
  return denied
}

function assertNever(v: never): never {
  throw new Error(`unhandled auth_bypass carrier variant: ${JSON.stringify(v)}`)
}
