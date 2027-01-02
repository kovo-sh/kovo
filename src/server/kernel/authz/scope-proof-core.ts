/**
 * AuthZ kernel, scope proof (M4, H2-strict; pure, sync, zero wordlists). Over an effect `evaluateAuthzEffectWitness`
 * witnesses, it proves the prober was not entitled to it, in one of two ways only:
 *  - `same_operation_refusal`: the target refused the prober the canonical request before AND after the probe, and the probe
 *    is that request in another protocol framing. The canonical form is served on the prober's own object.
 *  - `audience_flip`: the prober was served the canonical request, the owner changed the audience and then planted a second
 *    canary, and from then on the same refusal bracket holds around a probe that shows the second canary (no stale copy).
 * In both, a credential-free copy of the probe is refused and no unlisted hop ran inside the bracket. Everything else
 * leaves the policy open for Tier 2: a route that never refused, a semantic argument, or no canonical 401 / 403. A 404 is
 * no refusal (a lagging replica or a deleted object answers it too), and a refused write says nothing about reading. A
 * refusal with `Retry-After`, or (outside a flip) after the prober was served that very request, may be a throttle.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { parseDecodedFormUrlEncodedPlane } from '../../core/http/decoded-param-plane.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { decodeProtocolResponse, inspectGraphqlRequestSlots } from '../../protocol/operation-ir.ts'
import {
  foldStatus,
  isWholeOkStatus,
  outcomeIsOk,
  outcomeIsRedirect,
} from '../../protocol/wire-outcome.ts'
import { hostDraw } from '../causal/db-row-create-binding.ts'
import { foldPlacementForVeto } from '../evidence-view/seal.ts'
import { isAsciiDigit, isAsciiLetter } from '../support/ascii-class.ts'
import { carriesCanaryBytes } from '../support/canary-bytes.ts'
import type { SightingExchange } from '../support/first-sight.ts'
import { foldUnreservedEscapes } from '../support/request-plane-diffs.ts'
import { isMaskedWireValue, isVolatileTransportHeader } from '../support/request-credentials.ts'
import { assertNever } from '../wire-body-dispatch.ts'
import type { AuthzEffectInput, AuthzEffectResult } from './authz-effect-witness.ts'
import { evaluateAuthzEffectWitness, requestCarriesCredit } from './authz-effect-witness.ts'
import type { AuthzVerdict, FramingDeltaKind, ScopeProofMode } from './types.ts'
import { isAnon, mayBeThrottle } from './wire-rbac-core.ts'

type Hop = SightingExchange
type Round = AuthzEffectInput['round']
type Flip = Extract<ScopeProofMode, { readonly kind: 'audience_flip' }>
type Open = Extract<AuthzVerdict, { readonly kind: 'effect_policy_open' }>

/** The rejects this core owns (registered in `verify/leads/reject-codes/tenancy.ts`). */
export type ScopeProofRejectCode =
  | 'scope_arms_unbound'
  | 'scope_window_intruded'
  | 'framing_delta_absent'
  | 'refusal_not_stable'
  | 'control_liveness_failed'
  | 'anon_variant_unbound'
  | 'anon_variant_not_refused'
  | 'audience_flip_unproven'
  | 'post_flip_canary_absent'

export type ScopeProofResult =
  | Exclude<AuthzVerdict, { readonly kind: 'refused' }>
  | Extract<AuthzEffectResult, { readonly kind: 'refused' }>
  | { readonly kind: 'refused'; readonly code: ScopeProofRejectCode }

/** The header plane less volatile transport names and `skip`, as one key (`null`: a repeated name or a masked value). */
function headerKey({ request: { headers } }: Hop, skip: string | null = null): string | null {
  if (headers.kind === 'duplicate_key') return null
  const kept = [...headers.entries].filter(([n]) => n !== skip && !isVolatileTransportHeader(n))
  return kept.some(([, v]) => isMaskedWireValue(v)) ? null : JSON.stringify(kept.sort())
}
const sameHeaders = (a: Hop, b: Hop, skip: string | null = null): boolean =>
  headerKey(a, skip) !== null && headerKey(a, skip) === headerKey(b, skip)
const wire = ({ request: r }: Hop): string => JSON.stringify([r.method, r.target, r.body])
const sameRequest = (a: Hop, b: Hop): boolean => wire(a) === wire(b) && sameHeaders(a, b)

const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
function jsonBody(x: Hop): unknown {
  const read = typeof x.request.body === 'string' ? parseWireJsonText(x.request.body) : null
  return read?.kind === 'unique' && read.exactNumerals.size === 0 ? read.value : null
}

/** Each GraphQL slot the codec reads off the whole request, less its aliases (`null`: not one whole inline document). */
function graphqlSlots(x: Hop) {
  const { method, target: path, headers, body } = x.request
  if (headers.kind === 'duplicate_key') return []
  const json = jsonBody(x)
  const wireHeaders = Object.fromEntries(headers.entries)
  const slots = inspectGraphqlRequestSlots({ method, path, headers: wireHeaders, body }) ?? []
  return (Array.isArray(json) ? json : [json]).map((envelope: unknown, i) => {
    const slot = slots[i]
    if (!isRecord(envelope) || !slot || slot.truncated || slot.type === 'persisted') return null
    const rest = Object.entries(envelope).filter(([name]) => name !== 'query')
    const key = JSON.stringify([slot.aliasFreeSignature, rest.sort()])
    return { key, aliased: slot.aliasFreeSignature !== slot.canonicalSignature }
  })
}

/** The one media-type parameter that selects no representation: both codecs decode UTF-8 anyway. */
const isUtf8Charset = (param: string): boolean =>
  param === 'charset=utf-8' || param === 'charset="utf-8"'

/**
 * A field name both codecs read as itself. A form may read `a[b]` or `a.b` as a path, `_method` as a directive and any `_x`
 * as the marker that resets the field `x`; `_csrf` alone is known to be the anti-forgery token and no other field's marker.
 */
const isPlainFieldName = (name: string): boolean =>
  name === '_csrf' ||
  (isAsciiLetter(name.charAt(0)) &&
    [...name].every(c => isAsciiLetter(c) || isAsciiDigit(c) || c === '_' || c === '-'))

/**
 * The one flat string record a JSON or form body spells, under its declared media type (`null`: any other body, a
 * media-type parameter that may be a semantic argument, as `profile=` is, or a field name with two readings).
 */
function flatFields(x: Hop): { media: string; key: string } | null {
  const { headers, body } = x.request
  if (headers.kind === 'duplicate_key' || typeof body !== 'string') return null
  const declared = (headers.entries.get('content-type') ?? '').split(';')
  const [media = '', ...params] = declared.map(part => part.trim().toLowerCase())
  if (!params.every(isUtf8Charset)) return null
  const json = media === 'application/json' ? jsonBody(x) : null
  const isForm = media === 'application/x-www-form-urlencoded'
  const form = isForm ? parseDecodedFormUrlEncodedPlane(body) : null
  const fields = isRecord(json)
    ? Object.entries(json)
    : form?.kind === 'unique'
      ? form.entries
      : null
  const isFlat = fields?.every(
    ([name, value]) => isPlainFieldName(name) && typeof value === 'string',
  )
  if (!fields || !isFlat) return null
  return { media, key: JSON.stringify([...fields].sort()) }
}

/** Whether `framed` is the canonical request `plain` in another framing of `kind`: one decoded operation, spelled twice. */
function isFraming(round: Round, kind: FramingDeltaKind, plain: Hop, framed: Hop): boolean {
  const [a, b] = [plain.request, framed.request]
  const sameLine = a.method === b.method && a.target === b.target
  switch (kind) {
    case 'path_normalization': {
      const [[p = '', ...pq], [f = '', ...fq]] = [a.target.split('?'), b.target.split('?')]
      // Every decoder reads an escaped unreserved character as that character (RFC 3986 6.2.2.2).
      const respelled = foldUnreservedEscapes(p) === p && f !== p && foldUnreservedEscapes(f) === p
      const sameRest = a.method === b.method && a.body === b.body && sameHeaders(plain, framed)
      return respelled && sameRest && JSON.stringify(pq) === JSON.stringify(fq)
    }
    case 'graphql_alias_or_batch': {
      const isGraphql = [plain, framed].every(x => {
        const operation = round.view.decodedOperation(x.ref)
        return operation.ok && operation.value.transport === 'graphql'
      })
      const [[canonical], slots] = [graphqlSlots(plain), graphqlSlots(framed)]
      const reframed = Array.isArray(jsonBody(framed)) || slots.some(m => m?.aliased)
      if (!isGraphql || !sameLine || !sameHeaders(plain, framed) || !reframed) return false
      const single = !Array.isArray(jsonBody(plain)) && canonical?.aliased === false
      return single && slots.length > 0 && slots.every(m => m?.key === canonical.key)
    }
    // Two readings each: a server may take the first key, or ignore the override and run the bare method's own operation.
    case 'duplicate_json_key':
    case 'method_override':
      return false
    case 'content_type_or_next_action_framing': {
      const [x, y] = [flatFields(plain), flatFields(framed)]
      const recoded = x !== null && y !== null && x.media !== y.media && x.key === y.key
      return recoded && sameLine && sameHeaders(plain, framed, 'content-type')
    }
    default:
      return assertNever(kind)
  }
}

/** What `x` answered: `denied` only for a 401 / 403 or a clean typed code. A refusal showing a canary served the object. */
function reading(round: Round, x: Hop, canaries: readonly string[]) {
  const { view } = round
  const [operation, text] = [view.decodedOperation(x.ref), view.rawBodyText(x.ref, 'response')]
  if (!operation.ok || 'kind' in text) return 'unproven'
  const body = view.read(text)
  if (canaries.some(c => carriesCanaryBytes(body, c))) return 'served'
  const locations = view.wireHeaders(x.ref, 'response', 'location')
  const [location] = 'kind' in locations ? [] : locations
  const headers = { location: location ? view.read(location) : '' }
  const status = view.read(view.status(x.ref))
  const decoded = decodeProtocolResponse(operation.value, { status, headers, body })
  if (decoded.outcome === 'ok') return 'served'
  if (decoded.outcome !== 'denied' || mayBeThrottle(view, x)) return 'unproven'
  const { denial: d, cleanTypedEnvelope: clean } = decoded
  if (d.basis === 'auth_redirect') return 'login'
  const typed = d.basis === 'structured_code' && d.isTableCode && clean
  return d.basis === 'http_status' || typed ? 'denied' : 'unproven'
}

/** Whether `x`'s own request carries `canary` (a request custody cannot read may carry it). */
function sends({ view }: Round, { ref, request: r }: Hop, canary: string): boolean {
  if (r.headers.kind === 'duplicate_key' || !view.decodedOperation(ref).ok) return true
  const planes = [r.target, r.body ?? '', ...[...r.headers.entries].flat()]
  return planes.some(p => typeof p !== 'string' || carriesCanaryBytes(p, canary))
}

const inOrder = ({ view }: Round, hops: readonly Hop[]): boolean =>
  hops.every((x, i) => i === 0 || view.order(hops[i - 1]!.ref, x.ref) === 'before')
const oneSender = ({ view }: Round, a: Hop, b: Hop): boolean =>
  a.principal === b.principal &&
  !('kind' in view.bind(a.ref, b.ref, ['origin', 'principal'], { baseline: null }))

/** The owner's post-flip plant, when served-before, flip, plant and refusal ran in that order (`null`: they did not). */
function flipPlant(round: Round, s: Flip, plant: Hop, live: Hop, first: Hop): Hop | null {
  const { view, ledger } = round
  const { canary, plantedAtRef } = s.postFlipMint
  const [flip, planted] = [s.flipRef, s.postFlipPlantRef].map(r => ledger.find(x => x.ref === r))
  if (!flip || !planted || plantedAtRef !== planted.ref || hostDraw(canary) === null) return null
  const ownerWrites = [flip, planted].every(x => {
    const operation = view.decodedOperation(x.ref)
    const status = view.read(view.status(x.ref))
    const landed = isWholeOkStatus(status) || outcomeIsRedirect(foldStatus(status))
    return landed && operation.ok && !operation.value.isReadOperation && oneSender(round, plant, x)
  })
  // Only the post-flip plant ever sent the canary: no earlier copy, and no echo of the prober's own.
  const soleSender = ledger.every(x => sends(round, x, canary) === (x === planted))
  const ordered = inOrder(round, [plant, live, flip, planted, first])
  const sent = soleSender && requestCarriesCredit(planted, canary)
  return ownerWrites && sent && ordered ? planted : null
}

/** Veto polarity: the sender of `first` may have been served that very request before it (`2xx`, no typed denial). */
const servedEarlier = (round: Round, first: Hop): boolean =>
  round.ledger.some(
    x =>
      x.principal === first.principal &&
      sameRequest(x, first) &&
      round.view.order(x.ref, first.ref) !== 'after' &&
      outcomeIsOk(foldStatus(round.view.read(round.view.status(x.ref)))) &&
      reading(round, x, []) !== 'denied',
  )

/** Why the scope arms do not prove the refusal (`null`: they do). */
function scopeMiss({ round, claim }: AuthzEffectInput, s: ScopeProofMode): ScopeProofResult | null {
  const [{ view, ledger, template, ownerPlantRef }, { effect }] = [round, claim]
  const refuse = (code: ScopeProofRejectCode): ScopeProofResult => ({ kind: 'refused', code })
  const open = (reason: Open['reason']): Open => ({ kind: 'effect_policy_open', effect, reason })
  const flips = s.kind === 'audience_flip'
  const arms = flips
    ? [s.deniedAfterRef, s.deniedVerifyRef, s.anonAfterRef, s.servedBeforeRef]
    : [s.deniedBeforeRef, s.deniedAfterRef, s.anonVariantRef, s.selfServedRef]
  const named = [ownerPlantRef, template.proberOwnControlRef, s.probeRef, ...arms]
  const hops = named.map(ref => ledger.find(x => x.ref === ref))
  const [plant, own, probe, first, last, anon, live] = hops
  const unbound = refuse('scope_arms_unbound')
  if (!plant || !own || !probe || !first || !last || !anon || !live) return unbound
  const bracketed = inOrder(round, [plant, first, probe, last]) && sameRequest(first, last)
  if (!bracketed || ![first, last, live, own].every(x => oneSender(round, probe, x))) return unbound
  const readbacks = effect.kind === 'wire_readback_delta' ? [effect.beforeRef, effect.afterRef] : []
  const window = { open: first.ref, close: last.ref }
  const strays = ledger.filter(x => ![...named, ...readbacks].includes(x.ref))
  if (strays.some(x => foldPlacementForVeto(view.placeIn(x.ref, window))))
    return refuse('scope_window_intruded')

  const discloses = effect.kind === 'canary_disclosure'
  const canaries: string[] = discloses ? [effect.victimMint.canary] : []
  const since = flips ? flipPlant(round, s, plant, live, first) : plant
  if (since === null) return refuse('audience_flip_unproven')
  if (flips) canaries.push(s.postFlipMint.canary)
  const text = view.rawBodyText(probe.ref, 'response')
  const shown = 'kind' in text ? '' : view.read(text)
  if (discloses && !canaries.every(c => carriesCanaryBytes(shown, c)))
    return refuse('post_flip_canary_absent')

  // The credential-free copy of the probe. A write copy carries its own canary, so an accepted one is told apart.
  const isDelta = claim.kind === 'wire_readback_delta'
  const sent = wire(probe)
  const copy = isDelta ? sent.replaceAll(claim.writeCanary, claim.anon.canary) : sent
  const plane = view.bind(probe.ref, anon.ref, ['origin', 'requestPlane'], { baseline: null })
  const isCopy = isAnon(anon) && wire(anon) === copy && !('kind' in plane)
  if (!isCopy || !inOrder(round, [since, anon])) return refuse('anon_variant_unbound')
  const unauthenticated = reading(round, anon, canaries)
  if (unauthenticated !== 'denied' && unauthenticated !== 'login')
    return refuse('anon_variant_not_refused')

  if (sameRequest(first, probe)) return refuse('framing_delta_absent')
  if (!isFraming(round, s.framingDelta, first, probe)) return open('semantic_delta_requires_policy')
  const refused = view.decodedOperation(first.ref)
  if (discloses && !(refused.ok && refused.value.isReadOperation))
    return open('missing_canonical_wire_403')
  const [before, after] = [first, last].map(x => reading(round, x, canaries))
  if (before === 'served') return open('never_refused')
  if (before === 'denied' && after === 'served') return refuse('refusal_not_stable')
  if (before !== 'denied' || after !== 'denied') return open('missing_canonical_wire_403')
  if (!flips && servedEarlier(round, first)) return open('never_refused')

  // The canonical form itself works for this prober: on the object before the flip, or on its own object.
  const canonical = flips ? sameRequest(live, first) : isFraming(round, s.framingDelta, live, own)
  const whole = isWholeOkStatus(view.read(view.status(live.ref)))
  const alive = whole && sameHeaders(live, first) && reading(round, live, []) === 'served'
  return canonical && alive ? null : refuse('control_liveness_failed')
}

export function verifyScopeProof(input: AuthzEffectInput): ScopeProofResult {
  const witnessed = evaluateAuthzEffectWitness(input)
  if (witnessed.kind === 'refused') return witnessed
  const { effect, isolation } = witnessed
  const { scope } = input.round
  if (scope.kind === 'policy_open')
    return { kind: 'effect_policy_open', effect, reason: 'never_refused' }
  return scopeMiss(input, scope) ?? { ...isolation, kind: 'confirmed', effect, scope }
}
