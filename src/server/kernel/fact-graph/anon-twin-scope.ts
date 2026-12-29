/**
 * Exact anonymous-twin scoping of a public-access veto (VETO polarity, pure: zero I/O, zero clock, zero module state).
 *
 * Many operations may share one address (`POST /api/mutation`), so an anonymous `2xx` for one of them reads as a public
 * sighting of all. No field name can tell them apart, but the wire can: the host replays the probe's own request without
 * a credential. When the app itself refuses that exact replay, the sighting was of another operation. The veto is lifted
 * only then, and lifting it never credits a denial: each oracle still proves its own refusal.
 *
 * `support/anon-replay-refusal.ts` imports `predicates.ts`, whose veto asks this module, so its readers cannot be imported
 * here (kernel files are acyclic). The binding is the primitive its `isBoundAnonDenial` rests on
 * ({@link assessBoundDenialControl}), read more narrowly: one media type on both arms, a `401` included.
 */
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { classifyTypedDenialEnvelope, isBatchOperation } from '../../protocol/operation-ir.ts'
import {
  sealFactCustodyView,
  type FactCustodyView,
  type SealedRequestBody,
} from '../evidence-view/custody-view.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import { collectJsonLeavesBounded } from '../support/bounded-json-walk.ts'
import {
  principalPlanesOf,
  requestPlaneTexts,
  sealedResponseJsonReadings,
} from '../support/principal-planes.ts'
import { hasNoCredential, nonCredHeadersMatch } from '../support/request-credentials.ts'
import {
  assessBoundDenialControl,
  foldSealedOutcome,
  isWholeOkStatus,
  projectFactEvidence,
  responseMediaType,
  slotRequestOf,
  type CustodyArm,
  type FactEvidenceProjection,
  type ReArmedCarrier,
} from '../support/typed-outcome.ts'
import { isHighEntropyTenancyCanary } from '../support/value-provenance.ts'
import { isBrowserAmbientHeader } from '../support/viewer-planes.ts'
import { sameWireBody, wireBodyIdentity } from '../support/wire-body-identity.ts'
import { canonicalizeReflectionText } from './text-codecs.ts'
import type { AnonTwinScope, EvidenceFactGraph, FactExchange, PublicVetoFact } from './types.ts'

type KeepReason = Extract<AnonTwinScope, { kind: 'keep_veto' }>['reason']
type OpenReason = Extract<AnonTwinScope, { kind: 'undecidable' }>['reason']
const keepVeto = (reason: KeepReason): AnonTwinScope => ({ kind: 'keep_veto', reason })
const undecidable = (reason: OpenReason): AnonTwinScope => ({ kind: 'undecidable', reason })

const requestBodyOf = (f: FactExchange): SealedRequestBody =>
  sealFactCustodyView([f])?.requestPayload(f) ?? { kind: 'unobserved' }

const says = (texts: readonly string[], token: string): boolean =>
  texts.some(t =>
    [t, canonicalizeReflectionText(t).text].some(r =>
      r.toLowerCase().includes(token.toLowerCase()),
    ),
  )
/** `f`'s reply may hold `token`, raw or decoded; a reply no seal can read whole may hold anything. */
function mayServe(f: FactExchange, token: string): boolean {
  const { response } = principalPlanesOf(f)
  const parsed = sealedResponseJsonReadings(f)
  if (parsed.kind === 'cut' || f.responseBinary?.truncated) return true
  const body = response.kind === 'whole' ? response.text : ''
  return says(
    [body, JSON.stringify(parsed.readings) ?? '', ...Object.entries(f.responseHeaders).flat()],
    token,
  )
}
/** `f` may hold `token` in some byte it sent or got. */
function mayName(f: FactExchange, token: string): boolean {
  const sent = requestPlaneTexts(principalPlanesOf(f).request)
  return sent === null || says(sent, token) || mayServe(f, token)
}

/** The one minted value pair (`from` in `a`, `to` in `b`) at every leaf where two JSON request bodies differ. */
function mintedLeafSwap(
  a: SealedRequestBody,
  b: SealedRequestBody,
): { readonly from: string; readonly to: string } | null {
  if (a.kind !== 'wire' || b.kind !== 'wire' || a.json === undefined || b.json === undefined)
    return null
  const [p, q] = [collectJsonLeavesBounded(a.json), collectJsonLeavesBounded(b.json)]
  if (p.kind !== 'ok' || q.kind !== 'ok') return null
  const sorted = (w: typeof p) => [...w.value].sort((x, y) => (x.path < y.path ? -1 : 1))
  const [sent, twin] = [sorted(p), sorted(q)]
  // The same slots on both sides (key order never counts), so the leaves align by index.
  if (JSON.stringify(sent.map(l => l.path)) !== JSON.stringify(twin.map(l => l.path))) return null
  const swaps = sent.flatMap((l, i) => {
    const to = twin[i]!.value
    return Object.is(l.value, to) ? [] : [{ from: l.value, to }]
  })
  const [first] = swaps
  if (first === undefined) return null
  const { from, to } = first
  if (!isHighEntropyTenancyCanary(from) || !isHighEntropyTenancyCanary(to)) return null
  return from.length === to.length && swaps.every(s => s.from === from && s.to === to)
    ? { from, to }
    : null
}

/**
 * The host's write-canary swap: the replay is the probe's body with its fresh canary `M` redrawn as `V`. `M` may name an
 * object, so it must be new: no exchange but the probe and what follows it holds it, and only the replay sent `V` first.
 */
function writeCanarySwap(
  graph: EvidenceFactGraph,
  probe: FactExchange,
  replay: FactExchange,
): ReArmedCarrier | null {
  const swap = mintedLeafSwap(requestBodyOf(probe), requestBodyOf(replay))
  const view = swap === null ? null : sealFactCustodyView(graph.exchanges)
  if (swap === null || view === null) return null
  const others = graph.exchanges.filter(f => f !== probe && f !== replay)
  const fresh =
    !graph.mintedCanaries.some(c => c.value === swap.from || c.value === swap.to) &&
    !mayName(replay, swap.from) &&
    others.every(f => view.before(probe, f) || !mayName(f, swap.from)) &&
    others.every(f => view.before(replay, f) || !mayName(f, swap.to))
  return fresh ? { plane: 'body', name: 'write_canary', ...swap } : null
}

/** A whole `2xx` whose raw body is one clean typed `forbidden` envelope of a single, exactly decoded operation. */
function forbiddenEnvelope(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  const op = p.view.decodedOperation(arm.ref)
  const body = p.view.rawBodyText(arm.ref, 'response')
  if (!op.ok || isBatchOperation(op.value) || 'kind' in body) return false
  const status = p.view.read(p.view.status(arm.ref))
  const wire = parseWireJsonText(p.view.read(body))
  if (wire.kind !== 'unique' || typeof status !== 'number' || !isWholeOkStatus(status)) return false
  const env = classifyTypedDenialEnvelope(op.value.transport, wire.value)
  return env.kind === 'clean_denial' && env.denial === 'forbidden'
}

/** What an anonymous exchange is to the probe: no exact credential-free replay, a refused one, or one not refused. */
type TwinReading = 'unbound' | 'unauthenticated' | 'forbidden' | 'not_refused'

function readTwin(graph: EvidenceFactGraph, probe: FactExchange, f: FactExchange): TwinReading {
  const credentialFree = f.isAnonymous && !f.hasAuthHeaders && hasNoCredential(f)
  if (f === probe || !credentialFree || !f.hasRecordedRequestPlane) return 'unbound'
  if (!probe.hasRecordedRequestPlane) return 'unbound'
  const [sent, asked] = [f, probe].map(x => wireBodyIdentity(requestBodyOf(x)))
  if (sent?.kind !== 'bound' || asked?.kind !== 'bound') return 'unbound'
  const p = projectFactEvidence([f, probe], sealLiveEvidenceView)
  const [a, q] = [p?.arm(f) ?? null, p?.arm(probe) ?? null]
  if (!p || !a || !q || 'kind' in p.view.bind(a.ref, q.ref, ['origin', 'operation'], ANY_ORDER))
    return 'unbound'
  const swap = sameWireBody(sent, asked) ? null : writeCanarySwap(graph, probe, f)
  if (swap === null && !sameWireBody(sent, asked)) return 'unbound'
  if (slotRequestOf(p, a).mediaType !== slotRequestOf(p, q).mediaType) return 'unbound'
  // Every request-plane check of the primitive precedes these three answers; any other gap is no exact replay.
  const d = assessBoundDenialControl(p, a, q, swap)
  if (d.kind === 'no_premise' && d.gap !== 'login_wall_only' && d.gap !== 'not_denied')
    return 'unbound'
  const media = responseMediaType(p, a)
  // An edge filter answers in its own media type: never the app's refusal, never its answer.
  const sameMedia = !!media && !media.includes(',') && media === responseMediaType(p, q)
  const o = foldSealedOutcome(p.view, a.ref)
  const wireDenied = o.kind === 'denied' && o.basis === 'wire_status'
  if (wireDenied && !sameMedia) return 'unbound'
  if (wireDenied && o.outcome.kind === 'unauthenticated') return 'unauthenticated'
  const forbidden =
    (wireDenied && o.outcome.kind === 'forbidden') || (sameMedia && forbiddenEnvelope(p, a))
  if (!forbidden) return 'not_refused'
  // A `403` beside a browser-ambient or anti-forgery header may be the forgery plane's answer.
  const ambient = [f, probe].some(x =>
    Object.keys(x.requestHeaders).some(k => isBrowserAmbientHeader(k.trim().toLowerCase())),
  )
  return ambient ? 'unbound' : 'forbidden'
}
const ANY_ORDER = Object.freeze({ baseline: null })

/** Some state-changing exchange but the `exempt` ones may lie in the window that spans `arms`. */
function disturbed(
  graph: EvidenceFactGraph,
  view: FactCustodyView,
  arms: readonly FactExchange[],
  exempt: readonly FactExchange[],
): boolean {
  const open = arms.find(a => !arms.some(b => view.before(b, a)))
  const close = arms.find(a => !arms.some(b => view.before(a, b)))
  if (open === undefined || close === undefined) return true
  return graph.interveningMutations.some(({ exchangeId }) => {
    const m = graph.exchangesById.get(exchangeId)
    return m === undefined || (!exempt.includes(m) && view.mayLieIn(m, open, close, arms))
  })
}

/**
 * When a refused replay speaks for the probe. Any refusal: sent after the anchor, with nothing that may have changed the
 * state between it and the probe (an owner may lock a public object down). A `forbidden` one, which a spent single-use
 * operation also gives, must also come before the probe, in a window quiet back to the anchor and the sighting.
 */
function placeTwin(
  graph: EvidenceFactGraph,
  view: FactCustodyView,
  arms: TwinArms,
  twin: FactExchange,
  reading: 'unauthenticated' | 'forbidden',
): AnonTwinScope {
  const { probe, anchor, sighting } = arms
  if (anchor && !view.before(anchor, twin)) return undecidable('anon_operation_undetermined')
  const first = view.before(twin, probe)
  if (!first && (reading === 'forbidden' || !view.before(probe, twin)))
    return undecidable('anon_operation_undetermined')
  if (disturbed(graph, view, [twin, probe], [twin, probe]))
    return undecidable('intervening_mutation')
  const hull = [...(anchor ? [anchor] : []), sighting, twin, probe]
  if (reading === 'forbidden' && disturbed(graph, view, hull, hull))
    return undecidable('intervening_mutation')
  return { kind: 'scoped_out', anonRefusalExchangeId: twin.exchangeId }
}

/** The arms one veto is judged on: the probe, its owner anchor (if any) and the anonymous sighting that vetoes. */
export interface TwinArms {
  readonly probe: FactExchange
  readonly anchor: FactExchange | undefined
  readonly sighting: FactExchange
}

/**
 * Whether the sighting behind `veto` was of another operation than the probe's: its lossless body differs, it names
 * neither `want` (the queried object id, lower-cased; `''`: none, so any object of the probe) nor a minted canary, and
 * every exact credential-free replay of the probe was refused, one of them where {@link placeTwin} lets it speak.
 */
export function scopeByExactAnonRefusal(
  graph: EvidenceFactGraph,
  arms: TwinArms,
  veto: PublicVetoFact,
  want: string,
): AnonTwinScope {
  const { probe, sighting } = arms
  if (veto.linksTruncated) return keepVeto('sighting_unreadable')
  const named = want === '' ? probe.objectIds : [want]
  if (named.some(id => veto.objectIds.includes(id))) return keepVeto('object_id_sighted')
  const bodies = [requestBodyOf(sighting), requestBodyOf(probe)] as const
  const [seen, asked] = bodies.map(wireBodyIdentity)
  if (seen?.kind !== 'bound' || asked?.kind !== 'bound') return keepVeto('sighting_unreadable')
  if (sameWireBody(seen, asked) || mintedLeafSwap(...bodies) !== null)
    return keepVeto('same_request_body')
  const read = graph.exchanges
    .filter(
      f =>
        f.isAnonymous &&
        nonCredHeadersMatch(f, probe) &&
        f.method === probe.method &&
        f.origin === probe.origin &&
        f.pathAndQuery === probe.pathAndQuery,
    )
    .map(f => ({ f, reading: readTwin(graph, probe, f) }))
  if (read.some(t => t.reading === 'not_refused')) return keepVeto('anon_twin_not_refused')
  const refused = read.flatMap(({ f, reading }) =>
    reading === 'unauthenticated' || reading === 'forbidden' ? [{ f, reading }] : [],
  )
  if (refused.length === 0) return keepVeto('no_exact_anon_twin')
  const leaks = graph.mintedCanaries.some(
    ({ value }) =>
      value !== '' && (mayName(sighting, value) || refused.some(t => mayServe(t.f, value))),
  )
  if (leaks) return keepVeto('canary_present')
  const view = sealFactCustodyView(graph.exchanges)
  if (view === null) return keepVeto('sighting_unreadable')
  const placed = refused.map(t => placeTwin(graph, view, arms, t.f, t.reading))
  return placed.find(s => s.kind === 'scoped_out') ?? placed[0]!
}
