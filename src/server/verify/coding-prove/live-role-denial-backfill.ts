/**
 * C105 W0 Phase-0 role-denial backfill (`layer: verify`; plain data + one injected ledger sink, zero `engine/` imports).
 *
 * The run's live role-denial ledger opens after Phase 0 seals, so the principal exchanges Phase 0 already captured
 * (the Plane-1 captured-wire vault) never reached it. {@link backfillRoleDenialLedgerFromPhase0} feeds them into the
 * FRESH ledger (nothing live recorded yet: a backfill never interleaves live host order), strictly bound to the C10
 * broker-attested `credentialFingerprint` and the C47 `authGeneration` / `wireSeq` of each frame's persisted hop:
 *
 *   - a frame whose hop lacks any of the three attestations, is anonymous, has no tenant, or carries a truncated path /
 *     request / response body is dropped from pairing (counted by reason; never guessed);
 *   - DJ-SDR S2: no dropped hop silently vanishes from its origin's same-origin veto transcript: an untruncated
 *     anonymous / tenantless frame with a host exchange id is recorded veto-only (`recordVetoOnly`: `backfilled`, it
 *     vetoes a soft-200 template and never credits); every other dropped frame marks its origin `truncated`
 *     (`markOriginTruncated`: no soft verdict rests on that origin);
 *   - per principal only its LATEST attested auth generation is admitted, and only when that generation names ONE
 *     fingerprint (a superseded generation, or two fingerprints in one generation, never reaches the ledger);
 *   - admitted frames are fed in C47 `wireSeq` order with the fingerprint as their session generation (the live feed's
 *     own spelling), so a live read under a rotated credential never bridges a backfilled denial; `dispatchedAfter`
 *     is `0` (Phase-0 concurrency is unattested: a backfilled read never back-fills a post-denial liveness window).
 *
 * Every backfilled exchange id is a Phase-0 broker exchange the round's host fact log does not hold, so the prove
 * host's fact-log merge refuses it (`unsequenced`) until a fact-log backfill lands: this can never confirm on its own.
 * One `rbac.live_denial_ledger.phase0_backfilled` event reports the outcome (codes and counts only).
 */
import type { CapturedWireFrame } from '../../core/ports/run-graph.ts'
import { isUnauthenticatedPersonaId } from '../../core/auth/unauthenticated-persona.ts'

const PHASE0_ROLE_DENIAL_BACKFILLED = 'rbac.live_denial_ledger.phase0_backfilled'

/** The Phase-0 frame fields the backfill reads (a `CapturedWireFrame` projection). */
type Phase0CapturedFrame = Pick<
  CapturedWireFrame,
  | 'persona'
  | 'origin'
  | 'method'
  | 'pathAndQuery'
  | 'pathTruncated'
  | 'requestHeaders'
  | 'rawRequestBody'
  | 'requestBodyTruncated'
  | 'status'
  | 'responseHeaders'
  | 'rawResponseBody'
  | 'responseBodyTruncated'
  | 'hostExchangeId'
>

/** The persisted broker-exchange attestations of one Phase-0 hop (C10 fingerprint + C47 attribution; NULL = unattested). */
interface Phase0HopAttestation {
  readonly credentialFingerprint: string | null
  readonly authGeneration: number | null
  readonly wireSeq: number | null
}

/** The exchange shape the backfill hands the ledger (structurally a live `LiveRoleDenialExchange`). */
interface Phase0LedgerExchange {
  readonly exchangeId: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number
  readonly credKey: string
  readonly tenant: string
  readonly dispatchedAfter: 0
  readonly requestHeaders: Readonly<Record<string, string>>
  readonly requestBody: string | null
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly responseBody: string | null
  readonly hostOrder: { readonly kind: 'unsequenced' }
  readonly session: { readonly kind: 'attested'; readonly generation: string }
}

/** An untruncated anonymous / tenantless Phase-0 hop, recorded into the same-origin veto transcript only. */
interface Phase0VetoOnlyExchange {
  readonly exchangeId: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number
  readonly credKey: string
  readonly tenant: null
  readonly dispatchedAfter: 0
  readonly requestHeaders: Readonly<Record<string, string>>
  readonly requestBody: string | null
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly responseBody: string | null
}

/** The run's live role-denial ledger surface the backfill writes to. */
interface Phase0LedgerSink {
  dispatchOrder(): number
  readonly pairsRecorded: number
  recordExchange(ex: Phase0LedgerExchange): void
  recordVetoOnly(ex: Phase0VetoOnlyExchange): void
  markOriginTruncated(origin: string): void
}

type Phase0BackfillDropReason =
  | 'no_principal'
  | 'no_tenant'
  | 'truncated'
  | 'no_host_exchange'
  | 'fingerprint_unattested'
  | 'auth_generation_unattested'
  | 'wire_seq_unattested'
  | 'superseded_generation'
  | 'generation_fingerprint_ambiguous'

type Phase0BackfillOutcome =
  | {
      readonly kind: 'backfilled'
      readonly fed: number
      readonly pairsRecorded: number
      readonly principals: number
      readonly dropped: Readonly<Partial<Record<Phase0BackfillDropReason, number>>>
      /** Dropped anonymous / tenantless frames recorded veto-only into the same-origin transcript. */
      readonly vetoOnly: number
      /** Distinct origins a dropped frame marked `truncated` (no soft-200 verdict rests on them). */
      readonly originsTruncated: number
    }
  | { readonly kind: 'refused'; readonly reason: 'ledger_not_fresh'; readonly frames: number }

interface Bound {
  readonly frame: Phase0CapturedFrame
  readonly exchangeId: string
  readonly credKey: string
  readonly tenant: string
  readonly fingerprint: string
  readonly authGeneration: number
  readonly wireSeq: number
}

type FrameBinding =
  | { readonly kind: 'bound'; readonly bound: Bound }
  | { readonly kind: 'dropped'; readonly reason: Phase0BackfillDropReason }
const droppedAs = (reason: Phase0BackfillDropReason): FrameBinding => ({ kind: 'dropped', reason })

/** Drop reasons whose frame may still ride the veto transcript (exhaustive); every other one cuts its origin. */
const MAY_VETO: Readonly<Record<Phase0BackfillDropReason, boolean>> = {
  no_principal: true,
  no_tenant: true,
  truncated: false,
  no_host_exchange: false,
  fingerprint_unattested: false,
  auth_generation_unattested: false,
  wire_seq_unattested: false,
  superseded_generation: false,
  generation_fingerprint_ambiguous: false,
}

const ANON_FINGERPRINT = 'anon'

function bindFrame(
  frame: Phase0CapturedFrame,
  tenantOf: (credKey: string) => string | null,
  attestationOf: (hostExchangeId: string) => Phase0HopAttestation | null,
): FrameBinding {
  const credKey = frame.persona.trim()
  if (!credKey || isUnauthenticatedPersonaId(credKey)) return droppedAs('no_principal')
  const tenant = (tenantOf(credKey) ?? '').trim()
  if (!tenant) return droppedAs('no_tenant')
  if (frame.pathTruncated || frame.requestBodyTruncated || frame.responseBodyTruncated)
    return droppedAs('truncated')
  const exchangeId = frame.hostExchangeId?.trim() ?? ''
  const att = exchangeId ? attestationOf(exchangeId) : null
  if (att === null) return droppedAs('no_host_exchange')
  const fingerprint = att.credentialFingerprint?.trim() ?? ''
  // An `anon` fingerprint is the broker's attestation that no principal credential rode the hop.
  if (!fingerprint || fingerprint === ANON_FINGERPRINT) return droppedAs('fingerprint_unattested')
  const gen = att.authGeneration
  if (gen === null || !Number.isSafeInteger(gen) || gen < 0)
    return droppedAs('auth_generation_unattested')
  const seq = att.wireSeq
  if (seq === null || !Number.isSafeInteger(seq) || seq <= 0)
    return droppedAs('wire_seq_unattested')
  const bound = {
    frame,
    exchangeId,
    credKey,
    tenant,
    fingerprint,
    authGeneration: gen,
    wireSeq: seq,
  }
  return { kind: 'bound', bound }
}

/**
 * The veto-only transcript hop of an anonymous / tenantless frame, or `null` when it cannot ride whole (a truncated path
 * or body may hide the refuting receipt; no host exchange id leaves it unidentifiable): its origin is then cut.
 */
function vetoOnlyOf(frame: Phase0CapturedFrame): Phase0VetoOnlyExchange | null {
  const exchangeId = frame.hostExchangeId?.trim() ?? ''
  if (
    !exchangeId ||
    frame.pathTruncated ||
    frame.requestBodyTruncated ||
    frame.responseBodyTruncated
  )
    return null
  return {
    exchangeId,
    origin: frame.origin,
    method: frame.method,
    pathAndQuery: frame.pathAndQuery,
    status: frame.status,
    credKey: frame.persona.trim(),
    tenant: null,
    dispatchedAfter: 0,
    requestHeaders: frame.requestHeaders,
    requestBody: frame.rawRequestBody,
    responseHeaders: frame.responseHeaders,
    responseBody: frame.rawResponseBody,
  }
}

/** Per principal: its latest attested generation, admitted only when that generation names exactly one fingerprint. */
function admitGenerations(
  bound: readonly Bound[],
  drop: (b: Bound, r: Phase0BackfillDropReason) => void,
) {
  const latest = new Map<string, number>()
  for (const b of bound)
    latest.set(b.credKey, Math.max(latest.get(b.credKey) ?? -1, b.authGeneration))
  const prints = new Map<string, Set<string>>()
  for (const b of bound) {
    if (b.authGeneration !== latest.get(b.credKey)) continue
    const set = prints.get(b.credKey) ?? new Set<string>()
    prints.set(b.credKey, set.add(b.fingerprint))
  }
  const admitted: Bound[] = []
  for (const b of bound) {
    if (b.authGeneration !== latest.get(b.credKey)) drop(b, 'superseded_generation')
    else if ((prints.get(b.credKey)?.size ?? 0) !== 1) drop(b, 'generation_fingerprint_ambiguous')
    else admitted.push(b)
  }
  return admitted.sort((a, b) => a.wireSeq - b.wireSeq)
}

/**
 * Feed the Phase-0 captured principal exchanges into the run's fresh live role-denial ledger, bound to each hop's
 * attested fingerprint + auth generation, and emit one {@link PHASE0_ROLE_DENIAL_BACKFILLED} outcome event.
 */
export function backfillRoleDenialLedgerFromPhase0(input: {
  readonly ledger: Phase0LedgerSink
  readonly frames: readonly Phase0CapturedFrame[]
  readonly tenantOf: (credKey: string) => string | null
  readonly attestationOf: (hostExchangeId: string) => Phase0HopAttestation | null
  readonly emit: (
    kind: typeof PHASE0_ROLE_DENIAL_BACKFILLED,
    outcome: Phase0BackfillOutcome,
  ) => void
}): Phase0BackfillOutcome {
  const { ledger, frames } = input
  if (ledger.dispatchOrder() !== 0) {
    // A refused backfill records none of its frames: each frame's origin may now miss a refuting receipt (cut).
    for (const origin of new Set(frames.map(f => f.origin))) ledger.markOriginTruncated(origin)
    const refused = { kind: 'refused', reason: 'ledger_not_fresh', frames: frames.length } as const
    input.emit(PHASE0_ROLE_DENIAL_BACKFILLED, refused)
    return refused
  }
  const dropped = new Map<Phase0BackfillDropReason, number>()
  const cutOrigins = new Set<string>()
  const vetoOnly: Phase0VetoOnlyExchange[] = []
  // Every dropped frame either rides the veto transcript (an untruncated anonymous / tenantless hop) or cuts its origin.
  const drop = (frame: Phase0CapturedFrame, r: Phase0BackfillDropReason): void => {
    dropped.set(r, (dropped.get(r) ?? 0) + 1)
    const veto = MAY_VETO[r] ? vetoOnlyOf(frame) : null
    if (veto) vetoOnly.push(veto)
    else cutOrigins.add(frame.origin)
  }
  const bound: Bound[] = []
  for (const frame of frames) {
    const b = bindFrame(frame, input.tenantOf, input.attestationOf)
    if (b.kind === 'dropped') drop(frame, b.reason)
    else bound.push(b.bound)
  }
  const admitted = admitGenerations(bound, (b, r) => drop(b.frame, r))
  const before = ledger.pairsRecorded
  for (const b of admitted) {
    const f = b.frame
    ledger.recordExchange({
      exchangeId: b.exchangeId,
      origin: f.origin,
      method: f.method,
      pathAndQuery: f.pathAndQuery,
      status: f.status,
      credKey: b.credKey,
      tenant: b.tenant,
      dispatchedAfter: 0,
      requestHeaders: f.requestHeaders,
      requestBody: f.rawRequestBody,
      responseHeaders: f.responseHeaders,
      responseBody: f.rawResponseBody,
      hostOrder: { kind: 'unsequenced' },
      session: { kind: 'attested', generation: b.fingerprint },
    })
  }
  for (const v of vetoOnly) ledger.recordVetoOnly(v)
  for (const origin of cutOrigins) ledger.markOriginTruncated(origin)
  const outcome: Phase0BackfillOutcome = {
    kind: 'backfilled',
    fed: admitted.length,
    pairsRecorded: ledger.pairsRecorded - before,
    principals: new Set(admitted.map(b => b.credKey)).size,
    dropped: Object.freeze(Object.fromEntries(dropped)),
    vetoOnly: vetoOnly.length,
    originsTruncated: cutOrigins.size,
  }
  input.emit(PHASE0_ROLE_DENIAL_BACKFILLED, outcome)
  return outcome
}
