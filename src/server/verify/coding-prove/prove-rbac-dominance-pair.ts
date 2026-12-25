/**
 * PULSE11 host-brokered `denial -> privControl` read-only dominance pairing (`layer: verify`; candidate selection + host
 * sends only, the untouched kernel and resolver judge every pair).
 *
 * Elevated personas are kept out of exploration, so a probe persona's recorded authz denial (`readOutcomeOf`: a `403`
 * or typed denial) on a read route is rarely paired with an outranking same-tenant `2xx` on the same request, and the
 * live role-denial ledger holds no dominance witness for the probe persona. {@link brokerDominancePair} replays the
 * probe persona's already-recorded safe-method (`GET` / `HEAD`) denied reads on the probe's origin, as `GET`, under
 * the outranking peer, through the same bound broker send seam every other RBAC liveness read uses: the host records
 * the real wire exchange into the ledger, which pairs it (or not: a peer refused too is no denial witness, so nothing
 * is minted). Never a mutating method, never the probe's own path; one candidate per path template per pass, closest
 * to the probe's path first, and the replay stops on the first served read. The nominated peers are tried in the
 * caller's order (each candidate under the first peer, then the next peer). A sibling-shape miss
 * (`sibling_path_not_prefix` / `sibling_collection_missing_probe_id`: the ledger holds a pair, but none on an
 * ancestor-prefix read of the probe's path) replays ancestor-prefix candidates only. {@link replayReadAsOwner} is the
 * run's ONE owner-replay send seam: the `collection_read_gate` owner replay goes through it too, and its once-per-run
 * key is the EXACT wire request (origin, owner, pathAndQuery, framing headers), so no distinct read is ever reported as already replayed.
 * The one re-send: a listing served without an item the run probed since is refreshed once per such item
 * ({@link ReplayPurpose}); a refused read is never sent again.
 * Object-ACL Separation (`galois-rbac-calibration.ts`): only a template calibrated for ROLE dominance (object-unscoped,
 * or refused uniformly across >= 2 distinct attested owners) is ever a candidate, so a per-object ownership refusal never
 * becomes a role-dominance witness; each refused template's calibration is counted.
 * The candidate set is bounded by the ledger's registered transcript ceiling
 * (`LIVE_ROLE_DENIAL_LEDGER_BUDGETS.maxTranscriptExchanges`); each send runs under the seam's registered budget.
 */
import type { FramingHeaderSet } from '../../core/http/framing-headers.ts'
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import { collectCollectionItemPrimaryIds } from '../../kernel/support/rbac-wire-premise-kit.ts'
import type { DynamicPremiseUnresolvedReason } from '../inline/live-dynamic-role-premises.ts'
import { isEmptyListing, norm, pathSegs } from '../inline/live-dynamic-role-premises-helpers.ts'
import { carrierOf } from '../inline/live-dynamic-soft-denial-proof.ts'
import type { ProveRoleWitnessPort } from './prove-host-ports.ts'
import type { RbacMemberAlivePort } from './prove-rbac-cutover-wiring.ts'
import {
  brokeredReadRequest,
  replayFramingOf,
  sendWithinBudget,
  type AliveProbeRequest,
  type ReplayHop,
} from './prove-rbac-witness-plumbing.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  calibrateRoleDominance,
  calibrationTag,
  readOutcomeOf,
  readTemplateOf,
  type CalibrationRead,
} from './galois-rbac-calibration.ts'

/** Which recorded reads a dominance pass may replay: any calibrated template, or ancestor-prefix reads only. */
export type DominanceCandidateScope = 'any_template' | 'ancestor_prefix'

/**
 * The candidate scope of the resolver's "no dominance pair for the probe persona" checks (a ledger pair is what each one
 * lacks), else `null`: a sibling-shape miss lacks a pair on an ancestor-prefix read of the probe's path only.
 */
export function dominancePairScopeOf(
  r: DynamicPremiseUnresolvedReason | null,
): DominanceCandidateScope | null {
  switch (r) {
    case 'no_denial_witnesses':
    case 'no_witness_for_probe_origin_tenant':
    case 'no_witness_for_probe_persona':
    case 'owner_does_not_outrank_probe':
      return 'any_template'
    case 'sibling_path_not_prefix':
    case 'sibling_collection_missing_probe_id':
      return 'ancestor_prefix'
    default:
      return null
  }
}

/**
 * The resolver misses a role-denial witness recorded before the probe can close: every dominance-pair miss, and a read
 * probe's missing same-handler denial. That witness is `ensurePreProbeRoleWitness`'s to mint (the probe's own path, which
 * this module never replays), so it has no candidate scope here: {@link brokerDominancePair} sends nothing for it.
 */
export const roleWitnessCloses = (r: DynamicPremiseUnresolvedReason | null): boolean =>
  r === 'read_premise_no_same_handler_denial' || dominancePairScopeOf(r) !== null

/** `sib` is a strict ancestor path prefix of `probe` (the REST sibling tiers' structural precondition). */
export const isStrictAncestorPrefix = (sib: readonly string[], probe: readonly string[]): boolean =>
  sib.length > 0 && sib.length < probe.length && sib.every((s, i) => s === probe[i])

/** Outcome of one dominance-pair brokering pass. */
export type DominancePairOutcome =
  | { readonly kind: 'paired'; readonly exchange: RecordedRequestExchange }
  | { readonly kind: 'no_candidates' }
  | { readonly kind: 'denied'; readonly sent: number }
  | { readonly kind: 'skipped'; readonly reason: 'seam_unavailable' | 'no_outranking_peer' }
  | { readonly kind: 'budget_exhausted'; readonly timeoutMs: number }

export const dominancePairLabel = (o: DominancePairOutcome): string =>
  o.kind === 'skipped' ? `skipped.${o.reason}` : o.kind

/** `collection` names the probe's parent collection: exactly one path segment above the probe's own path. */
export function isParentCollection(collection: string, probe: string): boolean {
  const c = pathSegs(collection)
  return isStrictAncestorPrefix(c, pathSegs(probe)) && pathSegs(probe).length === c.length + 1
}

/** The primary ids a recorded listing carries (empty: an empty listing), else `null`: the answer is no listing. */
export const listedIdsOf = (
  ex: Pick<RecordedRequestExchange, 'responseJson' | 'responseBody'>,
): ReadonlySet<string> | null => {
  const { json } = carrierOf(ex.responseJson, ex.responseBody)
  const ids = collectCollectionItemPrimaryIds(json)
  return ids.size > 0 || isEmptyListing(json) ? ids : null
}

/** Why an owner read is replayed: for its outcome alone, or as the parent listing that must carry the probed item. */
export type ReplayPurpose =
  | { readonly kind: 'outcome' }
  | { readonly kind: 'lists_item'; readonly itemId: string }

/** The purpose of replaying `pathAndQuery` for a probe on `probePath`. */
export const replayPurposeOf = (pathAndQuery: string, probePath: string): ReplayPurpose =>
  isParentCollection(pathAndQuery, probePath)
    ? { kind: 'lists_item', itemId: pathSegs(probePath).at(-1) ?? '' }
    : { kind: 'outcome' }

/** What one exact owner request already answered in this run. */
interface ReplayRecord {
  /** Items a send was already spent on (a listing that still omits one is never refreshed for it again). */
  readonly spentOn: Set<string>
  /** The ids of the latest served listing, else `null` (unanswered, refused or no listing: never refreshed). */
  listed: ReadonlySet<string> | null
}

/** Exact owner wire requests already sent, keyed on the run-scoped object (disposes with the run). */
const REPLAYED = new WeakMap<object, Map<string, ReplayRecord>>()

/** A served listing that predates the item, with no send spent on that item yet. */
const mayRefresh = (prior: ReplayRecord, purpose: ReplayPurpose): boolean =>
  purpose.kind === 'lists_item' &&
  prior.listed !== null &&
  !prior.listed.has(purpose.itemId) &&
  !prior.spentOn.has(purpose.itemId)

/** One owner replay through the shared seam: sent, already sent this run, or out of the seam's budget. */
export type OwnerReplaySend =
  | { readonly kind: 'sent'; readonly exchange: RecordedRequestExchange }
  | { readonly kind: 'already_replayed' }
  | { readonly kind: 'budget_exhausted'; readonly timeoutMs: number }

/** A recorded read as it is re-sent: its exact target in the framing it was recorded with. */
export type ReplayableReadTarget = Pick<ReplayHop, 'pathAndQuery' | 'framingHeaders'>

/** One recorded read re-sent as `GET` under `persona` (no redirects, no re-auth, the held exclusive window). */
export const replayRequestOf = (
  port: Extract<RbacMemberAlivePort, { readonly kind: 'bound' }>,
  origin: string,
  persona: string,
  { pathAndQuery, framingHeaders }: ReplayableReadTarget,
): AliveProbeRequest =>
  brokeredReadRequest({
    origin,
    pathAndQuery,
    framingHeaders,
    credKey: persona,
    timeoutMs: port.budgetMs(),
  })

/** The once-per-run key IS the wire request: derived from the very request object that is sent, never a template. */
const sentRequestKey = (req: AliveProbeRequest): string =>
  JSON.stringify([
    norm(req.origin),
    req.method,
    norm(req.credKey),
    req.pathAndQuery,
    req.framingHeaders.map(([name, value]) => [name.trim().toLowerCase(), value.trim()]).sort(),
  ])

/**
 * Replay a recorded read as `GET` under the outranking `owner`, at most once per exact `(origin, owner, pathAndQuery,
 * framing)` per run (every RBAC owner replay goes through here, so the dedup record is shared across callers), plus one refresh
 * per probed item a served parent listing does not carry yet.
 */
export async function replayReadAsOwner(input: {
  /** An object that lives exactly as long as the run (identity is the once-per-run key). */
  readonly runScope: object
  readonly port: Extract<RbacMemberAlivePort, { readonly kind: 'bound' }>
  readonly origin: string
  readonly owner: string
  readonly read: ReplayableReadTarget
  readonly purpose: ReplayPurpose
}): Promise<OwnerReplaySend> {
  const { port, purpose } = input
  const req = replayRequestOf(port, input.origin, input.owner, input.read)
  const done = REPLAYED.get(input.runScope) ?? new Map<string, ReplayRecord>()
  REPLAYED.set(input.runScope, done)
  const key = sentRequestKey(req)
  const prior = done.get(key)
  if (prior !== undefined && !mayRefresh(prior, purpose)) return { kind: 'already_replayed' }
  const record: ReplayRecord = prior ?? { spentOn: new Set(), listed: null }
  done.set(key, record)
  if (purpose.kind === 'lists_item') record.spentOn.add(purpose.itemId)
  const out = await sendWithinBudget(port.send, req)
  if (out.kind === 'sent')
    record.listed = readOutcomeOf(out.exchange) === 'served' ? listedIdsOf(out.exchange) : null
  return out
}

const templateOf = readTemplateOf
const isSafeRead = (method: string): boolean => {
  const m = method.trim().toUpperCase()
  return m === 'GET' || m === 'HEAD'
}
const sharedPrefix = (a: readonly string[], b: readonly string[]): number => {
  let i = 0
  while (i < a.length && i < b.length && a[i] === b[i]) i += 1
  return i
}

/** A recorded exchange as calibration and replay read it. */
export interface RecordedRead extends RecordedRequestExchange {
  readonly persona: string
  /** The framing a replay carries (`null`: ambiguous, so the read is never replayed; it still calibrates). */
  readonly framingHeaders: FramingHeaderSet | null
}

/**
 * The run's recorded exchanges: the ledger's same-origin transcript, then every round hop it does not hold. A hop in both
 * is read from the ledger, whose request headers are the ones its pairs compare.
 */
export function recordedReadsOf(
  ledgerHops: readonly RecordedRequestExchange[],
  round: readonly RecordedProveExchange[],
): readonly RecordedRead[] {
  const held = new Set(ledgerHops.map(e => e.exchangeId))
  return [
    ...ledgerHops.map(e => ({
      ...e,
      persona: e.persona ?? '',
      framingHeaders: replayFramingOf(e.requestHeaders, 'ledger'),
    })),
    ...round
      .filter(e => !held.has(e.exchangeId))
      .map(e => ({
        exchangeId: e.exchangeId,
        origin: e.origin,
        method: e.method,
        pathAndQuery: e.pathAndQuery,
        persona: e.actorPersona,
        requestHeaders: { ...e.requestHeaders },
        ...(e.requestBody === undefined ? {} : { requestBody: e.requestBody }),
        status: e.status,
        responseHeaders: { ...e.responseHeaders },
        responseBody: e.responseBody,
        timestampMs: e.seq,
        framingHeaders: replayFramingOf(e.requestHeaders, 'round'),
      })),
  ]
}

/** One recorded safe read: what calibration judges, plus the framing its replay carries. */
interface ReadObservation extends CalibrationRead {
  readonly framingHeaders: RecordedRead['framingHeaders']
}

/** The run's recorded safe reads on the probe origin: the ledger's complete same-origin transcript plus the round. */
function observedReads(
  witnesses: ProveRoleWitnessPort,
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
): ReadObservation[] {
  const transcript = witnesses.kind === 'bound' ? witnesses.sameOriginExchanges(probe.origin) : null
  const ledgerHops = transcript?.kind === 'complete' ? transcript.exchanges : []
  return recordedReadsOf(ledgerHops, exchanges).flatMap(e =>
    norm(e.origin) === norm(probe.origin) && isSafeRead(e.method)
      ? [
          {
            method: e.method,
            pathAndQuery: e.pathAndQuery,
            persona: e.persona,
            outcome: readOutcomeOf(e),
            framingHeaders: e.framingHeaders,
          },
        ]
      : [],
  )
}

/**
 * The probe persona's unpaired denied safe-read requests, one per path template (probe's own path and every template an
 * outranking persona was already served on excluded), closest to the probe's path first, then lexicographic.
 */
function dominanceCandidatesOf(
  reads: readonly ReadObservation[],
  probe: Pick<RecordedProveExchange, 'path' | 'actorPersona'>,
  scope: DominanceCandidateScope,
  outranksProbe: (persona: string) => boolean,
  onCounter: (name: string) => void,
): readonly ReplayableReadTarget[] {
  const member = norm(probe.actorPersona)
  const calibration = calibrateRoleDominance({
    reads: reads.map(r => ({ ...r, persona: norm(r.persona) })),
    probePersona: member,
  })
  for (const c of calibration.values())
    onCounter(`coding_prove.rbac.galois_calibration.${calibrationTag(c)}`)
  const probeTemplate = templateOf(probe.path)
  const served = new Set(
    reads
      .filter(r => r.outcome === 'served' && norm(r.persona) !== member && outranksProbe(r.persona))
      .map(r => templateOf(r.pathAndQuery)),
  )
  const probeSegs = pathSegs(probe.path)
  const inScope = (pq: string): boolean =>
    scope === 'any_template' || isStrictAncestorPrefix(pathSegs(pq), probeSegs)
  const byTemplate = new Map<string, ReplayableReadTarget>()
  for (const r of reads) {
    const t = templateOf(r.pathAndQuery)
    const { pathAndQuery, framingHeaders } = r
    if (
      framingHeaders === null ||
      norm(r.persona) !== member ||
      !inScope(r.pathAndQuery) ||
      r.outcome !== 'refused' ||
      t === probeTemplate ||
      served.has(t) ||
      calibration.get(t)?.kind !== 'calibrated'
    )
      continue
    const kept = byTemplate.get(t)
    // One path refused in several framings: the latest one.
    if (kept === undefined || pathAndQuery <= kept.pathAndQuery)
      byTemplate.set(t, { pathAndQuery, framingHeaders })
  }
  const closeness = (pq: string): number => sharedPrefix(pathSegs(pq), probeSegs)
  return [...byTemplate.values()].sort(
    ({ pathAndQuery: a }, { pathAndQuery: b }) =>
      closeness(b) - closeness(a) || (a < b ? -1 : a > b ? 1 : 0),
  )
}

/** Replay the probe persona's unpaired denied reads as each nominated peer in order until one is served. */
export async function brokerDominancePair(input: {
  /** An object that lives exactly as long as the run (identity is the once-per-run key). */
  readonly runScope: object
  readonly port: RbacMemberAlivePort
  readonly roleWitnesses: ProveRoleWitnessPort
  readonly probe: RecordedProveExchange
  readonly exchanges: readonly RecordedProveExchange[]
  /** The nominated replay peers, in try order (`dominanceReplayPeersOf`); empty: none nominated. */
  readonly peers: readonly string[]
  /** Which recorded reads are candidates (`dominancePairScopeOf` of the resolver's miss). */
  readonly scope: DominanceCandidateScope
  readonly outranksProbe: (persona: string) => boolean
  /** Host counter sink (each refused template's Galois calibration is counted). */
  readonly onCounter: (name: string) => void
}): Promise<DominancePairOutcome> {
  const { port, probe, peers } = input
  if (port.kind !== 'bound') return { kind: 'skipped', reason: 'seam_unavailable' }
  if (peers.length === 0) return { kind: 'skipped', reason: 'no_outranking_peer' }
  const candidates = dominanceCandidatesOf(
    observedReads(input.roleWitnesses, probe, input.exchanges),
    probe,
    input.scope,
    input.outranksProbe,
    input.onCounter,
  )
  let sent = 0
  for (const peer of peers)
    for (const read of candidates) {
      const out = await replayReadAsOwner({
        runScope: input.runScope,
        port,
        origin: probe.origin,
        owner: peer,
        read,
        purpose: replayPurposeOf(read.pathAndQuery, probe.path),
      })
      if (out.kind === 'already_replayed') continue
      if (out.kind === 'budget_exhausted') return out
      sent += 1
      if (readOutcomeOf(out.exchange) === 'served')
        return { kind: 'paired', exchange: out.exchange }
    }
  return sent === 0 ? { kind: 'no_candidates' } : { kind: 'denied', sent }
}
