/**
 * PULSE11 host-brokered `denial -> privControl` read-only dominance pairing (`layer: verify`; candidate selection + host
 * sends only, the untouched kernel and resolver judge every pair).
 *
 * Elevated personas are kept out of exploration, so a probe persona's recorded authz denial (`readOutcomeOf`: a `403` or typed denial) on a read route is rarely paired
 * with an outranking same-tenant `2xx` on the same request, and the live role-denial ledger holds no dominance witness
 * for the probe persona. {@link brokerDominancePair} replays the probe persona's already-recorded safe-method (`GET` /
 * `HEAD`) denied reads on the probe's origin, as `GET`, under the outranking peer, through the same bound broker send
 * seam every other RBAC liveness read uses: the host records the real wire exchange into the ledger, which pairs it
 * (or not: a peer refused too is no denial witness, so nothing is minted). Never a mutating method, never the probe's
 * own path; one candidate per path template per pass, closest to the probe's path first, and the replay stops on the
 * first served read. The nominated peers are tried in the caller's order (each candidate under the first peer, then the next
 * peer). A sibling-shape miss (`sibling_path_not_prefix` / `sibling_collection_missing_probe_id`: the ledger holds a
 * pair, but none on an ancestor-prefix read of the probe's path) replays ancestor-prefix candidates only. {@link replayReadAsOwner} is the run's ONE owner-replay send seam: the `collection_read_gate` owner
 * replay goes through it too, and its once-per-run key is the EXACT wire request (origin, owner, pathAndQuery), so no
 * owner read is ever sent twice in a run and no distinct read is ever reported as already replayed.
 * Object-ACL Separation (`galois-rbac-calibration.ts`): only a template calibrated for ROLE dominance (object-unscoped,
 * or refused uniformly across >= 2 distinct attested owners) is ever a candidate, so a per-object ownership refusal never
 * becomes a role-dominance witness; each refused template's calibration is counted.
 * The candidate set is bounded by the ledger's registered transcript ceiling
 * (`LIVE_ROLE_DENIAL_LEDGER_BUDGETS.maxTranscriptExchanges`); each send runs under the seam's registered budget.
 */
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import type { DynamicPremiseUnresolvedReason } from '../inline/live-dynamic-role-premises.ts'
import { norm, pathSegs } from '../inline/live-dynamic-role-premises-helpers.ts'
import type { ProveRoleWitnessPort } from './prove-host-ports.ts'
import type { RbacMemberAlivePort } from './prove-rbac-cutover-wiring.ts'
import { sendWithinBudget, type AliveProbeRequest } from './prove-rbac-witness-plumbing.ts'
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

/** Exact owner wire requests already sent, keyed on the run-scoped object (disposes with the run). */
const REPLAYED = new WeakMap<object, Set<string>>()

/** One owner replay through the shared seam: sent, already sent this run, or out of the seam's budget. */
export type OwnerReplaySend =
  | { readonly kind: 'sent'; readonly exchange: RecordedRequestExchange }
  | { readonly kind: 'already_replayed' }
  | { readonly kind: 'budget_exhausted'; readonly timeoutMs: number }

/** The once-per-run key IS the wire request: derived from the very request object that is sent, never a template. */
const sentRequestKey = (req: AliveProbeRequest): string =>
  JSON.stringify([norm(req.origin), req.method, norm(req.credKey), req.pathAndQuery])

/**
 * Replay a recorded read as `GET` under the outranking `owner`, at most once per exact `(origin, owner, pathAndQuery)`
 * per run (every RBAC owner replay goes through here, so the dedup set is shared across callers).
 */
export async function replayReadAsOwner(input: {
  /** An object that lives exactly as long as the run (identity is the once-per-run key). */
  readonly runScope: object
  readonly port: Extract<RbacMemberAlivePort, { readonly kind: 'bound' }>
  readonly origin: string
  readonly owner: string
  readonly pathAndQuery: string
}): Promise<OwnerReplaySend> {
  const { port, origin, owner, pathAndQuery } = input
  const req: AliveProbeRequest = {
    origin,
    method: 'GET',
    pathAndQuery,
    credKey: owner,
    disableAutoReauth: true,
    followRedirects: false,
    quiesceMode: 'EXCLUSIVE_PROVE',
    timeoutMs: port.budgetMs(),
    completion: [],
  }
  const done = REPLAYED.get(input.runScope) ?? new Set<string>()
  REPLAYED.set(input.runScope, done)
  const key = sentRequestKey(req)
  if (done.has(key)) return { kind: 'already_replayed' }
  done.add(key)
  return sendWithinBudget(port.send, req)
}

type ReadObservation = CalibrationRead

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

/** A round exchange as the recorded wire exchange {@link readOutcomeOf} classifies. */
export const recordedReadOf = (
  e: RecordedProveExchange,
): RecordedRequestExchange & { readonly persona: string } => ({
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
})

/** The run's recorded safe reads on the probe origin: the ledger's complete same-origin transcript plus the round. */
function observedReads(
  witnesses: ProveRoleWitnessPort,
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
): ReadObservation[] {
  const transcript = witnesses.kind === 'bound' ? witnesses.sameOriginExchanges(probe.origin) : null
  const ledgerHops = transcript?.kind === 'complete' ? transcript.exchanges : []
  return [
    ...ledgerHops.map(e => ({ ...e, persona: e.persona ?? '' })),
    ...exchanges.map(e => recordedReadOf(e)),
  ].flatMap(e =>
    norm(e.origin) === norm(probe.origin) && isSafeRead(e.method)
      ? [
          {
            method: e.method,
            pathAndQuery: e.pathAndQuery,
            persona: e.persona,
            outcome: readOutcomeOf(e),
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
): readonly string[] {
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
      .filter(
        r =>
          r.outcome === 'served' &&
          norm(r.persona) !== member &&
          outranksProbe(r.persona),
      )
      .map(r => templateOf(r.pathAndQuery)),
  )
  const probeSegs = pathSegs(probe.path)
  const inScope = (pq: string): boolean =>
    scope === 'any_template' || isStrictAncestorPrefix(pathSegs(pq), probeSegs)
  const byTemplate = new Map<string, string>()
  for (const r of reads) {
    const t = templateOf(r.pathAndQuery)
    if (
      norm(r.persona) !== member ||
      !inScope(r.pathAndQuery) ||
      r.outcome !== 'refused' ||
      t === probeTemplate ||
      served.has(t) ||
      calibration.get(t)?.kind !== 'calibrated'
    )
      continue
    const kept = byTemplate.get(t)
    if (kept === undefined || r.pathAndQuery < kept) byTemplate.set(t, r.pathAndQuery)
  }
  const closeness = (pq: string): number => sharedPrefix(pathSegs(pq), probeSegs)
  return [...byTemplate.values()].sort(
    (a, b) => closeness(b) - closeness(a) || (a < b ? -1 : a > b ? 1 : 0),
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
    for (const pathAndQuery of candidates) {
      const out = await replayReadAsOwner({
        runScope: input.runScope,
        port,
        origin: probe.origin,
        owner: peer,
        pathAndQuery,
      })
      if (out.kind === 'already_replayed') continue
      if (out.kind === 'budget_exhausted') return out
      sent += 1
      if (readOutcomeOf(out.exchange) === 'served')
        return { kind: 'paired', exchange: out.exchange }
    }
  return sent === 0 ? { kind: 'no_candidates' } : { kind: 'denied', sent }
}
