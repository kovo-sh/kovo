/**
 * R305-GRANT-01 prove-host run-wide grant threading (layer `verify`). The run fact log a prove host's recording transport
 * writes into is shared by every worker of the run, so sibling workers' explore + proof exchanges are recorded there too.
 * Every recorded exchange outside the settling round becomes a kernel `priorRunGrants` candidate, attributed through the
 * host's configured persona directory; the untouched kernel alone decides which entries are effective owner-tenant grants
 * (`priorRunGrantVeto`). The whole log at settlement time is passed (fail closed toward 0 FP): a sibling grant recorded
 * after the probe may still have raced ahead of it on the target. A two-round proof's round 1 is prior-run for round 2:
 * round 1 only confirmed because its own transcript held no effective owner grant, so it can never veto round 2.
 * No host-side relevance filter (read-only / exploratory / later sibling hops included): a replay-safe read can issue a
 * share / invite / capability handle (`victimIssuedHandle`), and any run exchange, even one dispatched after the round,
 * may link a sibling grant's id to the proof object (`grantReachesProof`). Dropping either turns a kernel veto into a
 * confirm, so poisoning by a non-granting sibling hop is a kernel-lane (R3-05) fix, never a host projection. A hop on a
 * disposed fork is projected too: the kernel weighs its `stateUniverse` stamp (`support/tenancy-foreign-fork.ts`).
 * Tenancy canary only: an intra-tenant RBAC proof's privileged role-mutation control IS an owner-tenant grant, so wiring
 * this into RBAC settlement would veto every multi-round RBAC proof (needs proof-scoped exclusion first).
 * C53 SE-53-07: every prior-run candidate and every round exchange carries the host fact log's own `seq` (`factLogSeq`),
 * read only off the host-recorded fact (never a target-supplied value); a round exchange whose fact disagrees on method /
 * origin / path (an id the target forged) carries none (the kernel's stricter rule). No cookie-jar stamp: the kernel
 * counts a hop's `Set-Cookie` as a redemption in any jar (pmr-719520888774).
 * C10V16-P0-3: the kernel orders an arm before another only when BOTH its raw `seq` and its host span precede, so the
 * proof pool and `priorRunGrants` share ONE run-wide axis ({@link runAxisStampsOf}): `seq` = fact-log seq and the span
 * off the run's `OriginDispatchLedger` (`runAxisHostOrder`: the RBAC cutover's witness rule, 4-spaced). A round exchange with no
 * matching fact stays unstamped (a mixed-stamp pair never orders), never on a per-round tick axis beside run spans.
 * The same run log also bounds every tenancy / RBAC / secondary-FK proof window's origin quiescence (C47 W1-S3b).
 * PGI W0: every prior-run candidate and causal-ledger prior input carries its fact's broker `wireAuthCustody` plane and
 * `attestedAuthHeaders` (`prove-prior-run-custody.ts`), so the kernel seals a sibling hop's credential plane exactly as
 * it seals a round hop's; still unfiltered.
 */
import { CANONICAL_UNIVERSE } from '../../core/ids/exchange-universe.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import type { TenancyCanaryExchange, TenancyCanaryInput } from '../../kernel/index.ts'
import type { HostUniverseStamp } from '../../kernel/support/tenancy-third-party-reach.ts'
import {
  originQuiesceReject,
  type OriginQuiesceProof,
} from '../../kernel/support/tenancy-window-soundness.ts'
import { assertNever } from '../../run-status.ts'
import {
  evidenceStatePlane,
  planeOriginKey,
  statePlaneDomainOf,
  statePlaneDomainOrigins,
} from './prove-state-plane-domain.ts'
import { recordedExchangeOfFact } from './support/host-tenancy-helpers.ts'
import { isWireAttestedGraphqlRead } from './graphql-read-wire-attestation.ts'
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import { priorRunGrantCandidates } from '../inline/live-tenancy-prior-grants.ts'
import { tokenLinkToRound } from './prove-prior-token-links.ts'
import { queryPairsOf, queryRecordOf } from './prove-exchange-views.ts'
import { runAxisHostOrder, type HostOrderFields } from './prove-host-order.ts'
import {
  type DispatchUniverses,
  includesUniverse,
  originDispatchLedgerOf,
  type UnrecordedDispatch,
} from './prove-origin-dispatch-ledger.ts'
import { evidenceFactLog, type ProveEvidenceBinding } from './prove-host-ports.ts'
import { factHostPersonaOf } from './prove-host-persona-attribution.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import {
  roundCredentialCustodyOf,
  type RoundCredentialCustody,
} from './prove-round-credential-custody.ts'
import {
  factCredentialCustodyOf,
  factCredentialFingerprintOf,
  factJarLineageOf,
  type FactCredentialCustody,
} from '../fact-credential-custody.ts'
import type { JarLineage } from '../../core/ports/kernel-host-ports.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  PRIOR_RUN_WIRE_AUTH_PROJECTED,
  type PriorRunCustodyFields,
  priorRunCustodyFieldsOf,
} from './prove-prior-run-custody.ts'

export interface ProvePriorRunGrantPersonas {
  /**
   * The tenant / role of `persona` on the run fact `fact` rode (`null`: no matching fact): a host sign-in resolves its
   * incarnation (round-end tombstones included), never the configured directory's `tenant: null` for an ended id.
   */
  readonly personaInfoOf: (
    persona: string,
    fact: { readonly seq: number; readonly fingerprint: string | null } | null,
  ) => {
    readonly tenant: string | null
    readonly role: string | null
  }
  /** The prove host's counter sink (EP-PROBE-ISO E7 / E8 / E11 seam edges, one bump per settlement call). */
  readonly onCounter: (name: string, delta?: number) => void
}

/** EP-PROBE-ISO host seam edges of one `priorRunGrants` projection (`run-graph.ts` `EP_PROBE_ISO_SEAM_COUNTERS`). */
export const PRIOR_RUN_GRANTS_PROJECTED = 'ep_probe_iso.prior_run_grants.projected'
export const PRIOR_RUN_GRANTS_RUN_AXIS_STAMPED = 'ep_probe_iso.prior_run_grants.run_axis_stamped'
export const PRIOR_RUN_GRANTS_CUSTODY_READ = 'ep_probe_iso.prior_run_grants.custody_snapshot_read'
export const PRIOR_RUN_GRANTS_CUSTODY_UNRECORDED =
  'ep_probe_iso.prior_run_grants.custody_snapshot_unrecorded'
/** DJBLH W0-B: persona-less run writes kept because a token they emitted reappears in the settling round. */
const PRIOR_RUN_GRANTS_TOKEN_LINKED = 'coding_prove.prior_run.token_linked'

/** The run-log fact of a round exchange: never recorded, or recorded with another method / origin / path (a forged id). */
export type RunFactMatch =
  | { readonly kind: 'matched'; readonly fact: Readonly<HostExchangeFact> }
  | { readonly kind: 'unrecorded' }
  | { readonly kind: 'mismatched'; readonly field: 'method' | 'origin' | 'path' }

export function matchedFact(
  factLog: HostFactLog,
  ex: Pick<RecordedProveExchange, 'exchangeId' | 'method' | 'origin' | 'path'>,
): RunFactMatch {
  const fact = factLog.getExchange(ex.exchangeId)
  if (!fact) return { kind: 'unrecorded' }
  if (fact.method.toUpperCase() !== ex.method.toUpperCase())
    return { kind: 'mismatched', field: 'method' }
  if (fact.origin !== ex.origin) return { kind: 'mismatched', field: 'origin' }
  if (fact.pathAndQuery.split('?', 1)[0] !== ex.path) return { kind: 'mismatched', field: 'path' }
  return { kind: 'matched', fact }
}

/** One exchange's run-wide kernel coordinates: fact-log `seq`, dispatch-ledger host span and the universe it reached. */
type RunAxisStamps = Pick<TenancyCanaryExchange, 'seq' | 'factLogSeq'> &
  HostOrderFields &
  HostUniverseStamp

const UNATTESTED: HostUniverseStamp = { stateUniverse: Object.freeze({ kind: 'unattested' }) }

/** P46: the one universe the dispatch ledger attests `fact` reached (`unattested` when no single dispatch covers it). */
export function universeStampOf(
  factLog: HostFactLog,
  fact: Readonly<HostExchangeFact>,
): HostUniverseStamp {
  const universes = originDispatchLedgerOf(factLog).universesOf([fact])
  if (universes.kind === 'any') return UNATTESTED
  const [id, ...others] = universes.ids
  if (id === undefined || others.length > 0) return UNATTESTED
  return {
    stateUniverse: id === CANONICAL_UNIVERSE ? { kind: 'canonical' } : { kind: 'fork', forkId: id },
  }
}

/**
 * C10V16-P0-3 run-wide coordinates of one host-recorded fact: `sent = 4*dispatchedAfter+3`, `done = 4*seq` (`runAxisHostOrder`), so `a`
 * surely completed before `b` was sent iff `a.seq <= b.dispatchedAfter`; a hop straddling another's dispatch never
 * orders (fail closed). A fact the ledger never dispatched keeps serial completion order (the quiesce window's rule).
 */
function runAxisStampsOf(factLog: HostFactLog, fact: Readonly<HostExchangeFact>): RunAxisStamps {
  const sentAfter = originDispatchLedgerOf(factLog).dispatchedAfterSeq(fact)
  return {
    seq: fact.seq,
    factLogSeq: fact.seq,
    ...runAxisHostOrder({ seq: fact.seq, sentAfter }),
    ...universeStampOf(factLog, fact),
  }
}

const UNSTAMPED_ROUND_HOP = Object.freeze({ sentOrder: null, doneOrder: null, ...UNATTESTED })

/**
 * The tenancy round view's order stamps: on a bound run log, the run-wide axis of the exchange's matching fact (an
 * unmatched / forged id stays unstamped, keeping its round `seq`); on an `unbound` binding (no run log, hence no
 * `priorRunGrants`) the round's own host ticks `roundOrder`.
 */
export function roundRunAxisStamps(
  evidence: ProveEvidenceBinding,
  ex: Pick<RecordedProveExchange, 'exchangeId' | 'method' | 'origin' | 'path'>,
  roundOrder: HostOrderFields,
): HostUniverseStamp & Partial<RunAxisStamps> {
  const factLog = evidenceFactLog(evidence)
  if (!factLog) return { ...roundOrder, ...UNATTESTED }
  const match = matchedFact(factLog, ex)
  return match.kind === 'matched' ? runAxisStampsOf(factLog, match.fact) : UNSTAMPED_ROUND_HOP
}

/**
 * EP-PROBE-ISO P0-2: one round hop's host-attested credential custody, read off its matched run fact (the vault binding
 * the broker attested on that hop); an unbound run log or an unmatched / forged id has no fact to read.
 */
export function roundHopCredentialCustody(
  evidence: ProveEvidenceBinding,
  ex: Pick<
    RecordedProveExchange,
    'exchangeId' | 'method' | 'origin' | 'path' | 'credentialFingerprint'
  >,
): RoundCredentialCustody {
  const factLog = evidenceFactLog(evidence)
  const match: RunFactMatch = factLog ? matchedFact(factLog, ex) : { kind: 'unrecorded' }
  return roundCredentialCustodyOf(match.kind === 'matched' ? match.fact : undefined, ex)
}

/**
 * The kernel `path` of a prior-run hop (the round view's H0b rule): a query repeating any key cannot fit the
 * single-value `query` record, so the path then carries the host-recorded raw wire `pathAndQuery` (every occurrence,
 * in order) for the kernel's duplicate-key veto and raw-query readers; otherwise the bare pathname.
 */
function grantPathOf(url: URL, pathAndQuery: string): string {
  const keys = queryPairsOf(url).map(([k]) => k)
  return new Set(keys).size === keys.length ? url.pathname : pathAndQuery
}

/**
 * EP-W1 M4c: the ONE persona-independent kernel projection of an immutable host fact, shared by the tenancy
 * `priorRunGrants` (`recorded`: the decoded fact-log view) and the PGT-E1 causal run ledger (`raw`: wire bytes only,
 * never a decode). Both are frozen and carry no run-axis stamp: the dispatch ledger closes a fact's span after it is
 * recorded, so stamps stay live per call ({@link runAxisStampsOf}) and only the per-fact decode is shared.
 */
export interface KernelExchangeProjection {
  readonly recorded: Readonly<RecordedRequestExchange>
  readonly raw: Readonly<Omit<RawFactExchangeInput, 'seq' | 'sentOrder' | 'doneOrder'>>
}

/** Keyed on the frozen fact object: disposed with its run fact log, never an unbounded per-run map. */
const KERNEL_EXCHANGE_PROJECTIONS = new WeakMap<
  Readonly<HostExchangeFact>,
  KernelExchangeProjection
>()

/**
 * The cached {@link KernelExchangeProjection} of one fact: every prove round over the run log re-reads it instead of
 * re-decoding each fact (an N-round proof over N facts decodes N times, never N^2).
 */
export function projectKernelExchange(fact: Readonly<HostExchangeFact>): KernelExchangeProjection {
  const cached = KERNEL_EXCHANGE_PROJECTIONS.get(fact)
  if (cached) return cached
  const recorded = recordedExchangeOfFact(fact)
  const { requestHeaders, responseHeaders } = recorded
  const projection: KernelExchangeProjection = Object.freeze({
    recorded: Object.freeze({
      ...recorded,
      ...(requestHeaders ? { requestHeaders: Object.freeze(requestHeaders) } : {}),
      ...(responseHeaders ? { responseHeaders: Object.freeze(responseHeaders) } : {}),
    }),
    raw: Object.freeze({
      exchangeId: fact.exchangeId,
      origin: fact.origin,
      method: fact.method,
      pathAndQuery: fact.pathAndQuery,
      actorPersona: fact.actor,
      status: fact.status,
      requestHeaders: Object.freeze({ ...fact.requestHeaders }),
      ...priorRunCustodyFieldsOf(fact),
      requestBody: fact.rawRequestBody,
      responseHeaders: Object.freeze({ ...fact.responseHeaders }),
      responseBody: fact.rawResponseBody,
    }),
  })
  KERNEL_EXCHANGE_PROJECTIONS.set(fact, projection)
  return projection
}

/** The host persona one run exchange rode, its attested credential fingerprint, and that incarnation's tenant / role. */
interface PriorRunPersonaCustody {
  readonly persona: string | null
  readonly fingerprint: string | null
  readonly tenant: string | null
  readonly role: string | null
  /** DJ-RCP S3: the fact's exchange-time jar lineage, only when `fingerprint` is the wire-attested one. */
  readonly jarLineage: JarLineage | undefined
}

function priorRunPersonaCustodyOf(
  fact: Readonly<HostExchangeFact> | undefined,
  transportPersona: string | null,
  dir: ProvePriorRunGrantPersonas,
  custody: FactCredentialCustody,
): PriorRunPersonaCustody {
  // RSR-W0 P1 #6: a host-persona hop rode the transport as another principal; its host attribution names the real one.
  const host = fact ? factHostPersonaOf(fact) : null
  const persona = host?.persona ?? transportPersona
  // The wire-attested credential first; an anonymous-jar ride attests none, so its incarnation's captured fingerprint.
  // PGI W0: never a host atom digest here (a fingerprint in another namespace would read as a distinct principal in
  // every kernel `fp !== other.fp` gate); the immutable atoms ride `wireAuthCustody`, the kernel derives from them.
  const wireFingerprint = factCredentialFingerprintOf(custody)
  const fingerprint = persona ? (wireFingerprint ?? host?.incarnation.fingerprint ?? null) : null
  const at = fact ? { seq: fact.seq, fingerprint } : null
  const info = persona ? dir.personaInfoOf(persona, at) : { tenant: null, role: null }
  // DJ-RCP S3: never on the host-incarnation fallback (that fingerprint was not attested on this hop's wire).
  const jarLineage =
    persona && wireFingerprint !== null && custody.kind === 'recorded'
      ? factJarLineageOf(custody.snapshot)
      : undefined
  return { persona, fingerprint, tenant: info.tenant, role: info.role, jarLineage }
}

/**
 * One `priorRunGrants` entry. The host order stamps, the wire-auth custody plane and the reached universe are required:
 * an entry states each one (`null` stamps, `unprojected`, `unattested`) and never omits it.
 */
export type PriorRunGrant = TenancyCanaryExchange &
  HostUniverseStamp &
  HostOrderFields &
  PriorRunCustodyFields

function toPriorRunGrant(
  ex: RecordedRequestExchange,
  seq: number,
  dir: ProvePriorRunGrantPersonas,
  factLog: HostFactLog,
  custody: FactCredentialCustody,
): PriorRunGrant {
  const fact = factLog.getExchange(ex.exchangeId)
  const url = new URL(ex.pathAndQuery, ex.origin)
  const { persona, fingerprint, jarLineage, ...info } = priorRunPersonaCustodyOf(
    fact,
    ex.persona ?? null,
    dir,
    custody,
  )
  // DISTILLED-V7-GRANT-LISTING-QUERY-FILTER: the sealed raw wire body first (the round view's `wireRequestBodyOf` order). A
  // pre-parsed decode alone seals `pre_parsed_lossy`, so every earlier-round hop read as a blind redeemer of any handle.
  const requestBody = ex.requestBody ?? ex.requestJson
  return {
    exchangeId: ex.exchangeId,
    seq,
    origin: ex.origin,
    method: ex.method.toUpperCase(),
    path: grantPathOf(url, ex.pathAndQuery),
    query: queryRecordOf(url),
    ...(ex.requestHeaders ? { requestHeaders: ex.requestHeaders } : {}),
    // PGI W0: the fact's broker wire-auth custody plane + attested credential header names (the round view's plane).
    ...priorRunCustodyFieldsOf(fact),
    ...(requestBody !== undefined ? { requestBody } : {}),
    status: ex.status,
    ...(ex.responseHeaders ? { responseHeaders: ex.responseHeaders } : {}),
    ...(ex.responseBody !== undefined ? { responseBody: ex.responseBody } : {}),
    ...(ex.responseJson !== undefined ? { responseJson: ex.responseJson } : {}),
    actorPersona: persona,
    actorTenant: info.tenant,
    actorRole: info.role,
    // EP-PROBE-ISO P0-2: the credential this exchange rode, as attested when it landed (never the persona's latest).
    credentialFingerprint: fingerprint,
    ...(jarLineage ? { jarLineage } : {}),
    // C10V16-P0-3: the proof pool's run-wide axis (`seq` included); a candidate with no fact keeps its index, unstamped.
    ...(fact ? runAxisStampsOf(factLog, fact) : UNSTAMPED_ROUND_HOP),
  }
}

/**
 * The kernel `priorRunGrants` for one settling prove round: every run fact-log exchange except the round's own (those
 * already ride the kernel transcript). An `unbound` evidence binding has no run log, hence no candidates.
 */
export function provePriorRunGrants(
  evidence: ProveEvidenceBinding,
  round: readonly { readonly exchangeId: string }[],
  dir: ProvePriorRunGrantPersonas,
): { readonly priorRunGrants: readonly PriorRunGrant[] } {
  const factLog = evidenceFactLog(evidence)
  if (!factLog) return { priorRunGrants: [] }
  // Run-wide (every sibling worker and every earlier round of this proof): only the settling round's own ids drop.
  const recorded = factLog.orderedExchanges().map(f => projectKernelExchange(f).recorded)
  const custody = { read: 0, unrecorded: 0, tokenLinked: 0 }
  // DJBLH W0-B: a persona-less write whose emitted wire token the settling round carries stays a candidate.
  const linksToRound = tokenLinkToRound(() =>
    round.flatMap(ex => factLog.getExchange(ex.exchangeId) ?? []),
  )
  const tokenLinked = (ex: RecordedRequestExchange): boolean => {
    const fact = factLog.getExchange(ex.exchangeId)
    const linked = fact !== undefined && linksToRound(fact)
    if (linked) custody.tokenLinked += 1
    return linked
  }
  const toGrant = (ex: RecordedRequestExchange, seq: number) => {
    const fact = factLog.getExchange(ex.exchangeId)
    const held = fact ? factCredentialCustodyOf(fact) : UNRECORDED_CUSTODY
    if (ex.persona) custody[held.kind === 'recorded' ? 'read' : 'unrecorded'] += 1
    return toPriorRunGrant(ex, seq, dir, factLog, held)
  }
  const out = priorRunGrantCandidates(recorded, round, toGrant, tokenLinked)
  const grants = out.priorRunGrants
  const stamped = grants.filter(g => g.factLogSeq !== undefined).length
  const projected = grants.filter(g => g.wireAuthCustody.kind === 'projected').length
  for (const [name, n] of [
    [PRIOR_RUN_GRANTS_PROJECTED, grants.length],
    [PRIOR_RUN_GRANTS_RUN_AXIS_STAMPED, stamped],
    [PRIOR_RUN_GRANTS_CUSTODY_READ, custody.read],
    [PRIOR_RUN_GRANTS_CUSTODY_UNRECORDED, custody.unrecorded],
    [PRIOR_RUN_WIRE_AUTH_PROJECTED, projected],
    [PRIOR_RUN_GRANTS_TOKEN_LINKED, custody.tokenLinked],
  ] as const)
    if (n > 0) dir.onCounter(name, n)
  return out
}

const UNRECORDED_CUSTODY: FactCredentialCustody = Object.freeze({ kind: 'unrecorded' })

/**
 * C47 W1-S3b origin quiescence over one settling round's proof window, read off the same run-wide fact log every
 * worker records into. `run_window`: the kernel `OriginQuiesceProof` (always minted when a run log is bound);
 * `single_worker_transcript`: no run log is bound, so no sibling worker can share the origin's custody (legacy kernel
 * input, the proof stays absent by the kernel's own contract).
 */
export type ProveQuiesceWindow =
  | { readonly kind: 'run_window'; readonly proof: OriginQuiesceProof }
  | { readonly kind: 'single_worker_transcript'; readonly reason: string }

const unquiesced = (reason: string): ProveQuiesceWindow => ({
  kind: 'run_window',
  proof: { kind: 'unquiesced', reason },
})

/**
 * The window's fact-log facts for the round exchanges bounding it: `unbounded` when any member has no matching run
 * fact ({@link RunFactMatch}).
 */
type WindowFacts =
  | { readonly kind: 'bounded'; readonly facts: readonly Readonly<HostExchangeFact>[] }
  | { readonly kind: 'unbounded' }

function windowFacts(factLog: HostFactLog, members: readonly RecordedProveExchange[]): WindowFacts {
  const facts: Readonly<HostExchangeFact>[] = []
  for (const ex of members) {
    const match = matchedFact(factLog, ex)
    if (match.kind !== 'matched') return { kind: 'unbounded' }
    facts.push(match.fact)
  }
  return { kind: 'bounded', facts }
}

/**
 * The span one proof window covers: the `judged` exchanges open it at the earliest and close it no earlier than the
 * latest; of the `verdictControls` (the controls the kernel verdict reads, never the anon pool) only the LAST one
 * dispatched after the opening extends the close: a control never moves the opening, and no other control widens it.
 */
export interface ProveQuiesceSpan {
  readonly judged: readonly RecordedProveExchange[]
  readonly verdictControls: readonly RecordedProveExchange[]
}

/** A span with no verdict controls (the judged exchanges alone bound the window). */
export const judgedQuiesceSpan = (judged: readonly RecordedProveExchange[]): ProveQuiesceSpan => ({
  judged,
  verdictControls: [],
})

/**
 * Mint the round's proof-window quiescence from the run fact log: the window runs from the earliest judged fact to the
 * latest judged fact, or the last verdict control after it (the anchor through the readback, never the round
 * transcript alone), over the anchor's {@link StatePlaneDomain} (W0-M2b: every in-scope origin under the unattested
 * shared plane, the same key the round's quiesce lease holds). Every mutating hop ({@link isNonMutatingHop} false) on
 * any domain origin advances the plane mutation epoch; an unrecorded dispatch (no body on record) stays verb-only (not
 * `GET` / `HEAD` / `OPTIONS`).
 * A foreign hop (outside the round) counts by DISPATCH order, not completion `seq`: any foreign mutation sent before the
 * window end landed and not settled before the anchor landed is in the window, including one answered after the end,
 * one still in flight when the proof is minted, and one abandoned on a transport failure (`OriginDispatchLedger`).
 * A span member missing from the run log, outside the anchor's domain, or an empty judged list can not bound the
 * window: `unquiesced` (`intervening_mutations_not_excluded`), fail closed. c111 W1: the proof's `uncertainEpoch` is
 * minted `true` (the kernel fails it closed as `origin_quiesce_uncertain_epoch`) when an abandoned span evicted past
 * `ORIGIN_DISPATCH_ABANDONED_MAX_ENTRIES` may overlap the window, or the round's exclusive lease on any domain origin
 * retired an in-flight hop on a stalled drain (`OriginQuiesceLeaseSnapshot.uncertainEpoch`).
 */
/**
 * Non-mutating hop: a replay-safe verb, or a `POST` the host Operation IR stamp decodes as GraphQL whose every
 * executed operation is a `query` AND whose recorded response attests the GraphQL protocol
 * ({@link isWireAttestedGraphqlRead}): the body shape alone never qualifies (c60: a REST `POST` carrying a
 * `query { ... }` string is a write). Fails closed: an unparseable body, a mutation / subscription, an unselected
 * multi-operation document, a mixed or overflowing batch, an unrecorded or non-GraphQL response, or any
 * non-GraphQL `POST` stays mutating.
 */
export function isNonMutatingHop(f: NonMutatingHopFact): boolean {
  const op = f.operation
  if (op.safeRead) return true
  return (
    f.method.toUpperCase() === 'POST' &&
    op.transport === 'graphql' &&
    op.isReadOperation &&
    isWireAttestedGraphqlRead(f)
  )
}

type NonMutatingHopFact = Pick<
  HostExchangeFact,
  | 'origin'
  | 'method'
  | 'pathAndQuery'
  | 'requestHeaders'
  | 'rawRequestBody'
  | 'rawResponseBody'
  | 'operation'
>

export function proveOriginQuiesceWindow(
  evidence: ProveEvidenceBinding,
  round: readonly { readonly exchangeId: string }[],
  span: ProveQuiesceSpan,
  scope: RoundQuiesceScope,
): ProveQuiesceWindow {
  if (evidence.kind === 'unbound')
    return { kind: 'single_worker_transcript', reason: evidence.reason }
  const judged = windowFacts(evidence.factLog, span.judged)
  const verdictControls = windowFacts(evidence.factLog, span.verdictControls)
  if (
    judged.kind === 'unbounded' ||
    verdictControls.kind === 'unbounded' ||
    judged.facts.length === 0
  )
    return unquiesced('intervening_mutations_not_excluded')
  const { facts } = judged
  const { facts: controls } = verdictControls
  const anchor = facts.reduce((a, f) => (f.seq < a.seq ? f : a))
  const end = [...facts, ...controls.filter(f => f.seq > anchor.seq)].reduce((a, f) =>
    f.seq > a.seq ? f : a,
  )
  const domain = new Set(planeDomainOriginsOf(evidence, scope, anchor.origin))
  if ([...facts, ...controls].some(f => !domain.has(planeOriginKey(f.origin))))
    return unquiesced('intervening_mutations_not_excluded')
  return proveOriginQuiesceBySeqSpan(
    evidence,
    round,
    {
      ...{ startSeq: anchor.seq, endSeq: end.seq, anchorOrigin: anchor.origin },
      universes: originDispatchLedgerOf(evidence.factLog).universesOf([...facts, ...controls]),
      opening: FACT_ANCHORED,
    },
    scope,
  )
}

const planeDomainOriginsOf = (
  evidence: Extract<ProveEvidenceBinding, { kind: 'recorded' }>,
  scope: RoundQuiesceScope,
  anchorOrigin: string,
): readonly string[] =>
  statePlaneDomainOrigins(
    statePlaneDomainOf(evidenceStatePlane(evidence), scope.inScopeOrigins, anchorOrigin),
  )

/**
 * How a {@link ProveQuiesceSeqSpan} opened. `fact_anchored`: on a recorded judged fact of the round (its own `seq`).
 * `cursor` (DBOP M2, E7): on a host fact-log seq cursor sampled before the bracket's first read, so no warmup hop is
 * needed to anchor it; `heldTokens` are the round's granted lease tokens on the plane domain at that moment. A token no
 * longer held when the proof is minted was yielded (a throttle sleep) or released inside the span: the hold was not
 * continuous, so the span is `unquiesced` (`round_lease_yielded_in_span`), fail closed.
 */
export type QuiesceSpanOpening =
  | { readonly kind: 'fact_anchored' }
  | { readonly kind: 'cursor'; readonly heldTokens: readonly string[] }

const FACT_ANCHORED: QuiesceSpanOpening = Object.freeze({ kind: 'fact_anchored' })

/**
 * One proof window on the run fact-log `seq` axis, INCLUSIVE at both ends: every fact landed at `startSeq` or later
 * (through `endSeq`, or later when dispatched before `endSeq`) is in the window, and an unrecorded dispatch settled at
 * the `startSeq` high-water counts as overlapping (ambiguous order fails closed). `anchorOrigin` keys the plane domain.
 */
export interface ProveQuiesceSeqSpan {
  readonly startSeq: number
  readonly endSeq: number
  readonly anchorOrigin: string
  /** The universes the window's state lives in: a mutation surely on any other one (a sibling fork) is not in it. */
  readonly universes: DispatchUniverses
  readonly opening: QuiesceSpanOpening
}

function spanHoldYielded(opening: QuiesceSpanOpening, lease: RoundLeaseWindow): boolean {
  switch (opening.kind) {
    case 'fact_anchored':
      return false
    case 'cursor': {
      const held = new Set(lease.kind === 'round_lease' ? lease.heldTokens : [])
      return opening.heldTokens.some(t => !held.has(t))
    }
    default:
      return assertNever(opening, 'QuiesceSpanOpening')
  }
}

const isSeq = (n: number): boolean => Number.isSafeInteger(n) && n >= 0

/**
 * DBOP M2 (E7): the broker origin quiescence over an inclusive seq span `[startSeq, endSeq]` (anchor `startSeq`, never
 * `startSeq + 1`), the one mint {@link proveOriginQuiesceWindow} delegates to. Over the anchor origin's plane domain,
 * a mutating hop landed before `startSeq` advances `epochStart`; a round hop in the span is the round's own; any other
 * mutating hop landed at or after `startSeq` and dispatched before `endSeq` (or unrecorded and overlapping the span)
 * is a foreign mutation in the window, except a finished sign-in that `scope` credits to the round
 * ({@link RoundSignInCredit}). A malformed span (`startSeq > endSeq`, a non-integer) or a cursor hold yielded
 * inside the span is `unquiesced`; an abandoned-span overflow or an uncertain lease epoch mints `uncertainEpoch`.
 */
export function proveOriginQuiesceBySeqSpan(
  evidence: ProveEvidenceBinding,
  round: readonly { readonly exchangeId: string }[],
  span: ProveQuiesceSeqSpan,
  scope: RoundQuiesceScope,
): ProveQuiesceWindow {
  if (evidence.kind === 'unbound')
    return { kind: 'single_worker_transcript', reason: evidence.reason }
  const { startSeq, endSeq } = span
  if (!isSeq(startSeq) || !isSeq(endSeq) || startSeq > endSeq)
    return unquiesced('quiesce_seq_span_malformed')
  const domainOrigins = planeDomainOriginsOf(evidence, scope, span.anchorOrigin)
  const { universes } = span
  const lease = scope.leaseWindowOf(domainOrigins, universes)
  if (spanHoldYielded(span.opening, lease)) return unquiesced('round_lease_yielded_in_span')
  const domain = new Set(domainOrigins)
  // A dispatch / fact origin that does not parse may be any domain origin (fail closed: it is in the domain).
  const inDomain = (o: string): boolean => !URL.canParse(o) || domain.has(planeOriginKey(o))
  const dispatches = originDispatchLedgerOf(evidence.factLog)
  const unrecorded = dispatches.unrecordedInWindow({ anchorSeq: startSeq, endSeq }, universes)
  // An abandoned span evicted past the registered ceiling may sit in this window, or the round's lease retired an
  // in-flight hop: the counters may miss a mutation, so the epoch is uncertain (fail closed in the kernel).
  const uncertainEpoch = unrecorded.abandonedOverflowed || leaseEpochUncertain(lease)
  const own = new Set(round.map(e => e.exchangeId))
  let epochStart = 0
  let ownMutatingExchanges = 0
  let foreignMutationsInWindow = 0
  for (const f of evidence.factLog.orderedExchanges()) {
    if (!inDomain(f.origin) || isNonMutatingHop(f)) continue
    if (!own.has(f.exchangeId) && !dispatches.mayReach(f, universes)) continue
    if (f.seq < startSeq) epochStart += 1
    else if (own.has(f.exchangeId)) ownMutatingExchanges += f.seq <= endSeq ? 1 : 0
    else if (dispatches.dispatchedAfterSeq(f) < endSeq) foreignMutationsInWindow += 1
  }
  for (const d of unrecorded.spans) {
    if (isReplaySafeReadMethod(d.method) || !inDomain(d.origin)) continue
    if (isCreditedSignIn(d, scope)) ownMutatingExchanges += 1
    else foreignMutationsInWindow += 1
  }
  return {
    kind: 'run_window',
    proof: {
      kind: 'broker_origin_quiesced',
      epochStart,
      epochEnd: epochStart + ownMutatingExchanges + foreignMutationsInWindow,
      ownMutatingExchanges,
      foreignMutationsInWindow,
      uncertainEpoch,
    },
  }
}

/**
 * The round's exclusive quiesce leases on one plane domain's origins, and on the lanes of the window's own lab forks, as
 * the window mint reads them: `round_lease`
 * carries the OR of the lease snapshots' `uncertainEpoch` (a stalled drain retired an in-flight hop inside one);
 * `hop_lease` = the round holds no granted lease on any of them (per-hop admission, or an unbound quiesce port), so only
 * the fact-log counts speak.
 */
export type RoundLeaseWindow =
  | {
      readonly kind: 'round_lease'
      readonly uncertainEpoch: boolean
      /** The granted lease tokens the round holds on the domain now (a seq-span cursor's yield check). */
      readonly heldTokens: readonly string[]
    }
  | { readonly kind: 'hop_lease' }
export type RoundLeaseWindowOf = (
  domainOrigins: readonly string[],
  universes: DispatchUniverses,
) => RoundLeaseWindow

/**
 * Whether a sign-in that the round's own script asked for counts as the round's own write in the window. `own`: yes, of
 * the round `session`. `none`: the proof concludes from the round's transcript that nothing else wrote, and no transcript
 * holds what a sign-in did to the app, so the round's own counts as foreign too.
 */
export type RoundSignInCredit =
  | { readonly kind: 'own'; readonly session: string }
  | { readonly kind: 'none' }

export const NO_SIGN_IN_CREDIT: RoundSignInCredit = Object.freeze({ kind: 'none' })

/** What the window mint reads of the round: the approved (in-scope) origins, its leases over a plane domain, its sign-ins. */
export interface RoundQuiesceScope {
  readonly inScopeOrigins: ReadonlySet<string>
  readonly leaseWindowOf: RoundLeaseWindowOf
  readonly signInCredit: RoundSignInCredit
}

/** One still under way is credited to nobody: like an unanswered request, it may write after the readback. */
function isCreditedSignIn(d: UnrecordedDispatch, { signInCredit }: RoundQuiesceScope): boolean {
  if (d.sentBy.kind !== 'sign_in' || d.settledAfterSeq === null) return false
  const { owner } = d.sentBy
  return (
    signInCredit.kind === 'own' &&
    owner.kind === 'round' &&
    owner.session === signInCredit.session
  )
}

function leaseEpochUncertain(w: RoundLeaseWindow): boolean {
  switch (w.kind) {
    case 'round_lease':
      return w.uncertainEpoch
    case 'hop_lease':
      return false
    default:
      return assertNever(w, 'RoundLeaseWindow')
  }
}

const HOP_LEASE_WINDOW: RoundLeaseWindow = Object.freeze({ kind: 'hop_lease' })

/**
 * The {@link RoundQuiesceScope} of one round session: every granted round lease on a domain origin, or on the own lane
 * of a fork the window's state lives in (a forked round holds that lane, never the target origin's), is snapshotted on
 * the bound quiesce port. A snapshot that throws (a torn-down run disposed its barrier) is uncertain (fail closed).
 */
export function roundQuiesceScopeOf(
  core: Pick<ProveHostCore, 'originQuiesce' | 'roundLeases' | 'onCounter' | 'allowedOrigins'>,
  session: string,
  credit: RoundSignInCredit['kind'],
): RoundQuiesceScope {
  const leaseWindowOf: RoundLeaseWindowOf = (domainOrigins, universes) => {
    const port = core.originQuiesce
    if (port.kind !== 'bound') return HOP_LEASE_WINDOW
    const domain = new Set(domainOrigins)
    const tokens = [...(core.roundLeases.get(session) ?? [])].flatMap(([lane, held]) => {
      const inWindow =
        held.forkId === null ? domain.has(lane) : includesUniverse(universes, held.forkId)
      return inWindow && held.settled !== null ? [held.settled] : []
    })
    if (tokens.length === 0) return HOP_LEASE_WINDOW
    try {
      return {
        kind: 'round_lease',
        uncertainEpoch: tokens.some(t => port.snapshot(t).uncertainEpoch),
        heldTokens: tokens,
      }
    } catch (err) {
      const code = (err as { code?: unknown } | null)?.code
      core.onCounter?.(
        `coding_prove.quiesce.snapshot_failed.${typeof code === 'string' ? code : 'error'}`,
      )
      return { kind: 'round_lease', uncertainEpoch: true, heldTokens: tokens }
    }
  }
  const signInCredit = credit === 'own' ? { kind: credit, session } : NO_SIGN_IN_CREDIT
  return { inScopeOrigins: core.allowedOrigins, leaseWindowOf, signInCredit }
}

/** The kernel's own window-soundness verdict on a minted proof (`null` = holds); a single-worker transcript has none. */
export function quiesceWindowReject(window: ProveQuiesceWindow, mode: string): string | null {
  switch (window.kind) {
    case 'run_window':
      return originQuiesceReject(window.proof, mode)
    case 'single_worker_transcript':
      return null
    default:
      return assertNever(window, 'ProveQuiesceWindow')
  }
}

/** The tenancy kernel input field for a window (the proof is absent only on a single-worker transcript). */
export function originQuiesceInputOf(
  window: ProveQuiesceWindow,
): Pick<TenancyCanaryInput, 'originQuiesceProof'> {
  return window.kind === 'run_window' ? { originQuiesceProof: window.proof } : {}
}

/**
 * PGT-E1 run-wide causal ledger: the settling round's raw fact inputs restamped on the run-wide axis (fact-log `seq` +
 * dispatch-ledger span, the same axis as {@link provePriorRunGrants}), plus every other run fact-log exchange as a raw
 * prior-run input (none dropped: a dropped hop would hide a poisoning grant from the kernel's sealed run; a hop that landed
 * between two round hops keeps its own stamps, and the kernel's `mergeRunLedger` orders both lists).
 * `single_worker_transcript`: no run log is bound (the round-scoped request stands); `round_unstamped`: a round exchange
 * has no matching fact (a forged id), so a mixed-axis ledger is never handed to the kernel (fail closed).
 */
export type ProveCausalRunLedger =
  | {
      readonly kind: 'run_window'
      readonly ledger: readonly RawFactExchangeInput[]
      readonly priorRunExchanges: readonly RawFactExchangeInput[]
    }
  | { readonly kind: 'single_worker_transcript'; readonly reason: string }
  | { readonly kind: 'round_unstamped'; readonly exchangeId: string }

/**
 * One run fact-log fact as a raw kernel fact input on the run-wide axis (its cached raw wire projection), stamped with
 * the host-resolved tenant / role of the persona incarnation it rode (as `toPriorRunGrant` does): a credentialed prior
 * hop never reaches the kernel tenantless, so its run vetoes attribute it instead of failing closed on it.
 */
function priorRunFactInput(
  factLog: HostFactLog,
  f: Readonly<HostExchangeFact>,
  dir: ProvePriorRunGrantPersonas,
): RawFactExchangeInput {
  const { sentOrder, doneOrder } = runAxisStampsOf(factLog, f)
  const { tenant, role } = priorRunPersonaCustodyOf(f, f.actor, dir, factCredentialCustodyOf(f))
  return { ...projectKernelExchange(f).raw, seq: f.seq, sentOrder, doneOrder, tenant, role }
}

export function proveCausalRunLedger(
  evidence: ProveEvidenceBinding,
  round: readonly RecordedProveExchange[],
  ledger: readonly RawFactExchangeInput[],
  dir: ProvePriorRunGrantPersonas,
): ProveCausalRunLedger {
  if (evidence.kind === 'unbound')
    return { kind: 'single_worker_transcript', reason: evidence.reason }
  const factLog = evidence.factLog
  const byId = new Map(round.map(ex => [ex.exchangeId, ex] as const))
  const restamped: RawFactExchangeInput[] = []
  for (const raw of ledger) {
    const ex = byId.get(raw.exchangeId)
    const match: RunFactMatch = ex ? matchedFact(factLog, ex) : { kind: 'unrecorded' }
    if (match.kind !== 'matched') return { kind: 'round_unstamped', exchangeId: raw.exchangeId }
    const { fact } = match
    const { sentOrder, doneOrder } = runAxisStampsOf(factLog, fact)
    restamped.push({ ...raw, seq: fact.seq, sentOrder, doneOrder })
  }
  const own = new Set(ledger.map(raw => raw.exchangeId))
  const priorRunExchanges = factLog
    .orderedExchanges()
    .filter(f => !own.has(f.exchangeId))
    .map(f => priorRunFactInput(factLog, f, dir))
  return { kind: 'run_window', ledger: restamped, priorRunExchanges }
}
