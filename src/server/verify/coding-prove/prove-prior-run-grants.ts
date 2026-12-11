/**
 * R305-GRANT-01 prove-host run-wide grant threading (layer `verify`). The run fact log a prove host's recording transport
 * writes into is shared by every worker of the run, so sibling workers' explore + proof exchanges are recorded there too.
 * Every recorded exchange outside the settling round becomes a kernel `priorRunGrants` candidate, attributed through the
 * host's configured persona directory; the untouched kernel alone decides which entries are effective owner-tenant grants
 * (`priorRunGrantVeto`). The whole log at settlement time is passed (fail closed toward 0 FP): a sibling grant recorded
 * after the probe may still have raced ahead of it on the target. A two-round proof's round 1 is prior-run for round 2:
 * round 1 only confirmed because its own transcript held no effective owner grant, so it can never veto round 2.
 * Tenancy canary only: an intra-tenant RBAC proof's privileged role-mutation control IS an owner-tenant grant, so wiring
 * this into RBAC settlement would veto every multi-round RBAC proof (needs proof-scoped exclusion first).
 * C53 SE-53-07: every prior-run candidate and every round exchange carries the host fact log's own `seq` (`factLogSeq`),
 * read only off the host-recorded fact (never a target-supplied value); a round exchange whose fact disagrees on method /
 * origin / path (an id the target forged) carries none (the kernel's stricter rule). No cookie-jar stamp: the kernel
 * counts a hop's `Set-Cookie` as a redemption in any jar (pmr-719520888774).
 * The same run log also bounds every tenancy / RBAC / secondary-FK proof window's origin quiescence (C47 W1-S3b).
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import type { TenancyCanaryExchange, TenancyCanaryInput } from '../../kernel/index.ts'
import {
  originQuiesceReject,
  type OriginQuiesceProof,
} from '../../kernel/oracles/tenancy-window-soundness.ts'
import { assertNever } from '../../run-status.ts'
import { buildRecordedExchangesFromFactLog } from './support/host-tenancy-helpers.ts'
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import { priorRunGrantCandidates } from '../inline/live-tenancy-prior-grants.ts'
import { queryRecordOf } from './prove-exchange-views.ts'
import { originDispatchLedgerOf } from './prove-origin-dispatch-ledger.ts'
import { evidenceFactLog, type ProveEvidenceBinding } from './prove-host-ports.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

export interface ProvePriorRunGrantPersonas {
  readonly personaInfoOf: (persona: string) => {
    readonly tenant: string | null
    readonly role: string | null
  }
  /**
   * Broker-attested persona credential identity (`null` = unauthenticated / unattested; never host-synthesized): a
   * sibling-only persona's grant still binds the prober by `actorPersona`, so an absent fingerprint lifts no veto.
   */
  readonly credentialFingerprintOf: (persona: string) => string | null
}

/** The kernel's C53 host stamp of one host-recorded fact: its fact-log position. */
export type HostFactStamps = Pick<TenancyCanaryExchange, 'factLogSeq'>

const stampsOf = (fact: Readonly<HostExchangeFact> | undefined): HostFactStamps =>
  fact ? { factLogSeq: fact.seq } : {}

/** The run-log fact of a round exchange, `undefined` when absent or disagreeing on method / origin / path (forged id). */
function matchedFact(
  factLog: HostFactLog,
  ex: Pick<RecordedProveExchange, 'exchangeId' | 'method' | 'origin' | 'path'>,
): Readonly<HostExchangeFact> | undefined {
  const fact = factLog.getExchange(ex.exchangeId)
  if (!fact || fact.method.toUpperCase() !== ex.method.toUpperCase()) return undefined
  if (fact.origin !== ex.origin || fact.pathAndQuery.split('?', 1)[0] !== ex.path) return undefined
  return fact
}

/**
 * The C53 host stamps of one settling-round exchange off the run fact log (none on an `unbound` evidence binding or a
 * fact that disagrees with the exchange: absence is the kernel's fail-closed legacy rule).
 */
export function roundExchangeStamps(
  evidence: ProveEvidenceBinding,
  ex: Pick<RecordedProveExchange, 'exchangeId' | 'method' | 'origin' | 'path'>,
): HostFactStamps {
  const factLog = evidenceFactLog(evidence)
  return factLog ? stampsOf(matchedFact(factLog, ex)) : {}
}

function toPriorRunGrant(
  ex: RecordedRequestExchange,
  seq: number,
  dir: ProvePriorRunGrantPersonas,
  fact: Readonly<HostExchangeFact> | undefined,
): TenancyCanaryExchange {
  const url = new URL(ex.pathAndQuery, ex.origin)
  const persona = ex.persona ?? null
  const info = persona ? dir.personaInfoOf(persona) : { tenant: null, role: null }
  const requestBody = ex.requestJson !== undefined ? ex.requestJson : ex.requestBody
  return {
    exchangeId: ex.exchangeId,
    seq,
    origin: ex.origin,
    method: ex.method.toUpperCase(),
    path: url.pathname,
    query: queryRecordOf(url),
    ...(ex.requestHeaders ? { requestHeaders: ex.requestHeaders } : {}),
    ...(requestBody !== undefined ? { requestBody } : {}),
    status: ex.status,
    ...(ex.responseHeaders ? { responseHeaders: ex.responseHeaders } : {}),
    ...(ex.responseBody !== undefined ? { responseBody: ex.responseBody } : {}),
    ...(ex.responseJson !== undefined ? { responseJson: ex.responseJson } : {}),
    actorPersona: persona,
    actorTenant: info.tenant,
    actorRole: info.role,
    credentialFingerprint: persona ? dir.credentialFingerprintOf(persona) : null,
    ...stampsOf(fact),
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
): { readonly priorRunGrants: readonly TenancyCanaryExchange[] } {
  const factLog = evidenceFactLog(evidence)
  if (!factLog) return { priorRunGrants: [] }
  // Run-wide (every sibling worker and every earlier round of this proof): only the settling round's own ids drop.
  return priorRunGrantCandidates(buildRecordedExchangesFromFactLog(factLog), round, (ex, seq) =>
    toPriorRunGrant(ex, seq, dir, factLog.getExchange(ex.exchangeId)),
  )
}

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
 * The window's fact-log facts for the round exchanges bounding it: `null` when any member is missing from the run log
 * or its recorded fact disagrees with the round exchange on method / origin / path (an id the target forged).
 */
function windowFacts(
  factLog: HostFactLog,
  members: readonly RecordedProveExchange[],
): readonly Readonly<HostExchangeFact>[] | null {
  const facts: Readonly<HostExchangeFact>[] = []
  for (const ex of members) {
    const fact = matchedFact(factLog, ex)
    if (!fact) return null
    facts.push(fact)
  }
  return facts
}

/** Same origin by URL normalization; an unparseable dispatch origin may be any origin (fail closed: it matches). */
function sameOriginOrUnknown(dispatchOrigin: string, windowOrigin: string): boolean {
  const key = (o: string): string | null => (URL.canParse(o) ? new URL(o).origin : null)
  const d = key(dispatchOrigin)
  return d === null || d === key(windowOrigin)
}

/**
 * Mint the round's proof-window quiescence from the run fact log: the window runs from the earliest member's fact to
 * the latest member's fact (the anchor through the readback, never the round transcript alone) on the anchor's origin.
 * Every non-read hop (not `GET` / `HEAD` / `OPTIONS`, the barrier's own epoch rule) advances the origin mutation epoch.
 * A foreign hop (outside the round) counts by DISPATCH order, not completion `seq`: any foreign mutation sent before the
 * readback landed and not settled before the anchor landed is in the window, including one answered after the readback,
 * one still in flight when the proof is minted, and one abandoned on a transport failure (`OriginDispatchLedger`).
 * A member missing from the run log, or an empty member list, can not bound the window: `unquiesced`
 * (`intervening_mutations_not_excluded`), fail closed.
 */
export function proveOriginQuiesceWindow(
  evidence: ProveEvidenceBinding,
  round: readonly { readonly exchangeId: string }[],
  members: readonly RecordedProveExchange[],
): ProveQuiesceWindow {
  if (evidence.kind === 'unbound')
    return { kind: 'single_worker_transcript', reason: evidence.reason }
  const facts = windowFacts(evidence.factLog, members)
  if (!facts || facts.length === 0) return unquiesced('intervening_mutations_not_excluded')
  const anchor = facts.reduce((a, f) => (f.seq < a.seq ? f : a))
  const end = facts.reduce((a, f) => (f.seq > a.seq ? f : a))
  if (facts.some(f => f.origin !== anchor.origin))
    return unquiesced('intervening_mutations_not_excluded')
  const own = new Set(round.map(e => e.exchangeId))
  let epochStart = 0
  let ownMutatingExchanges = 0
  let foreignMutationsInWindow = 0
  const dispatches = originDispatchLedgerOf(evidence.factLog)
  for (const f of evidence.factLog.orderedExchanges()) {
    if (f.origin !== anchor.origin || isReplaySafeReadMethod(f.method)) continue
    if (f.seq < anchor.seq) epochStart += 1
    else if (own.has(f.exchangeId)) ownMutatingExchanges += f.seq <= end.seq ? 1 : 0
    else if (dispatches.dispatchedAfterSeq(f) < end.seq) foreignMutationsInWindow += 1
  }
  for (const d of dispatches.unrecorded()) {
    if (isReplaySafeReadMethod(d.method) || !sameOriginOrUnknown(d.origin, anchor.origin)) continue
    const overlaps = d.dispatchedAfterSeq < end.seq && (d.settledAfterSeq ?? end.seq) >= anchor.seq
    if (overlaps) foreignMutationsInWindow += 1
  }
  return {
    kind: 'run_window',
    proof: {
      kind: 'broker_origin_quiesced',
      epochStart,
      epochEnd: epochStart + ownMutatingExchanges + foreignMutationsInWindow,
      ownMutatingExchanges,
      foreignMutationsInWindow,
      uncertainEpoch: false,
    },
  }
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
