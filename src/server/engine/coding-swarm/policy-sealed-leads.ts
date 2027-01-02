/**
 * Which of a prover's own leads one of its proofs sealed for the policy review. The host attests the claims it sealed
 * (`sealedClaims`), so a proof that names no single oracle (`universal`) settles the leads on exactly those claims, and a lead
 * on another flaw of the same route (a missing sign-in, a stored script) stays with its holder.
 *
 * A sealed access-control effect also answers another worker's open lead on the same operation and claim
 * ({@link replayPolicySealToLead}): a second proof would only seal it twice. Not where the app refused a signed-in persona
 * there, since a request past that refusal is a different finding, nor once the review dropped the sealing proof, nor on a
 * lead the sealing worker posted itself, who wrote it knowing of its seal.
 */
import { sealedClaimsOf } from '../../core/coverage/prove-outcome-classifier.ts'
import { decodeURIComponentSafe } from '../../core/url/decode-uri-component.ts'
import {
  parseCanonicalOperationKey,
  type CanonicalOperationKey,
} from '../../core/url/lead-operation-key.ts'
import {
  oracleRefSettles,
  parseOracleRef,
  proofFamiliesOf,
  routesOfLabel,
} from '../../verify/coding-prove/prove-oracle-routing.ts'
import { refusedPersonasOf } from './access-settlement.ts'
import type { BoardLeadRow, ObservedProof } from './board-lead-lifecycle.ts'
import { canRunOnCleanCopy, type ReportedDrop, type SealedProof } from './dropped-cases.ts'
import type { LeadRouteLedger, SentOperation } from './lead-route-reader.ts'

/** Every name one claim goes by: its own, and the route and sealed name of each route it speaks for. */
const claimNamesOf = (oracle: string): readonly string[] => [
  oracle.trim().toLowerCase(),
  ...routesOfLabel(oracle).flatMap(r => [r.canonical, r.spec.sealedAs]),
]

/** Whether `outcome`, a proof sealed for the policy review, sealed the claim a lead names as `oracle`. */
function sealsClaimOf(outcome: ObservedProof): (oracle: string) => boolean {
  const claims = sealedClaimsOf(outcome)
  if (claims !== null) {
    const sealed = new Set(claims.flatMap(claimNamesOf))
    return oracle => claimNamesOf(oracle).some(name => sealed.has(name))
  }
  // A proof recorded before the host named the claims it sealed speaks for its own oracle alone.
  const proved = outcome.oracle === undefined ? null : parseOracleRef(outcome.oracle)
  return oracle => proved !== null && oracleRefSettles(parseOracleRef(oracle), proved)
}

/**
 * The leads of `onRoute` (those on the proof's own operation) that `workerId`'s sealed proof is of. `named`: held by it, or
 * posted by it and still open, on a claim the proof sealed. `unnamed`: held by it and naming no oracle; two of those are two
 * hypotheses the host cannot tell apart. A lead on one named input is about that input, which a sealed effect does not say.
 */
export function leadsSealedBy(
  onRoute: readonly BoardLeadRow[],
  workerId: string,
  outcome: ObservedProof,
): { readonly named: readonly BoardLeadRow[]; readonly unnamed: readonly BoardLeadRow[] } {
  const seals = sealsClaimOf(outcome)
  const isHeld = ({ state }: BoardLeadRow) =>
    state.kind === 'claimed' && state.workerId === workerId
  const isOwn = (row: BoardLeadRow) =>
    isHeld(row) || (row.state.kind === 'open' && row.lead.workerId === workerId)
  const wide = onRoute.filter(({ lead }) => lead.input.kind !== 'named')
  return {
    named: wide.filter(row => row.lead.oracle !== null && isOwn(row) && seals(row.lead.oracle)),
    unnamed: wide.filter(row => row.lead.oracle === null && isHeld(row)),
  }
}

export type BoardLeadView = Pick<BoardLeadRow, 'lead' | 'state'>

/** One proof sealed for the policy review, as a later lead is held against it. */
export interface SealedOpRecord extends Pick<SealedProof, 'roundId' | 'workerId' | 'exchangeIds'> {
  readonly oracle: string | null
  /** Whether it sealed the claim a lead names as `oracle`. */
  readonly seals: (oracle: string) => boolean
}

/** Whether every question a lead's oracle asks is access control: an untagged lead, or one of no known oracle, is none. */
const isAccessLead = (oracle: string | null): oracle is string => {
  const families = oracle === null ? [] : proofFamiliesOf(oracle)
  return families.length > 0 && families.every(f => f === 'authz')
}

/**
 * The seal in `sealed` (by operation, those the lead is on) that settles a lead nobody holds: one of the very access-control
 * claim it names. A lead on a named input, another class of flaw or no oracle is never settled by one (`null`).
 */
export function replayPolicySealToLead(
  { lead, state }: BoardLeadView,
  sealed: ReadonlyMap<string, readonly SealedOpRecord[]>,
): SealedOpRecord | null {
  const { oracle, input } = lead
  if (state.kind !== 'open' || input.kind === 'named' || !isAccessLead(oracle)) return null
  return (
    [...sealed.values()].flat().find(s => s.workerId !== lead.workerId && s.seals(oracle)) ?? null
  )
}

/** An operation as it was sent, and as a router reads its percent-encoded path. */
const spellingsOf = (key: CanonicalOperationKey): readonly CanonicalOperationKey[] => {
  const decoded = parseCanonicalOperationKey(decodeURIComponentSafe(key))
  return decoded === null ? [key] : [key, decoded]
}

/**
 * The run's sealed proofs, whether or not one settled a lead, and the cases of them the review dropped. Run-scoped: its board
 * clears it.
 */
export class PolicySealLedger {
  /** Every sealed proof, in settling order. */
  readonly proofs: SealedProof[] = []
  /** The probes of every dropped case. */
  private readonly dropped = new Set<string>()
  private readonly byOperation = new Map<
    string,
    { readonly sent: SentOperation; readonly seals: SealedOpRecord[] }
  >()
  private ledger: Pick<LeadRouteLedger, 'snapshot'> | null = null
  private onSealed: () => void = () => {}

  /** Bind the ledger of the run's answers, read again at each match. */
  bind(ledger: Pick<LeadRouteLedger, 'snapshot'>): void {
    this.ledger = ledger
  }

  /** `onSealed` runs after each recorded proof: no board event tells of one. */
  listen(onSealed: () => void): void {
    this.onSealed = onSealed
  }

  record(workerId: string, roundId: string, sent: SentOperation, outcome: ObservedProof): void {
    const { oracle = null, sealedEscalation, timeline } = outcome
    const { mutation = null, bindingLeafPaths = [] } = sealedEscalation ?? {}
    const exchangeIds = (timeline ?? []).map(x => x.exchangeId)
    const operation = sent.operationKey
    this.proofs.push({ roundId, workerId, operation, mutation, bindingLeafPaths, exchangeIds })
    const at = `${sent.origin ?? ''} ${operation}`
    const on = this.byOperation.get(at) ?? { sent, seals: [] }
    on.seals.push({ roundId, workerId, exchangeIds, oracle, seals: sealsClaimOf(outcome) })
    this.byOperation.set(at, on)
    this.onSealed()
  }

  /** The review dropped a case, so its seal answers no lead. Each case is told once. */
  drop(dropped: ReportedDrop): 'known' | 'reopenable' | 'without_clean_copy' {
    if (this.dropped.has(dropped.probeExchangeId)) return 'known'
    this.dropped.add(dropped.probeExchangeId)
    return canRunOnCleanCopy(dropped) ? 'reopenable' : 'without_clean_copy'
  }

  /**
   * The seals still standing on the operations `isOn` admits (none where a signed-in persona was refused on one of them). A
   * probe of no attested origin is matched to no answer, so nothing says that nobody was refused there.
   */
  on(isOn: (sent: SentOperation) => boolean): ReadonlyMap<string, readonly SealedOpRecord[]> {
    const admitted = [...this.byOperation].flatMap(([at, { sent, seals }]) => {
      const standing = seals.filter(s => !s.exchangeIds.some(id => this.dropped.has(id)))
      return sent.origin !== null && standing.length > 0 && isOn(sent)
        ? [[at, standing] as const]
        : []
    })
    if (admitted.length === 0) return new Map()
    const refused = (this.ledger?.snapshot().operations ?? [])
      .filter(o => refusedPersonasOf(o).length > 0)
      .flatMap(({ identity: { origin, operation } }) =>
        spellingsOf(operation.key).map(operationKey => ({ origin, operationKey })),
      )
    return refused.some(isOn) ? new Map() : new Map(admitted)
  }

  clear(): void {
    this.proofs.length = 0
    this.dropped.clear()
    this.byOperation.clear()
    this.onSealed = () => {}
  }
}
