/**
 * DB-BINDING S1: the host's DB span of an owner create (`db_create_span`, sealed in the binding ledger) in CREDIT
 * polarity for the tenancy canary. A silent owner create binds no start node on any wire leg; this module reads the
 * created row's key off the DB span (`attestDbOwnerCreate`: the host's canary locates ONE fresh row the create's sender
 * owns) and hands it to the canary as its last fallback start node. It credits ONLY when every leg holds:
 *   - claim shape: never a baseline id or a credential-free probe (no owner create to span); a same-tenant peer claim
 *     only under `peerIsolation` (judged `principal_only`);
 *   - ONE sealed `db_create_span` whose create is the claim's own mint exchange, whose probe is the claim's probe and
 *     whose canary is the claim's victim canary (or its one host hex draw);
 *   - `attestDbOwnerCreate` attests the span on ONE sealed projection of the claim's fact graph.
 * A write claim's DB-attested mutation (`mutatedInBoundRow`) also needs the owner's own readback, judged on its sealed
 * exchange only: served, after the probe on the round's counter, its whole response carrying the mutation draw.
 * Every later tenancy gate (target, controls, share vetoes, graph refutation) still runs on the credited id; only the
 * selector's `prg_unbound` veto of that ONE id is suppressed (`tenancy-graph-binding.ts`).
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { attestDbOwnerCreate } from '../causal/db-row-create-binding.ts'
import { canaryTokensOf, foldedId, wholeWire } from '../causal/db-row-diff-parties.ts'
import { armPlace, before } from '../causal/db-row-diff-run-vetoes.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import { oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import type { EvidenceFactGraph } from '../fact-graph/types.ts'
import type {
  DbCreateAttestation,
  VictimClaimShape,
  VictimNodeCase,
} from './tenancy-graph-binding.ts'
import { factIdsByHostId } from './tenancy-sealed-run.ts'
import type { TenancyCanaryInput } from './tenancy-types.ts'
import { foldSealedOutcome, projectFactEvidence, type CustodyArm } from './typed-outcome.ts'

const UNATTESTED: DbCreateAttestation = Object.freeze({ kind: 'unattested' })

/**
 * The created row's key the claim's sealed DB span credits, exactly as the probe spells it (`unattested`: any leg in
 * the module header fails).
 */
export function dbCreateCreditedId(
  graph: EvidenceFactGraph,
  input: TenancyCanaryInput,
  c: Pick<VictimNodeCase, 'mintedFactKey' | 'pending'>,
  shape: VictimClaimShape,
): DbCreateAttestation {
  const ledger = input.bindingLedger
  if (shape.isBaseline || shape.unauth || ledger === undefined) return UNATTESTED
  if (shape.peer && input.peerIsolation !== true) return UNATTESTED
  const hostIds = factIdsByHostId(c.pending)
  const probeKey = oracleFactId(input.probeExchange)
  const canary = input.victimCanary
  const spans = ledger.entries.flatMap(({ observation: o }) =>
    o.kind === 'db_create_span' &&
    hostIds.get(o.create) === c.mintedFactKey &&
    hostIds.get(o.probe) === probeKey &&
    o.span.createExchangeId === o.create &&
    o.span.probeExchangeId === o.probe &&
    (o.span.canary === canary || canaryTokensOf(canary).includes(o.span.canary))
      ? [o.span]
      : [],
  )
  if (spans.length !== 1) return UNATTESTED
  const p = projectFactEvidence(graph.exchanges, sealLiveEvidenceView)
  const round = p === null ? [] : graph.exchanges.map(f => p.arm(f))
  if (p === null || !round.every((a): a is CustodyArm => a !== null)) return UNATTESTED
  const armOf = (key: string): CustodyArm | null =>
    round.find(a => a.fact.exchangeId === key) ?? null
  const [create, probe] = [armOf(c.mintedFactKey), armOf(probeKey)]
  if (create === null || probe === null) return UNATTESTED
  const mut = input.mode === 'write' ? (input.mutationCanary ?? null) : null
  const v = attestDbOwnerCreate({
    p,
    // The span cites host exchange ids; the sealed arms carry the fact ids they were just matched to.
    span: { ...spans[0]!, createExchangeId: c.mintedFactKey, probeExchangeId: probeKey },
    create,
    probe,
    round,
    boundary: shape.peer ? 'peer' : 'cross_tenant',
    mutationCanary: mut,
    // The HMAC is verified at the host boundary before sealing; in-kernel `null` checks its 64-hex shape.
    signingKey: null,
  })
  if (v.kind !== 'attested') return UNATTESTED
  const after = input.afterReadExchange
  const readback = after === undefined ? null : armOf(oracleFactId(after))
  const w = readback === null ? null : wholeWire(readback)
  const ownerRead =
    mut !== null &&
    readback !== null &&
    w !== null &&
    foldSealedOutcome(p.view, readback.ref).kind === 'ok' &&
    before(armPlace(probe), armPlace(readback)) &&
    w.response.some(x => foldedId(x.value).includes(foldedId(mut)))
  return {
    kind: 'db_create_attested',
    id: v.id,
    mutatedInBoundRow: v.mutatedInBoundRow && ownerRead,
  }
}
