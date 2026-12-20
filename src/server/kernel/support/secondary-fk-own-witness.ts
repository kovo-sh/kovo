/**
 * pmr-ffcab819c9df: the secondary-FK oracle's attach-effect credit over the host's `own_fk_differential` witness
 * (`SecondaryFkAttachWitness`, brokered by `prove-secondary-fk-own-control.ts`). An attach record of the probe's readback
 * is credited only beside two real writes of the SAME request at the reader's own FK id, read back by the exact
 * `afterRead` request, whose rows it matches leaf for leaf (`ownFkDifferentialHolds`): no lifecycle wordlist.
 *
 * Host facts the witness must carry (each fails closed):
 *   - plane: on the owner's readback the own FK id IS the principal_b FK id; on the prober's, it is an id principal_a's
 *     accepted parent-collection baseline lists (its own analog object), never principal_b's;
 *   - canaries: two distinct high-entropy host mints (`attacker_mutation`, owned by the readback principal), each sent
 *     by its own write only and never served before it;
 *   - writes: the readback principal on its readback credential plane, the probe's origin / transport / operation, a
 *     substantive 2xx success, the own FK id at the whole `fkLeafPath`, the mutation canary swapped out;
 *   - order: sealed `afterRead < ownWrites[0] < ownWrites[1] < controlAfterRead` (the probe's quiet window is untouched);
 *   - control readback: the exact `afterRead` request again (`isReadbackTwin`).
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import type { FactExchange } from '../fact-graph/types.ts'
import { argKeyPlaneOf } from './form-bracket-path.ts'
import {
  ownFkDifferentialHolds,
  probeCarriesFkLeaf,
  type FkLeafPath,
  type SecondaryFkAttachWitness,
} from './secondary-fk-leaf.ts'
import type { HostCanaryMintRecord, TenancyCanaryExchange } from './tenancy-types.ts'
import { requestContainsLiteral } from './tenancy-visibility-helpers.ts'
import { isStaleGenerationEvidence } from './tenancy-window-soundness.ts'
import { isAnonExchange, normStr } from './tenant-identity.ts'
import { isHighEntropyTenancyCanary } from './value-provenance.ts'
import { sealedRequestBody } from './tenancy-wire-primitives.ts'
import { stripErrorSubtrees } from './tenancy-response-leaf-primitives.ts'
import type { EvidenceView } from '../evidence-view/types.ts'

/** The oracle's settled facts and fact predicates the witness is judged against (the oracle owns each predicate). */
export interface OwnFkWitnessContext {
  readonly witness: SecondaryFkAttachWitness<TenancyCanaryExchange> | undefined
  readonly view: EvidenceView
  readonly factOf: (ex: TenancyCanaryExchange) => FactExchange | undefined
  /** Every exchange the oracle judged (the witness arms included): a canary sent elsewhere taints it. */
  readonly pending: readonly TenancyCanaryExchange[]
  readonly hostMintLedger: readonly HostCanaryMintRecord[]
  /** Sealed host order: `a` provably completed before `b` was sent. */
  readonly before: (a: FactExchange, b: FactExchange) => boolean
  readonly probeFact: FactExchange
  readonly after: TenancyCanaryExchange
  readonly afterFact: FactExchange
  /** The reads before the own writes: an own canary any of them served is not fresh. */
  readonly priorReads: readonly TenancyCanaryExchange[]
  readonly rawCarries: (ex: TenancyCanaryExchange, token: string) => boolean
  /** The readback's own credential plane (same `authorization` / `cookie` as `afterRead`). */
  readonly sameCredentialPlane: (f: FactExchange) => boolean
  /** The probe's own success floor (a substantive 2xx, or a `Location`-named create). */
  readonly writeOk: (f: FactExchange) => boolean
  /** The exact `afterRead` request replayed (target, query, body, credential plane) and served ok. */
  readonly isReadbackTwin: (ex: TenancyCanaryExchange, f: FactExchange) => boolean
  readonly fkLeafPath: FkLeafPath
  readonly victimFkId: string
  readonly mutationCanary: string
  readonly attackerTenant: string
  readonly isVictimReadback: boolean
  /** Prober plane: principal_a's accepted baseline lists `id` in an anchor column (its own analog FK object). */
  readonly isOwnAnalog: (id: string) => boolean
  readonly afterData: unknown
  readonly beforeData: unknown
  readonly anchorData: unknown
  /** The data whose records holding the own FK id are that object's rows (owner: the anchor; prober: its baselines). */
  readonly ownRelationRows: unknown
}

/** The witness credits the cross attach (module header); `false` on any unmet host fact. */
export function ownFkAttachCredited(ctx: OwnFkWitnessContext): boolean {
  const w = ctx.witness
  if (!w || w.kind !== 'own_fk_differential') return false
  const { ownFkId, controlAfterRead } = w
  const [a1, a2] = w.ownWrites
  const reader = ctx.after,
    readerTenant = normStr(reader.actorTenant),
    readerPersona = normStr(reader.actorPersona)
  const planeOk = ctx.isVictimReadback
    ? ownFkId === ctx.victimFkId
    : ownFkId !== ctx.victimFkId && ownFkId.trim() === ownFkId && ctx.isOwnAnalog(ownFkId)
  if (!planeOk) return false
  const canaries = [a1.canary, a2.canary] as const
  const canaryOk = (c: string, other: string): boolean =>
    isHighEntropyTenancyCanary(c) &&
    [other, ctx.mutationCanary].every(r => !c.includes(r) && !r.includes(c)) &&
    c !== ctx.victimFkId &&
    c !== ownFkId &&
    ctx.hostMintLedger.some(
      m =>
        m.canary === c &&
        m.purpose === 'attacker_mutation' &&
        normStr(m.ownerTenant) === readerTenant &&
        normStr(m.ownerPersona) === readerPersona,
    ) &&
    !ctx.priorReads.some(x => ctx.rawCarries(x, c))
  if (!canaryOk(canaries[0], canaries[1]) || !canaryOk(canaries[1], canaries[0])) return false
  const [f1, f2, fc] = [a1.exchange, a2.exchange, controlAfterRead].map(ctx.factOf)
  if (!f1 || !f2 || !fc) return false
  const ids = new Set([f1, f2, fc, ctx.probeFact, ctx.afterFact].map(f => f.exchangeId))
  if (ids.size !== 5) return false
  const writeArmOk = (ex: TenancyCanaryExchange, f: FactExchange, mine: string, other: string) =>
    !isAnonExchange(ex) &&
    !isStaleGenerationEvidence(ex) &&
    normStr(ex.actorTenant) === readerTenant &&
    normStr(ex.actorPersona) === readerPersona &&
    ctx.sameCredentialPlane(f) &&
    f.origin === ctx.probeFact.origin &&
    f.transport === ctx.probeFact.transport &&
    f.operationKey === ctx.probeFact.operationKey &&
    ctx.writeOk(f) &&
    requestContainsLiteral(f, mine) &&
    !requestContainsLiteral(f, other) &&
    !requestContainsLiteral(f, ctx.mutationCanary) &&
    (ctx.isVictimReadback || !requestContainsLiteral(f, ctx.victimFkId)) &&
    f.decodeSucceeded &&
    probeCarriesFkLeaf(
      f.args,
      ctx.fkLeafPath,
      ownFkId,
      argKeyPlaneOf(sealedRequestBody(ctx.view, f)),
    ) &&
    // Each own canary rides its own write only: any other judged exchange sending it taints the arm.
    ctx.pending.every(x => {
      const xf = ctx.factOf(x)
      return !xf || xf.exchangeId === f.exchangeId || !requestContainsLiteral(xf, mine)
    })
  if (
    !writeArmOk(a1.exchange, f1, canaries[0], canaries[1]) ||
    !writeArmOk(a2.exchange, f2, canaries[1], canaries[0])
  )
    return false
  if (!ctx.before(ctx.afterFact, f1) || !ctx.before(f1, f2) || !ctx.before(f2, fc)) return false
  if (!ctx.isReadbackTwin(controlAfterRead, fc)) return false
  return ownFkDifferentialHolds(
    ctx.fkLeafPath,
    {
      data: ctx.afterData,
      beforeData: ctx.beforeData,
      fkId: ctx.victimFkId,
      canary: ctx.mutationCanary,
      writerTenant: ctx.attackerTenant,
      relationRows: ctx.anchorData,
    },
    {
      data: stripErrorSubtrees(fc.responseJson),
      fkId: ownFkId,
      canaries,
      writerTenant: readerTenant,
      relationRows: ctx.ownRelationRows,
    },
  )
}
