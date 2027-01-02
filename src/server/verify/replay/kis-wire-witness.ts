/**
 * Host witness codec of the persisted wire arms (`header_contract` and `economic_conservation` capsules): capture keeps a
 * witness as plain `KisWireWitness` data and drops the symbol-keyed seal; hydrate re-mints the witness and re-seals the arm.
 */
import { createHostVerifiedExchangeWitness } from '../../kernel/index.ts'
import type { HostVerifiedExchangeWitness } from '../../kernel/support/host-exchange-witness.ts'
import { sealWitnessedWireExchange, type WitnessedWireExchange } from '../../kernel/wire-leaves.ts'
import type { KisWireExchange, KisWireWitness } from './kernel-input-snapshot.ts'
import { kisCapturedArmIdentityOf } from './kis-arm-identity.ts'
import { isRec, isStr } from './kis-capsule-arms.ts'

export const kisWireWitness = (w: HostVerifiedExchangeWitness): KisWireWitness => ({
  signedExchangeId: w.signedExchangeId,
  verifiedBy: w.verifiedBy,
  ...(w.contentDigest !== undefined ? { contentDigest: w.contentDigest } : {}),
})
/**
 * Own enumerable fields only: the symbol-keyed seal digest and witness brand are dropped (hydrate re-mints them). The
 * arm's identity is recorded explicitly (systemic-7f3a7c1298: a live arm with none is `fact_log_unbound`, never legacy).
 */
export const kisWireExchange = (e: WitnessedWireExchange): KisWireExchange => ({
  ...e,
  hostWitness: kisWireWitness(e.hostWitness),
  ...kisCapturedArmIdentityOf(e),
})
/** Re-mint a persisted host witness brand (the capsule is host-written evidence); `null` when it is not re-mintable. */
export function remintWireWitness(w: unknown): HostVerifiedExchangeWitness | null {
  if (!isRec(w) || !isStr(w.signedExchangeId) || !isStr(w.verifiedBy)) return null
  try {
    return createHostVerifiedExchangeWitness(
      w.signedExchangeId,
      w.verifiedBy as KisWireWitness['verifiedBy'],
      isStr(w.contentDigest) ? w.contentDigest : undefined,
    )
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
}
/** A parsed capsule's witness (the parse gate refused every non-re-mintable one, so this never throws for one). */
export function remintedWitness(w: KisWireWitness): HostVerifiedExchangeWitness {
  const minted = remintWireWitness(w)
  if (minted === null) throw new TypeError('kis: host witness is not re-mintable')
  return minted
}
/**
 * The kernel's witnessed wire exchange carries no arm identity (the seal never reads one): the capsule records it
 * version-gated, and the re-sealed kernel exchange is exactly the live one.
 */
export const resealWireExchange = ({
  armIdentity: _recorded,
  ...e
}: KisWireExchange): WitnessedWireExchange =>
  sealWitnessedWireExchange({ ...e, hostWitness: remintedWitness(e.hostWitness) })
/** Parse gate: every arm (and the browser witness) of a persisted header-contract capsule carries a re-mintable witness. */
export function headerContractRemintable(h: Record<string, unknown>): boolean {
  const arms =
    h.mode === 'open_redirect'
      ? [h.variantProbe, h.benignControl, ...(Array.isArray(h.transcript) ? h.transcript : [null])]
      : [h.victimRead, h.anonControl]
  const witness = [h.browserExecWitness, h.browserNavWitness].filter(
    w => w !== null && w !== undefined,
  )
  return [...arms, ...witness].every(e => isRec(e) && remintWireWitness(e.hostWitness) !== null)
}
