/**
 * What a probe's answer, or a later read of what its write brought there, discloses of another principal's: the `disclosure`
 * witnesses of the thin wire (`thin-wire-effect.ts`). Pure over the sealed facts; any doubt is `null`.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import type {
  DisclosureBearing,
  MintCarrier,
  SealedEffectWitness,
} from '../../core/ports/sealed-effect-witness.ts'
import { foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { counterpartyWitnessOf } from './counterparty-witness.ts'
import { opaqueMintCarrierOf } from './opaque-mint-carrier.ts'
import { sentTextOf, showsMint } from './probe-only-mints.ts'
import { anchorAddressingOf } from './prober-recipient.ts'
import {
  carriesCounterpartyMint,
  counterpartyMintsOf,
  readWindowsOf,
  type ReadWindow,
} from './readback-delta.ts'
import { redirectAcknowledgesWrite } from './redirect-acknowledgement.ts'
import { replaysEarlierAnswer } from './replay-provenance.ts'
import {
  leafCarries,
  mintsOf,
  ownDataHandlesOf,
  publicServeRefutes,
  responseLeavesOf,
  stateLeavesOf,
  statesDataFreeRefusal,
  type StateReading,
} from './wire-facts.ts'

export type DisclosureWitness = Extract<SealedEffectWitness, { kind: 'disclosure' }>

/**
 * The status alone may stand for a landed probe: a `2xx`, or the redirect of a landed form write (`redirectAcknowledgesWrite`).
 * Any other redirect (a cross-origin hop, a canonical-path move answered before routing) needs a readback or a sensor's mutation.
 */
export const acknowledgesProbe = (probe: KisFact): boolean =>
  outcomeIsOk(foldStatus(probe.status)) || redirectAcknowledgesWrite(probe)

/**
 * The whole served body of a `2xx` as a disclosure; `null`: cut, without a leaf, or undecodable bytes in which nothing
 * attests another principal's data. A claim outside the anonymous veto never rests on whose object was served, so the mints
 * its decoded leaves carry are not classified.
 */
export function disclosureOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): DisclosureWitness | null {
  if (!outcomeIsOk(foldStatus(probe.status)) || carriesBrokerCutMark(probe.responseHeaders))
    return null
  const witness = (mint: DisclosureBearing['mint'], carrier: MintCarrier): DisclosureWitness => ({
    kind: 'disclosure',
    probeExchangeId: probe.exchangeId,
    bearing: { kind: 'principal', mint },
    carrier,
  })
  const projected = responseLeavesOf(probe)
  const leaves = projected.kind === 'json' || projected.kind === 'markup' ? projected.leaves : null
  const decoded =
    leaves === null || leaves.size === 0
      ? null
      : witness(publicServeRefutes(snapshot) ? disclosedMintOf(snapshot, probe, leaves) : 'none', {
          kind: 'decoded_leaves',
          leafCount: leaves.size,
        })
  if (decoded?.bearing.mint === 'counterparty') return decoded
  // The text projection of a binary body may show no mint, or only the actor's own, beside bytes that hold another's.
  const opaque = opaqueMintCarrierOf(snapshot, probe)
  return opaque === null ? decoded : witness('counterparty', opaque)
}

/** Whose host mint the body carries. */
function disclosedMintOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  leaves: ReadonlyMap<string, string>,
): DisclosureBearing['mint'] {
  if (carriesCounterpartyMint(snapshot, probe, leaves)) return 'counterparty'
  const isOwn = [...mintsOf(snapshot, probe)].some(
    ([v, c]) => c === 'own' && leafCarries(leaves, v),
  )
  return isOwn ? 'own' : 'none'
}

/**
 * The leaves of `read` are the words of a refusal (GraphQL `200` + `errors[]`, a typed `FORBIDDEN` envelope): no data was
 * served. One that names another principal's host mint still discloses it; a bearing of `none` may not have asked.
 */
export function disclosesRefusalAlone(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  { carrier }: Pick<DisclosureWitness, 'carrier'>,
): boolean {
  if (carrier.kind !== 'decoded_leaves' || !statesDataFreeRefusal(probe)) return false
  const shown = responseLeavesOf(probe)
  return (
    (shown.kind === 'json' || shown.kind === 'markup') &&
    !carriesCounterpartyMint(snapshot, probe, shown.leaves)
  )
}

/** Whether the owner's anchor write settles that the object was addressed to the prober; a serial match is the reviewer's. */
export function anchorNamesProber(snapshot: KernelInputSnapshotV1, probe: KisFact): boolean {
  const addressing = anchorAddressingOf(snapshot, probe)
  switch (addressing.kind) {
    case 'addressed':
      return true
    case 'ambiguous_serial':
    case 'unaddressed':
      return false
    default:
      return assertNever(addressing, 'AnchorAddressing')
  }
}

/**
 * The answer of a non-read (a `POST` search, an RPC call) as a disclosure, only where it carries another principal's host
 * mint the request never sent. An answer addressed to the prober stays a bare acknowledgement: being named never vetoes
 * a write (`isAddressedToProber`). So does the stored answer of another principal's earlier write (`replaysEarlierAnswer`):
 * this request ran nothing.
 */
export function leakedMintOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): DisclosureWitness | null {
  const answered = disclosureOf(snapshot, probe)
  return answered?.bearing.mint === 'counterparty' &&
    !anchorNamesProber(snapshot, probe) &&
    !replaysEarlierAnswer(snapshot, probe)
    ? answered
    : null
}

/** The leaves `after` shows, when it carries a counterparty mint only the probe can have brought there; else `null`. */
function inducedLeavesOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  { befores, before, after, between, precedes }: ReadWindow,
): ReadonlyMap<string, string> | null {
  if (between.length > 0 || after.actorPersona !== probe.actorPersona) return null
  const wholeTextOf = (f: KisFact): StateReading['kind'] =>
    outcomeIsOk(foldStatus(f.status)) && f.responseBinary === undefined
      ? stateLeavesOf(f).kind
      : 'unread'
  // Only a state can show that the mint was not there yet; an error that names it after the write still discloses it.
  if (wholeTextOf(before) !== 'state' || wholeTextOf(after) === 'unread') return null
  const shown = responseLeavesOf(after)
  if (shown.kind !== 'json' && shown.kind !== 'markup') return null
  const own = ownDataHandlesOf(snapshot, probe)
  // Whatever the prober sent before it read the mint back; a request that cannot be read whole may have held it.
  const sent = snapshot.facts
    .filter(f => f === probe || (own.has(f.actorPersona ?? '') && !precedes(after, f)))
    .map(sentTextOf)
  const isFresh = (mint: string): boolean => {
    const folded = mint.toLowerCase()
    return (
      !befores.some(f => showsMint(f, folded)) &&
      sent.every(text => text !== null && !text.includes(folded))
    )
  }
  return counterpartyMintsOf(snapshot, after, shown.leaves).some(isFresh) ? shown.leaves : null
}

/**
 * Another principal's data that a write brought into the prober's own view (an import of a file that is not its own): its
 * read of one target shows a counterparty mint after the write that no earlier read of it showed and the prober never
 * sent. Any other write between the two reads, or an answer the write itself may not have earned, is `null`.
 */
export function writeInducedDisclosureOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): DisclosureWitness | null {
  if (!publicServeRefutes(snapshot) || !acknowledgesProbe(probe)) return null
  if (anchorNamesProber(snapshot, probe) || replaysEarlierAnswer(snapshot, probe)) return null
  for (const window of readWindowsOf(snapshot, probe)) {
    const leaves = inducedLeavesOf(snapshot, probe, window)
    if (leaves !== null)
      return {
        kind: 'disclosure',
        probeExchangeId: probe.exchangeId,
        bearing: { kind: 'principal', mint: 'counterparty' },
        carrier: { kind: 'later_read_leaves', leafCount: leaves.size },
      }
  }
  return null
}

/**
 * What attests that the disclosure of an access-control claim, a missing-authentication one included, is another
 * principal's data: its mint, or another recorded exchange (`counterparty-witness.ts`). `null`: nothing does, the body holds
 * the prober's own mint, or the owner addressed the object to the prober.
 */
export function disclosureAttestationOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  isMintKnown: boolean,
): 'mint' | 'witness' | null {
  if (anchorNamesProber(snapshot, probe)) return null
  if (isMintKnown) return 'mint'
  const shown = responseLeavesOf(probe)
  const mint =
    shown.kind === 'json' || shown.kind === 'markup'
      ? disclosedMintOf(snapshot, probe, shown.leaves)
      : 'none'
  switch (mint) {
    case 'own':
      return null
    case 'counterparty':
      return 'mint'
    case 'none':
      return counterpartyWitnessOf(snapshot, probe) === null ? null : 'witness'
    default:
      return assertNever(mint, 'DisclosureMint')
  }
}
