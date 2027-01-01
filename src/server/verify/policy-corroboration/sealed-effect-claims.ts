/**
 * One sealed effect and every claim made on it. A proof seals one probe exchange under several oracles (`access_control`
 * and `field_scope_rls`), each its own lead; the effect is one, so it buys one review and at most one conviction, which
 * carries all those claims as a set. Pure.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import { withoutObjectSelector } from '../../core/url/lead-operation-key.ts'
import type { StoredVerificationLead } from '../../storage/repos/verification-leads.ts'
import { storedRoundOf } from '../leads/stored-sink-outranked-writer.ts'
import type { KernelInputSnapshotV1 } from '../replay/kernel-input-snapshot.ts'
import type { DeclaredRouteReader } from './declared-route-words.ts'
import type { LiveEffectWitness } from './thin-wire-effect.ts'
import { operationKeyOf } from './wire-facts.ts'

/** What one lead claims of the effect. */
export type EffectClaim = Pick<StoredVerificationLead, 'vulnClass' | 'oracle'>

/** The distinct claims of `leads`, in one order whichever lead came first. */
export function claimsOfLeads(leads: readonly EffectClaim[]): readonly EffectClaim[] {
  const distinct = new Map(
    leads.map(({ vulnClass, oracle }) => [
      JSON.stringify([vulnClass, oracle]),
      { vulnClass, oracle },
    ]),
  )
  return [...distinct].toSorted(([a], [b]) => (a < b ? -1 : 1)).map(([, claim]) => claim)
}

/**
 * The operation whose leads may share an effect. An object selector is left out: two capsules of one exchange may attest
 * its object differently.
 */
export const effectOperationOf = ({
  origin,
  operationKey,
}: Pick<StoredVerificationLead, 'origin' | 'operationKey'>): string =>
  JSON.stringify([normalizeOrigin(origin), withoutObjectSelector(operationKey)])

/**
 * The leads that are folded together. One stored script may show on many URLs, each an operation of its own, so every
 * browser execution of one origin is settled at once; `canonicalSealedEffectKeyOf` then tells them apart.
 */
export const reviewGroupOf = (
  lead: Pick<StoredVerificationLead, 'origin' | 'operationKey' | 'oracle'>,
): string =>
  lead.oracle === 'browser_exec'
    ? JSON.stringify([normalizeOrigin(lead.origin), lead.oracle])
    : effectOperationOf(lead)

/** Where a stored script enters and where it runs: the write operation, and the one declared route of the page. */
export interface StoredSinkRoute {
  readonly writeOperation: string
  readonly viewTemplate: string
}

/** `none`: the effect is no stored execution, or no single route the application declares names the page it ran on. */
export function storedSinkRouteOf(
  snapshot: KernelInputSnapshotV1,
  { kind }: Pick<LiveEffectWitness, 'kind'>,
  declaredRoute: DeclaredRouteReader,
): StoredSinkRoute | 'none' {
  const round = kind === 'stored_sink_execution' ? storedRoundOf(snapshot) : null
  const viewTemplate = round === null ? null : declaredRoute(round.view)
  if (round === null || viewTemplate === null) return 'none'
  const { write } = round
  return {
    writeOperation: effectOperationOf({
      origin: write.origin,
      operationKey: operationKeyOf(write, null),
    }),
    viewTemplate,
  }
}

/** What the host saw happen: the application's records or their disclosure, or a stored input that ran as script. */
export type SealedEffectAxis = 'state' | 'stored_sink_execution'

export function sealedEffectAxisOf({ kind }: Pick<LiveEffectWitness, 'kind'>): SealedEffectAxis {
  switch (kind) {
    case 'stored_sink_execution':
      return 'stored_sink_execution'
    case 'disclosure':
    case 'state_delta':
    case 'authority_gain':
    case 'credential_takeover':
    case 'minted_credential_reach':
      return 'state'
    default:
      return assertNever(kind, 'LiveEffectWitness')
  }
}

/**
 * The one effect a lead is argued on, whatever class or oracle it is stored under: the key both the streaming review and
 * the close deduplicate on. A batched exchange holds several operations, and one exchange may show effects of several
 * kinds (it discloses a record and changes one): each is its own question, so its own review. A stored script whose page
 * has a declared route is one question however many pages of that route, or uploads through that write, showed it.
 */
export const canonicalSealedEffectKeyOf = (
  lead: Pick<StoredVerificationLead, 'origin' | 'operationKey'>,
  effect: Pick<LiveEffectWitness, 'kind' | 'probeExchangeId'>,
  storedSink: StoredSinkRoute | 'none',
): string =>
  storedSink === 'none'
    ? JSON.stringify([effectOperationOf(lead), effect.probeExchangeId, effect.kind])
    : JSON.stringify([
        normalizeOrigin(lead.origin),
        storedSink.writeOperation,
        storedSink.viewTemplate,
        effect.kind,
      ])
