/**
 * One sealed effect and every claim made on it. A proof seals one probe exchange under several oracles (`access_control`
 * and `field_scope_rls`), each its own lead; the effect is one, so it buys one review and at most one conviction, which
 * carries all those claims as a set. Pure.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import { withoutObjectSelector } from '../../core/url/lead-operation-key.ts'
import type { StoredVerificationLead } from '../../storage/repos/verification-leads.ts'
import { tryParseJson } from '../coding-prove/support/json-leaves.ts'
import { storedRoundOf, type StoredRound } from '../leads/stored-sink-outranked-writer.ts'
import type { KernelInputSnapshotV1 } from '../replay/kernel-input-snapshot.ts'
import type { DeclaredRouteReader } from './declared-route-words.ts'
import { sentLeavesOf } from './record-id-handover.ts'
import type { LiveEffectWitness } from './thin-wire-effect.ts'
import type { WitnessedEffect } from './verdict-facts-shared.ts'
import { isOwnAnswer, operationKeyOf } from './wire-facts.ts'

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

/** Where a stored script enters and where it runs: the write operation, its input, and the one declared route of the page. */
export interface StoredSinkRoute {
  readonly writeOperation: string
  /** The key paths of every argument that carried the script: one write may take both intended markup and plain text. */
  readonly inputFields: readonly string[]
  readonly viewTemplate: string
}

/**
 * The arguments of the write that carry the host's own nonce, so the script. `null`: the host cannot tell (an unreadable
 * body, a script sent outside the arguments, or a field that is itself a JSON document with fields of its own).
 */
function inputFieldsOf({ request, write }: StoredRound): readonly string[] | null {
  const { nonce } = request.sinkCustody.mint
  const carriers = (sentLeavesOf(write) ?? []).filter(([, value]) => String(value).includes(nonce))
  return carriers.length === 0 ||
    carriers.some(([, value]) => tryParseJson(String(value)) !== undefined)
    ? null
    : carriers.map(([path]) => JSON.stringify(path)).toSorted()
}

/**
 * `none`: the effect is no stored execution, no single route the application declares names the page it ran on, or the
 * host cannot tell which input carried the script.
 */
export function storedSinkRouteOf(
  snapshot: KernelInputSnapshotV1,
  { kind }: Pick<LiveEffectWitness, 'kind'>,
  declaredRoute: DeclaredRouteReader,
): StoredSinkRoute | 'none' {
  const round = kind === 'stored_sink_execution' ? storedRoundOf(snapshot) : null
  const viewTemplate = round === null ? null : declaredRoute(round.view)
  const inputFields = round === null ? null : inputFieldsOf(round)
  if (round === null || viewTemplate === null || inputFields === null) return 'none'
  const { write } = round
  return {
    writeOperation: effectOperationOf({
      origin: write.origin,
      operationKey: operationKeyOf(write, null),
    }),
    inputFields,
    viewTemplate,
  }
}

/**
 * What the sealed witness can back (`valueConvicts`). A disclosure in the probe's own answer shows data served and nothing
 * written, whatever its method says. One that a later read or a delivery shows rests on what the request did, so it
 * attests a write as well.
 */
export function sealedEffectAxisOf(effect: LiveEffectWitness): WitnessedEffect {
  switch (effect.kind) {
    case 'stored_sink_execution':
      return 'stored_sink_execution'
    case 'disclosure':
      return isOwnAnswer(effect.carrier) ? 'disclosure' : 'state'
    case 'state_delta':
    case 'authority_gain':
    case 'credential_takeover':
    case 'minted_credential_reach':
      return 'state'
    default:
      return assertNever(effect, 'LiveEffectWitness')
  }
}

/**
 * The one effect a lead is argued on, whatever class or oracle it is stored under: the key both the streaming review and
 * the close deduplicate on. A batched exchange holds several operations, and one exchange may show effects of several
 * kinds (it discloses a record and changes one): each is its own question, so its own review. A stored script whose page
 * has a declared route is one question however many pages of that route, or uploads through that input of that write, showed
 * it; another input of the same write is another question.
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
        storedSink.inputFields,
        storedSink.viewTemplate,
        effect.kind,
      ])
