/**
 * Host re-fetch of a schema document the run already knows (`layer: verify`, host replay only; the untouched kernel
 * judges). A `self_role_grant` or `authority_twin_mass_assign` round that fetched no restricting schema still has a
 * premise when the run recorded one before anything was written (`knownRestrictingSchemaOf`), whatever source line its
 * params cite. The host re-sends that
 * recorded `GET` as the persona that read it, so the round shows the document the target serves now; custody stays with
 * the run-wide rule (`schemaRunCustodyOf`): a body that differs from the pre-write read proves nothing.
 */
import { headerCI } from '../../core/http/header-read.ts'
import type { JsonPath } from '../../kernel/oracles/protocol-state-helpers.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import { roundHostOrder } from './prove-host-order.ts'
import { knownRestrictingSchemaOf, sourceMassAssignPremise } from './prove-mass-assign-premise.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'

/** Live counter: the round's restriction schema came from a host re-fetch (`_failed.<error>`: the re-send threw). */
const SCHEMA_REFETCHED = 'coding_prove.self_grant.schema_refetched'

/**
 * Re-send the run's known restricting schema `GET` into the round, unless the round already carries its own premise.
 * `opId` is the probe's decoded operation id (`''` for a path-addressed probe).
 */
export async function refetchKnownSchema(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
  fieldPath: JsonPath,
  opId = '',
): Promise<void> {
  const own = sourceMassAssignPremise({
    ...{ core, exchanges: state.exchanges, probe, fieldPath, opId },
    hostOrder: id => roundHostOrder(state, id),
  })
  if (own.kind === 'resolved') return
  const known = knownRestrictingSchemaOf(core, probe, fieldPath, opId)
  if (known === null) return
  const accept = headerCI(known.requestHeaders, 'accept')
  try {
    await dispatchExchange(core, state, known.actor ?? ANONYMOUS_PERSONA, {
      method: known.method,
      url: `${known.origin}${known.pathAndQuery}`,
      ...(accept ? { headers: { accept } } : {}),
    })
    core.onCounter?.(SCHEMA_REFETCHED)
  } catch (err) {
    // The round then settles on the premise gap it already had; the counter names why no document was added.
    core.onCounter?.(`${SCHEMA_REFETCHED}_failed.${err instanceof Error ? err.name : 'error'}`)
  }
}
