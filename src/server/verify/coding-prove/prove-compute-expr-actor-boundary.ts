/**
 * ADMIN-TEMPLATE-PREVIEW-STAGE2 host attestation for `compute_expr` (both modes, `layer: verify`).
 *
 * The probe actor's declared privilege comes from the ONE persona-privilege resolver (`personaPrivilegeLookup`, the
 * core declared-role ladder over configured roles). Only for a `privileged` actor, the host re-sends the challenge-B
 * (store) request verbatim ONCE as a declared lower-tier persona (the first configured `low` persona, else the first
 * configured `anon` persona): credential headers stripped exactly like the anonymous control, the lower persona's own
 * broker credentials injected. The attestation is the core `ActorTier` ADT (a privileged tier always carries its replay
 * outcome), adapted to the `algebraic_eval` round's actor boundary by `actorTierBoundary`. The kernel judges the raw
 * replay (`privileged_actor_arithmetic_only`); this module only attests who acted and which replay reached the wire.
 */
import {
  actorTierBoundary,
  type ActorBoundaryView,
  type ActorTier,
  type LowerTierReplay,
} from '../../core/actor-tier.ts'
import { assertNever } from '../../run-status.ts'
import { toOutcomeOracleExchange, type ComputeExprExchange } from './prove-exchange-views.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { probeAnonReplayHeaders } from './prove-anon-replay-headers.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { ProveHttpTransportError } from './prove-transport-error.ts'
import { declaredPersonaPrivilege, personaPrivilegeLookup } from './prove-persona-privilege.ts'
import { replayProveWireBody } from './prove-recorded-wire-body.ts'

/** A declared lower-tier persona's host-dispatched verbatim replay of the challenge-B (store) request. */
interface ComputeExprLowerReplay {
  readonly privilege: 'low' | 'anon'
  readonly exchange: ComputeExprExchange
}

/** Host-attested actor boundary: `lowerReplay` is non-null only for a privileged actor whose replay reached the wire. */
export type ComputeExprActorBoundary = ActorBoundaryView<ComputeExprLowerReplay>

/** The configured lower-tier persona whose replay witnesses the boundary: a declared `low` one first, else `anon`. */
function lowerTierPersona(core: ProveHostCore): { id: string; privilege: 'low' | 'anon' } | null {
  const personas = [...core.personaMap.values()]
  for (const tier of ['low', 'anon'] as const) {
    const p = personas.find(q => declaredPersonaPrivilege(q) === tier)
    if (p) return { id: p.id, privilege: tier }
  }
  return null
}

/** Attest the actor boundary of a `compute_expr` proof whose challenge-B (store) request is `probe`. */
export async function attestComputeExprActorBoundary(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
): Promise<ComputeExprActorBoundary> {
  return actorTierBoundary(await probeActorTier(core, state, probe))
}

async function probeActorTier(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
): Promise<ActorTier<ComputeExprLowerReplay>> {
  const actorPrivilege = personaPrivilegeLookup([...core.personaMap.values()])(probe.actorPersona)
  switch (actorPrivilege) {
    case 'anon':
    case 'low':
    case 'undeclared':
      return { kind: actorPrivilege }
    case 'privileged':
      return { kind: 'privileged', lowerReplay: await lowerTierReplay(core, state, probe) }
    default:
      return assertNever(actorPrivilege, 'DeclaredPersonaPrivilege')
  }
}

async function lowerTierReplay(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
): Promise<LowerTierReplay<ComputeExprLowerReplay>> {
  const lower = lowerTierPersona(core)
  if (!lower) {
    core.onCounter?.('coding_prove.compute_expr.actor_boundary.no_lower_persona')
    return { kind: 'no_lower_persona' }
  }
  const { headers } = probeAnonReplayHeaders(core, probe)
  try {
    const ex = await dispatchExchange(core, state, lower.id, {
      method: probe.method,
      url: probe.rawRequestUrl,
      headers,
      ...(probe.rawRequestBody !== undefined ? { body: probe.rawRequestBody } : {}),
      ...replayProveWireBody(probe),
    })
    core.onCounter?.(`coding_prove.compute_expr.actor_boundary.${lower.privilege}_replay`)
    return {
      kind: 'replayed',
      replay: { privilege: lower.privilege, exchange: toOutcomeOracleExchange(ex) },
    }
  } catch (err) {
    // The kernel keeps the verdict unchanged without a replay; the dropped wire write is counted, never silent.
    const cause = err instanceof ProveHttpTransportError ? 'transport' : 'error'
    core.onCounter?.(`coding_prove.compute_expr.actor_boundary.replay_failed.${cause}`)
    return { kind: 'replay_failed', cause }
  }
}
