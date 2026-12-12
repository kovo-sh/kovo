/**
 * ADMIN-TEMPLATE-PREVIEW-STAGE2 host attestation for `compute_expr` (both modes, `layer: verify`).
 *
 * The probe actor's declared privilege comes from the ONE persona-privilege resolver (`personaPrivilegeLookup`, the
 * core declared-role ladder over configured roles). Only for a `privileged` actor, the host re-sends the challenge-B
 * (store) request verbatim ONCE as a declared lower-tier persona (the first configured `low` persona, else the first
 * configured `anon` persona): credential headers stripped exactly like the anonymous control, the lower persona's own
 * broker credentials injected. The kernel judges the raw replay (`privileged_actor_arithmetic_only`); this module only
 * attests who acted and which replay reached the wire.
 */
import { attestedAnonReplayHeaders } from '../../boundary/transport/broker-request-send.ts'
import type {
  ComputeExprActorBoundary,
  ComputeExprLowerReplay,
} from '../../kernel/oracles/compute-expr.ts'
import { AUTH_OR_BYPASS_HEADER_RE } from '../../proof-kernel/reflection.ts'
import { toOutcomeOracleExchange } from './prove-exchange-views.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { ProveHttpTransportError } from './prove-transport-error.ts'
import { declaredPersonaPrivilege, personaPrivilegeLookup } from './prove-persona-privilege.ts'
import { replayProveWireBody } from './prove-wire-body.ts'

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
  const actorPrivilege = personaPrivilegeLookup([...core.personaMap.values()])(probe.actorPersona)
  if (actorPrivilege !== 'privileged') return { actorPrivilege, lowerReplay: null }
  const lower = lowerTierPersona(core)
  if (!lower) {
    core.onCounter?.('coding_prove.compute_expr.actor_boundary.no_lower_persona')
    return { actorPrivilege, lowerReplay: null }
  }
  return { actorPrivilege, lowerReplay: await replayAsLowerTier(core, state, probe, lower) }
}

async function replayAsLowerTier(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
  lower: { id: string; privilege: 'low' | 'anon' },
): Promise<ComputeExprLowerReplay | null> {
  const fact = evidenceFactLog(core.evidence)?.getExchange(probe.exchangeId)
  const { headers } = attestedAnonReplayHeaders(
    probe.requestHeaders,
    fact,
    AUTH_OR_BYPASS_HEADER_RE,
  )
  try {
    const ex = await dispatchExchange(core, state, lower.id, {
      method: probe.method,
      url: probe.rawRequestUrl,
      headers,
      ...(probe.rawRequestBody !== undefined ? { body: probe.rawRequestBody } : {}),
      ...replayProveWireBody(probe),
    })
    core.onCounter?.(`coding_prove.compute_expr.actor_boundary.${lower.privilege}_replay`)
    return { privilege: lower.privilege, exchange: toOutcomeOracleExchange(ex) }
  } catch (err) {
    // The kernel keeps the verdict unchanged without a replay; the dropped wire write is counted, never silent.
    const kind = err instanceof ProveHttpTransportError ? 'transport' : 'error'
    core.onCounter?.(`coding_prove.compute_expr.actor_boundary.replay_failed.${kind}`)
    return null
  }
}
