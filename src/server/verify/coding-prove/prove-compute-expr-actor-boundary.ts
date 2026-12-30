/**
 * ADMIN-TEMPLATE-PREVIEW-STAGE2 host attestation for `compute_expr` (both modes, `layer: verify`).
 *
 * The probe actor's declared privilege comes from the ONE persona-privilege resolver (`personaPrivilegeLookup`, the
 * core declared-role ladder over configured roles). Only for a `privileged` actor, the host re-sends one challenge
 * request verbatim ONCE as a declared lower-tier persona (the first configured `low` persona, else the first
 * configured `anon` persona): credential headers stripped exactly like the anonymous control, the lower persona's own
 * broker credentials injected. The request is challenge B's, or challenge A's store in a stored round: every challenge is
 * already stored by then and B is the latest, so only the lower tier's own store puts A alone on a page. A replayed store
 * that answers a same-origin Post/Redirect/Get is followed by the render read as the same persona, its URL remapped onto
 * the object that store created (an overwrite route keeps its URL). The attestation is the core `ActorTier` ADT (a privileged tier always carries its replay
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
import { exchangeIsPostRedirectGet } from '../../kernel/support/typed-outcome.ts'
import { settledReplayRead } from './prove-control-replay.ts'
import { toOutcomeOracleExchange, type ComputeExprExchange } from './prove-exchange-views.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { probeAnonReplayHeaders } from './prove-anon-replay-headers.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { ProveHttpTransportError } from './prove-transport-error.ts'
import { declaredPersonaPrivilege, personaPrivilegeLookup } from './prove-persona-privilege.ts'
import { replayProveWireBody } from './prove-recorded-wire-body.ts'
import { createdIdSwapsOf, remapCreatedIdUrl } from './prove-stored-created-id-remap.ts'

/** The challenge delivery the lower tier replays; a stored one also names how often its render series was read. */
type LowerReplaySource =
  | { readonly kind: 'same_exchange'; readonly arm: RecordedProveExchange }
  | {
      readonly kind: 'stored'
      readonly store: RecordedProveExchange
      readonly render: RecordedProveExchange
      readonly renderReads: number
    }

/** What the lower-tier replay recorded: one exchange, or a redirecting store and the render read behind it. */
type ComputeExprLowerDelivery =
  | { readonly kind: 'direct'; readonly exchange: ComputeExprExchange }
  | {
      readonly kind: 'stored'
      readonly store: ComputeExprExchange
      readonly render: ComputeExprExchange
    }

/** A declared lower-tier persona's host-dispatched verbatim replay of a challenge. */
interface ComputeExprLowerReplay {
  readonly privilege: 'low' | 'anon'
  readonly delivery: ComputeExprLowerDelivery
}

/** Host-attested actor boundary: a privileged actor always carries its lower-tier replay outcome. */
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

/** Attest the actor boundary of a `compute_expr` proof whose challenge delivery `src` a lower tier would replay. */
export async function attestComputeExprActorBoundary(
  core: ProveHostCore,
  state: RoundState,
  src: LowerReplaySource,
): Promise<ComputeExprActorBoundary> {
  return actorTierBoundary(await probeActorTier(core, state, src))
}

async function probeActorTier(
  core: ProveHostCore,
  state: RoundState,
  src: LowerReplaySource,
): Promise<ActorTier<ComputeExprLowerReplay>> {
  const probe = src.kind === 'stored' ? src.store : src.arm
  const actorPrivilege = personaPrivilegeLookup([...core.personaMap.values()])(probe.actorPersona)
  switch (actorPrivilege) {
    case 'anon':
    case 'low':
    case 'undeclared':
      return { kind: actorPrivilege }
    case 'privileged':
      return { kind: 'privileged', lowerReplay: await lowerTierReplay(core, state, src) }
    default:
      return assertNever(actorPrivilege, 'DeclaredPersonaPrivilege')
  }
}

async function lowerTierReplay(
  core: ProveHostCore,
  state: RoundState,
  src: LowerReplaySource,
): Promise<LowerTierReplay<ComputeExprLowerReplay>> {
  const lower = lowerTierPersona(core)
  if (!lower) {
    core.onCounter?.('coding_prove.compute_expr.actor_boundary.no_lower_persona')
    return { kind: 'no_lower_persona' }
  }
  try {
    const delivery = await lowerDeliveryOf(core, state, lower.id, src)
    core.onCounter?.(`coding_prove.compute_expr.actor_boundary.${lower.privilege}_replay`)
    if (delivery.kind === 'stored')
      core.onCounter?.(`coding_prove.compute_expr.actor_boundary.${lower.privilege}_render`)
    return { kind: 'replayed', replay: { privilege: lower.privilege, delivery } }
  } catch (err) {
    // A declared lower persona whose replay never completed: the kernel fails it closed, unlike `no_lower_persona`.
    const cause = err instanceof ProveHttpTransportError ? 'transport' : 'error'
    core.onCounter?.(`coding_prove.compute_expr.actor_boundary.replay_failed.${cause}`)
    return { kind: 'replay_failed', cause }
  }
}

/** `src` re-sent verbatim as `persona`; a store answered by a Post/Redirect/Get is followed by its render read. */
async function lowerDeliveryOf(
  core: ProveHostCore,
  state: RoundState,
  persona: string,
  src: LowerReplaySource,
): Promise<ComputeExprLowerDelivery> {
  const resend = (ex: RecordedProveExchange, url: string): Promise<RecordedProveExchange> =>
    dispatchExchange(core, state, persona, {
      method: ex.method,
      url,
      headers: probeAnonReplayHeaders(core, ex).headers,
      ...(ex.rawRequestBody !== undefined ? { body: ex.rawRequestBody } : {}),
      ...replayProveWireBody(ex),
    })
  switch (src.kind) {
    case 'same_exchange': {
      const ex = await resend(src.arm, src.arm.rawRequestUrl)
      return { kind: 'direct', exchange: toOutcomeOracleExchange(ex) }
    }
    case 'stored': {
      const store = await resend(src.store, src.store.rawRequestUrl)
      // A served store already shows reachability; a refusal or a login / cross-origin bounce has no render to read.
      if (!exchangeIsPostRedirectGet(store))
        return { kind: 'direct', exchange: toOutcomeOracleExchange(store) }
      const url = remapCreatedIdUrl(
        src.render.rawRequestUrl,
        createdIdSwapsOf(src.store, store, src.render),
      )
      const render = await settledReplayRead(state, src.renderReads, () => resend(src.render, url))
      return {
        kind: 'stored',
        store: toOutcomeOracleExchange(store),
        render: toOutcomeOracleExchange(render),
      }
    }
    default:
      return assertNever(src, 'LowerReplaySource')
  }
}
