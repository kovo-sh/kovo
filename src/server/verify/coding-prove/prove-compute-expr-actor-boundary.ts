/**
 * ADMIN-TEMPLATE-PREVIEW-STAGE2 host attestation for `compute_expr` (both modes, `layer: verify`).
 *
 * The probe actor's declared privilege comes from the ONE persona-privilege resolver (`personaPrivilegeLookup`, the
 * core declared-role ladder over configured roles). Only for a `privileged` actor, the host re-sends one challenge
 * request ONCE as a declared lower-tier persona (the first configured `low` persona, else the first configured `anon`
 * persona): credential headers stripped exactly like the anonymous control, the lower persona's own broker credentials
 * injected. A same-exchange round re-sends challenge B verbatim. A stored round re-sends challenge A's store with a fresh
 * host-minted challenge in its slot: the privileged actor never sent that one, so wherever its product shows, the lower
 * tier's store was evaluated. A store that is accepted (`2xx`) or answers a same-origin Post/Redirect/Get is followed by the render read, its URL
 * remapped onto the object that store created (an overwrite route keeps its URL), as the lower persona and as the
 * privileged actor (a lower-tier submission may render only on a page the privileged actor views). The attestation is the
 * core `ActorTier` ADT (a privileged tier always carries its replay outcome), adapted to the `algebraic_eval` round's
 * actor boundary by `actorTierBoundary`. The kernel judges the raw replay (`privileged_actor_arithmetic_only`); this
 * module only attests who acted and which replay reached the wire.
 */
import {
  actorTierBoundary,
  type ActorBoundaryView,
  type ActorTier,
  type LowerTierReplay,
} from '../../core/actor-tier.ts'
import { isErr, ok, type Result } from '../../core/fx/result.ts'
import { assertNever } from '../../run-status.ts'
import {
  exchangeIsPostRedirectGet,
  foldOutcome,
  outcomeIsOk,
} from '../../kernel/support/typed-outcome.ts'
import { type HandleSwap, type ReplayFailure, sendReplay } from './prove-control-replay.ts'
import { toOutcomeOracleExchange, type ComputeExprExchange } from './prove-exchange-views.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { probeAnonReplayHeaders } from './prove-anon-replay-headers.ts'
import { swapHandleMap } from './prove-byte-parity.ts'
import { rehandleExecMints } from './prove-exec-mints.ts'
import { sendExchange } from './prove-host-dispatch.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { MathMintRecord, RoundState } from './prove-round-state.ts'
import { declaredPersonaPrivilege, personaPrivilegeLookup } from './prove-persona-privilege.ts'
import { swapRecordedWireBody } from './prove-recorded-wire-body.ts'
import { createdIdSwapsOf, remapCreatedIdUrl } from './prove-stored-created-id-remap.ts'
import {
  replayStoredRender,
  type RecordedStoredStep,
  type ReplayPatience,
} from './prove-stored-render-replay.ts'

/** The challenge delivery the lower tier replays; a stored one swaps in a fresh challenge. */
type LowerReplaySource =
  | { readonly kind: 'same_exchange'; readonly arm: RecordedProveExchange }
  | {
      readonly kind: 'stored'
      readonly store: RecordedProveExchange
      readonly render: RecordedProveExchange
      /** The recorded step the lower tier's render is paced by, and the settlement's wait beyond it. */
      readonly step: RecordedStoredStep
      readonly patience: ReplayPatience
      /** The challenge handle `store` carries, and the mint of the fresh one the lower tier stores in its place. */
      readonly exprHandle: string
      readonly mintFresh: () => MathMintRecord
    }

/** What the lower-tier replay recorded: one exchange, or a fresh challenge's store and the render reads behind it. */
type ComputeExprLowerDelivery =
  | { readonly kind: 'direct'; readonly exchange: ComputeExprExchange }
  | {
      readonly kind: 'stored'
      readonly factors: readonly [string, string]
      readonly store: ComputeExprExchange
      /** Empty unless the store was accepted or answered a Post/Redirect/Get. */
      readonly renders: readonly ComputeExprExchange[]
    }

/** A declared lower-tier persona's host-dispatched replay of a challenge delivery. */
type ComputeExprLowerReplay = LowerTierDelivery<ComputeExprLowerDelivery>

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

const COMPUTE_EXPR_COUNTER = 'coding_prove.compute_expr.actor_boundary'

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
    case 'privileged': {
      const lowerReplay = await lowerTierReplay(core, COMPUTE_EXPR_COUNTER, persona =>
        lowerDeliveryOf(core, state, persona, src),
      )
      if (lowerReplay.kind === 'replayed') {
        const { privilege, delivery } = lowerReplay.replay
        if (delivery.kind === 'stored' && delivery.renders.length > 0)
          core.onCounter?.(`${COMPUTE_EXPR_COUNTER}.${privilege}_render`)
      }
      return { kind: 'privileged', lowerReplay }
    }
    default:
      return assertNever(actorPrivilege, 'DeclaredPersonaPrivilege')
  }
}

/** A declared lower-tier persona's replay, and what it recorded. */
interface LowerTierDelivery<D> {
  readonly privilege: 'low' | 'anon'
  readonly delivery: D
}

/** What `replayAs` recorded for the declared lower-tier persona, counted under `counter`. */
export async function lowerTierReplay<D>(
  core: ProveHostCore,
  counter: string,
  replayAs: (persona: string) => Promise<Result<D, ReplayFailure>>,
): Promise<LowerTierReplay<LowerTierDelivery<D>>> {
  const lower = lowerTierPersona(core)
  if (!lower) {
    core.onCounter?.(`${counter}.no_lower_persona`)
    return { kind: 'no_lower_persona' }
  }
  // A declared lower persona whose replay never completed: the kernel fails it closed, unlike `no_lower_persona`.
  const failed = (cause: 'transport' | 'body_not_built' | 'error') => {
    core.onCounter?.(`${counter}.replay_failed.${cause}`)
    return { kind: 'replay_failed', cause } as const
  }
  let sent: Result<D, ReplayFailure>
  try {
    sent = await replayAs(lower.id)
  } catch {
    return failed('error')
  }
  if (isErr(sent)) {
    switch (sent.error.kind) {
      case 'no_answer':
        return failed('transport')
      case 'body_not_built':
        return failed('body_not_built')
      default:
        return assertNever(sent.error, 'ReplayFailure')
    }
  }
  core.onCounter?.(`${counter}.${lower.privilege}_replay`)
  return { kind: 'replayed', replay: { privilege: lower.privilege, delivery: sent.value } }
}

/** `ex` re-sent verbatim as `persona` on that persona's own credentials, its challenge handles swapped. */
export async function resendAs(
  core: ProveHostCore,
  state: RoundState,
  persona: string,
  ex: RecordedProveExchange,
  swaps: readonly HandleSwap[] = [],
): Promise<Result<RecordedProveExchange, ReplayFailure>> {
  // A sealed wire body holds the sent plaintext: name its challenges by handle again so a swap reaches them.
  const named = rehandleExecMints(state, ex.usedHandles)
  const wire = swapRecordedWireBody(ex, t => swapHandleMap(named(t), swaps)!)
  if (isErr(wire)) return wire
  const body = swapHandleMap(ex.rawRequestBody, swaps)
  return sendExchange(core, state, persona, {
    method: ex.method,
    url: swapHandleMap(ex.rawRequestUrl, swaps)!,
    headers: probeAnonReplayHeaders(core, ex).headers,
    ...(body !== undefined ? { body } : {}),
    ...wire.value,
  })
}

/** `src` re-sent as `persona`; an accepted or redirecting store is followed by its render reads. */
async function lowerDeliveryOf(
  core: ProveHostCore,
  state: RoundState,
  persona: string,
  src: LowerReplaySource,
): Promise<Result<ComputeExprLowerDelivery, ReplayFailure>> {
  const resend = (ex: RecordedProveExchange, swaps: readonly HandleSwap[] = []) =>
    resendAs(core, state, persona, ex, swaps)
  switch (src.kind) {
    case 'same_exchange': {
      const arm = await resend(src.arm)
      if (isErr(arm)) return arm
      return ok({ kind: 'direct', exchange: toOutcomeOracleExchange(arm.value) })
    }
    case 'stored': {
      const fresh = src.mintFresh()
      const stored = await resend(src.store, [[src.exprHandle, fresh.exprHandle]])
      if (isErr(stored)) return stored
      const store = stored.value
      const renders: RecordedProveExchange[] = []
      // An accepted store shows storage, not evaluation; a refusal or a login / cross-origin bounce has no render to read.
      if (outcomeIsOk(foldOutcome(store)) || exchangeIsPostRedirectGet(store)) {
        const swaps = createdIdSwapsOf(src.store, store, src.render)
        const at = {
          ...src.render,
          rawRequestUrl: remapCreatedIdUrl(src.render.rawRequestUrl, swaps),
        }
        const lower = await replayStoredRender(state, src.step, src.patience, () => resend(at))
        if (isErr(lower)) return lower
        const privileged = await sendReplay(core, state, at, [])
        if (isErr(privileged)) return privileged
        renders.push(lower.value.render, privileged.value)
      }
      return ok({
        kind: 'stored',
        factors: fresh.factors,
        store: toOutcomeOracleExchange(store),
        renders: renders.map(r => toOutcomeOracleExchange(r)),
      })
    }
    default:
      return assertNever(src, 'LowerReplaySource')
  }
}
