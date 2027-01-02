/**
 * `kovo.coldRestart()` (`layer: verify`): the host stops and starts the app of the proof round's own fork, database kept,
 * so a revocation proof (`oracles/temporal_revocation.candidate.ts`) can show that one held only in the app's memory is forgotten.
 *
 *  - {@link coldRestartRound}: the script's call. It restarts only a fork this round owns, once, and records the host's own
 *    attestation on the round's fork ledger, stamped on the clock that stamps the round's requests. A template clone has no
 *    container to restart: the call raises what the round needs of its fork, and the runner replays the round on one that
 *    has (`prove-round-replay.ts` `independent_boot`).
 *  - {@link temporalRestartBoundaryOf}: the boundary the settlement cites for a restarted round. A round whose restart did
 *    not finish, or that lacks an arm of the boundary, is refused: it never settles as if no restart had happened.
 *
 * Neither is a verdict: the kernel's cold-restart gate judges the order, the surfaces and the credentials of every arm.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { entropyServes } from '../../core/ports/fork-entropy.ts'
import type { ForkColdRestartOutcome } from '../../core/ports/fork-entropy.ts'
import type { TemporalRestartBoundary } from '../../kernel/index.ts'
import { forkMisuse } from './prove-auto-fork.ts'
import { heldForForkWait } from './prove-fork-checkout.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { nextHostTick, roundHostOrder } from './prove-host-order.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RoundState } from './prove-round-state.ts'
import { plansFork } from './prove-round-universe-machine.ts'
import { temporalSurfaceOf } from './prove-temporal-diff-synthesis.ts'

const COUNTER = 'coding_prove.cold_restart'
const USAGE =
  'await kovo.coldRestart() on a lab fork, once, after the revoked credential was refused, in a proof that names no ' +
  'oracle or names temporal_revocation --mode same_surface_reuse'

const refusal = (problem: string) =>
  forkMisuse('kovo.coldRestart', `fork_unavailable — ${problem}`, USAGE, 'fork_unavailable')

/** Why the port restarted nothing the round can cite. */
function unfinishedText(out: Exclude<ForkColdRestartOutcome, { kind: 'restarted' }>): string {
  switch (out.kind) {
    case 'unsupported':
      return out.reason === 'shared_network'
        ? `this fork cannot be restarted: ${out.containers.join(', ')} would lose the network shared with its app`
        : `this fork cannot be restarted (${out.reason})`
    case 'failed':
      return `the restart failed (${out.stage}): ${out.detail}`
    case 'aborted':
      return `the restart was aborted: ${out.detail}`
    default:
      return assertNever(out, 'ForkColdRestartOutcome')
  }
}

/** Restart the app of the round's fork (module doc). `settles`: the round names no oracle, or one whose mode cites a restart. */
export async function coldRestartRound(
  core: Pick<ProveHostCore, 'onCounter'>,
  state: RoundState,
  settles: boolean,
): Promise<void> {
  const ledger = state.fork
  if (state.explore || !settles)
    throw forkMisuse(
      'kovo.coldRestart',
      'an explore round, or a proof of another oracle, cites no restart',
      USAGE,
    )
  if (ledger.coldRestart.kind !== 'none')
    throw forkMisuse('kovo.coldRestart', 'the round already restarted its fork', USAGE)
  const { universe } = ledger
  if (universe.kind === 'uncommitted' && plansFork(universe.plan))
    throw forkMisuse('kovo.coldRestart', 'the round sent no request yet', USAGE)
  if (universe.kind !== 'prove_auto_fork') {
    core.onCounter?.(`${COUNTER}.no_fork`)
    throw refusal('the round runs on no fork of its own, and the live target is never restarted')
  }
  const { fork } = universe
  if (!entropyServes(fork.entropy, { kind: 'cold_restart_container' })) {
    ledger.boot = 'restartable_container'
    core.onCounter?.(`${COUNTER}.outgrew_fork`)
    throw refusal('this fork has no container of its own to restart; the round needs one that has')
  }
  // What stands if the port throws or the round ends first: such a round never settles.
  ledger.coldRestart = { kind: 'unfinished', detail: 'the restart did not finish' }
  const sentOrder = nextHostTick(state)
  const out = await heldForForkWait(core, state, () =>
    fork.coldRestart(effectiveRoundSignal(state.signal)),
  )
  const doneOrder = nextHostTick(state)
  if (out.kind !== 'restarted') {
    const detail = unfinishedText(out)
    ledger.coldRestart = { kind: 'unfinished', detail }
    core.onCounter?.(`${COUNTER}.${out.kind}`)
    throw refusal(detail)
  }
  ledger.coldRestart = {
    kind: 'restarted',
    attestation: Object.freeze({
      kind: 'host_cold_restart',
      preBootEpoch: out.before.bootId,
      postBootEpoch: out.after.bootId,
      ...{ sentOrder, doneOrder },
    }),
  }
  core.onCounter?.(`${COUNTER}.restarted`)
}

/** The arms of a restarted round its script tags by name. */
type UnrevokedRole = 'unrevokedBefore' | 'unrevokedAfter'

type TemporalRestartArms =
  | { readonly kind: 'none' }
  | { readonly kind: 'bound'; readonly boundary: TemporalRestartBoundary<RecordedProveExchange> }
  | {
      readonly kind: 'refused'
      readonly code: 'temporal_cold_restart_unfinished' | 'missing_temporal_revocation_arms'
      readonly hint: string
    }

const BOUNDARY_USAGE =
  'before await kovo.coldRestart(), read the replayed URL as the revoked user (refused) and ' +
  "kovo.control('unrevokedBefore', ...) as another signed-in user; after it, " +
  "kovo.control('unrevokedAfter', ...) with that user's same read, which anonControl sends too"

/**
 * The restart boundary of the round (module doc). `postRevokeRefusal` needs no tag: it is the last time the replay's
 * persona sent the replay's request between the revocation and the restart.
 */
export function temporalRestartBoundaryOf(
  state: RoundState,
  { revoke, replay }: Readonly<Record<'revoke' | 'replay', RecordedProveExchange>>,
  armOf: (role: UnrevokedRole) => RecordedProveExchange | undefined,
): TemporalRestartArms {
  const { coldRestart } = state.fork
  switch (coldRestart.kind) {
    case 'none':
      return coldRestart
    case 'unfinished':
      return {
        kind: 'refused',
        code: 'temporal_cold_restart_unfinished',
        hint: `kovo.coldRestart() left the target in an unknown state: ${coldRestart.detail}`,
      }
    case 'restarted':
      break
    default:
      return assertNever(coldRestart, 'RoundColdRestart')
  }
  const { attestation: restart } = coldRestart
  const doneBefore = (e: RecordedProveExchange): boolean => {
    const { doneOrder } = roundHostOrder(state, e.exchangeId)
    return doneOrder !== null && doneOrder < restart.sentOrder
  }
  const postRevokeRefusal = state.exchanges
    .filter(
      e =>
        e.seq > revoke.seq &&
        e.actorPersona === replay.actorPersona &&
        temporalSurfaceOf(e) === temporalSurfaceOf(replay) &&
        e.rawRequestBody === replay.rawRequestBody &&
        doneBefore(e),
    )
    .sort((a, b) => a.seq - b.seq)
    .at(-1)
  const [unrevokedBefore, unrevokedAfter] = [armOf('unrevokedBefore'), armOf('unrevokedAfter')]
  if (!postRevokeRefusal || !unrevokedBefore || !unrevokedAfter) {
    const missing = Object.entries({ postRevokeRefusal, unrevokedBefore, unrevokedAfter })
      .filter(([, arm]) => arm === undefined)
      .map(([role]) => role)
    return {
      kind: 'refused',
      code: 'missing_temporal_revocation_arms',
      hint: `the restarted round lacks ${missing.join(', ')}: ${BOUNDARY_USAGE}.`,
    }
  }
  return {
    kind: 'bound',
    boundary: { restart, postRevokeRefusal, unrevokedBefore, unrevokedAfter },
  }
}
