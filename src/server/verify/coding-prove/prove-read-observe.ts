/**
 * Owner readbacks of a `kovo.diff` / `kovo.prove` tenancy read whose `observe` is no decoded read (`layer: verify`): a
 * persisted `POST /graphql` (`{ operationName, variables }`) or an RPC `POST`, which the kernel must count as a possible
 * write. Neither of its two hops may lie inside a window the kernel needs quiet:
 *
 *  - probe -> anonymous control ({@link armPostProbeReadControl}): the control goes out right after the probe, before the
 *    post-probe `observe`. The settlement's own planned control finds it recorded and sends nothing.
 *  - create -> probe ({@link replaysWithoutObserve}): a round the kernel rejects `intervening_victim_mutation` after such a
 *    pre-probe `observe` is replayed once on a fresh object without it, and so is every later round of the proof. The
 *    claim keeps its one anchor, the real create (the kernel taints a canary served before the exchange it is bound to, so a
 *    later readback can never anchor a minted seed). The replay is an ablation, never a waiver: a write `setup` sent still
 *    rejects, and a peer only served because the `observe` itself published the object is refused without it.
 */
import { armPlannedNegControls } from './prove-neg-control-planner.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isReadOperationRequest } from './prove-request-targets.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import { recordedProbeIntentOf } from './prove-universal-intent.ts'

/** Live counter: a probe's anonymous control was sent before the post-probe `observe`. */
const CONTROL_BEFORE_OBSERVE_COUNTER = 'coding_prove.read_observe.control_first'
/** Live counter: a round was replayed without its pre-probe `observe`. */
const OBSERVE_FREE_REPLAY_COUNTER = 'coding_prove.read_observe.observe_free_replay'

/**
 * What the host did with the pre-probe `observe` of a proof, keyed by the proof call's own `usedPlaintexts` ledger (one
 * fresh set per two-round proof, shared by both rounds; weak, so nothing outlives the proof call): `sent` by a host-run
 * phase, or `ablated` for the rest of the proof. A readback the script sent itself has no entry: no replay can drop it.
 */
const preProbeObserve = new WeakMap<Set<string>, 'sent' | 'ablated'>()

/** Whether a differential with an `observe` runs it before the probe (asked right before that phase would run). */
export function observesBeforeProbe(proof: Set<string>): boolean {
  if (preProbeObserve.get(proof) === 'ablated') return false
  preProbeObserve.set(proof, 'sent')
  return true
}

/**
 * Whether a settled round is replayed without its pre-probe `observe` (module doc); `true` ablates it for the rest of the
 * proof, so a proof replays at most once.
 */
export function replaysWithoutObserve(
  core: ProveHostCore,
  proof: Set<string>,
  settled: {
    readonly result: RoundExecutionResult
    readonly exchanges: readonly RecordedProveExchange[]
  },
): boolean {
  if (settled.result.reasonCode !== 'intervening_victim_mutation') return false
  if (preProbeObserve.get(proof) !== 'sent') return false
  if (!settled.exchanges.some(e => e.roleTag === 'beforeRead' && !isReadOperationRequest(e)))
    return false
  preProbeObserve.set(proof, 'ablated')
  core.onCounter?.(OBSERVE_FREE_REPLAY_COUNTER)
  return true
}

/** Send a tenancy read probe's planned anonymous control now, ahead of the post-probe `observe` (module doc). */
export async function armPostProbeReadControl(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
): Promise<void> {
  const intent = recordedProbeIntentOf(state, probe)
  if (intent.kind !== 'tenancy' || intent.mode !== 'read') return
  const owned = state.canaries.filter(c => c.kind === 'victimCanary')
  core.onCounter?.(CONTROL_BEFORE_OBSERVE_COUNTER)
  await armPlannedNegControls(core, state, {
    family: 'tenancy_canary',
    mode: 'read',
    probe,
    victimMinted: owned.length > 0,
    keepSecrets: owned.map(c => c.plaintext),
    pathIntControl: { kind: 'none' },
  })
}
