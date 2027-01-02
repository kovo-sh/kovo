/**
 * Host preparation of `protocol_state` (`layer: verify`): the negative-control legs a tag-free `kovo.diff` round of a
 * sub-oracle leaves to the host (`prove-protocol-state-diff-synthesis.ts`). Each leg is sent only when the round has no
 * binding of its role and only for its mode's registry `hostRoles`, and is never a verdict: the untouched kernel judges
 * every arm it is handed (a host leg the wire refused rejects there). Two hooks:
 *   - Hook 1 (`afterControl`, {@link protocolStateDiffAfterControl}): in round, once the `kovo.diff` `control` phase
 *     resolved its exchange, and again once `kovo.probe` bound its `params`; both before the call's first `observe`;
 *   - Hook 2 (`beforeSettle`, {@link prepare}): after the script's last hop, before the builder shapes the round.
 */
import type { ProofScriptInput } from '../../../core/ports/kovo-scan-runtime.ts'
import { isPrototypeSegment } from '../../../kernel/oracles/protocol-state-helpers.ts'
import { decodeOp } from '../../../kernel/oracles/protocol-state-mass-premise.ts'
import type { ArmPrepare, TranscriptRound } from '../oracle-module-contract.ts'
import { protocolSubOracleOf } from '../projector/builders/protocol-state.ts'
import { isUniversalProveOracle } from '../kovo-run-grammar.ts'
import { roundParamOf } from '../prove-round-params.ts'
import { selectCsrfControl } from '../prove-csrf-control-selection.ts'
import { causalRoleReceipts } from '../prove-exchange-views.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import {
  contractOf,
  firstRoleOf,
  paramsOf,
  pathArg,
  protocolArmOf,
  ProtocolParamError,
  type ProtocolSubOracle,
  timedArmOf,
} from '../prove-protocol-state-contracts.ts'
import {
  anonReplayOfRole,
  armBystanderAnonRead,
  armOrderedControlAfter,
  armRedemptionControls,
  armRoleAnonReplay,
  armSecondAliveRead,
} from '../prove-protocol-state-diff-synthesis.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import type { RoundState } from '../prove-round-state.ts'
import { refetchKnownSchema } from '../prove-self-grant-schema-refetch.ts'

/** The host legs of one sub-oracle's `kovo.diff` round, per hook (module doc). */
interface ProtocolHostLegs {
  readonly afterControl: (
    core: ProveHostCore,
    state: RoundState,
    control: RecordedProveExchange,
  ) => Promise<void>
  readonly beforeSettle: (core: ProveHostCore, state: RoundState) => Promise<void>
}

/** A sub-oracle whose `kovo.diff` round leaves no leg to the host. */
const NO_LEGS: ProtocolHostLegs = Object.freeze({
  afterControl: async () => {},
  beforeSettle: async () => {},
})

/** The script's declared path param (`[]`: absent; `null`: malformed, and the settlement names the param). */
function declaredPathOf(state: RoundState, name: string): readonly string[] | null {
  try {
    return pathArg(state, name)
  } catch (err) {
    if (!(err instanceof ProtocolParamError)) throw err
    return null
  }
}

/**
 * The run's known restricting schema, re-fetched for a `mass_assignment` probe whose round carries no premise of its own.
 * A prototype-pollution round needs no schema premise, and the settlement names a missing or malformed param.
 */
async function refetchMassAssignSchema(core: ProveHostCore, state: RoundState): Promise<void> {
  const probe = firstRoleOf(state, 'authority_twin_mass_assign')('probe')
  const fieldPath = declaredPathOf(state, 'restrictedWritePath')
  if (!probe || !fieldPath || fieldPath.length === 0) return
  const vulnClass = paramsOf(state)['vulnClass']
  const massAssignment =
    vulnClass === undefined ? !fieldPath.some(isPrototypeSegment) : vulnClass === 'mass_assignment'
  if (!massAssignment) return
  const { opId } = decodeOp(protocolArmOf(core, state, probe))
  await refetchKnownSchema(core, state, probe, fieldPath, opId)
}

/** Every sub-oracle's host legs (a sub-oracle without a row is a tsc error). */
const HOST_LEGS: Readonly<Record<ProtocolSubOracle, ProtocolHostLegs>> = {
  // Hook 2: a restricting schema the run read before its first write, sent again after every script hop.
  authority_twin_mass_assign: { ...NO_LEGS, beforeSettle: refetchMassAssignSchema },
  mixed_op_race: NO_LEGS,
  prerequisite_omission: NO_LEGS,
  serial_twin_race: NO_LEGS,
  // Hook 1: the `kovo.diff` control is the own-credential `ownProbe`; the host's pre-probe controls follow it.
  credential_redemption: {
    ...NO_LEGS,
    afterControl: (core, state, control) =>
      armRedemptionControls(
        core,
        state,
        contractOf('credential_redemption'),
        control,
        declaredPathOf(state, 'secretLeafPath'),
        ex => timedArmOf(core, state, ex),
      ),
  },
  // Hook 1: an unbound `unauthControl` is the host's isolated anonymous replay of the `kovo.diff` wrong-factor
  // control, sent right after it and before the first `observe` (the kernel orders every control before beforeRead).
  step_up_bypass: {
    ...NO_LEGS,
    afterControl: (core, state, control) =>
      armRoleAnonReplay(core, state, contractOf('step_up_bypass'), control, 'unauthControl'),
  },
  // Hook 2: an unbound `unauthControl` is the host's isolated anonymous replay of the operation-matched valid-token
  // control (no canary, its anti-forgery pair stripped), sent after `afterRead`: outside the readback window.
  csrf_bypass: {
    ...NO_LEGS,
    beforeSettle: async (core, state) => {
      const contract = contractOf('csrf_bypass')
      const roles = causalRoleReceipts(state.exchanges, [contract], ['probe'])
      if (roles.kind === 'refused') return
      const picked = selectCsrfControl(state.exchanges, contract, roles.receiptOf('probe'))
      await armRoleAnonReplay(core, state, contract, picked.control, 'unauthControl')
    },
  },
  // Hook 2: an unbound `unauthControl` is the host's isolated anonymous replay of the tampered probe (its forged
  // credential stripped), sent after every script hop.
  jwt_oauth_bypass: {
    ...NO_LEGS,
    beforeSettle: anonReplayOfRole(() => contractOf('jwt_oauth_bypass'), 'probe'),
  },
  // Hook 1: the bystander alive read (the unnamed control, or the `controlAliveBefore` slot) once more, before the
  // victim's first read. Hook 2 (observe = victim reads): the ordered `controlAfter` replay, strictly after
  // `victimAfter`, then the bystander read's anonymous replay (`anonControl`).
  forced_session_invalidation: {
    afterControl: (core, state, control) =>
      armSecondAliveRead(core, state, contractOf('forced_session_invalidation'), control),
    beforeSettle: async (core, state) => {
      const contract = contractOf('forced_session_invalidation')
      await armOrderedControlAfter(core, state, contract)
      await armBystanderAnonRead(core, state, contract)
    },
  },
}

/** The arms a redemption chain binds before its own-credential control. */
const REDEMPTION_CHAIN = ['leakWrite', 'redeem', 'ownRedeem'] as const

/** The named slot that is itself a sub-oracle's control: only `forced_session_invalidation` declares it. */
const BYSTANDER_READ = 'controlAliveBefore'

/**
 * The sub-oracle a universal round's own facts name so far: a bound redemption chain, or the `effect` param only
 * `step_up_bypass` declares. `null` at the control when the script names `effect` in its `kovo.probe` params: the hook's
 * second offer reads it then. No other sub-oracle has an in-round leg after the control.
 */
function sealedSubOracleOf(state: RoundState): ProtocolSubOracle | null {
  const isBound = (slot: string) => state.exchanges.some(e => e.roleTag === slot)
  if (REDEMPTION_CHAIN.every(isBound)) return 'credential_redemption'
  return roundParamOf(state.bindings, 'effect') === undefined ? null : 'step_up_bypass'
}

/**
 * Hook 1 of a `kovo.diff` round (`KovoDiffDeps.afterControl`): the resolved `control` phase's exchange handed to the
 * sub-oracle the call names (its oracle, else its `--mode`, which the preflight pins to a mode of the call's own
 * route), or, in a universal round, the one its facts name ({@link sealedSubOracleOf}); a no-op on an explore round.
 * A named control (`slot`) is offered only as the bystander read; every other named slot leaves no leg to the host.
 * Offered twice when the probe binds params: every leg skips a role the round already binds, so none is sent twice.
 */
export async function protocolStateDiffAfterControl(
  core: ProveHostCore,
  state: RoundState,
  input: Pick<ProofScriptInput, 'mode'> & Partial<Pick<ProofScriptInput, 'oracle'>>,
  control: RecordedProveExchange,
  slot: string | null,
): Promise<void> {
  if (slot !== null && slot !== BYSTANDER_READ) return
  const declared = input.oracle
  if (state.explore || declared === undefined) return
  const named = protocolSubOracleOf({
    oracle: declared,
    ...(input.mode === undefined ? {} : { mode: input.mode }),
  })
  const sealed = () => (slot === null ? sealedSubOracleOf(state) : 'forced_session_invalidation')
  const oracle = named ?? (isUniversalProveOracle(declared) ? sealed() : null)
  // Another sub-oracle's round may name the slot by mistake: its own legs follow its own control only.
  if (oracle === null || (slot !== null && oracle !== 'forced_session_invalidation')) return
  await HOST_LEGS[oracle].afterControl(core, state, control)
}

/** Hook 2: the host legs a tag-free `kovo.diff` round leaves to the host go out before the round is shaped. */
export const prepare: ArmPrepare<TranscriptRound> = async ({ core, state, input }) => {
  const oracle = protocolSubOracleOf(input)
  if (oracle !== null) await HOST_LEGS[oracle].beforeSettle(core, state)
  return { kind: 'ready', evidence: { kind: 'transcript' } }
}
