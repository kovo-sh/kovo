/**
 * Tag-free `kovo.diff` host legs of the `protocol_state` sub-oracles (`layer: verify`): the negative controls a
 * `kovo.diff({ setup?, observe?, control?, probe })` round leaves to the host, each sent only when the round binds no
 * exchange to its role (nor to a registry synonym of it). A `kovo.diff` phase binds its generic slot (`control`,
 * `beforeRead`, `probe`, `afterRead`); each sub-oracle's registry role synonyms read those slots as its own roles
 * (`oracle-spec-authz-rows.ts`, `oracle-spec-session-lifecycle-rows.ts`), so the variant's causal role receipts resolve
 * through the one `causalRoleReceipts` path. The legs (each variant's `diffHooks`, `prove-protocol-state-contracts.ts`):
 *
 *  - Hook 1 (`afterControl`, in round after the `control` phase, before the first `observe`):
 *    `step_up_bypass` `unauthControl` = the isolated anonymous replay of the wrong-factor control (the kernel requires
 *    every control strictly before `beforeRead`).
 *  - Hook 2 (`beforeSettle`, after the script's last hop, before shaping):
 *    `csrf_bypass` `unauthControl` = the isolated anonymous replay of the valid-token control (outside the readback
 *    window, carrying no canary); `jwt_oauth_bypass` `unauthControl` = the isolated anonymous replay of the tampered
 *    probe (its forged credential stripped); `forced_session_invalidation` `controlAfter` = the bystander's
 *    `controlAliveBefore` re-sent verbatim on its own jar with broker auto re-auth disabled (a re-minted session never
 *    answers it), strictly after `victimAfter`.
 *
 * Never a verdict, never a forged or re-labelled script exchange: each leg is a fresh host-recorded exchange under its
 * host-owned role tag, and the untouched kernel judges it like any script-bound arm (a refused leg rejects there).
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { AnonControlPlan } from './prove-arm-plan.ts'
import { causalRoleReceipts } from './prove-exchange-views.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import {
  dispatchPreparedExchange,
  prepareExchange,
  sendRoleAnonControl,
} from './prove-host-dispatch.ts'
import { roleTagsWithSynonyms } from './prove-oracle-routing.ts'
import type { OracleModeSpec } from './oracle-spec-registry.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { ProveHttpTransportError } from './prove-transport-error.ts'
import { replayProveWireBody } from './prove-wire-body.ts'

/**
 * A host replay of an anchor arm: only a script anonymous call of the same operation sent AFTER the anchor stands in
 * for it (the anchor's own forged-credential twin, sent before it, never does); no host-minted secret is kept.
 */
const AFTER_ANCHOR: AnonControlPlan = Object.freeze({ placement: 'after_probe', keepSecrets: [] })

const counter = (mode: string, leg: string): string =>
  `coding_prove.protocol_state.diff.${mode}.${leg}`

/** True when the round binds `role`, or one of its registry synonyms, to any exchange. */
export function roundBindsRole(
  state: Pick<RoundState, 'exchanges'>,
  contract: OracleModeSpec,
  role: string,
): boolean {
  const tags = new Set(roleTagsWithSynonyms([contract], role))
  return state.exchanges.some(e => e.roleTag !== undefined && tags.has(e.roleTag))
}

/** The causal receipt of `role` (`undefined`: unbound, or its bindings refuse; the settlement names that gap). */
function receiptOf(
  state: RoundState,
  contract: OracleModeSpec,
  role: string,
): RecordedProveExchange | undefined {
  const r = causalRoleReceipts(state.exchanges, [contract], [role])
  return r.kind === 'resolved' ? r.receiptOf(role) : undefined
}

/**
 * The isolated anonymous replay of `anchor` bound to `role` (`unauthControl`), sent unless the round already binds
 * that role. Counted once per send decision.
 */
export async function armRoleAnonReplay(
  core: ProveHostCore,
  state: RoundState,
  contract: OracleModeSpec,
  anchor: RecordedProveExchange | undefined,
  role: string,
): Promise<void> {
  if (state.explore || anchor === undefined || roundBindsRole(state, contract, role)) return
  core.onCounter?.(counter(contract.mode, `host_${role}`))
  await sendRoleAnonControl(core, state, anchor, AFTER_ANCHOR, role)
}

/** Hook 2 of `csrf_bypass` / `jwt_oauth_bypass`: the anonymous replay of `anchorRole`'s receipt as `unauthControl`. */
export const anonReplayOfRole =
  (contract: () => OracleModeSpec, anchorRole: string) =>
  async (core: ProveHostCore, state: RoundState): Promise<void> => {
    const c = contract()
    await armRoleAnonReplay(core, state, c, receiptOf(state, c, anchorRole), 'unauthControl')
  }

/**
 * Hook 2 of `forced_session_invalidation`: the bystander's `controlAliveBefore` re-sent verbatim on its own jar (auto
 * re-auth disabled) as `controlAfter`, only once `victimAfter` is recorded and no `controlAfter` is bound. A transport
 * failure sends nothing (counted): the kernel judges the missing arm fail closed.
 */
export async function armOrderedControlAfter(
  core: ProveHostCore,
  state: RoundState,
  contract: OracleModeSpec,
): Promise<void> {
  if (state.explore || roundBindsRole(state, contract, 'controlAfter')) return
  const src = receiptOf(state, contract, 'controlAliveBefore')
  const victimAfter = receiptOf(state, contract, 'victimAfter')
  // Only a replay-safe read is re-sent (the kernel's alive reads are reads): a script write is never replayed.
  if (src === undefined || victimAfter === undefined || !isReplaySafeReadMethod(src.method)) return
  core.onCounter?.(counter(contract.mode, 'host_controlAfter'))
  const request = {
    method: src.method,
    url: src.rawRequestUrl,
    headers: src.rawRequestHeaders,
    body: src.rawRequestBody,
    ...replayProveWireBody(src),
    role: 'controlAfter',
  }
  try {
    const prepared = await prepareExchange(core, state, src.actorPersona, request, false)
    await dispatchPreparedExchange(core, state, { ...prepared, disableAutoReauth: true })
  } catch (err) {
    if (!(err instanceof ProveHttpTransportError)) throw err
    core.onCounter?.(counter(contract.mode, `host_controlAfter_failed.${err.reasonCode}`))
  }
}
