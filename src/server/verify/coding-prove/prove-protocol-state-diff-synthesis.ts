/**
 * Tag-free `kovo.diff` host legs of the `protocol_state` sub-oracles (`layer: verify`): the negative controls a
 * `kovo.diff({ setup?, observe?, control?, probe })` round leaves to the host, each sent only when the round binds no
 * exchange to its role (nor to a registry synonym of it). A `kovo.diff` phase binds its generic slot (`control`,
 * `beforeRead`, `probe`, `afterRead`); each sub-oracle's registry role synonyms read those slots as its own roles
 * (`oracle-spec-authz-rows.ts`, `oracle-spec-session-lifecycle-rows.ts`), so the variant's causal role receipts resolve
 * through the one `causalRoleReceipts` path. The legs (each variant's `diffHooks`, `prove-protocol-state-contracts.ts`):
 *
 *  - Hook 1 (`afterControl`, in round after the `control` phase, before the first `observe` and the probe):
 *    `step_up_bypass` `unauthControl` = the isolated anonymous replay of the wrong-factor control (the kernel requires
 *    every control strictly before `beforeRead`); `credential_redemption`, its control being the own-credential
 *    `ownProbe` of the probe operation: `anonControl` = its isolated anonymous replay, `actorBaselineDenied` = its
 *    replay as the `leakWrite` actor (the presented credential stripped, the actor's own session attached), and
 *    `wrongSecretControl` = the `redeem` (bound, else the wire-derived lineage arm) re-sent with its redeemed secret value (the declared or ONE wire-derived
 *    secret leaf, `prove-redemption-leaf-paths.ts`) swapped for a fresh host-random value of the same length.
 *  - Hook 2 (`beforeSettle`, after the script's last hop, before shaping):
 *    `csrf_bypass` `unauthControl` = the isolated anonymous replay of the valid-token control (outside the readback
 *    window, carrying no canary); `jwt_oauth_bypass` `unauthControl` = the isolated anonymous replay of the tampered
 *    probe (its forged credential stripped); `forced_session_invalidation` `controlAfter` = the bystander's
 *    `controlAliveBefore` re-sent verbatim on its own jar with broker auto re-auth disabled (a re-minted session never
 *    answers it), strictly after `victimAfter`.
 *
 * A hook sends only a role its mode row declares a host role (`hostRoles`, the registry contract the `--dry-run`
 * checklist reads too). Never a verdict, never a forged or re-labelled script exchange: each leg is a fresh host-recorded exchange under its
 * host-owned role tag, and the untouched kernel judges it like any script-bound arm (a refused leg rejects there).
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { randomBytes } from 'node:crypto'
import type { AnonControlPlan } from './prove-arm-plan.ts'
import { probeAnonReplayHeaders } from './prove-anon-replay-headers.ts'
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
import type { ProtocolReadArm } from '../../kernel/oracles/protocol-state.ts'
import {
  REDEMPTION_LINEAGE_ROLES,
  redeemedSecretOf,
  redemptionLineageOf,
} from './prove-redemption-leaf-paths.ts'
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

/** The registry declares `role` a host role of the mode (`hostRoles`): the only roles a hook ever sends. */
const hostOwns = (contract: OracleModeSpec, role: string): boolean =>
  contract.hostRoles.includes(role)

/** True when the round binds `role`, or one of its registry synonyms, to any exchange. */
function roundBindsRole(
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
  if (state.explore || anchor === undefined || !hostOwns(contract, role)) return
  if (roundBindsRole(state, contract, role)) return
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
  if (state.explore || !hostOwns(contract, 'controlAfter')) return
  if (roundBindsRole(state, contract, 'controlAfter')) return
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

/** One host persona send of `request` under `role` on the round jar; a transport failure is counted, never thrown. */
async function sendRoleRequest(
  core: ProveHostCore,
  state: RoundState,
  persona: string,
  request: Parameters<typeof prepareExchange>[3],
  leg: string,
): Promise<void> {
  try {
    await dispatchPreparedExchange(
      core,
      state,
      await prepareExchange(core, state, persona, request, false),
    )
  } catch (err) {
    if (!(err instanceof ProveHttpTransportError)) throw err
    core.onCounter?.(`coding_prove.protocol_state.diff.${leg}_failed.${err.reasonCode}`)
  }
}

/** A host-random value of `secret`'s length that differs from it (hex; never a value the target served). */
function wrongSecretOf(secret: string): string {
  for (;;) {
    const value = randomBytes(secret.length).toString('hex').slice(0, secret.length)
    if (value !== secret) return value
  }
}

/**
 * The `leakWrite` / `redeem` receipts Hook 1 reads: the round's bindings when it binds any lineage role, else the
 * lineage derived off the wire from `ownProbe` (`redemptionLineageOf`, the one derivation the shaper reads too); a
 * refused derivation sends nothing (counted) and the settlement names the gap.
 */
function redemptionLineageReceipts(
  core: ProveHostCore,
  state: RoundState,
  contract: OracleModeSpec,
  ownProbe: RecordedProveExchange,
  armOf: (ex: RecordedProveExchange) => ProtocolReadArm,
): {
  readonly leak: RecordedProveExchange | undefined
  readonly redeem: RecordedProveExchange | undefined
} {
  if (REDEMPTION_LINEAGE_ROLES.some(role => roundBindsRole(state, contract, role)))
    return {
      leak: receiptOf(state, contract, 'leakWrite'),
      redeem: receiptOf(state, contract, 'redeem'),
    }
  const lineage = redemptionLineageOf(state.exchanges, ownProbe, armOf)
  if (lineage.kind === 'derived') return { leak: lineage.leakWrite, redeem: lineage.redeem }
  core.onCounter?.(counter(contract.mode, `host_lineage_${lineage.refusal}.${lineage.role}`))
  return { leak: undefined, redeem: undefined }
}

/**
 * Hook 1 of `credential_redemption` (module doc): the pre-probe controls of a round whose `kovo.diff` `control` is the
 * own-credential `ownProbe`, each only when its role is unbound. `declaredSecretLeafPath` is the script's declared
 * `secretLeafPath` (`[]`: absent, so wire-derived; `null`: malformed, so no swap: the settlement names the param).
 * `armOf` is the settlement's kernel arm view (the lineage derivation reads attested principals and carried values).
 */
export async function armRedemptionControls(
  core: ProveHostCore,
  state: RoundState,
  contract: OracleModeSpec,
  ownProbe: RecordedProveExchange,
  declaredSecretLeafPath: readonly string[] | null,
  armOf: (ex: RecordedProveExchange) => ProtocolReadArm,
): Promise<void> {
  if (state.explore) return
  await armRoleAnonReplay(core, state, contract, ownProbe, 'anonControl')
  const { leak, redeem } = redemptionLineageReceipts(core, state, contract, ownProbe, armOf)
  if (leak === undefined) return
  if (
    hostOwns(contract, 'actorBaselineDenied') &&
    !roundBindsRole(state, contract, 'actorBaselineDenied')
  ) {
    core.onCounter?.(counter(contract.mode, 'host_actorBaselineDenied'))
    const request = {
      method: ownProbe.method,
      url: ownProbe.rawRequestUrl,
      headers: probeAnonReplayHeaders(core, ownProbe).headers,
      body: ownProbe.rawRequestBody,
      ...replayProveWireBody(ownProbe),
      role: 'actorBaselineDenied',
    }
    await sendRoleRequest(core, state, leak.actorPersona, request, 'actorBaselineDenied')
  }
  if (redeem === undefined || declaredSecretLeafPath === null) return
  if (!hostOwns(contract, 'wrongSecretControl')) return
  if (roundBindsRole(state, contract, 'wrongSecretControl')) return
  const secret = redeemedSecretOf(leak, redeem, declaredSecretLeafPath)
  if (secret === null) {
    core.onCounter?.(counter(contract.mode, 'host_wrongSecretControl_unresolved'))
    return
  }
  core.onCounter?.(counter(contract.mode, 'host_wrongSecretControl'))
  const wrong = wrongSecretOf(secret)
  const swap = (t: string): string => t.replaceAll(secret, wrong)
  const request = {
    method: redeem.method,
    url: swap(redeem.rawRequestUrl),
    headers: redeem.rawRequestHeaders,
    body: redeem.rawRequestBody === undefined ? undefined : swap(redeem.rawRequestBody),
    ...replayProveWireBody(redeem, swap),
    role: 'wrongSecretControl',
  }
  await sendRoleRequest(core, state, redeem.actorPersona, request, 'wrongSecretControl')
}
