/**
 * Tag-free `kovo.diff` host legs of the `protocol_state` sub-oracles (`layer: verify`): the negative controls a
 * `kovo.diff({ setup?, observe?, control?, probe })` round leaves to the host, each sent only when the round binds no
 * exchange to its role (nor to a registry synonym of it). A `kovo.diff` phase binds its generic slot (`control`,
 * `beforeRead`, `probe`, `afterRead`); each sub-oracle's registry role synonyms read those slots as its own roles
 * (`oracles/<canonical>.route.ts`), so the variant's causal role receipts resolve
 * through the one `causalRoleReceipts` path. The legs (each sub-oracle's row in `preparations/protocol-state.ts`):
 *
 *  - Hook 1 (`afterControl`, in round after the `control` phase, before the first `observe` and the probe):
 *    `step_up_bypass` `unauthControl` = the isolated anonymous replay of the wrong-factor control (the kernel requires
 *    every control strictly before `beforeRead`); `credential_redemption`, its control being the own-credential
 *    `ownProbe` of the probe operation: `anonControl` = its isolated anonymous replay, `actorBaselineDenied` = its
 *    replay as the `leakWrite` actor (the presented credential stripped, the actor's own session attached), and
 *    `wrongSecretControl` = the `redeem` (bound, else the wire-derived lineage arm) re-sent with its redeemed secret value (the declared or ONE wire-derived
 *    secret leaf, `prove-redemption-leaf-paths.ts`) swapped for a fresh host-random value of the same length.
 *    `forced_session_invalidation` `controlAliveBeforeSecond` = the bystander's `controlAliveBefore` re-sent like its
 *    `controlAfter` below, right after it: `controlAfter` must repeat every value of both reads.
 *  - Hook 2 (`beforeSettle`, after the script's last hop, before shaping):
 *    `csrf_bypass` `unauthControl` = the isolated anonymous replay of the valid-token control (outside the readback
 *    window, carrying no canary); `jwt_oauth_bypass` `unauthControl` = the isolated anonymous replay of the tampered
 *    probe (its forged credential stripped); `forced_session_invalidation` `controlAfter` = the bystander's
 *    `controlAliveBefore` re-sent verbatim on its own jar with broker auto re-auth disabled (a re-minted session never
 *    answers it), strictly after `victimAfter`, then `anonControl` = the isolated anonymous replay of that same read (the
 *    kernel credits the bystander only on a read denied `401` / `403` without credentials). Both cover replay-safe
 *    methods only: a script reading over `POST` (GraphQL) binds its own `controlAfter` and anonymous read.
 *
 * Every leg is planned and sent by the ONE negative-control planner (`choreography/neg-controls.ts`, family
 * `protocol_state_diff`): it arms only a role its mode row declares a host role (`hostRoles`, the registry contract the
 * `--dry-run` checklist and auto-armer gate print too); this module never sends on its own. Never a verdict, never a forged or re-labelled script exchange: each leg is a fresh host-recorded exchange under its
 * host-owned role tag, and the untouched kernel judges it like any script-bound arm (a refused leg rejects there).
 */
import { isErr } from '../../core/fx/result.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { randomBytes } from 'node:crypto'
import type { AnonControlPlan } from './choreography/control-arm-builders.ts'
import { probeAnonReplayHeaders } from './prove-anon-replay-headers.ts'
import { causalRoleReceipts } from './prove-exchange-views.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { armPlannedNegControls, type HostRoleSend } from './choreography/neg-controls.ts'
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
import {
  replayProveWireBody,
  retagRecordedExchange,
  swapRecordedWireBody,
} from './prove-recorded-wire-body.ts'

/**
 * A host replay of an anchor arm: only a script anonymous call of the same operation sent AFTER the anchor stands in
 * for it (the anchor's own forged-credential twin, sent before it, never does); no host-minted secret is kept.
 */
const AFTER_ANCHOR: AnonControlPlan = Object.freeze({ placement: 'after_probe', keepSecrets: [] })

const counter = (mode: string, leg: string): string =>
  `coding_prove.protocol_state.diff.${mode}.${leg}`

/** Plans `role`'s host leg through the negative-control planner (armed only for a registry host role). */
const armHostRoleLeg = (
  core: ProveHostCore,
  state: RoundState,
  contract: OracleModeSpec,
  role: string,
  send: HostRoleSend,
): Promise<void> =>
  armPlannedNegControls(core, state, { family: 'protocol_state_diff', contract, role, send })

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
 * The isolated anonymous replay of `anchor` bound to `role` (`unauthControl`), planned unless the round already binds
 * that role.
 */
export async function armRoleAnonReplay(
  core: ProveHostCore,
  state: RoundState,
  contract: OracleModeSpec,
  anchor: RecordedProveExchange | undefined,
  role: string,
): Promise<void> {
  if (state.explore || anchor === undefined || roundBindsRole(state, contract, role)) return
  await armHostRoleLeg(core, state, contract, role, {
    kind: 'anon_replay',
    anchor,
    plan: AFTER_ANCHOR,
  })
}

/** Hook 2 of `csrf_bypass` / `jwt_oauth_bypass`: the anonymous replay of `anchorRole`'s receipt as `unauthControl`. */
export const anonReplayOfRole =
  (contract: () => OracleModeSpec, anchorRole: string) =>
  async (core: ProveHostCore, state: RoundState): Promise<void> => {
    const c = contract()
    await armRoleAnonReplay(core, state, c, receiptOf(state, c, anchorRole), 'unauthControl')
  }

/**
 * The bystander's `controlAliveBefore` (`src`) re-sent verbatim on its own jar as `role`. Auto re-auth is disabled: a
 * re-minted session never answers it. Only a replay-safe read is re-sent (the kernel's alive reads are reads): a script
 * write is never replayed.
 */
async function armBystanderReplay(
  core: ProveHostCore,
  state: RoundState,
  contract: OracleModeSpec,
  src: RecordedProveExchange,
  role: 'controlAliveBeforeSecond' | 'controlAfter',
): Promise<void> {
  if (state.explore || roundBindsRole(state, contract, role) || !isReplaySafeReadMethod(src.method))
    return
  await armHostRoleLeg(core, state, contract, role, {
    kind: 'persona_replay',
    persona: src.actorPersona,
    request: {
      method: src.method,
      url: src.rawRequestUrl,
      headers: src.rawRequestHeaders,
      body: src.rawRequestBody,
      ...replayProveWireBody(src),
    },
    anchor: src,
    disableAutoReauth: true,
  })
}

/** Untags the host's own sends of `role`, as a script bind of the slot does; a script-bound exchange keeps it. */
function releaseHostRole(state: RoundState, role: 'controlAliveBeforeSecond'): void {
  const scriptBound = state.bindings.boundSlots.get(role)
  for (const e of state.exchanges)
    if (e.roleTag === role && !scriptBound?.has(e.exchangeId))
      state.choreography.transcript.replace(state, e, retagRecordedExchange(e))
}

/**
 * Hook 1 of `forced_session_invalidation`: the second bystander read (`controlAliveBeforeSecond`), right after the first
 * and before the victim's reads. Without it (an unsafe method, a transport failure) `controlAfter` must repeat the first read alone.
 * An unnamed control beside a bound `controlAliveBefore` is not the bystander read, so it is never repeated. One that ran
 * first was repeated before the script named its bystander read: that host repeat gives the role up to the named read's own.
 */
export async function armSecondAliveRead(
  core: ProveHostCore,
  state: RoundState,
  contract: OracleModeSpec,
  first: RecordedProveExchange,
): Promise<void> {
  const bound = state.exchanges.find(e => e.roleTag === 'controlAliveBefore')
  if (bound !== undefined && bound.exchangeId !== first.exchangeId) return
  if (bound !== undefined) releaseHostRole(state, 'controlAliveBeforeSecond')
  await armBystanderReplay(core, state, contract, first, 'controlAliveBeforeSecond')
}

/**
 * Hook 2 of `forced_session_invalidation`: the bystander's `controlAliveBefore` re-sent verbatim on its own jar (auto
 * re-auth disabled) as `controlAfter`, only once `victimAfter` is recorded and no `controlAfter` is bound.
 */
export async function armOrderedControlAfter(
  core: ProveHostCore,
  state: RoundState,
  contract: OracleModeSpec,
): Promise<void> {
  const src = receiptOf(state, contract, 'controlAliveBefore')
  const victimAfter = receiptOf(state, contract, 'victimAfter')
  if (src === undefined || victimAfter === undefined) return
  await armBystanderReplay(core, state, contract, src, 'controlAfter')
}

/**
 * Hook 2 of `forced_session_invalidation`, after `controlAfter`: the isolated anonymous replay of the bystander's
 * `controlAliveBefore` as `anonControl`. A read over an unsafe method (`POST` GraphQL) is never replayed: the script
 * sends that anonymous read itself, else the kernel rejects `bystander_read_unproven`.
 */
export async function armBystanderAnonRead(
  core: ProveHostCore,
  state: RoundState,
  contract: OracleModeSpec,
): Promise<void> {
  const read = receiptOf(state, contract, 'controlAliveBefore')
  if (read === undefined || !isReplaySafeReadMethod(read.method)) return
  if (receiptOf(state, contract, 'victimAfter') === undefined) return
  await armRoleAnonReplay(core, state, contract, read, 'anonControl')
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
  if (!roundBindsRole(state, contract, 'actorBaselineDenied')) {
    await armHostRoleLeg(core, state, contract, 'actorBaselineDenied', {
      kind: 'persona_replay',
      persona: leak.actorPersona,
      request: {
        method: ownProbe.method,
        url: ownProbe.rawRequestUrl,
        headers: probeAnonReplayHeaders(core, ownProbe).headers,
        body: ownProbe.rawRequestBody,
        ...replayProveWireBody(ownProbe),
      },
      anchor: ownProbe,
      disableAutoReauth: false,
    })
  }
  if (redeem === undefined || declaredSecretLeafPath === null) return
  if (roundBindsRole(state, contract, 'wrongSecretControl')) return
  const secret = redeemedSecretOf(leak, redeem, declaredSecretLeafPath)
  if (secret === null) {
    core.onCounter?.(counter(contract.mode, 'host_wrongSecretControl_unresolved'))
    return
  }
  const wrong = wrongSecretOf(secret)
  const swap = (t: string): string => t.replaceAll(secret, wrong)
  const wire = swapRecordedWireBody(redeem, swap)
  if (isErr(wire)) {
    core.onCounter?.(counter(contract.mode, 'host_wrongSecretControl_body_not_built'))
    return
  }
  await armHostRoleLeg(core, state, contract, 'wrongSecretControl', {
    kind: 'persona_replay',
    persona: redeem.actorPersona,
    request: {
      method: redeem.method,
      url: swap(redeem.rawRequestUrl),
      headers: redeem.rawRequestHeaders,
      body: redeem.rawRequestBody === undefined ? undefined : swap(redeem.rawRequestBody),
      ...wire.value,
    },
    anchor: redeem,
    disableAutoReauth: false,
  })
}
