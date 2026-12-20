/**
 * `protocol_state` variant `csrf_bypass` (`layer: verify`): the valid-token control (host-selected), unauthenticated
 * control and cross-origin probe arms, the before / after readbacks and the host-complete round transcript (the
 * kernel vetoes any uncited write inside the readback window), plus the probe cookie's host-attested SameSite. Each
 * arm is its role's causal receipt (`causalRoleReceipts`): an ambiguous role binding is a named gap, never a guess
 * (two conflicting probe-operation controls: the typed `ambiguous_csrf_control` sub-gap). An unbound `unauthControl` is
 * the host's (`prove-protocol-state-diff-synthesis.ts`).
 */
import { evidenceFactLog } from '../../prove-host-ports.ts'
import { CSRF_CARRIER_GAP, csrfTokenStateOf } from '../../prove-csrf-token-carrier.ts'
import { selectCsrfControl } from '../../prove-csrf-control-selection.ts'
import { causalRoleReceiptGap, causalRoleReceipts } from '../../prove-exchange-views.ts'
import { causalSlotRefusalMessage } from '../../prove-causal-slot-resolver.ts'
import {
  contractOf,
  NO_CONFIRMED_VETO,
  NO_DIFF_HOOKS,
  protocolCustodyRequest,
  type ProtocolVariant,
  timedArmOf,
} from '../../prove-protocol-state-contracts.ts'
import { armRoleAnonReplay } from '../../prove-protocol-state-diff-synthesis.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../../prove-rejection-diagnostics.ts'

/** The arms resolved as causal role receipts (`control` is operation-matched by `selectCsrfControl`). */
const ROLES = ['unauthControl', 'probe', 'beforeRead', 'afterRead'] as const

export const variant: ProtocolVariant = {
  shape: (core, state) => {
    const contract = contractOf('csrf_bypass')
    const roles = causalRoleReceipts(state.exchanges, [contract], ROLES)
    if (roles.kind === 'refused') return causalRoleReceiptGap(roles)
    const receipt = roles.receiptOf
    const canary = state.canaries.filter(c => c.kind === 'mutationCanary').at(-1)?.plaintext ?? ''
    const picked = selectCsrfControl(state.exchanges, contract, receipt('probe'))
    if (picked.refusal !== null) {
      const gap = causalSlotRefusalMessage("the probe operation's control slot", picked.refusal)
      const subGap = { gap: 'ambiguous_csrf_control', refusal: picked.refusal.kind } as const
      return { gap, reasonCode: 'missing_protocol_state_custody', subGap }
    }
    const [control, unauth, probe, before, after] = [
      picked.control,
      receipt('unauthControl'),
      receipt('probe'),
      receipt('beforeRead'),
      receipt('afterRead'),
    ]
    const tokenState =
      control && probe
        ? csrfTokenStateOf({ state, control, probe, canary, resourceData: [before, after] })
        : undefined
    if (tokenState === null) {
      const subGap = { gap: 'credential_unbound', persona: control!.actorPersona } as const
      return { reasonCode: 'missing_protocol_state_custody', gap: CSRF_CARRIER_GAP, subGap }
    }
    const timed = (ex: RecordedRoundExchange | undefined) =>
      ex ? timedArmOf(core, state, ex) : null
    const probeArm = probe && { ...timedArmOf(core, state, probe), csrfToken: tokenState ?? null }
    const controlArm = control && {
      ...timedArmOf(core, state, control),
      csrfToken: 'valid' as const,
    }
    const request = protocolCustodyRequest({
      oracle: 'csrf_bypass',
      input: {
        canary,
        validCsrfControl: controlArm ?? null,
        unauthControl: timed(unauth),
        crossOriginProbe: probeArm ?? null,
        beforeReadback: timed(before),
        afterReadback: timed(after),
        // Host-complete round transcript: the kernel vetoes any uncited write inside the readback window.
        transcript: state.exchanges.map(ex => timedArmOf(core, state, ex)),
        // Host-attested SameSite of the probe's authenticating cookie (fact-log `Set-Cookie`, omitted = `Lax`).
        sessionCookieSameSite: probe
          ? (evidenceFactLog(core.evidence)?.resolveSameSite(probe.exchangeId) ?? null)
          : null,
      },
    })
    const cited = [before, control, unauth, probe, after]
    return {
      request,
      cited,
      vulnClass: 'csrf',
      ...(picked.mismatch && { targetGap: picked.mismatch }),
    }
  },
  vetoConfirmed: NO_CONFIRMED_VETO,
  // Hook 2: an unbound `unauthControl` is the host's isolated anonymous replay of the operation-matched valid-token
  // control (no canary, its anti-forgery pair stripped), sent after `afterRead`: outside the readback window.
  diffHooks: {
    afterControl: NO_DIFF_HOOKS.afterControl,
    beforeSettle: async (core, state) => {
      const contract = contractOf('csrf_bypass')
      const roles = causalRoleReceipts(state.exchanges, [contract], ['probe'])
      if (roles.kind === 'refused') return
      const picked = selectCsrfControl(state.exchanges, contract, roles.receiptOf('probe'))
      await armRoleAnonReplay(core, state, contract, picked.control, 'unauthControl')
    },
  },
}
