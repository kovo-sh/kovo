/**
 * `protocol_state` variant `csrf_bypass` (`layer: verify`): the valid-token control (host-selected), unauthenticated
 * control and cross-origin probe arms, the before / after readbacks and the host-complete round transcript (the
 * kernel vetoes any uncited write inside the readback window), plus the probe cookie's host-attested SameSite. Each
 * arm is its role's causal receipt (`causalRoleReceipts`): an ambiguous role binding is a named gap, never a guess
 * (two conflicting probe-operation controls: the typed `ambiguous_csrf_control` sub-gap). An unbound `unauthControl` is
 * the host's (`prove-protocol-state-diff-synthesis.ts`).
 */
import { evidenceFactLog } from '../../prove-host-ports.ts'
import {
  CSRF_CARRIER_GAP,
  CSRF_KEPT_VALUE_GAP,
  csrfTokenStateOf,
} from '../../prove-csrf-token-carrier.ts'
import { selectCsrfControl } from '../../prove-csrf-control-selection.ts'
import { causalRoleReceiptGap, causalRoleReceipts } from '../../prove-exchange-views.ts'
import { leftOutHeadersGapOf } from '../../prove-cross-site-probe.ts'
import { causalSlotRefusalMessage } from '../../prove-causal-slot-resolver.ts'
import {
  contractOf,
  csrfArmOf,
  NO_CONFIRMED_VETO,
  protocolCustodyRequest,
  type ProtocolVariant,
} from '../../prove-protocol-state-contracts.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../../prove-rejection-diagnostics.ts'
import {
  carriedMarkerOf,
  probeMarkerBesideControlOf,
  severalMarkersFact,
  type ProbeMarkerRead,
} from '../../support/prove-probe-marker.ts'

/** The arms resolved as causal role receipts (`control` is operation-matched by `selectCsrfControl`). */
const ROLES = ['unauthControl', 'probe', 'beforeRead', 'afterRead'] as const

export const variant: ProtocolVariant = {
  shape: (core, state) => {
    const contract = contractOf('csrf_bypass')
    const roles = causalRoleReceipts(state.exchanges, [contract], ROLES)
    if (roles.kind === 'refused') return causalRoleReceiptGap(roles)
    const receipt = roles.receiptOf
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
    // The kernel refuses a canary either control carries, so a value a control repeats is never the probe's marker.
    const controlHandles = [control, unauth].flatMap(c => c?.usedHandles ?? [])
    const read: ProbeMarkerRead = probe
      ? probeMarkerBesideControlOf(state.canaries, probe, { usedHandles: controlHandles })
      : { kind: 'none' }
    if (read.kind === 'several')
      return {
        gap: severalMarkersFact(read),
        reasonCode: 'missing_protocol_state_custody',
        subGap: null,
      }
    // No carried marker is the kernel's own `weak_canary` refusal.
    const canary = carriedMarkerOf(read) ?? ''
    const tokenState =
      control && probe
        ? csrfTokenStateOf({
            state,
            armOf: ex => csrfArmOf(core, state, ex),
            control,
            probe,
            canary,
            resourceData: [before, after],
          })
        : undefined
    if (tokenState === null) {
      const subGap = { gap: 'credential_unbound', persona: control!.actorPersona } as const
      return { reasonCode: 'missing_protocol_state_custody', gap: CSRF_CARRIER_GAP, subGap }
    }
    const timed = (ex: RecordedRoundExchange | undefined) =>
      ex ? csrfArmOf(core, state, ex) : null
    const probeArm = probe && { ...csrfArmOf(core, state, probe), csrfToken: tokenState ?? null }
    const controlArm = control && {
      ...csrfArmOf(core, state, control),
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
        transcript: state.exchanges.map(ex => csrfArmOf(core, state, ex)),
        // Host-attested SameSite of the probe's authenticating cookie (fact-log `Set-Cookie`, omitted = `Lax`).
        sessionCookieSameSite: probe
          ? (evidenceFactLog(core.evidence)?.resolveSameSite(probe.exchangeId) ?? null)
          : null,
      },
    })
    const cited = [before, control, unauth, probe, after]
    const targetGap = picked.mismatch ?? leftOutHeadersGapOf(core, control, probe)
    return {
      request,
      cited,
      probe,
      vulnClass: 'csrf',
      tokenGap: CSRF_KEPT_VALUE_GAP,
      ...(targetGap !== null && { targetGap }),
    }
  },
  vetoConfirmed: NO_CONFIRMED_VETO,
}
