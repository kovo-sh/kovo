/**
 * `protocol_state` variant `csrf_bypass` (`layer: verify`): the valid-token control (host-selected), unauthenticated
 * control and cross-origin probe arms, the before / after readbacks and the host-complete round transcript (the
 * kernel vetoes any uncited write inside the readback window), plus the probe cookie's host-attested SameSite.
 */
import { evidenceFactLog } from '../../prove-host-ports.ts'
import { CSRF_CARRIER_GAP, csrfTokenStateOf } from '../../prove-csrf-token-carrier.ts'
import { selectCsrfControl } from '../../prove-csrf-control-selection.ts'
import {
  contractOf,
  firstRoleOf,
  NO_CONFIRMED_VETO,
  protocolCustodyRequest,
  type ProtocolVariant,
  timedArmOf,
} from '../../prove-protocol-state-contracts.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../../prove-rejection-diagnostics.ts'

export const variant: ProtocolVariant = {
  shape: (core, state) => {
    const first = firstRoleOf(state, 'csrf_bypass')
    const canary = state.canaries.filter(c => c.kind === 'mutationCanary').at(-1)?.plaintext ?? ''
    const picked = selectCsrfControl(state.exchanges, contractOf('csrf_bypass'), first('probe'))
    const [control, unauth, probe, before, after] = [
      picked.control,
      first('unauthControl'),
      first('probe'),
      first('beforeRead'),
      first('afterRead'),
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
}
