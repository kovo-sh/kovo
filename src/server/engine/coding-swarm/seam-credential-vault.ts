/**
 * The seam's host credential vault for `persona_login` / `user.secret` (C92): the run grant's sealed persona vault
 * (`swarmRuntime.personas`) plus the run broker's isolated-session login (`v9ProveRoundBroker`).
 *
 *  - `vaultSecret`        -> the persona record's credential slot (`personaVaultSlotValue`); absent persona / slot =>
 *                            `null`, which the handshake turns into misuse naming only the persona + slot.
 *  - `stepUpFactorCode`   -> the persona's enrolled TOTP code (or a same-format decoy) at call time (a derived code once
 *                            per time step, sender and run, else `step_spent`); no seed => `null`. A sender the vault
 *                            does not hold as another persona (a sign-in generation, a host ride) counts as the owner.
 *  - `personaLoginOrigins`-> the persona's allowlisted + login origins inside the run scope (substitution scope).
 *  - `personaLoginUniverse` -> whether a lab fork can serve the persona's login, or only the live target.
 *  - `loginPersona`       -> ONE fresh upstream login through the broker's isolated-session mint, keyed exactly as the
 *                            generation's hops (persona + upstream-login handle + caller assignment) resolve it, so the
 *                            broker carries the minted credential; the script only ever sees `<persona>#g<n>`.
 * A seam with no persona vault or no round broker is `unavailable` (fail closed, counted), never a partial vault.
 *
 * C104a Move 1: a login resolves to the 4-state `PersonaLoginOutcome`. A minted session is `minted` ONLY after the
 * persona's operator-declared liveness read (`verifyPath` on `verifyOrigin` / the target, else its liveness
 * calibration URL) was denied to the anonymous control and succeeded on the minted session; otherwise it is
 * `mint_unconfirmed` (never a denial), `wire_auth_denied` (the minted read itself was auth-denied) or `mint_fault`.
 */
import { roundSessionBrokerHandle } from '../../broker-session-isolation.ts'
import {
  dispatchFactorCode,
  OWNER_SENDER,
  type FactorSender,
} from '../../boundary/auth/factor-custody.ts'
import {
  personaLoginUniverseOf,
  personaVaultOrigins,
  personaVaultSlotValue,
} from '../../boundary/custody/vault-persona-slots.ts'
import type {
  PersonaLivenessPair,
  PersonaLivenessRead,
  PersonaLoginOutcome,
  ProveCredentialVaultPort,
} from '../../verify/coding-prove/prove-auth-handshake.ts'
import { foldStatus, outcomeIsAuthDenial, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import type { ResolvedPersona } from '../../boundary/custody/vault-types.ts'
import type { V9Option7ExecutionSeam } from '../index.ts'
import { workerAssignmentIdOf } from './seam-worker-identity.ts'

/**
 * The persona's operator-declared liveness read inside the run scope: `verifyPath` on `verifyOrigin` (else the
 * target), else its liveness calibration URL; `null` when it declares none in scope (no guessed probe path).
 */
function personaLivenessUrl(
  record: ResolvedPersona,
  allowedOrigins: readonly string[],
  targetOrigin: string,
): string | null {
  const inScope = (raw: string): string | null =>
    URL.canParse(raw) && allowedOrigins.includes(new URL(raw).origin) ? new URL(raw).href : null
  const verifyPath = record.loginConfig?.verifyPath
  if (typeof verifyPath === 'string' && verifyPath.startsWith('/')) {
    const declared = inScope(
      new URL(verifyPath, record.loginConfig?.verifyOrigin ?? targetOrigin).href,
    )
    if (declared !== null) return declared
  }
  const calibrated = record.livenessCalibration?.url
  return calibrated === undefined ? null : inScope(calibrated)
}

/**
 * Classify a minted login by its liveness read (C104a Move 1): `minted` needs anon denied (a wire 401 / 403, the only
 * anonymous-control denial admitted) AND minted success.
 */
function livenessOutcome(
  headers: Readonly<Record<string, string>>,
  read: PersonaLivenessPair,
): PersonaLoginOutcome {
  if (!outcomeIsAuthDenial(foldStatus(read.anonControl.status))) {
    return { kind: 'mint_unconfirmed', headers, exchange: { kind: 'anon_not_denied', read } }
  }
  const minted = foldStatus(read.minted.status)
  if (outcomeIsOk(minted)) {
    return { kind: 'minted', headers, livenessExchange: read }
  }
  if (outcomeIsAuthDenial(minted)) {
    return { kind: 'wire_auth_denied', status: read.minted.status, exchange: read }
  }
  return { kind: 'mint_unconfirmed', headers, exchange: { kind: 'minted_read_inconclusive', read } }
}

async function confirmMintedLogin(
  headers: Readonly<Record<string, string>>,
  livenessUrl: string | null,
  liveness: PersonaLivenessRead,
): Promise<PersonaLoginOutcome> {
  if (livenessUrl === null) {
    return { kind: 'mint_unconfirmed', headers, exchange: { kind: 'no_liveness_read' } }
  }
  return livenessOutcome(headers, await liveness(livenessUrl, headers))
}

export function seamCredentialVaultPort(
  seam: Pick<V9Option7ExecutionSeam, 'swarmRuntime' | 'v9ProveRoundBroker' | 'onEvent'>,
  runId: string,
  allowedOrigins: readonly string[],
  bump: (name: string) => void,
): ProveCredentialVaultPort {
  const vault = seam.swarmRuntime?.personas
  const roundBroker = seam.v9ProveRoundBroker
  if (vault === undefined || vault.size === 0) {
    bump('kernel.credential_vault.unbound.persona_vault_absent')
    return { kind: 'unavailable', reason: 'seam_persona_vault_absent' }
  }
  if (roundBroker === undefined || roundBroker === null) {
    bump('kernel.credential_vault.unbound.round_broker_absent')
    return { kind: 'unavailable', reason: 'seam_round_broker_absent' }
  }
  const targetOrigin = allowedOrigins[0]!
  bump('kernel.credential_vault.bound')
  return {
    kind: 'bound',
    vaultSecret: (persona, slot) => {
      const record = vault.get(persona)
      return record === undefined ? null : personaVaultSlotValue(record, slot)
    },
    stepUpFactorCode: (persona, ask) => {
      const record = vault.get(persona)
      if (record === undefined) return null
      const other = ask.sender.kind === 'persona' ? vault.get(ask.sender.persona) : undefined
      const sender: FactorSender =
        ask.sender.kind !== 'persona'
          ? ask.sender
          : other === undefined || other.id === record.id
            ? OWNER_SENDER
            : { kind: 'persona', persona: other.id }
      return dispatchFactorCode(runId, record, { ...ask, sender }, Date.now())
    },
    personaLoginOrigins: persona => {
      const record = vault.get(persona)
      return record === undefined ? new Set() : personaVaultOrigins(record, allowedOrigins)
    },
    personaLoginUniverse: persona => {
      const record = vault.get(persona)
      // An unknown persona sends nothing in any universe (`persona_absent`).
      return record === undefined ? 'round_universe' : personaLoginUniverseOf(record, targetOrigin)
    },
    loginPersona: async (persona, sessionKey, caller, liveness, forkDial, round, signal) => {
      const record = vault.get(persona)
      if (record === undefined) {
        bump('kernel.credential_vault.login.persona_absent')
        return { kind: 'mint_fault', fault: 'persona_absent' }
      }
      const outcome = await roundBroker.broker.mintRoundPersonaLogin({
        runId,
        personaHandle: persona,
        // The exact broker handle + assignment the generation's hops carry (`toBrokerRequest`).
        session: roundSessionBrokerHandle(sessionKey),
        assignmentId: workerAssignmentIdOf(roundBroker.workerId, caller),
        origin: targetOrigin,
        forkDial,
        round,
        signal,
      })
      bump(`kernel.credential_vault.login.${outcome.kind}`)
      if (outcome.kind === 'mint_failed') {
        // The login's error class (no credential value) reaches the run events, never erased into a bare denial.
        seam.onEvent?.('coding_prove.credential_vault.login_failed', outcome.error, { persona })
      }
      if (outcome.kind !== 'minted') return { kind: 'mint_fault', fault: outcome.kind }
      const livenessUrl = personaLivenessUrl(record, allowedOrigins, targetOrigin)
      const confirmed = await confirmMintedLogin(outcome.headers, livenessUrl, liveness)
      bump(`kernel.credential_vault.liveness.${confirmed.kind}`)
      return confirmed
    },
  }
}
