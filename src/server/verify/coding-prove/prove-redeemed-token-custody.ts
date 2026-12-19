/**
 * Runtime redeemed-bearer custody of a `credential_redemption` round (`layer: verify`): once the script binds the
 * round's credential-free `redeem` / `ownRedeem` arm (`kovo.bind`), the host reads the minted credential at the
 * round's declared `credentialPath` leaf of that arm's recorded `2xx` JSON response and registers its SHA-256 digest
 * with the run broker for exactly `(run, round session, origin of that arm)` (`RequestBroker.registerRedeemedTokenDigests`).
 * The round's later credential-free `probe` / `ownProbe` presenting it as `Authorization: Bearer` is then admitted on
 * the anonymous caller plane of that ONE round and origin; another round, run or origin stays `forbidden_header`, and
 * the broker refuses any run custody value (vault persona secrets, their history, isolated logins, retired jar values)
 * at registration and at every admission.
 *
 * The host reads only the leaf the settlement contract names; it never scans or guesses which value is a credential.
 * A missing / non-string leaf, a persona-authenticated or non-`2xx` arm registers nothing (fail closed: the probe then
 * rides only the transport's other admission channels).
 */
import { createHash } from 'node:crypto'
import type { RedeemedTokenRegistration } from '../../boundary/transport/broker-redeemed-tokens.ts'
import { isUnauthenticatedPersonaId } from '../../core/ports/kernel-host-ports.ts'
import { readPath } from '../../kernel/oracles/protocol-state-helpers.ts'
import { assertNever } from '../../run-status.ts'
import { effectiveProveArgs, type ProveRoundBindings } from './prove-explicit-bindings.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/**
 * The run broker's redeemed-token registration, bound to the run (`bound`), or `unavailable` (a transport with no run
 * broker: retests / remediation gates; nothing is registered and the counter names it).
 */
export type ProveRedeemedTokenPort =
  | {
      readonly kind: 'bound'
      /** Register `digests` for the host round `session` label on `origin` (the binding maps it to its broker handle). */
      readonly register: (
        session: string,
        origin: string,
        digests: readonly string[],
      ) => RedeemedTokenRegistration
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

export const NO_REDEEMED_TOKEN_BROKER: ProveRedeemedTokenPort = Object.freeze({
  kind: 'unavailable',
  reason: 'transport_owns_no_run_broker',
})

/** `credential_redemption` roles whose response mints the credential the round replays. */
const REDEMPTION_ROLES: ReadonlySet<string> = new Set(['redeem', 'ownRedeem'])

/** Exchange ids already registered per round (keyed by the round's own bindings object; dropped with the round). */
const REGISTERED = new WeakMap<ProveRoundBindings, Set<string>>()

/** The round facts the registration reads. */
export interface RedeemedTokenRound {
  readonly session: string
  readonly bindings: ProveRoundBindings
  readonly exchanges: readonly RecordedProveExchange[]
}

function credentialPathOf(bindings: ProveRoundBindings): readonly string[] | null {
  const raw = effectiveProveArgs(bindings)['credentialPath']
  return Array.isArray(raw) && raw.length > 0 && raw.every(seg => typeof seg === 'string')
    ? (raw as readonly string[])
    : null
}

/** The minted credential of one bound redemption arm, or `null` (fail closed). */
function mintedCredentialOf(ex: RecordedProveExchange, path: readonly string[]): string | null {
  if (!isUnauthenticatedPersonaId(ex.actorPersona) || ex.status < 200 || ex.status >= 300)
    return null
  const leaf = readPath(ex.responseJson, path)
  return leaf.found && typeof leaf.value === 'string' && leaf.value.trim().length > 0
    ? leaf.value.trim()
    : null
}

/**
 * Register every newly bound redemption arm's minted credential (module doc); `count` receives the host counters
 * (`coding_prove.redeemed_token.{registered,refused,unavailable}`).
 */
export function registerRoundRedeemedTokens(
  port: ProveRedeemedTokenPort,
  round: RedeemedTokenRound,
  count: (name: string, delta?: number) => void,
): void {
  const path = credentialPathOf(round.bindings)
  if (path === null) return
  const done = REGISTERED.get(round.bindings) ?? new Set<string>()
  REGISTERED.set(round.bindings, done)
  for (const ex of round.exchanges) {
    if (ex.roleTag === undefined || !REDEMPTION_ROLES.has(ex.roleTag) || done.has(ex.exchangeId))
      continue
    done.add(ex.exchangeId)
    const credential = mintedCredentialOf(ex, path)
    if (credential === null) continue
    if (port.kind === 'unavailable') {
      count('coding_prove.redeemed_token.unavailable')
      continue
    }
    const digest = createHash('sha256').update(credential, 'utf8').digest('hex')
    const outcome = port.register(round.session, ex.origin, [digest])
    switch (outcome.kind) {
      case 'registered':
        if (outcome.registered > 0)
          count('coding_prove.redeemed_token.registered', outcome.registered)
        if (outcome.refused > 0) count('coding_prove.redeemed_token.refused', outcome.refused)
        break
      case 'invalid_scope':
      case 'custody_saturated':
        count('coding_prove.redeemed_token.refused')
        break
      default:
        assertNever(outcome, 'RedeemedTokenRegistration')
    }
  }
}
