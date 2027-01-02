/**
 * Credential placeholder refusal of one raw `kovo.http` hop (`layer: verify`): the fail-closed refusal (zero hops
 * sent) before `prove-host-dispatch.ts` reaches the wire.
 */
import { liveLeaseValue } from './prove-disposable-pool.ts'
import { KOVO_HTTP_USAGE } from './prove-fetch-init.ts'
import type { HopSecretPlane } from './prove-hop-vault-secrets.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RoundState } from './prove-round-state.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import {
  carriesRoundSecretPlaceholder,
  labelSecretPlaceholders,
  roundSecretCustodyOf,
} from './prove-secret-placeholders.ts'

/** A raw hop refused for carrying an unsubstituted secret placeholder (zero hops sent). */
export const UNSUBSTITUTED_PLACEHOLDER_COUNTER = 'coding_prove.http.secret_placeholder_refused'

/** A `factors_only` hop never carries a credential placeholder (`user.secret` / `kovo.users.disposable()`). */
export function refuseCredentialPlaceholders(
  core: ProveHostCore,
  state: RoundState,
  plane: HopSecretPlane,
  carriers: readonly string[],
): void {
  if (plane.kind !== 'factors_only' || !carriesRoundSecretPlaceholder(state, carriers)) return
  core.onCounter?.(UNSUBSTITUTED_PLACEHOLDER_COUNTER)
  throw new ProveSandboxApiMisuseError(
    'user.fetch: the request carries a user.secret() / kovo.users.disposable() placeholder, which user.fetch never ' +
      'substitutes (the literal placeholder would reach the wire)',
    'anon.loginAs({ label, steps: [{ request: { method, url, headers, body } }] }) // placeholders resolve in ' +
      'loginAs steps, page.fill and kovo.jar().fetch headers / body only',
    'secret_placeholder_unsubstituted',
  )
}

/** The mailbox of a live `kovo.users.disposable()` account. */
export interface DisposableMailbox {
  /** The `email` placeholder the script holds. */
  readonly handle: string
  readonly address: string
  /** How a recorded request shows the address the host put in it. */
  readonly label: string
}

/**
 * The mailboxes of the round's live disposable accounts. An address is no secret, so the host may read mail for it; the
 * account's password, a vault secret and a retired account name none.
 */
export const disposableMailboxesOf = (
  round: Pick<RoundState, 'secretCustody'>,
): readonly DisposableMailbox[] =>
  roundSecretCustodyOf(round).flatMap(custody =>
    [...custody.placeholders].flatMap(([handle, entry]) => {
      if (entry.kind !== 'ephemeral' || entry.mint !== 'ephemeralEmail') return []
      const address = liveLeaseValue(entry.lease, entry.mint)
      return address === null
        ? []
        : [{ handle, address, label: labelSecretPlaceholders(custody, handle) }]
    }),
  )

/** Membrane snapshot refusals of a hop's script-supplied input: catchable `sandbox_api_misuse` script errors. */
export const httpMisuse = (problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`user.fetch: ${problem}`, KOVO_HTTP_USAGE)
