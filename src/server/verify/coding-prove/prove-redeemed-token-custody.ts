/**
 * Runtime redeemed-bearer custody of a `credential_redemption` round (`layer: verify`): once the round declares its
 * `credentialPath` (`kovo.bind({ params })` / `--args`, the ONE `parseProveJsonPath` grammar the settlement reads), the
 * host reads the minted credential at that leaf of every anonymous `2xx` JSON response the round commits and registers
 * its SHA-256 digest with the run broker for exactly `(run, round, fork, origin)` of that exchange
 * (`RequestBroker.registerRedeemedTokenDigests`). It runs at commit time (every script-visible exchange the round
 * appends) and again on every `kovo.bind` (an arm committed before its `credentialPath` was declared, a `redeem` /
 * `ownRedeem` bind), through this one idempotent function. The round's later credential-free `probe` / `ownProbe`
 * presenting it under any `Authorization` scheme is then admitted on the anonymous caller plane of that ONE scope;
 * another round, run, fork or origin stays `forbidden_header`, and the broker refuses any run custody value (vault persona
 * secrets, their history, isolated logins, retired jar values) at registration and at every admission.
 *
 * The host reads only the leaf the settlement contract names; it never scans or guesses which value is a credential.
 * A missing / non-string leaf, a persona-authenticated or non-`2xx` exchange, an exchange carrying another role's tag
 * (host handshake hops, Chromium-sent cross-site requests, other bound slots) and an `afterEach` cleanup request (it
 * rides a post-verdict sub-round, never the round transcript) register nothing (fail closed: the probe then rides only
 * the transport's other admission channels). A malformed `credentialPath`, or a bound redemption arm with none
 * declared, registers nothing and is counted (`path_malformed` / `path_absent`), never skipped silently.
 */
import { createHash } from 'node:crypto'
import type {
  RedeemedForkScope,
  RedeemedTokenRegistration,
} from '../../boundary/transport/broker-redeemed-tokens.ts'
import {
  isUnauthenticatedPersonaId,
  type WireBindingHmac,
} from '../../core/ports/kernel-host-ports.ts'
import { readPath } from '../../kernel/oracles/protocol-state-helpers.ts'
import { assertNever } from '../../run-status.ts'
import { parseProveJsonPath } from './oracle-spec-registry.ts'
import type { RoundForkLedger } from './prove-fork-round-ledger.ts'
import { GENERATED_ROUTE_SPECS } from './oracles/generated-oracle-specs.ts'
import type { RouteRow } from './oracle-spec-row-helpers.ts'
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
        /** The copy of the target that minted the tokens. */
        forkScope: RedeemedForkScope,
      ) => RedeemedTokenRegistration
      /**
       * The HMAC of the wire atom a hop presenting registered `token` carries; `null`: not registered, or run custody.
       */
      readonly bindBearer: (
        session: string,
        origin: string,
        token: string,
        forkScope: RedeemedForkScope,
        /** The auth-scheme before the token, in whichever header it rides; `null`: the header holds the token alone. */
        scheme: string | null,
      ) => WireBindingHmac | null
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

export const NO_REDEEMED_TOKEN_BROKER: ProveRedeemedTokenPort = Object.freeze({
  kind: 'unavailable',
  reason: 'transport_owns_no_run_broker',
})

/**
 * Every role a route declares as minting the credential its round replays (`RouteRow.credentialMintRoles`); an untagged
 * exchange (a script request not yet bound to any slot) is a candidate too, any other tag is not.
 */
const CREDENTIAL_MINT_ROLES: ReadonlySet<string> = new Set(
  Object.values<RouteRow>(GENERATED_ROUTE_SPECS).flatMap(route => route.credentialMintRoles ?? []),
)

/**
 * `credentialPath \0 exchangeId` pairs already read per round (keyed by the round's own bindings object, shared by its
 * sub-rounds; dropped with the round).
 */
const REGISTERED = new WeakMap<ProveRoundBindings, Set<string>>()

/** The round facts the registration reads. */
export interface RedeemedTokenRound {
  readonly session: string
  readonly bindings: ProveRoundBindings
  readonly exchanges: readonly RecordedProveExchange[]
  /** Which exchanges dialed a fork: a token redeems only on the copy of the target that minted it. */
  readonly fork: Pick<RoundForkLedger, 'scopes'>
}

/** The copy of the target the recorded exchange `exchangeId` ran on. */
export function mintedForkScopeOf(
  fork: RedeemedTokenRound['fork'],
  exchangeId: string,
): RedeemedForkScope {
  const scope = fork.scopes.find(s => s.exchangeId === exchangeId)
  return scope === undefined ? { kind: 'canonical' } : { kind: 'fork', forkId: scope.forkId }
}

/** The round's declared `credentialPath` (`'/a/b'`, `'a.b'` or `['a', 'b']`) via the one `parseProveJsonPath` grammar. */
type CredentialPath =
  | { readonly kind: 'declared'; readonly path: readonly string[] }
  | { readonly kind: 'absent' }
  | { readonly kind: 'malformed'; readonly raw: string }

function credentialPathOf(bindings: ProveRoundBindings): CredentialPath {
  const raw = effectiveProveArgs(bindings)['credentialPath']
  if (raw === undefined) return { kind: 'absent' }
  const malformed = { kind: 'malformed', raw: JSON.stringify(raw) ?? String(raw) } as const
  if (typeof raw !== 'string' && !Array.isArray(raw)) return malformed
  try {
    return { kind: 'declared', path: parseProveJsonPath(raw as string | readonly string[]) }
  } catch (err) {
    if (!(err instanceof TypeError)) throw err
    return malformed
  }
}

/** Count `name` once per round and `key` (the registration is re-run at every commit and bind). */
function countOnce(
  done: Set<string>,
  key: string,
  name: string,
  count: (name: string, delta?: number) => void,
): void {
  if (done.has(key)) return
  done.add(key)
  count(name)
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
 * Register the minted credential of every redemption candidate the round committed and this function has not read yet
 * under the declared `credentialPath` (module doc); idempotent per `(credentialPath, exchange)`. `count` receives the
 * host counters
 * (`coding_prove.redeemed_token.{registered,refused,unavailable,path_malformed,path_absent}`).
 */
export function registerRoundRedeemedTokens(
  port: ProveRedeemedTokenPort,
  round: RedeemedTokenRound,
  count: (name: string, delta?: number) => void,
): void {
  const declared = credentialPathOf(round.bindings)
  const done = REGISTERED.get(round.bindings) ?? new Set<string>()
  REGISTERED.set(round.bindings, done)
  switch (declared.kind) {
    case 'declared':
      break
    case 'malformed':
      // Settlement refuses the same value as `param_malformed`; the custody side names it instead of going silent.
      countOnce(
        done,
        `\0malformed\0${declared.raw}`,
        'coding_prove.redeemed_token.path_malformed',
        count,
      )
      return
    case 'absent':
      // Any round without a path is not a redemption round, unless it bound a redemption arm: then the missing
      // `credentialPath` is why its Bearer probe stays `forbidden_header`.
      if (
        round.exchanges.some(
          ex => ex.roleTag !== undefined && CREDENTIAL_MINT_ROLES.has(ex.roleTag),
        )
      )
        countOnce(done, '\0absent', 'coding_prove.redeemed_token.path_absent', count)
      return
    default:
      assertNever(declared, 'CredentialPath')
  }
  const path = declared.path
  const pathKey = JSON.stringify(path)
  for (const ex of round.exchanges) {
    if (ex.roleTag !== undefined && !CREDENTIAL_MINT_ROLES.has(ex.roleTag)) continue
    const key = `${pathKey}\0${ex.exchangeId}`
    if (done.has(key)) continue
    done.add(key)
    const credential = mintedCredentialOf(ex, path)
    if (credential === null) continue
    if (port.kind === 'unavailable') {
      count('coding_prove.redeemed_token.unavailable')
      continue
    }
    const digest = createHash('sha256').update(credential, 'utf8').digest('hex')
    const outcome = port.register(
      round.session,
      ex.origin,
      [digest],
      mintedForkScopeOf(round.fork, ex.exchangeId),
    )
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
