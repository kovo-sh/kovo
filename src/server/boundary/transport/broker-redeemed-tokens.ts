/**
 * Redeemed-token allowlist: `(run, round, origin)`-scoped SHA-256 digests of non-vault tokens the host captured as
 * artifacts (a `site` / isolated-world `postMessage`, ...) that an anonymous caller may redeem as `Authorization:
 * Bearer <token>` on exactly that round and origin.
 *
 * Fail closed: a digest is admitted only on an exact `(run, round, origin, digest)` match; any other run, round
 * (`req.session`), origin or token stays `forbidden_header`. Registration refuses every run custody digest (registered
 * secrets, principal custody history, isolated login generations, retired jar credentials: `runCustodyDigests`) and
 * the broker re-checks every admission against the request's full vault custody plus that same run custody, so a vault
 * credential can never ride this channel even if it was registered. The per-run digest set shares the registered
 * `EPHEMERAL_TOKEN_SCAN_BUDGETS.maxTokensPerRun` ceiling; overflow digests are refused (never admitted) and reported.
 * Rounds are released with their session jar (`releaseRoundSessionJar`), runs with `disposeRun`.
 */
import { EPHEMERAL_TOKEN_SCAN_BUDGETS } from '../../core/budgets/run-safety-budgets-transport.ts'
import type { SecondOrderStore } from './canary-broker-types.ts'

export const REDEEMED_TOKEN_ADMITTED_EVENT = 'broker.admission.redeemed_token_admitted'
const REDEEMED_TOKENS_TRUNCATED_EVENT = 'broker.redeemed_tokens.truncated'

/** One round's captured-artifact scope: the run, the round's broker session label (`req.session`), the origin. */
export interface RedeemedTokenScope {
  readonly runId: string
  readonly round: string
  readonly origin: string
}

/**
 * Outcome of one registration: refused scopes register nothing; `refused` counts malformed / vault / overflow digests;
 * `custody_saturated` = the run's retired-credential exclusion overflowed, so nothing can be proven non-vault.
 */
export type RedeemedTokenRegistration =
  | {
      readonly kind: 'registered'
      readonly registered: number
      readonly refused: number
      readonly clipped: number
    }
  | { readonly kind: 'invalid_scope'; readonly reason: string }
  | { readonly kind: 'custody_saturated' }

const SHA256_HEX = /^[0-9a-f]{64}$/

/** Lower-cased `scheme://host[:port]` of an http(s) origin, else `null`. */
function redeemedTokenOrigin(raw: string): string | null {
  if (!URL.canParse(raw.trim())) return null
  const url = new URL(raw.trim())
  return url.protocol === 'http:' || url.protocol === 'https:' ? url.origin.toLowerCase() : null
}

const scopeKey = (round: string, origin: string): string => `${round}\0${origin}`

export class RedeemedTokenAllowlist {
  /** run key -> `round\0origin` -> digests. */
  private readonly byRun = new Map<string, Map<string, Set<string>>>()

  register(
    runKey: string,
    scope: Omit<RedeemedTokenScope, 'runId'>,
    digests: readonly string[],
    vaultDigests: ReadonlySet<string>,
    store: SecondOrderStore | undefined,
  ): RedeemedTokenRegistration {
    const origin = redeemedTokenOrigin(scope.origin)
    if (origin === null) return { kind: 'invalid_scope', reason: 'origin is not an http(s) origin' }
    if (scope.round.trim().length === 0) return { kind: 'invalid_scope', reason: 'round is blank' }
    let rounds = this.byRun.get(runKey)
    let held = 0
    for (const set of rounds?.values() ?? []) held += set.size
    let registered = 0
    let refused = 0
    let clipped = 0
    for (const digest of digests) {
      if (!SHA256_HEX.test(digest) || vaultDigests.has(digest)) {
        refused += 1
        continue
      }
      const key = scopeKey(scope.round, origin)
      const existing = rounds?.get(key)
      if (existing?.has(digest)) continue
      if (held >= EPHEMERAL_TOKEN_SCAN_BUDGETS.maxTokensPerRun) {
        clipped += 1
        continue
      }
      if (!rounds) {
        rounds = new Map()
        this.byRun.set(runKey, rounds)
      }
      let set = existing
      if (!set) {
        set = new Set()
        rounds.set(key, set)
      }
      set.add(digest)
      held += 1
      registered += 1
    }
    if (clipped > 0)
      store?.event(
        runKey === 'default' ? null : runKey,
        REDEEMED_TOKENS_TRUNCATED_EVENT,
        'Redeemed-token digests refused at the EPHEMERAL_TOKEN_SCAN_BUDGETS per-run ceiling.',
        { runId: runKey, clipped },
      )
    return { kind: 'registered', registered, refused: refused + clipped, clipped }
  }

  has(runKey: string, round: string | undefined, origin: string, digest: string): boolean {
    const normalized = redeemedTokenOrigin(origin)
    if (round === undefined || normalized === null) return false
    return this.byRun.get(runKey)?.get(scopeKey(round, normalized))?.has(digest) === true
  }

  /** Round-end release of every origin's digests registered under `round`. */
  releaseRound(runKey: string, round: string): void {
    const rounds = this.byRun.get(runKey)
    if (!rounds) return
    for (const key of [...rounds.keys()]) if (key.startsWith(`${round}\0`)) rounds.delete(key)
    if (rounds.size === 0) this.byRun.delete(runKey)
  }

  /** Run-origin custody purge: drop every round's digests for `origin`. */
  purgeRunOrigin(runKey: string, origin: string): void {
    const rounds = this.byRun.get(runKey)
    const normalized = redeemedTokenOrigin(origin)
    if (!rounds || normalized === null) return
    for (const key of [...rounds.keys()]) if (key.endsWith(`\0${normalized}`)) rounds.delete(key)
    if (rounds.size === 0) this.byRun.delete(runKey)
  }

  disposeRun(runKey: string): void {
    this.byRun.delete(runKey)
  }

  clear(): void {
    this.byRun.clear()
  }
}
