/**
 * Redeemed-token allowlist: `(run, round, fork, origin)`-scoped SHA-256 digests of non-vault tokens the host captured as
 * artifacts (a `site` / isolated-world `postMessage`, a minted API key, ...) that an anonymous caller may redeem under any
 * `Authorization` scheme on exactly that round, target copy and origin.
 *
 * Fail closed: a digest is admitted only on an exact `(run, round, fork, origin, digest)` match; any other run, round
 * (the host-stamped `req.egress.roundId`, never the caller's jar), fork, origin or token stays `forbidden_header`. Registration refuses every run custody digest (registered
 * secrets, principal custody history, isolated login generations, retired jar credentials: `runCustodyDigests`) and
 * the broker re-checks every admission against the request's full vault custody plus that same run custody, so a vault
 * credential can never ride this channel even if it was registered. The per-run digest set shares the registered
 * `EPHEMERAL_TOKEN_SCAN_BUDGETS.maxTokensPerRun` ceiling; overflow digests are refused (never admitted) and reported.
 * Rounds are released with their session jar (`releaseRoundSessionJar`), runs with `disposeRun`.
 */
import { EPHEMERAL_TOKEN_SCAN_BUDGETS } from '../../core/budgets/run-safety-budgets-transport.ts'
import { type CanonicalOrigin, toCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { BrokerHttpRequest } from './broker-types.ts'
import type { SecondOrderStore } from './canary-broker-types.ts'

export const REDEEMED_TOKEN_ADMITTED_EVENT = 'broker.admission.redeemed_token_admitted'
const REDEEMED_TOKENS_TRUNCATED_EVENT = 'broker.redeemed_tokens.truncated'

/** The copy of the target a token was minted on: the live target, or one lab fork. */
export type RedeemedForkScope =
  | { readonly kind: 'canonical' }
  | { readonly kind: 'fork'; readonly forkId: string }

/** The copy a hop to `origin` reaches under `dial`: a fork serves its canonical origin alone. */
export const redeemedForkScopeOf = (
  dial: Pick<RuntimeForkDial, 'forkId' | 'canonicalOrigin'> | undefined,
  origin: CanonicalOrigin,
): RedeemedForkScope =>
  dial !== undefined && origin === toCanonicalOrigin(dial.canonicalOrigin)
    ? { kind: 'fork', forkId: dial.forkId }
    : { kind: 'canonical' }

/** The copy of the target a request is addressed to. */
export function targetCopyOf(
  req: Pick<BrokerHttpRequest, 'origin' | 'forkDial'>,
): RedeemedForkScope {
  const origin = toCanonicalOrigin(req.origin)
  return origin === null ? { kind: 'canonical' } : redeemedForkScopeOf(req.forkDial, origin)
}

/** One round's captured-artifact scope: the run, the round's broker handle (`egress.roundId`), the fork, the origin. */
export interface RedeemedTokenScope {
  readonly runId: string
  readonly round: string
  readonly forkScope: RedeemedForkScope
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

function forkKey(scope: RedeemedForkScope): string {
  switch (scope.kind) {
    case 'canonical':
      return 'canonical'
    case 'fork':
      return `fork:${scope.forkId}`
    default:
      return assertNever(scope)
  }
}

const scopeKey = (round: string, fork: RedeemedForkScope, origin: string): string =>
  `${round}\0${forkKey(fork)}\0${origin}`

export class RedeemedTokenAllowlist {
  /** run key -> `round\0fork\0origin` -> digests. */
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
      const key = scopeKey(scope.round, scope.forkScope, origin)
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

  /** Whether `digest` is registered on exactly `scope` (`round: null`: a hop outside any round redeems nothing). */
  has(
    runKey: string,
    scope: {
      readonly round: string | null
      readonly forkScope: RedeemedForkScope
      readonly origin: string
    },
    digest: string,
  ): boolean {
    const origin = redeemedTokenOrigin(scope.origin)
    if (scope.round === null || origin === null) return false
    const key = scopeKey(scope.round, scope.forkScope, origin)
    return this.byRun.get(runKey)?.get(key)?.has(digest) === true
  }

  /** Round-end release of every fork's and origin's digests registered under `round`. */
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
