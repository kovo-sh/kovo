/**
 * RSR-W0 P1 #5 / #8 (`layer: verify`): `kovo.users.disposable()`, the round-owned disposable account pool.
 *
 * A lease is a host-minted ephemeral identity: `ephemeralEmail` (`kovo-d<n>-<hex>@kovo-mint.invalid`) and
 * `ephemeralPassword`. The script only ever holds them as opaque placeholders; the host substitutes them in header /
 * body carriers of `loginAs` external-flow steps and `newPage` fills (the `user.secret` resolver,
 * `prove-secret-placeholders.ts`), never in a URL, masks both values back to their labels on every egress, and watches
 * both as Plane-1 run secrets (`watchRunSecret`) until round close.
 *  - Round ownership + R1 -> R2 rotation: a round's first `disposable()` call leases a fresh identity under a run-wide
 *    ordinal (`d<n>`), so round 2 of a proof signs up a NEW account, never round 1's (possibly mutated) one.
 *  - Deterministic retirement: round end retires every lease the round holds (`round_ended`). The run pool keeps every
 *    ended lease's placeholders (one pair per lease, disposed with the run core) and registers them into each later
 *    round, so a stale placeholder carried across rounds refuses its carrier (`secret_retired`), never sent as text.
 *  - Rate-limit exclusion: a flow hop that carried a live lease's value and drew `429` (RFC 6585) retires that lease
 *    (`rate_limited`): its placeholders refuse their carrier (`secret_retired`), and the next `disposable()` call
 *    leases a fresh identity.
 *  - FP-2 rate-limit pinning (`pinned`): a proof round of a rate-limit route (the declared oracle's `raw_429` policy:
 *    `anti_abuse_parity`, `app_stated_limits`, `xff_ratelimit_bypass`) measures the target's own limiter, so a fresh
 *    account would reset the per-account quota the proof observes and read as a missing limit. Such a round NEVER
 *    rotates: a `429` keeps the lease live (counted, never excluded), and every later round of the same proof call
 *    (Round 2, and any replay of either round) re-leases Round 1's identity (fresh placeholders, same account). A round
 *    cannot know whether it will be replayed, so no round end retires the lease: the proof call does, once it settles
 *    or throws (`retirePinnedProof`).
 */
import { randomBytes } from 'node:crypto'
import type { RoundlessHttpRequest } from '../../core/ports/kovo-scan-runtime.ts'
import { buildSecretEncodingVariants } from '../../core/redact/redact-variants.ts'
import { assertNever } from '../../run-status.ts'
import type { RoundRetryAfterPolicy } from './prove-rate-limit-probe.ts'
import type { SecretPlaceholderEntry } from './prove-secret-placeholders.ts'

/** The two host-minted credential halves of one disposable lease. */
export type EphemeralMint = 'ephemeralEmail' | 'ephemeralPassword'

/** Why a lease stopped resolving (module doc). */
export type DisposableRetirement = 'round_ended' | 'rate_limited'

export type DisposableLeaseState =
  | { readonly kind: 'leased' }
  | { readonly kind: 'retired'; readonly reason: DisposableRetirement }

/** One round-owned disposable identity; its raw values never leave the host. */
export interface DisposableLease {
  readonly ordinal: number
  readonly values: Readonly<Record<EphemeralMint, string>>
  state: DisposableLeaseState
}

/** What `kovo.users.disposable()` returns: the live lease's placeholders (never a value). */
export interface DisposableAccount {
  readonly email: string
  readonly password: string
}

/** The raw value of a live lease's mint; `null` once the lease is retired. */
export function liveLeaseValue(lease: DisposableLease, mint: EphemeralMint): string | null {
  return lease.state.kind === 'leased' ? lease.values[mint] : null
}

/** Live counters: a lease minted, retired at round end, or excluded after a rate-limited hop. */
export const DISPOSABLE_LEASED_COUNTER = 'coding_prove.disposable.leased'
export const DISPOSABLE_RETIRED_COUNTER = 'coding_prove.disposable.retired'
export const DISPOSABLE_RATE_LIMITED_COUNTER = 'coding_prove.disposable.rate_limited'
/** A `429` on a pinned (rate-limit route) lease: kept live, never rotated (FP-2). */
export const DISPOSABLE_RATE_LIMITED_PINNED_COUNTER = 'coding_prove.disposable.rate_limited_pinned'
/** A pinned proof's later round re-leased its Round 1 identity instead of minting a fresh one. */
export const DISPOSABLE_PINNED_REUSED_COUNTER = 'coding_prove.disposable.pinned_reused'

/**
 * How a round's disposable leases rotate: `rotating` = a fresh identity per round and after a rate-limited hop;
 * `pinned` = one identity for the whole proof call `proof` (FP-2, module doc), retired by {@link retirePinnedProof}.
 */
export type DisposableRotation =
  | { readonly kind: 'rotating' }
  | { readonly kind: 'pinned'; readonly proof: object }

/**
 * The rotation of every round of a proof call `proof` under its declared oracle's Retry-After policy: a rate-limit
 * route (`raw_429`) pins, every other round (explore included: it always honors) rotates.
 */
export function disposableRotationOf(
  policy: RoundRetryAfterPolicy,
  proof: object,
): DisposableRotation {
  switch (policy) {
    case 'honor':
      return { kind: 'rotating' }
    case 'raw_429':
      return { kind: 'pinned', proof }
    default:
      return assertNever(policy)
  }
}

/** The run-scoped pool (`ProveHostCore.disposablePool`): the lease ordinal allocator and every ended lease. */
export interface DisposableRunPool {
  /** Fresh on every lease, never reused across rounds. */
  readonly nextOrdinal: () => number
  /** Placeholder -> its retired entry (one pair per ended round lease). */
  readonly retired: Map<string, SecretPlaceholderEntry>
  /** Proof call scope -> its pinned identity (FP-2): disposed with the proof call, never an unbounded run map. */
  readonly pinned: WeakMap<object, DisposableLease>
}

export function openDisposableRunPool(): DisposableRunPool {
  let ordinal = 0
  return { nextOrdinal: () => ordinal++, retired: new Map(), pinned: new WeakMap() }
}

/**
 * End of the proof call `proof` (settled or thrown, every round and replay done): retires its pinned lease. A no-op for a
 * proof that pinned nothing.
 */
export function retirePinnedProof(
  run: DisposableRunPool,
  proof: object,
  onCounter: (name: string) => void,
): void {
  const lease = run.pinned.get(proof)
  if (lease === undefined) return
  run.pinned.delete(proof)
  retireLease(lease, 'round_ended', onCounter)
}

export interface RoundDisposableDeps {
  readonly run: DisposableRunPool
  /** The round's placeholder registry (`AuthHandshakeSession.placeholders`). */
  readonly placeholders: Map<string, SecretPlaceholderEntry>
  /** Watch a minted value as a Plane-1 run secret until round close (`watchRunSecret`). */
  readonly watch: (value: string) => void
  /** Run `fn` at round end (`RoundState.deferred`). */
  readonly atRoundEnd: (fn: () => void) => void
  /** The round's rotation (`disposableRotationOf`). */
  readonly rotation: DisposableRotation
  readonly onCounter: (name: string) => void
}

export interface RoundDisposablePool {
  /** `kovo.users.disposable()`: the round's live lease (leased on first call, re-leased after an exclusion). */
  readonly account: () => DisposableAccount
  /** One external-flow hop as sent (placeholders substituted) and its status: a `429` excludes the leases it carried. */
  readonly observeHop: (sent: RoundlessHttpRequest, status: number) => void
}

const placeholderOf = (): string => `kovo-secret-${randomBytes(12).toString('hex')}`

function mintLease(ordinal: number): DisposableLease {
  const tag = randomBytes(8).toString('hex')
  return {
    ordinal,
    values: Object.freeze({
      ephemeralEmail: `kovo-d${ordinal}-${tag}@kovo-mint.invalid`,
      // Upper, lower, digit and symbol classes: common password policies accept it as-is.
      ephemeralPassword: `Kv-${randomBytes(12).toString('hex')}-a9!`,
    }),
    state: { kind: 'leased' },
  }
}

function retireLease(
  lease: DisposableLease,
  reason: DisposableRetirement,
  onCounter: (name: string) => void,
): void {
  if (lease.state.kind === 'retired') return
  lease.state = { kind: 'retired', reason }
  onCounter(
    reason === 'rate_limited' ? DISPOSABLE_RATE_LIMITED_COUNTER : DISPOSABLE_RETIRED_COUNTER,
  )
}

/**
 * A round placeholder entry as the run pool keeps it after its round ended: always `retired` (a stale placeholder never
 * resolves again, even while a pinned lease lives on into its proof's next round), same values (still masked).
 */
function endedEntryOf(entry: SecretPlaceholderEntry): SecretPlaceholderEntry {
  if (entry.kind !== 'ephemeral' || entry.lease.state.kind === 'retired') return entry
  const ended: DisposableLease = {
    ordinal: entry.lease.ordinal,
    values: entry.lease.values,
    state: { kind: 'retired', reason: 'round_ended' },
  }
  return { ...entry, lease: ended }
}

export function openRoundDisposablePool(deps: RoundDisposableDeps): RoundDisposablePool {
  const { rotation } = deps
  // Every lease this round holds and its placeholder entries (round-scoped, handed to the run pool at round end).
  const leases: DisposableLease[] = []
  const entries = new Map<string, SecretPlaceholderEntry>()
  for (const [placeholder, entry] of deps.run.retired) deps.placeholders.set(placeholder, entry)
  let current: { readonly lease: DisposableLease; readonly account: DisposableAccount } | null =
    null
  deps.atRoundEnd(() => {
    switch (rotation.kind) {
      case 'rotating':
        for (const lease of leases) retireLease(lease, 'round_ended', deps.onCounter)
        break
      case 'pinned':
        // The proof call retires it (`retirePinnedProof`): a later round or a replay of this one re-leases it.
        break
      default:
        assertNever(rotation)
    }
    for (const [placeholder, entry] of entries)
      deps.run.retired.set(placeholder, endedEntryOf(entry))
    leases.length = 0
    entries.clear()
    current = null
  })
  /** Register fresh round placeholders for `held` (watched as run secrets while the round is open). */
  const hold = (
    held: DisposableLease,
  ): { readonly lease: DisposableLease; readonly account: DisposableAccount } => {
    const email = placeholderOf()
    const password = placeholderOf()
    entries.set(email, { kind: 'ephemeral', lease: held, mint: 'ephemeralEmail' })
    entries.set(password, { kind: 'ephemeral', lease: held, mint: 'ephemeralPassword' })
    for (const placeholder of [email, password])
      deps.placeholders.set(placeholder, entries.get(placeholder)!)
    deps.watch(held.values.ephemeralEmail)
    deps.watch(held.values.ephemeralPassword)
    leases.push(held)
    return { lease: held, account: Object.freeze({ email, password }) }
  }
  const lease = (): { readonly lease: DisposableLease; readonly account: DisposableAccount } => {
    if (rotation.kind === 'pinned') {
      const pinned = deps.run.pinned.get(rotation.proof)
      if (pinned !== undefined && pinned.state.kind === 'leased') {
        deps.onCounter(DISPOSABLE_PINNED_REUSED_COUNTER)
        return hold(pinned)
      }
    }
    const minted = mintLease(deps.run.nextOrdinal())
    if (rotation.kind === 'pinned') deps.run.pinned.set(rotation.proof, minted)
    deps.onCounter(DISPOSABLE_LEASED_COUNTER)
    return hold(minted)
  }
  return Object.freeze({
    account: () => {
      if (current === null || current.lease.state.kind !== 'leased') current = lease()
      return current.account
    },
    observeHop: (sent: RoundlessHttpRequest, status: number) => {
      if (status !== 429) return
      const carried = [
        ...Object.values(sent.headers ?? {}),
        ...(sent.body === undefined ? [] : [sent.body]),
      ]
      for (const l of leases) {
        // A form body carries the value percent-encoded.
        const values = Object.values(l.values).flatMap(v => buildSecretEncodingVariants(v))
        if (!carried.some(text => values.some(v => text.includes(v)))) continue
        switch (rotation.kind) {
          case 'rotating':
            retireLease(l, 'rate_limited', deps.onCounter)
            break
          case 'pinned':
            // FP-2: the 429 IS the rate-limit evidence; a fresh account would reset the quota it measures.
            deps.onCounter(DISPOSABLE_RATE_LIMITED_PINNED_COUNTER)
            break
          default:
            assertNever(rotation)
        }
      }
    },
  })
}
