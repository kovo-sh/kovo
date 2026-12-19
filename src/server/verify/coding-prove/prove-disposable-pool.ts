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
 */
import { randomBytes } from 'node:crypto'
import type { RuntimeHttpRequest } from '../../core/ports/kovo-scan-runtime.ts'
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

/** The run-scoped pool (`ProveHostCore.disposablePool`): the lease ordinal allocator and every ended lease. */
export interface DisposableRunPool {
  /** Fresh on every lease, never reused across rounds. */
  readonly nextOrdinal: () => number
  /** Placeholder -> its retired lease entry (one pair per ended lease). */
  readonly retired: Map<string, SecretPlaceholderEntry>
}

export function openDisposableRunPool(): DisposableRunPool {
  let ordinal = 0
  return { nextOrdinal: () => ordinal++, retired: new Map() }
}

export interface RoundDisposableDeps {
  readonly run: DisposableRunPool
  /** The round's placeholder registry (`AuthHandshakeSession.placeholders`). */
  readonly placeholders: Map<string, SecretPlaceholderEntry>
  /** Watch a minted value as a Plane-1 run secret until round close (`watchRunSecret`). */
  readonly watch: (value: string) => void
  /** Run `fn` at round end (`RoundState.deferred`). */
  readonly atRoundEnd: (fn: () => void) => void
  readonly onCounter: (name: string) => void
}

export interface RoundDisposablePool {
  /** `kovo.users.disposable()`: the round's live lease (leased on first call, re-leased after an exclusion). */
  readonly account: () => DisposableAccount
  /** One external-flow hop as sent (placeholders substituted) and its status: a `429` excludes the leases it carried. */
  readonly observeHop: (sent: RuntimeHttpRequest, status: number) => void
  /** Every value any lease of this round minted, retired ones included (ledger masking needles). */
  readonly values: () => readonly string[]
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

export function openRoundDisposablePool(deps: RoundDisposableDeps): RoundDisposablePool {
  // Every lease this round minted and its placeholder entries (round-scoped, handed to the run pool at round end).
  const leases: DisposableLease[] = []
  const entries = new Map<string, SecretPlaceholderEntry>()
  for (const [placeholder, entry] of deps.run.retired) deps.placeholders.set(placeholder, entry)
  let current: { readonly lease: DisposableLease; readonly account: DisposableAccount } | null = null
  const retire = (lease: DisposableLease, reason: DisposableRetirement): void => {
    if (lease.state.kind === 'retired') return
    lease.state = { kind: 'retired', reason }
    deps.onCounter(reason === 'rate_limited' ? DISPOSABLE_RATE_LIMITED_COUNTER : DISPOSABLE_RETIRED_COUNTER)
  }
  deps.atRoundEnd(() => {
    for (const lease of leases) retire(lease, 'round_ended')
    for (const [placeholder, entry] of entries) deps.run.retired.set(placeholder, entry)
    leases.length = 0
    entries.clear()
    current = null
  })
  const lease = (): { readonly lease: DisposableLease; readonly account: DisposableAccount } => {
    const minted = mintLease(deps.run.nextOrdinal())
    const email = placeholderOf()
    const password = placeholderOf()
    entries.set(email, { kind: 'ephemeral', lease: minted, mint: 'ephemeralEmail' })
    entries.set(password, { kind: 'ephemeral', lease: minted, mint: 'ephemeralPassword' })
    for (const placeholder of [email, password]) deps.placeholders.set(placeholder, entries.get(placeholder)!)
    deps.watch(minted.values.ephemeralEmail)
    deps.watch(minted.values.ephemeralPassword)
    leases.push(minted)
    deps.onCounter(DISPOSABLE_LEASED_COUNTER)
    return { lease: minted, account: Object.freeze({ email, password }) }
  }
  return Object.freeze({
    account: () => {
      if (current === null || current.lease.state.kind !== 'leased') current = lease()
      return current.account
    },
    observeHop: (sent: RuntimeHttpRequest, status: number) => {
      if (status !== 429) return
      const carried = [...Object.values(sent.headers ?? {}), ...(sent.body === undefined ? [] : [sent.body])]
      for (const l of leases) {
        const values = Object.values(l.values)
        if (carried.some(text => values.some(v => text.includes(v)))) retire(l, 'rate_limited')
      }
    },
    values: () => leases.flatMap(l => Object.values(l.values)),
  })
}
