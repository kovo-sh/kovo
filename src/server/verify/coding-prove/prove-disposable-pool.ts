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
 *
 * RSR P1 #5a, the vault pool (`kovo.users.disposableUser`): a closed-registration target cannot sign up a fresh
 * account, so the operator pre-provisions vault personas with `lifecycle: 'round_owned_disposable'`. Their credentials
 * stay in vault custody exactly like a shared persona's (the broker injects them; the script only holds a `KovoUser`
 * handle). A round allocates the first `unused` pool persona (run persona order) on its first `disposableUser` read (a
 * round that never reads it holds no slot): Round 1 holds pool
 * user 1, Round 2 rotates to pool user 2, and round end retires the held user for the run, so a retired account is
 * NEVER re-issued; an empty pool (or none configured) yields `undefined`. A pool persona is visible (`kovo.http`, ws,
 * `kovo.browser`, `loginAs`) only to the round holding it (`disposableUserVisible`). FP-2: a pinned (rate-limit) proof's
 * user is parked `pinned` at each round end and re-held by that proof's next round or replay (never a fresh account),
 * then retired when the proof call ends, whether or not it reached Round 2.
 *
 * RSR P1-A, run-scoped slots: the vault slots are keyed by `runId`, never by host core. A Gate-6 / replay retest builds
 * a fresh host core under the same `runId` against the same lab volume, so it inherits every slot its run's earlier
 * cores left held, parked or retired (a mutated pool user is never re-issued) and only `unused` slots stay
 * allocatable. The slots clear only with the run scope (`disposeRunVaultPoolSlots`), the lifetime of the run's lab
 * container and volume; an exhausted pool on a retest settles `inconclusive` (`retest-prove-script.ts`).
 */
import { randomBytes } from 'node:crypto'
import type { RoundlessHttpRequest } from '../../core/ports/kovo-scan-runtime.ts'
import type { PersonaLifecycle } from '../../../domain.ts'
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

/** One `round_owned_disposable` vault persona's pool slot (module doc): `unused -> held -> (pinned -> held ->) retired`. */
export type VaultDisposableSlot =
  | { readonly kind: 'unused' }
  | { readonly kind: 'held'; readonly round: object }
  | { readonly kind: 'pinned'; readonly proof: object }
  | { readonly kind: 'retired' }

/** Vault pool counters: a user allocated, re-held by its pinned proof's later round, retired, or none left to allocate. */
export const DISPOSABLE_VAULT_ALLOCATED_COUNTER = 'coding_prove.disposable.vault_allocated'
export const DISPOSABLE_VAULT_PINNED_REUSED_COUNTER = 'coding_prove.disposable.vault_pinned_reused'
export const DISPOSABLE_VAULT_RETIRED_COUNTER = 'coding_prove.disposable.vault_retired'
export const DISPOSABLE_VAULT_EMPTY_COUNTER = 'coding_prove.disposable.vault_pool_empty'

/** The run-scoped pool (`ProveHostCore.disposablePool`): the lease ordinal allocator and every ended lease. */
export interface DisposableRunPool {
  /** Fresh on every lease, never reused across rounds. */
  readonly nextOrdinal: () => number
  /** Placeholder -> its retired entry (one pair per ended round lease). */
  readonly retired: Map<string, SecretPlaceholderEntry>
  /** Proof call scope -> its pinned identity (FP-2): disposed with the proof call, never an unbounded run map. */
  readonly pinned: WeakMap<object, DisposableLease>
  /** Vault pool persona id -> its slot, in run persona order; shared by every host core of the run (P1-A). */
  readonly vaultUsers: Map<string, VaultDisposableSlot>
}

/**
 * Run id -> its vault pool slots (module doc, P1-A): shared by every host core of the run, so a fresh core never resets
 * a retired slot. Only runs with a configured pool persona hold an entry; each is bounded by the run's persona set and
 * dropped with the run scope ({@link disposeRunVaultPoolSlots}, registered by the run composition root).
 */
class RunVaultSlots {
  private readonly byRun = new Map<string, Map<string, VaultDisposableSlot>>()
  /** The run's slots (a fresh map when the run has none yet; kept only once it holds a pool persona). */
  slotsOf(runId: string): Map<string, VaultDisposableSlot> {
    return this.byRun.get(runId) ?? new Map<string, VaultDisposableSlot>()
  }
  keep(runId: string, slots: Map<string, VaultDisposableSlot>): void {
    if (slots.size > 0) this.byRun.set(runId, slots)
  }
  disposeRun(runId: string): void {
    this.byRun.delete(runId)
  }
}
const runVaultSlots = new RunVaultSlots()

/** Run-scope disposer: the run's lab container and volume are gone, so its pool users start a fresh generation. */
export function disposeRunVaultPoolSlots(runId: string): void {
  runVaultSlots.disposeRun(runId)
}

/**
 * The run pool over the run's personas: the run's vault slots (inherited from its earlier host cores), plus an `unused`
 * slot for every `round_owned_disposable` persona the run has not seen yet.
 */
export function openDisposableRunPool(
  runId: string,
  personas: readonly { readonly id: string; readonly lifecycle?: PersonaLifecycle }[],
): DisposableRunPool {
  let ordinal = 0
  const vaultUsers = runVaultSlots.slotsOf(runId)
  for (const p of personas) {
    if (p.lifecycle !== 'round_owned_disposable' || vaultUsers.has(p.id)) continue
    vaultUsers.set(p.id, { kind: 'unused' })
  }
  runVaultSlots.keep(runId, vaultUsers)
  return { nextOrdinal: () => ordinal++, retired: new Map(), pinned: new WeakMap(), vaultUsers }
}

/** True unless `persona` is a vault pool persona the round `round` does not hold (unused, parked or retired). */
export function disposableUserVisible(
  run: Pick<DisposableRunPool, 'vaultUsers'>,
  round: object,
  persona: string,
): boolean {
  const slot = run.vaultUsers.get(persona)
  return slot === undefined || (slot.kind === 'held' && slot.round === round)
}

/** Allocate the round's vault pool user (module doc): its pinned proof's parked user, else the first unused one. */
function allocateVaultUser(deps: RoundDisposableDeps): string | undefined {
  const { run, rotation, round } = deps
  if (rotation.kind === 'pinned') {
    for (const [id, slot] of run.vaultUsers) {
      if (slot.kind !== 'pinned' || slot.proof !== rotation.proof) continue
      run.vaultUsers.set(id, { kind: 'held', round })
      deps.onCounter(DISPOSABLE_VAULT_PINNED_REUSED_COUNTER)
      return id
    }
  }
  for (const [id, slot] of run.vaultUsers) {
    if (slot.kind !== 'unused') continue
    run.vaultUsers.set(id, { kind: 'held', round })
    deps.onCounter(DISPOSABLE_VAULT_ALLOCATED_COUNTER)
    return id
  }
  if (run.vaultUsers.size > 0) deps.onCounter(DISPOSABLE_VAULT_EMPTY_COUNTER)
  return undefined
}

/** Round end of the round's vault user: parked for its pinned proof's next round, else retired for the run. */
function endVaultUser(deps: RoundDisposableDeps, id: string): void {
  const { rotation } = deps
  if (rotation.kind === 'pinned') {
    deps.run.vaultUsers.set(id, { kind: 'pinned', proof: rotation.proof })
    return
  }
  deps.run.vaultUsers.set(id, { kind: 'retired' })
  deps.onCounter(DISPOSABLE_VAULT_RETIRED_COUNTER)
}

/**
 * End of the proof call `proof` (settled or thrown, every round and replay done): retires its pinned lease and its
 * parked vault user. A no-op for a proof that pinned nothing.
 */
export function retirePinnedProof(
  run: DisposableRunPool,
  proof: object,
  onCounter: (name: string) => void,
): void {
  const lease = run.pinned.get(proof)
  if (lease !== undefined) {
    run.pinned.delete(proof)
    retireLease(lease, 'round_ended', onCounter)
  }
  for (const [id, slot] of run.vaultUsers) {
    if (slot.kind !== 'pinned' || slot.proof !== proof) continue
    run.vaultUsers.set(id, { kind: 'retired' })
    onCounter(DISPOSABLE_VAULT_RETIRED_COUNTER)
  }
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
  /** The round's identity (its `RoundState`): the holder of its vault pool user. */
  readonly round: object
  readonly onCounter: (name: string) => void
}

export interface RoundDisposablePool {
  /** `kovo.users.disposable()`: the round's live lease (leased on first call, re-leased after an exclusion). */
  readonly account: () => DisposableAccount
  /** One external-flow hop as sent (placeholders substituted) and its status: a `429` excludes the leases it carried. */
  readonly observeHop: (sent: RoundlessHttpRequest, status: number) => void
  /**
   * `kovo.users.disposableUser`: the vault pool persona id this round holds (`undefined`: pool empty / none, or the
   * round already ended). Allocated on the first read, so a round that never reads it holds (and drains) no pool slot.
   */
  readonly vaultUser: () => string | undefined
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
  // Held from its first read to round end: a `429` never rotates it mid-round (a stable `KovoUser` handle).
  let vault:
    | { readonly kind: 'unread' }
    | { readonly kind: 'read'; readonly id: string | undefined } = {
    kind: 'unread',
  }
  let ended = false
  const vaultUser = (): string | undefined => {
    if (vault.kind === 'read') return vault.id
    if (ended) return undefined
    vault = { kind: 'read', id: allocateVaultUser(deps) }
    return vault.id
  }
  deps.atRoundEnd(() => {
    ended = true
    if (vault.kind === 'read' && vault.id !== undefined) endVaultUser(deps, vault.id)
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
    vaultUser,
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
