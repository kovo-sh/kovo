/**
 * Legacy (C47-MWPI W2-S1): every verify window now holds its origins on the run's `OriginQuiesceBarrier`
 * (`verify/adjudicator/verify-quiesce-custody.ts`); W2-S2 deletes this module and its run-graph wiring.
 *
 * C20 W0: per-tenant custody lease. An async FIFO lease keyed by tenant, so a host-choreographed
 * `seed -> probe -> anon` custody window is never interleaved with a concurrent worker acting as the same victim
 * (or attacker) tenant (the kernel would otherwise veto with `anon_window_tainted`).
 *
 * C26 W0: every key is a FIFO reader/writer slot. `exclusive` keys admit one holder; `shared` keys admit any number
 * of shared holders but never alongside an exclusive one. A Tier-1 (`entity_op`) verify holds its tenants SHARED plus
 * its own `::op::<operationKey>::entity::<id>` sub-keys EXCLUSIVE, so distinct ops / entities of one tenant verify in
 * parallel while a Tier-2 (`origin_tenant_global`) verify, or any legacy exclusive tenant holder, still excludes them.
 *
 * Multi-key acquisition is deadlock-free: keys are de-duplicated and acquired in canonical (sorted) order, so two
 * holders can never wait on each other in a cycle. Waiters are granted strictly in arrival order per key (a queued
 * exclusive waiter blocks later shared arrivals: no writer starvation). An aborted waiter leaves its queue and
 * releases any keys it already holds. Pure in-process primitive, no I/O.
 */

export type ReleaseTenantCustody = () => void

export interface TenantCustodyLeaseOptions {
  /** Keys held SHARED (a key also listed as exclusive is held exclusive). */
  readonly shared?: readonly string[]
}

export interface TenantCustodyLease {
  /** Resolves once every key is held (FIFO per key); `tenantKeys` are exclusive. The returned release is idempotent. */
  acquire(
    tenantKeys: readonly string[],
    signal?: AbortSignal,
    options?: TenantCustodyLeaseOptions,
  ): Promise<ReleaseTenantCustody>
}

type LockMode = 'exclusive' | 'shared'

interface KeyWaiter {
  readonly mode: LockMode
  readonly grant: () => void
}

interface KeySlot {
  exclusive: boolean
  shared: number
  readonly waiters: KeyWaiter[]
}

const abortError = (signal: AbortSignal | undefined): unknown =>
  signal?.reason ?? new DOMException('tenant custody lease acquisition aborted', 'AbortError')

/** Canonical lease keys: trimmed, non-empty, de-duplicated, sorted (the global acquisition order). */
export function canonicalTenantCustodyKeys(tenantKeys: readonly string[]): string[] {
  const keys = tenantKeys
    .map(k => (typeof k === 'string' ? k.trim() : ''))
    .filter(k => k.length > 0)
  return [...new Set(keys)].sort()
}

export function createTenantCustodyLease(): TenantCustodyLease {
  // A key is held iff it has a slot; ownership is handed directly to the next FIFO waiter(s) on release.
  const slots = new Map<string, KeySlot>()

  const compatible = (slot: KeySlot, mode: LockMode): boolean =>
    mode === 'shared' ? !slot.exclusive : !slot.exclusive && slot.shared === 0

  const take = (slot: KeySlot, mode: LockMode): void => {
    if (mode === 'shared') slot.shared++
    else slot.exclusive = true
  }

  const lockOne = (key: string, mode: LockMode, signal: AbortSignal | undefined): Promise<void> => {
    if (signal?.aborted) return Promise.reject(abortError(signal))
    const slot = slots.get(key)
    if (!slot) {
      slots.set(key, {
        exclusive: mode === 'exclusive',
        shared: mode === 'shared' ? 1 : 0,
        waiters: [],
      })
      return Promise.resolve()
    }
    if (slot.waiters.length === 0 && compatible(slot, mode)) {
      take(slot, mode)
      return Promise.resolve()
    }
    return new Promise<void>((resolve, reject) => {
      const onAbort = (): void => {
        const i = slot.waiters.indexOf(waiter)
        if (i >= 0) slot.waiters.splice(i, 1)
        reject(abortError(signal))
        promote(key, slot) // a removed exclusive head may unblock queued shared waiters
      }
      const waiter: KeyWaiter = {
        mode,
        grant: () => {
          signal?.removeEventListener('abort', onAbort)
          resolve()
        },
      }
      slot.waiters.push(waiter)
      signal?.addEventListener('abort', onAbort, { once: true })
    })
  }

  // Grant FIFO-compatible waiters at the queue head; drop the slot once it is idle.
  const promote = (key: string, slot: KeySlot): void => {
    while (slot.waiters.length > 0 && compatible(slot, slot.waiters[0]!.mode)) {
      const next = slot.waiters.shift()!
      take(slot, next.mode)
      next.grant()
    }
    if (!slot.exclusive && slot.shared === 0 && slot.waiters.length === 0) slots.delete(key)
  }

  const unlockOne = (key: string, mode: LockMode): void => {
    const slot = slots.get(key)
    if (!slot) return
    if (mode === 'shared') slot.shared = Math.max(0, slot.shared - 1)
    else slot.exclusive = false
    promote(key, slot)
  }

  return {
    async acquire(tenantKeys, signal, options) {
      if (signal?.aborted) throw abortError(signal)
      const exclusive = new Set(canonicalTenantCustodyKeys(tenantKeys))
      const plan = canonicalTenantCustodyKeys([...exclusive, ...(options?.shared ?? [])]).map(
        key => ({ key, mode: (exclusive.has(key) ? 'exclusive' : 'shared') as LockMode }),
      )
      const held: Array<{ key: string; mode: LockMode }> = []
      try {
        for (const step of plan) {
          await lockOne(step.key, step.mode, signal)
          held.push(step)
        }
      } catch (err) {
        for (const step of held.reverse()) unlockOne(step.key, step.mode)
        throw err
      }
      let released = false
      return () => {
        if (released) return
        released = true
        for (const step of [...held].reverse()) unlockOne(step.key, step.mode)
      }
    },
  }
}
