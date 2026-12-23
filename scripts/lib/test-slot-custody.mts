/**
 * Runner-local custody of host test slots (GATE-25S-FIX c): O(lanes) host slot claims per run instead of O(files).
 *
 * The host pool (`run-fast-tests.mjs createTestSlotPool`) meters every test child of every runner on a host through
 * pid-claim slot files. Claiming and releasing those files once per test file made a sharded fast-test run re-enter
 * the host lock (readdir + pid-claim writes + the host-wide head file) for every one of its ~1,350 spawns, so each
 * spawn queued behind the lock even when the slots it needed had just been freed by the SAME runner's previous file.
 *
 * Custody keeps released slots with the runner ("parked", still claimed host-wide, so the host cap is untouched) and
 * hands them to the runner's next unit without touching the slot dir. A run therefore claims host slots about once per
 * concurrent lane (warm process or isolated lane) and reuses them for every later file. Soundness rules:
 *   - Host cap: every slot a lease holds is a real host claim; custody never mints a slot, so all runners on a host
 *     together never hold more than the host pool's `slots`.
 *   - No hold-and-wait: whenever the local head waiter cannot be served from parked slots, every parked slot goes back
 *     to the host BEFORE (and while) custody waits on a host claim, exactly as the host pool's all-or-none claim never
 *     holds a partial set. Two runners can therefore never deadlock on each other's parked slots.
 *   - Cross-runner fairness: while another live runner's waiter holds the host-wide head (`contendedByOther`), custody
 *     parks nothing: released slots return to the host at once and local waiters claim through the host pool, whose
 *     head-of-line rule then serves the other runner first. An idle runner's parked slots re-check that head at the
 *     host pool's wake ceiling, so they are yielded even when the runner itself acquires nothing (a streamed gate
 *     waiting on its next batch). Uncontended, parked slots stay with the runner until `releaseParked`.
 *   - Live capacity: the host pool's capacity follows the node's load, so before serving a unit custody hands back the
 *     parked slots the host names as `surplus` (above the capacity). A running unit's slots are never revoked.
 *   - FIFO: local waiters are served in arrival order (a heavy unit is never starved by lighter ones behind it).
 */

/** One host claim, as `createTestSlotPool().acquire` resolves it. */
export interface HostSlotLease {
  readonly indices: readonly number[]
}

/** Telemetry a host slot pool reports (run-fast-tests.d.mts TestSlotStats). */
export interface HostSlotStats {
  readonly slots: number
  readonly dir: string
  readonly acquisitions: number
  readonly waited: number
  readonly waitedMs: number
  readonly maxWaitMs: number
  readonly heavy: number
  readonly maxWeight: number
  readonly watchErrors: number
  /** Slots the host offered at the last claim or hand-back, and the fewest it offered during the run. */
  readonly capacity: number
  readonly minCapacity: number
}

/** The host pool surface custody drives (`createTestSlotPool`). */
export interface HostSlotPool {
  readonly slots: number
  /** The host pool's waiter wake ceiling: parked slots re-check `contendedByOther` at least this often. */
  readonly wakeCeilingMs: number
  acquire(weight: number): Promise<HostSlotLease>
  /** Release exactly these claimed slot indices back to the host; returns how many were held. */
  releaseIndices(indices: readonly number[]): number
  /** The `parked` slots above the host's live capacity, which this runner should hand back. */
  surplus(parked: readonly number[]): readonly number[]
  /** True while another live runner's waiter holds a host-wide head claim this runner must yield to. */
  contendedByOther(): boolean
  /** Slot files present host-wide (every runner's claims). */
  slotFilesHeld(): number
  stats(): HostSlotStats
}

/** One unit's slots: the flake-ledger slot sample (`ChildSlotSample`) plus its release. */
export interface CustodyLease {
  readonly index: number
  readonly indices: readonly number[]
  readonly weight: number
  /** How long the unit waited for its slots; 0 when parked slots served it at once. */
  readonly slotWaitMs: number
  readonly slotsHeld: number
  readonly slotsTotal: number
  /** Return the slots to custody (parked, or to the host under contention); returns how many it returned (once). */
  release(): number
}

/** Unit-level wait telemetry plus `hostClaims`: how many times custody claimed slots from the host pool. */
export interface CustodyStats extends HostSlotStats {
  readonly hostClaims: number
}

export interface TestSlotCustody {
  acquire(weight?: number): Promise<CustodyLease>
  /** Hand every parked slot back to the host (the unit pool drained); returns how many. */
  releaseParked(): number
  stats(): CustodyStats
}

interface Waiter {
  readonly weight: number
  readonly t0: number
  readonly resolve: (lease: CustodyLease) => void
  readonly reject: (err: unknown) => void
}

export function createTestSlotCustody(
  host: HostSlotPool,
  now: () => number = () => Date.now(),
): TestSlotCustody {
  const parked: number[] = []
  const queue: Waiter[] = []
  let claiming = false
  const unit = { acquisitions: 0, waited: 0, waitedMs: 0, maxWaitMs: 0, heavy: 0, maxWeight: 0 }

  // While slots are parked (no local waiter), an idle runner still yields them as soon as another runner waits at the
  // host head: re-checked at the host pool's own wake ceiling (unref'd, never keeps the runner alive).
  let guard: ReturnType<typeof setInterval> | null = null
  const syncGuard = (): void => {
    if (parked.length > 0 && guard === null) {
      guard = setInterval(() => {
        if (host.contendedByOther()) releaseParked()
      }, host.wakeCeilingMs)
      guard.unref()
    } else if (parked.length === 0 && guard !== null) {
      clearInterval(guard)
      guard = null
    }
  }
  function releaseParked(): number {
    const freed = parked.length === 0 ? 0 : host.releaseIndices(parked.splice(0))
    syncGuard()
    return freed
  }

  function releaseSurplus(): void {
    const over = new Set(host.surplus(parked))
    if (over.size === 0) return
    const keep = parked.filter(i => !over.has(i))
    parked.splice(0, parked.length, ...keep)
    host.releaseIndices([...over])
  }

  const lease = (indices: number[], w: Waiter, slotWaitMs: number): CustodyLease => {
    let live = true
    return {
      index: indices[0]!,
      indices,
      weight: w.weight,
      slotWaitMs,
      slotsHeld: host.slotFilesHeld(),
      slotsTotal: host.slots,
      release: () => {
        if (!live) return 0
        live = false
        parked.push(...indices)
        pump()
        return indices.length
      },
    }
  }

  const serve = (w: Waiter, indices: number[]): void => {
    const waitedMs = Math.max(0, now() - w.t0)
    unit.acquisitions += 1
    if (w.weight > 1) unit.heavy += 1
    unit.maxWeight = Math.max(unit.maxWeight, w.weight)
    if (waitedMs > 0) {
      unit.waited += 1
      unit.waitedMs += waitedMs
      unit.maxWaitMs = Math.max(unit.maxWaitMs, waitedMs)
    }
    w.resolve(lease(indices, w, waitedMs))
  }

  function serveFromParked(): void {
    while (queue.length > 0 && parked.length >= queue[0]!.weight) {
      const w = queue.shift()!
      serve(w, parked.splice(parked.length - w.weight, w.weight))
    }
  }

  // Serve local waiters from parked slots; otherwise hand parked slots back and claim the head's weight from the host.
  function pump(): void {
    if (host.contendedByOther()) releaseParked()
    else if (parked.length > 0) releaseSurplus()
    serveFromParked()
    if (queue.length === 0) return syncGuard()
    releaseParked() // no hold-and-wait: never keep idle slots while waiting on the host
    if (claiming) return
    claiming = true
    host.acquire(queue[0]!.weight).then(
      got => {
        claiming = false
        parked.push(...got.indices)
        // The host granted this claim, even past another runner's shared head (a reserved claim): serve it before
        // `pump` re-checks that head, or a gate would hand its reservation back forever.
        serveFromParked()
        pump()
      },
      (err: unknown) => {
        claiming = false
        queue.shift()?.reject(err)
        pump()
      },
    )
  }

  return {
    acquire(weight = 1) {
      const w = Math.min(host.slots, Number.isInteger(weight) && weight > 1 ? weight : 1)
      return new Promise<CustodyLease>((resolve, reject) => {
        queue.push({ weight: w, t0: now(), resolve, reject })
        pump()
      })
    },
    releaseParked,
    stats: () => {
      const h = host.stats()
      return { ...h, ...unit, hostClaims: h.acquisitions }
    },
  }
}
