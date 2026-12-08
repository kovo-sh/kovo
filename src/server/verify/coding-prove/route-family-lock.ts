/**
 * Per-(origin, routeFamily) FIFO read/write proof lease shared by every CodingProveHost round.
 *
 * Ownership is accounted synchronously at grant time (inside {@link RouteFamilyRwLock.drain}) — never
 * in the waiter's resumed continuation — so there is no microtask gap in which a granted-but-not-yet-
 * resumed waiter is invisible to concurrent `acquire` calls or to map-entry disposal.
 */
import { normalizePathTemplate } from '../../core/url/path-shape.ts'

type LeaseMode = 'read' | 'write'

interface LeaseState {
  readers: number
  writer: boolean
  queue: Array<{ mode: LeaseMode; grant: () => void }>
}

/** Per-(origin, routeFamily) FIFO read/write proof lease. */
export class RouteFamilyRwLock {
  private readonly states = new Map<string, LeaseState>()

  async acquire(key: string, mode: LeaseMode): Promise<() => void> {
    let state = this.states.get(key)
    if (!state) {
      state = { readers: 0, writer: false, queue: [] }
      this.states.set(key, state)
    }
    const lease = state
    const canEnter =
      mode === 'read'
        ? !lease.writer && lease.queue.length === 0
        : !lease.writer && lease.readers === 0 && lease.queue.length === 0
    if (canEnter) {
      if (mode === 'read') lease.readers += 1
      else lease.writer = true
    } else {
      // `drain` accounts this waiter's ownership BEFORE resolving it.
      await new Promise<void>(resolve => {
        lease.queue.push({ mode, grant: resolve })
      })
    }

    let released = false
    return () => {
      if (released) return
      released = true
      if (mode === 'read') lease.readers = Math.max(0, lease.readers - 1)
      else lease.writer = false
      this.drain(key, lease)
    }
  }

  private drain(key: string, state: LeaseState): void {
    while (!state.writer && state.queue.length > 0) {
      const next = state.queue[0]!
      if (next.mode === 'write') {
        if (state.readers > 0) break
        state.queue.shift()
        state.writer = true
        next.grant()
        break
      }
      state.queue.shift()
      state.readers += 1
      next.grant()
    }
    // Dispose only an idle entry that is still the live one for `key` (never a re-created successor).
    if (
      state.readers === 0 &&
      !state.writer &&
      state.queue.length === 0 &&
      this.states.get(key) === state
    ) {
      this.states.delete(key)
    }
  }
}

export function routeFamilyKeyOf(origin: string, rawPath: string): string {
  const shape = normalizePathTemplate(rawPath)
  const parts = shape.split('/').filter(Boolean)
  const prefix = parts.length <= 2 ? shape : `/${parts[0]}/${parts[1]}`
  return `${origin.toLowerCase()}|${prefix}`
}
