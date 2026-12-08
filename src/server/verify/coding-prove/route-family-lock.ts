/**
 * Per-(origin, routeFamily) FIFO read/write proof lease shared by every CodingProveHost round.
 */
import { normalizePathTemplate } from '../../core/url/path-shape.ts'

/** Per-(origin, routeFamily) FIFO read/write proof lease. */
export class RouteFamilyRwLock {
  private readonly states = new Map<
    string,
    {
      readers: number
      writer: boolean
      queue: Array<{ mode: 'read' | 'write'; grant: () => void }>
    }
  >()

  async acquire(key: string, mode: 'read' | 'write'): Promise<() => void> {
    let state = this.states.get(key)
    if (!state) {
      state = { readers: 0, writer: false, queue: [] }
      this.states.set(key, state)
    }
    const canEnter =
      mode === 'read'
        ? !state.writer && state.queue.length === 0
        : !state.writer && state.readers === 0 && state.queue.length === 0
    if (!canEnter) {
      await new Promise<void>(resolve => {
        state!.queue.push({ mode, grant: resolve })
      })
    }
    if (mode === 'read') state.readers += 1
    else state.writer = true

    let released = false
    return () => {
      if (released) return
      released = true
      if (mode === 'read') state!.readers -= 1
      else state!.writer = false
      this.drain(key, state!)
    }
  }

  private drain(
    key: string,
    state: {
      readers: number
      writer: boolean
      queue: Array<{ mode: 'read' | 'write'; grant: () => void }>
    },
  ): void {
    if (state.writer) return
    while (state.queue.length > 0) {
      const next = state.queue[0]!
      if (next.mode === 'write') {
        if (state.readers > 0) return
        state.queue.shift()
        next.grant()
        return
      }
      state.queue.shift()
      next.grant()
    }
    if (state.readers === 0 && !state.writer && state.queue.length === 0) {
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
