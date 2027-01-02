/**
 * The engine send a broker hop belongs to. The engine and the broker feed the run's ONE breaker, and the broker's hops run
 * inside the engine's `send()`, so the hop reads its send from the async context: it rides the send's trial token, and a
 * timeout it counted is not counted again by the engine.
 */
import { AsyncLocalStorage } from 'node:async_hooks'

/** The mark of one engine send. */
export interface EngineSend {
  /** The breaker that admitted it. */
  readonly breaker: object
  /** The live origin or the fork lane it was admitted for. */
  readonly lane: string
  /** The trial token it owns (`null`: none). */
  trial: number | null
  /** The last failure the broker counted inside it (`null`: none). */
  counted: unknown
  /** False once the engine has its verdict: work it left behind is the broker's own. */
  open: boolean
}

const engineSends = new AsyncLocalStorage<EngineSend>()

/** Runs `send` as `mark`. */
export async function runEngineSend<T>(mark: EngineSend, send: () => Promise<T>): Promise<T> {
  try {
    return await engineSends.run(mark, send)
  } finally {
    mark.open = false
  }
}

/** The open engine send this code runs in, when `breaker` admitted it. */
export function engineSendOf(breaker: object): EngineSend | null {
  const mark = engineSends.getStore()
  return mark?.open === true && mark.breaker === breaker ? mark : null
}

/** Whether `err`, or what caused it, is the failure the broker counted inside `mark`. */
export function isCounted(mark: EngineSend, err: unknown): boolean {
  if (mark.counted === null) return false
  const seen = new Set<unknown>()
  for (let cur = err; cur !== null && cur !== undefined && !seen.has(cur);) {
    if (cur === mark.counted) return true
    seen.add(cur)
    cur = (cur as { cause?: unknown }).cause
  }
  return false
}
