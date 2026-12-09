/**
 * Per-operation FIFO read/write proof lease shared by every CodingProveHost round.
 *
 * Ownership is accounted synchronously at grant time (inside {@link RouteFamilyRwLock.drain}) — never
 * in the waiter's resumed continuation — so there is no microtask gap in which a granted-but-not-yet-
 * resumed waiter is invisible to concurrent `acquire` calls or to map-entry disposal.
 */
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { decodeProtocolRequest, type ProtocolRequestInput } from '../../protocol/index.ts'
import { splitOperationSuffix } from '../../protocol/operation-key.ts'
import { OVERSIZED_OP_ID } from '../../protocol/operation-key-serializer.ts'
import { detectTrpcFormat } from '../../protocol/slot-codec-framings.ts'

type LeaseMode = 'read' | 'write'

interface LeaseState {
  readers: number
  writer: boolean
  queue: Array<{ mode: LeaseMode; grant: () => void }>
}

/** FIFO read/write proof lease scoped to one operation or REST route family. */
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

/**
 * The ONE lease key of an operation, from the shared protocol decoder: a multiplexed transport's decoded opId
 * (GraphQL / tRPC / next-action / JSON-RPC / WS), else the REST route family (the decoded path template's first two
 * segments). `target` is a full request (explore hops: method + path + headers + body, so a GraphQL or next-action
 * hop keys on its operation exactly like the proof round targeting it) or a `[METHOD ]/path[#opId]` target string
 * (`--prove --target-path`), whose explicit `#opId` suffix wins. Read and write leases share the same key.
 */
export function routeFamilyKeyOf(origin: string, target: string | ProtocolRequestInput): string {
  const originKey = origin.toLowerCase()
  const request = typeof target === 'string' ? targetRequestOf(target) : { req: target, opId: '' }
  const decoded = decodeProtocolRequest(request.req)
  const rawPath = (request.req.path ?? '/').split('?', 1)[0]!
  let opId = request.opId === OVERSIZED_OP_ID ? '' : request.opId
  if (!opId && decoded.transport !== 'rest') opId = decoded.opId
  // Path normalization can fold a hex-named procedure to :id. Validate the original path before restoring it.
  if (
    !opId &&
    decoded.key.pathTemplate.endsWith('/:id') &&
    detectTrpcFormat({ method: 'GET', path: rawPath }, rawPath, [])
  ) {
    opId = `trpc:${rawPath.split('/').filter(Boolean).at(-1)!}`
  }
  if (opId && opId !== OVERSIZED_OP_ID) {
    const canonicalOpId = opId.startsWith('next-action:')
      ? opId.toLowerCase()
      : opId.replace(/^trpc:batch:/, 'trpc:')
    return `${originKey}|${canonicalOpId}`
  }
  const shape = normalizePathTemplate(decoded.key.pathTemplate)
  const parts = shape.split('/').filter(Boolean)
  const prefix = parts.length <= 2 ? shape : `/${parts[0]}/${parts[1]}`
  return `${originKey}|${prefix}`
}

/** `[METHOD ]/path[#opId]` -> the decoder input plus the explicit protocol `#opId` suffix (empty for REST). */
function targetRequestOf(target: string): { req: ProtocolRequestInput; opId: string } {
  const verb = /^([^/\s]+) +(?=\/)/.exec(target)
  const { path, opId } = splitOperationSuffix(verb ? target.slice(verb[0].length) : target)
  return { req: { method: verb ? verb[1]!.toUpperCase() : 'GET', path }, opId }
}
