/**
 * recall-f31f77a32d (B): the call-scoped public-veto reading of a correlated JSON-RPC batch. Pure: zero I/O, zero
 * clock, zero randomness, zero module state.
 *
 * An anonymous batch `[record.get(target) -> typed -32001 refusal, notice.list() -> public result]` used to read as a
 * public sighting of the target: its exchange-wide object ids hold the target (the REFUSED call's params) and one
 * member served. Correlated by `id`, the served member is an unrelated call. The veto is scoped out only when every
 * reading is exact and nothing served names the target:
 *   a. both the anon exchange and the probe pair every call with exactly one reply by a unique non-null `id`
 *      ({@link correlateJsonRpcBatch}), and every sealed reading of the anon reply is that one lossless reading;
 *   b. the probe's leaking calls (served, naming the target object or an owner canary in their params or result) are
 *      non-empty, and each identity (`method` + `params`) was answered in the anon batch by an error-only reply whose
 *      `error` carries a typed refusal code ({@link errorObjMatchesTypedCode}, the builder's one typed-code reading);
 *   c. no anon-served call repeats a leaking identity or names the target object or any owner canary in its params or
 *      result, and no anon `error` names either (any key / leaf, case-insensitive substring: over-approximate, so
 *      ambiguity keeps the veto).
 * Commit readings (`mutationMayHaveCommitted`, `servedBesideRefusal`) are untouched: this only answers "did the anon
 * exchange disclose the target", never "may it have landed".
 */
import { correlateJsonRpcBatch } from '../../protocol/codecs/jsonrpc-reply-ids.ts'
import type {
  CorrelatedJsonRpcBatch,
  CorrelatedJsonRpcCall,
} from '../../protocol/codecs/jsonrpc-reply-ids.ts'
import { sealedResponseJsonReadings } from '../support/principal-planes.ts'
import { errorObjMatchesTypedCode } from './typed-error-code.ts'
import type { FactExchange, MintedCanaryFact } from './types.ts'

/** The exchange's exactly correlated batch, its every sealed response reading equal to the lossless one. */
function exactBatchOf(f: FactExchange): CorrelatedJsonRpcBatch | null {
  if (f.transport !== 'jsonrpc' || f.requestBody === null || f.responseBody === null) return null
  const batch = correlateJsonRpcBatch(f.requestBody, f.responseBody)
  if (batch === null) return null
  const sealed = sealedResponseJsonReadings(f)
  if (sealed.kind !== 'read') return null
  const want = JSON.stringify(batch.reply)
  return sealed.readings.every(r => JSON.stringify(r) === want) ? batch : null
}

/** Every object key and scalar leaf of a JSON value, lower-cased (iterative: no recursion depth). */
function textsOf(root: unknown): string[] {
  const out: string[] = []
  const stack: unknown[] = [root]
  while (stack.length > 0) {
    const v = stack.pop()
    if (typeof v === 'string') out.push(v.toLowerCase())
    else if (typeof v === 'number') out.push(String(v).toLowerCase())
    else if (Array.isArray(v)) for (const x of v as unknown[]) stack.push(x)
    else if (v !== null && typeof v === 'object')
      for (const [k, x] of Object.entries(v)) {
        out.push(k.toLowerCase())
        stack.push(x)
      }
  }
  return out
}

/** What a call disclosed: a served call's `[method, params]` identity and result (read as JSON, never its escaped
 * serialization), or an errored call's `error` record. */
const disclosedTexts = (c: CorrelatedJsonRpcCall): string[] =>
  c.reply.kind === 'served'
    ? [...textsOf(JSON.parse(c.identity) as unknown), ...textsOf(c.reply.result)]
    : textsOf(c.reply.error)

/**
 * Whether the anon JSON-RPC batch `anon` is no public sighting of `targetObjectId` for `probe` (above). `false` keeps
 * the veto on every unreadable, uncorrelated or ambiguous shape.
 */
export function jsonRpcBatchVetoScopedOut(
  anon: FactExchange,
  probe: FactExchange,
  targetObjectId: string,
  canaries: readonly MintedCanaryFact[],
): boolean {
  const needles = [targetObjectId, ...canaries.map(c => c.value)].map(n => n.trim().toLowerCase())
  if (needles[0] === '') return false
  const names = (c: CorrelatedJsonRpcCall): boolean =>
    disclosedTexts(c).some(t => needles.some(n => t.includes(n)))
  const a = exactBatchOf(anon),
    p = exactBatchOf(probe)
  if (a === null || p === null) return false
  const leaking = new Set(
    p.calls.filter(c => c.reply.kind === 'served' && names(c)).map(c => c.identity),
  )
  if (leaking.size === 0) return false
  const refused = new Set(
    a.calls
      .filter(c => c.reply.kind === 'errored' && errorObjMatchesTypedCode(c.reply.error, 'any'))
      .map(c => c.identity),
  )
  if (![...leaking].every(id => refused.has(id))) return false
  return a.calls.every(
    c => !names(c) && (c.reply.kind === 'errored' || !leaking.has(c.identity)),
  )
}
