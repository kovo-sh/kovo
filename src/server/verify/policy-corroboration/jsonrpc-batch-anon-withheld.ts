/**
 * recall-6a655a0f68: the probe-scoped reading of an anonymous JSON-RPC batch for the Tier 2 public-object veto. Pure:
 * zero I/O, zero clock, zero module state.
 *
 * The JSON-RPC reply fold reads substance from ANY served batch item (c60-0a80a4e2f2: the kernel's publicness stage
 * must see a record served beside an erroring sibling), so the exchange-wide `servesAnonymously` of an anonymous batch
 * `[record.get(target) -> typed refusal, notice.list() -> public result]` read as a public sighting of the target. The
 * kernel scopes that per call (`jsonRpcBatchVetoScopedOut`); this is the same scope for the lead selector and the thin
 * wire. The anonymous batch withholds the probe's object only when every reading is exact and nothing it disclosed
 * names that object:
 *   a. both the anonymous exchange and the probe pair every call with exactly one reply by a unique non-null `id`
 *      (`correlateJsonRpcBatch` over the recorded wire texts; no broker cut, every sealed JSON reading the lossless one);
 *   b. some call the probe was served is answered in the anonymous batch, by identity (`method` + `params`), with an
 *      error-only reply whose `error` carries a typed refusal code (`errorObjMatchesTypedCode`), and no anonymous call of
 *      that identity was served;
 *   c. no anonymous served call (`[method, params]` and `result`) and no anonymous `error` names a withheld call's
 *      argument value or a host mint (any key / leaf, case-insensitive substring: over-approximate, so ambiguity keeps
 *      the veto).
 * Every other shape (single calls, WebSocket frames, uncorrelated or cut replies) keeps the exchange-wide reading.
 */
import { isDeepStrictEqual } from 'node:util'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import {
  correlateJsonRpcBatch,
  type CorrelatedJsonRpcBatch,
  type CorrelatedJsonRpcCall,
} from '../../protocol/codecs/jsonrpc-reply-ids.ts'
import { errorObjMatchesTypedCode } from '../../kernel/fact-graph/typed-error-code.ts'
import type { KisFact } from '../replay/kernel-input-snapshot.ts'

/** The fact's exactly correlated batch over its recorded wire texts (`null`: no lossless, uncut batch reading). */
function exactBatchOf(f: KisFact): CorrelatedJsonRpcBatch | null {
  if (typeof f.requestBody !== 'string' || f.responseBody === undefined) return null
  if (carriesBrokerCutMark(f.responseHeaders)) return null
  const batch = correlateJsonRpcBatch(f.requestBody, f.responseBody)
  if (batch === null) return null
  return f.responseJson === undefined || isDeepStrictEqual(f.responseJson, batch.reply)
    ? batch
    : null
}

/** An error-only reply whose `error` carries a typed denial / not-found code (the kernel batch veto's one reading). */
const isTypedRefusal = (c: CorrelatedJsonRpcCall): boolean =>
  c.reply.kind === 'errored' && errorObjMatchesTypedCode(c.reply.error, 'any')

/** Every object key and scalar leaf of a JSON value, lower-cased (iterative: no recursion depth). */
function textsOf(root: unknown, keys: 'with_keys' | 'leaves_only'): string[] {
  const out: string[] = []
  const stack: unknown[] = [root]
  while (stack.length > 0) {
    const v = stack.pop()
    if (typeof v === 'string' || typeof v === 'number' || typeof v === 'bigint')
      out.push(String(v).toLowerCase())
    else if (Array.isArray(v)) stack.push(...(v as unknown[]))
    else if (v !== null && typeof v === 'object')
      for (const [k, x] of Object.entries(v)) {
        if (keys === 'with_keys') out.push(k.toLowerCase())
        stack.push(x)
      }
  }
  return out
}

/** What an anonymous call disclosed: a served call's `[method, params]` and result, or an errored call's `error`. */
const disclosedTexts = (c: CorrelatedJsonRpcCall): string[] =>
  textsOf(c.reply.kind === 'served' ? [c.call, c.reply.result] : c.reply.error, 'with_keys')

/**
 * Whether the anonymous JSON-RPC batch `anon` was refused every reading of the probe's object (above): `true` scopes
 * the exchange-wide anonymous serve out for `probe`. `false` keeps the veto on every unreadable or ambiguous shape.
 */
export function anonBatchWithholdsProbedCalls(
  anon: KisFact,
  probe: KisFact,
  minted: readonly string[],
): boolean {
  const a = exactBatchOf(anon),
    p = exactBatchOf(probe)
  if (a === null || p === null) return false
  const probeServed = new Set(p.calls.filter(c => c.reply.kind === 'served').map(c => c.identity))
  const withheld = a.calls.filter(c => probeServed.has(c.identity) && isTypedRefusal(c))
  if (withheld.length === 0) return false
  const withheldIds = new Set(withheld.map(c => c.identity))
  if (a.calls.some(c => c.reply.kind === 'served' && withheldIds.has(c.identity))) return false
  const needles = [
    ...minted.map(m => m.toLowerCase()),
    ...withheld.flatMap(c => textsOf(c.call.slice(1), 'leaves_only')),
  ]
    .map(n => n.trim())
    .filter(n => n !== '')
  return !a.calls.some(c => disclosedTexts(c).some(t => needles.some(n => t.includes(n))))
}
