/**
 * recall-6a655a0f68: the probe-scoped reading of an anonymous JSON-RPC batch for the Tier 2 public-object veto. Pure:
 * zero I/O, zero clock, zero module state.
 *
 * The JSON-RPC reply fold reads substance from ANY served batch item (c60-0a80a4e2f2: the kernel's publicness stage
 * must see a record served beside an erroring sibling), so the exchange-wide `servesAnonymously` of an anonymous batch
 * `[record.get(target) -> typed refusal, notice.list() -> public result]` read as a public sighting of the target.
 *
 * pmr-c7ee012a2df2 / pmr-e7fe66614c28: ONE reading. The lead selector and the thin wire ask the kernel's own call-scoped
 * veto (`jsonRpcBatchVetoScopedOut`: sealed custody readings, canonicalization fixpoints, exchange-level link sources,
 * every leaking probe identity typed-refused and none served) over the facts as the kernel builds them
 * (`buildOracleFactGraph` over the replay hydrator's `toOracleExchange`). A capsule names no host target object, so
 * every argument value of a call the probe was served is a candidate target, and the anonymous serve is scoped out
 * only when the kernel scopes it out for EVERY candidate (more candidates only keep the veto). A probe with no
 * candidate, or any fact the graph cannot read, keeps the exchange-wide reading.
 */
import { correlateJsonRpcBatch } from '../../protocol/codecs/jsonrpc-reply-ids.ts'
import { jsonRpcBatchVetoScopedOut } from '../../kernel/fact-graph/jsonrpc-batch-veto-scope.ts'
import { oracleFactId } from '../../kernel/fact-graph/oracle-fact-adapter.ts'
import { buildOracleFactGraph } from '../../kernel/oracles/tenancy-visibility.ts'
import { toOracleExchange } from '../replay/kernel-input-snapshot-hydrator.ts'
import type { KisFact } from '../replay/kernel-input-snapshot.ts'

/** Every scalar leaf of a JSON value (iterative: no recursion depth). */
function scalarLeavesOf(root: unknown): string[] {
  const out: string[] = []
  const stack: unknown[] = [root]
  while (stack.length > 0) {
    const v = stack.pop()
    if (typeof v === 'string' || typeof v === 'number') out.push(String(v))
    else if (Array.isArray(v)) stack.push(...(v as unknown[]))
    else if (v !== null && typeof v === 'object') stack.push(...Object.values(v))
  }
  return out
}

/** The argument values of every call the probe was served (`null`: no exactly correlated batch reading). */
function probeCandidateTargets(probe: KisFact): string[] | null {
  if (typeof probe.requestBody !== 'string' || probe.responseBody === undefined) return null
  const batch = correlateJsonRpcBatch(probe.requestBody, probe.responseBody)
  if (batch === null) return null
  const served = batch.calls.filter(c => c.reply.kind === 'served')
  return [...new Set(served.flatMap(c => scalarLeavesOf(c.call.slice(1))))].filter(
    t => t.trim() !== '',
  )
}

/**
 * Whether the anonymous JSON-RPC batch `anon` withheld every object the probe was served (above): `true` scopes the
 * exchange-wide anonymous serve out for `probe`. `false` keeps the veto on every unreadable or ambiguous shape.
 */
export function anonBatchWithholdsProbedCalls(
  anon: KisFact,
  probe: KisFact,
  minted: readonly string[],
): boolean {
  const targets = probeCandidateTargets(probe)
  if (targets === null || targets.length === 0) return false
  const [anonEx, probeEx] = [toOracleExchange(anon), toOracleExchange(probe)]
  const [anonId, probeId] = [oracleFactId(anonEx), oracleFactId(probeEx)]
  if (anonId === probeId) return false
  const graph = buildOracleFactGraph(
    [anonEx, probeEx],
    minted.map(value => ({ value })),
  )
  const a = graph.exchangesById.get(anonId),
    p = graph.exchangesById.get(probeId)
  if (a === undefined || p === undefined) return false
  return targets.every(t => jsonRpcBatchVetoScopedOut(a, p, t, graph.mintedCanaries))
}
