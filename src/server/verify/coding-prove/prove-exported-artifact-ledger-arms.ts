/**
 * Ledger-derived arms of a universal `exported_artifact_download` round (`layer: verify`): a script that marked only
 * `kovo.prove({ setup: plant, probe })` around a queued export it polled with `kovo.settle` names no other role, so the
 * host derives the rest from its own recorded order, never from script values or bodies:
 *   - `plant`: the call's recorded setup; `probe`: its recorded probe;
 *   - the job polls: the ONE sealed `kovo.settle` series (`RoundState.settleSeries`) whose every read the plant's persona
 *     sent strictly between the plant and the probe;
 *   - `exportTrigger`: the ONE non-read exchange the plant's persona sent strictly between the plant and that series;
 *   - `sourceReadBefore`: the ONE safe read the plant's persona sent strictly between the plant and the export;
 *   - `sourceReadAfter`: the ONE exchange repeating that read's request strictly between the series and the probe.
 * Any zero or several candidates is a typed gap (fail closed); the producer and the kernel judge everything else.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'

/** The derived owner arms, or the first role the ledger could not pin to exactly one exchange. */
export type LedgerArms =
  | {
      readonly kind: 'derived'
      readonly plant: RecordedProveExchange
      readonly sourceReadBefore: RecordedProveExchange
      readonly exportTrigger: RecordedProveExchange
      readonly sourceReadAfter: RecordedProveExchange
      readonly probe: RecordedProveExchange
    }
  | { readonly kind: 'gap'; readonly role: string; readonly count: number }

const sameRequest = (a: RecordedProveExchange, b: RecordedProveExchange): boolean =>
  a.origin === b.origin &&
  a.method.toUpperCase() === b.method.toUpperCase() &&
  a.pathAndQuery === b.pathAndQuery

/** The derived arms of the round's single `kovo.prove({ setup, probe })` call (module doc). */
export function ledgerArmsOf(state: RoundState): LedgerArms {
  const byId = new Map(state.exchanges.map(e => [e.exchangeId, e] as const))
  const [call, ...more] = state.proveCalls
  if (call === undefined || more.length > 0)
    return { kind: 'gap', role: 'kovo.prove', count: state.proveCalls.length }
  const plant = call.setup === null ? undefined : byId.get(call.setup)
  if (plant === undefined) return { kind: 'gap', role: 'setup', count: 0 }
  const probe = byId.get(call.probe)
  if (probe === undefined) return { kind: 'gap', role: 'probe', count: 0 }
  const owner = plant.actorPersona
  const owned = (lo: number, hi: number) =>
    state.exchanges.filter(e => e.actorPersona === owner && e.seq > lo && e.seq < hi)
  const series = state.settleSeries.filter(s => {
    const members = s.exchangeIds.map(id => byId.get(id))
    return (
      members.length > 0 &&
      members.every(
        e => e !== undefined && e.actorPersona === owner && e.seq > plant.seq && e.seq < probe.seq,
      )
    )
  })
  const [polls] = series
  if (polls === undefined || series.length > 1)
    return { kind: 'gap', role: 'settleSeries', count: series.length }
  const seqs = polls.exchangeIds.map(id => byId.get(id)!.seq)
  const [first, last] = [Math.min(...seqs), Math.max(...seqs)]
  const exports = owned(plant.seq, first).filter(e => !isReplaySafeReadMethod(e.method))
  const [exportTrigger] = exports
  if (exportTrigger === undefined || exports.length > 1)
    return { kind: 'gap', role: 'exportTrigger', count: exports.length }
  const reads = owned(plant.seq, exportTrigger.seq).filter(e => isReplaySafeReadMethod(e.method))
  const [sourceReadBefore] = reads
  if (sourceReadBefore === undefined || reads.length > 1)
    return { kind: 'gap', role: 'sourceReadBefore', count: reads.length }
  const rereads = owned(last, probe.seq).filter(e => sameRequest(e, sourceReadBefore))
  const [sourceReadAfter] = rereads
  if (sourceReadAfter === undefined || rereads.length > 1)
    return { kind: 'gap', role: 'sourceReadAfter', count: rereads.length }
  return { kind: 'derived', plant, sourceReadBefore, exportTrigger, sourceReadAfter, probe }
}
