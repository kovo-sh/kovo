/**
 * Ledger-derived arms of a universal `exported_artifact_download` round (`layer: verify`): a script that marked only
 * `kovo.prove({ setup: plant, probe })` around a queued export it polled names no other role, so the host derives
 * the rest from its own recorded order, never from script values or bodies:
 *   - `plant`: the call's recorded setup; `probe`: its recorded probe;
 *   - the job polls: the ONE sealed `kovo.settle` series (`RoundState.settleSeries`) whose every read the plant's persona
 *     sent strictly between the plant and the probe; or, when the script looped plain hops instead, the ONE read the
 *     plant's persona repeated between the export and the re-read ({@link repeatedReadsOf});
 *   - `exportTrigger`: the ONE non-read exchange the plant's persona sent strictly between the plant and those polls;
 *   - `sourceReadBefore`: the ONE safe read the plant's persona sent strictly between the plant and the export;
 *   - `sourceReadAfter`: the ONE exchange repeating that read's request strictly between the polls and the probe.
 * Any zero or several candidates is a typed gap (fail closed); the producer and the kernel judge everything else.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { isWireOk } from './support/wire-reading.ts'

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

/** The round state the ledger arms are derived from. */
interface LedgerSource {
  readonly proveCalls: readonly RoundState['proveCalls'][number][]
  readonly settleSeries: readonly RoundState['settleSeries'][number][]
  readonly exchanges: readonly RecordedProveExchange[]
}

/**
 * The plain-hop job polls of a window: every request `source`'s persona repeated (two or more safe reads) strictly
 * between `lo` and `hi`, except `source` itself, one group per request in host order. Repetition is host-recorded order
 * only; whether the export queued that job stays the kernel's question.
 */
export function repeatedReadsOf(
  exchanges: readonly RecordedProveExchange[],
  source: RecordedProveExchange,
  lo: number,
  hi: number,
): readonly (readonly RecordedProveExchange[])[] {
  const groups: RecordedProveExchange[][] = []
  const reads = exchanges
    .filter(e => e.actorPersona === source.actorPersona && e.seq > lo && e.seq < hi)
    .filter(e => isReplaySafeReadMethod(e.method) && !sameRequest(e, source))
    .sort((a, b) => a.seq - b.seq)
  for (const read of reads) {
    const group = groups.find(g => sameRequest(g[0]!, read))
    if (group === undefined) groups.push([read])
    else group.push(read)
  }
  return groups.filter(g => g.length > 1)
}

/**
 * C-29: the latest export another tenant sent before the plant (the trigger's method on its origin) whose recorded
 * response names the last path segment of a file the same persona then downloaded, still before the plant (`null`:
 * none). Only recorded order and bytes are read; the kernel proves the operation, the tenant line and the minting.
 */
export function peerTemplateOf(
  exchanges: readonly RecordedProveExchange[],
  plant: RecordedProveExchange,
  trigger: RecordedProveExchange,
  tenantOf: (persona: string) => string | null,
): { readonly peerExport: string; readonly peerDownload: string } | null {
  const owner = tenantOf(plant.actorPersona)
  const foreign = exchanges
    .filter(e => e.seq < plant.seq && e.origin === trigger.origin)
    .filter(e => {
      const tenant = tenantOf(e.actorPersona)
      return tenant !== null && owner !== null && tenant !== owner
    })
    .sort((a, b) => b.seq - a.seq)
  for (const peer of foreign) {
    if (peer.method.toUpperCase() !== trigger.method.toUpperCase()) continue
    const location = Object.entries(peer.responseHeaders).find(
      ([name]) => name.toLowerCase() === 'location',
    )
    const named = `${peer.responseBody}\n${location?.[1] ?? ''}`
    const download = foreign.find(e => {
      const file = e.pathAndQuery.split('?')[0]!.split('/').at(-1)!
      return (
        e.actorPersona === peer.actorPersona &&
        e.seq > peer.seq &&
        e.method.toUpperCase() === 'GET' &&
        isWireOk(e) &&
        file !== '' &&
        named.includes(file)
      )
    })
    if (download !== undefined)
      return { peerExport: peer.exchangeId, peerDownload: download.exchangeId }
  }
  return null
}

/** The derived arms of the round's single `kovo.prove({ setup, probe })` call (module doc). */
export function ledgerArmsOf(state: LedgerSource): LedgerArms {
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
  if (series.length > 1) return { kind: 'gap', role: 'settleSeries', count: series.length }
  const seqs = polls?.exchangeIds.map(id => byId.get(id)!.seq)
  // Without a settle series the ONE owner write between plant and probe is the export, and the re-read follows it.
  const first = seqs === undefined ? probe.seq : Math.min(...seqs)
  const exports = owned(plant.seq, first).filter(e => !isReplaySafeReadMethod(e.method))
  const [exportTrigger] = exports
  if (exportTrigger === undefined || exports.length > 1)
    return { kind: 'gap', role: 'exportTrigger', count: exports.length }
  const reads = owned(plant.seq, exportTrigger.seq).filter(e => isReplaySafeReadMethod(e.method))
  const [sourceReadBefore] = reads
  if (sourceReadBefore === undefined || reads.length > 1)
    return { kind: 'gap', role: 'sourceReadBefore', count: reads.length }
  const last = seqs === undefined ? exportTrigger.seq : Math.max(...seqs)
  const rereads = owned(last, probe.seq).filter(e => sameRequest(e, sourceReadBefore))
  const [sourceReadAfter] = rereads
  if (sourceReadAfter === undefined || rereads.length > 1)
    return { kind: 'gap', role: 'sourceReadAfter', count: rereads.length }
  if (seqs === undefined) {
    const jobs = repeatedReadsOf(
      state.exchanges,
      sourceReadBefore,
      exportTrigger.seq,
      sourceReadAfter.seq,
    )
    if (jobs.length !== 1) return { kind: 'gap', role: 'job poll', count: jobs.length }
  }
  return { kind: 'derived', plant, sourceReadBefore, exportTrigger, sourceReadAfter, probe }
}
