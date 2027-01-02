/**
 * Ledger-derived arms of a universal `exported_artifact_download` round (`layer: verify`): a script that marked only
 * `kovo.prove({ setup: plant, probe })` around a queued export it polled names no other role, so the host derives
 * the rest from its own recorded order, never from script values or bodies:
 *   - `plant`: the call's recorded setup; `probe`: its recorded probe;
 *   - the job polls: the ONE sealed `kovo.settle` series (`RoundState.settleSeries`) whose every read the plant's persona
 *     sent strictly between the plant and the probe; or, when the script looped plain hops instead, the ONE read the
 *     plant's persona repeated between the export and the re-read ({@link repeatedReadsOf}). A synchronous export has no
 *     poll: none is required when the ONE write's own response names the probe's file ({@link namesFileOf});
 *   - `exportTrigger`: the ONE non-read exchange the plant's persona sent strictly between the plant and those polls; when
 *     it sent none there, the export is a safe method (`GET /export`): the ONE exchange between its first read after the
 *     plant and those polls ({@link safeExportsOf});
 *   - `sourceReadBefore`: the ONE safe request the plant's persona read strictly between the plant and the export; when it
 *     repeated that request there, its latest read;
 *   - `sourceReadAfter`: the ONE exchange repeating that read's request strictly between the polls and the probe.
 * Any zero or several candidates is a typed gap (fail closed); the producer and the kernel judge everything else.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { singleHeader } from '../../core/http/rfc-transport-headers.ts'
import { decodeURIComponentSafe } from '../../core/url/decode-uri-component.ts'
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

/** Same origin, method and target: the request line, never its sender, headers or body. */
export const sameRequest = (a: RecordedProveExchange, b: RecordedProveExchange): boolean =>
  a.origin === b.origin &&
  a.method.toUpperCase() === b.method.toUpperCase() &&
  a.pathAndQuery === b.pathAndQuery

/**
 * Whether the recorded response of `exporter` (its body, `Location` or `Content-Disposition`) spells the last path
 * segment of `download`'s target. It only picks candidates; the kernel proves that the export minted that name.
 */
export function namesFileOf(
  exporter: RecordedProveExchange,
  download: RecordedProveExchange,
): boolean {
  const file = download.pathAndQuery
    .split('?')[0]!
    .split('/')
    .findLast(segment => segment !== '')
  if (file === undefined) return false
  const headers = ['location', 'content-disposition'].map(name =>
    singleHeader(exporter.responseHeaders, name),
  )
  const named = [exporter.responseBody, ...headers.map(h => (h.ok ? (h.value ?? '') : ''))]
  return [file, decodeURIComponentSafe(file)].some(name => named.some(text => text.includes(name)))
}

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
 * The export candidates of a round whose owner sent no write after the plant: every exchange after the owner's first read
 * (the source read, whose repeats are no candidate) and before the job polls. `settledAt`: the first poll of the settle
 * series; `null` when the script looped plain hops, whose ONE repeated read then dates the polls (none or several: no
 * candidate).
 */
function safeExportsOf(
  exchanges: readonly RecordedProveExchange[],
  owned: readonly RecordedProveExchange[],
  settledAt: number | null,
  probeSeq: number,
): readonly RecordedProveExchange[] {
  const source = owned.toSorted((a, b) => a.seq - b.seq)[0]
  if (source === undefined) return []
  const jobs = settledAt === null ? repeatedReadsOf(exchanges, source, source.seq, probeSeq) : []
  const firstPoll = settledAt ?? (jobs.length === 1 ? jobs[0]![0]!.seq : null)
  if (firstPoll === null) return []
  return owned.filter(e => e.seq > source.seq && e.seq < firstPoll && !sameRequest(e, source))
}

/** The derived arms of the round's single `kovo.prove({ setup, probe })` call (module doc). */
export function ledgerArmsOf(state: LedgerSource): LedgerArms {
  const byId = new Map(state.exchanges.map(e => [e.exchangeId, e] as const))
  const [call, ...more] = state.proveCalls
  if (call === undefined || more.length > 0)
    return { kind: 'gap', role: 'kovo.probe', count: state.proveCalls.length }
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
  // Without a settle series the ONE owner export between plant and probe is followed by the polls and the re-read.
  const first = seqs === undefined ? probe.seq : Math.min(...seqs)
  const sent = owned(plant.seq, first)
  const writes = sent.filter(e => !isReplaySafeReadMethod(e.method))
  const exports =
    writes.length > 0
      ? writes
      : safeExportsOf(state.exchanges, sent, seqs === undefined ? null : first, probe.seq)
  const [exportTrigger] = exports
  if (exportTrigger === undefined || exports.length > 1)
    return { kind: 'gap', role: 'exportTrigger', count: exports.length }
  const reads = owned(plant.seq, exportTrigger.seq)
    .filter(e => isReplaySafeReadMethod(e.method))
    .sort((a, b) => a.seq - b.seq)
  const sourceReadBefore = reads.at(-1)
  if (sourceReadBefore === undefined || !reads.every(e => sameRequest(e, sourceReadBefore)))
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
    // No poll: a synchronous export, when the ONE write's response names a probed file that is not the source itself.
    const isSync =
      jobs.length === 0 &&
      writes.length === 1 &&
      !sameRequest(probe, sourceReadBefore) &&
      namesFileOf(exportTrigger, probe)
    if (jobs.length !== 1 && !isSync) return { kind: 'gap', role: 'job poll', count: jobs.length }
  }
  return { kind: 'derived', plant, sourceReadBefore, exportTrigger, sourceReadAfter, probe }
}
