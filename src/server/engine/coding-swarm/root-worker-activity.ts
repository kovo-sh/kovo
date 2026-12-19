/**
 * Per-running-sub-worker raw activity facts a held Root `finish_scan` lists (Harness Design Law 3 — raw host facts,
 * never a gate): source reads and live exchanges stay in native units, so a zero-probe worker looping on source reads
 * is visible on the first refusal instead of after repeated blind `finish_scan` calls.
 */
import { renderProveDisposition, type ProveDisposition } from './prove-rejection-disposition.ts'
import type { SwarmWorkerFacts } from './swarm-worker-loop.ts'

/** One running sub-worker's raw native-unit activity (source reads and live exchanges never mix). */
export type RootActiveWorkerFacts = Pick<
  SwarmWorkerFacts,
  | 'workerId'
  | 'turns'
  | 'sourceReads'
  | 'readsSinceLiveProbe'
  | 'httpExchanges'
  | 'browserExchanges'
  | 'proveCalls'
>

/** ` last_reject=<kind> <METHOD /path oracle | op=unkeyed> (<reason>)`; elided while the worker has no rejected prove. */
const renderLastReject = (d: ProveDisposition | undefined): string =>
  d === undefined ? '' : ` last_reject=${renderProveDisposition(d)}`

/**
 * `worker_activity=` fact: per running sub-worker, so a zero-probe source-read straggler is visible at once, plus its
 * latest rejected prove's disposition (`ProveRejectTally`).
 */
export const renderWorkerActivity = (
  workers: readonly RootActiveWorkerFacts[],
  lastRejects: ReadonlyMap<string, ProveDisposition>,
): string =>
  `worker_activity=[${workers
    .map(
      w =>
        `${w.workerId}: turns=${w.turns} source_reads=${w.sourceReads} http_exchanges=${w.httpExchanges} ` +
        `browser_exchanges=${w.browserExchanges} proves=${w.proveCalls} ` +
        `reads_since_live_probe=${w.readsSinceLiveProbe}` +
        renderLastReject(lastRejects.get(w.workerId)),
    )
    .join('; ')}]`
