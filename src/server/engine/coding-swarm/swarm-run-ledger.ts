/** The run ledger every session of a coding swarm writes into: turns, sends, confirmations, shell health and replays. */
import { RunReplayStore } from './run-replay-store.ts'
import { emptyShellHealthTally, type ShellHealthTally } from './shell-health.ts'
import { SourceRouteSink } from './source-route-sink.ts'
import { emptySendTally, type SwarmFloorLedger } from './swarm-floor.ts'

/** Run ledger: the Root and every worker write into the same one. */
export interface SwarmRunLedger extends SwarmFloorLedger {
  /** Completed LLM turns across all workers (including workers that later fail). */
  turns: number
  /** Every session's settled sandbox shell calls (the run-end dead-shell gate reads it: `shell-health.ts`). */
  readonly shell: ShellHealthTally
  /** Every explore round's script + `kovo.state` by `<worker>:r<N>`: what `--prove --from` replays, run-wide. */
  readonly replays: RunReplayStore
  readonly sourceRoutes: SourceRouteSink // `kovo-board route` rows + verified anchors (the coordinator binds the run)
}

export function createSwarmRunLedger(): SwarmRunLedger {
  const shell = emptyShellHealthTally()
  return {
    ...emptySendTally(),
    turns: 0,
    confirmedByOracle: {},
    shell,
    replays: new RunReplayStore(),
    sourceRoutes: new SourceRouteSink(),
  }
}
