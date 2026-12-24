/**
 * The run's one round-observing runtime: every kernel round (Root, sub-worker, depth-0 seed; agentic and `--no-llm`)
 * settles through `RunRoundLedger.runtimeFor`, which folds it into the run's prove tallies, reject facts, refused-write
 * frontier, route ledger and `/kovo-shared/route-coverage.json` before the caller reads the verdict. A bookkeeping
 * failure is counted (`RoundProjections`), never a lost verdict. `LedgeredSwarmRuntime` is only built here, so a lane
 * that requires one cannot be handed the raw kernel.
 */
import type { MinimalSwarmRuntime } from './worker-loop.ts'
import type { OriginLivenessMonitor } from './origin-liveness.ts'
import type { SwarmRouteLedger } from './swarm-route-ledger.ts'
import type { SharedReceiptCapsules } from './shared-plane-receipts.ts'
import type { RefusedWriteFrontier } from './refused-write-lead.ts'
import {
  ProveRejectTally,
  ProveTransportErrorLedger,
  type RouteCoverageFacts,
} from './root-finish-telemetry.ts'
import { exploreExchangesHostDir } from '../../verify/coding-prove/prove-explore.ts'
import { foldExploreRound } from './kovo-run-diff.ts'
import { proveDispositionOf, settledOracleOf } from './prove-rejection-disposition.ts'
import { ProveThrashTally } from './root-route-probe-coverage.ts'
import { RoundProjections } from './round-projections.ts'
import { callerWorkerIdOf, roundCancelOf } from './seam-worker-identity.ts'
import { mountSpecProbePortOf } from './served-openapi-ops.ts'
import { rejectedProveOf } from './shared-plane-receipts.ts'
import { isSwarmNonAuthzOracle } from './swarm-floor.ts'

type SwarmKernel = MinimalSwarmRuntime['kernel']

/** A runtime whose kernel rounds land in the run's ledgers. */
export interface LedgeredSwarmRuntime extends MinimalSwarmRuntime {
  readonly roundLedger: RunRoundLedger
}

export interface RunRoundLedgerDeps {
  readonly srt: MinimalSwarmRuntime
  readonly signal: AbortSignal
  readonly liveness: OriginLivenessMonitor
  readonly routeLedger: SwarmRouteLedger
  readonly receiptCapsules: SharedReceiptCapsules
  readonly refusedWrites: RefusedWriteFrontier
  /** Every non-dry-run kernel prove, split by oracle class. */
  readonly provesRun: { authz: number; nonAuthz: number }
  readonly untouchedDirs: () => readonly string[]
  /** The run-shared wire index (`null`: no plane bound yet). */
  readonly wireIndexFile: () => string | null
  /** Rewrite `/kovo-shared/route-coverage.json` from {@link RunRoundLedger.routeCoverage}. */
  readonly spillRouteCoverage: () => void
  readonly counter: (name: string, delta?: number) => void
}

export class RunRoundLedger {
  readonly transportErrors = new ProveTransportErrorLedger()
  readonly rejects = new ProveRejectTally()
  private readonly thrash = new ProveThrashTally()
  private readonly d: RunRoundLedgerDeps

  constructor(d: RunRoundLedgerDeps) {
    this.d = d
  }

  /** The run's raw route-coverage matrix: ledger queries, untouched directories and the prove thrash tally. */
  routeCoverage(): RouteCoverageFacts {
    return {
      ...this.d.routeLedger.coverage(),
      untouchedDirs: this.d.untouchedDirs(),
      thrashRoutes: this.thrash.routes(),
    }
  }

  /** The run's runtime with observed rounds; a round no worker identity is stamped on ran as `sessionWorkerId`. */
  runtimeFor(sessionWorkerId: string): LedgeredSwarmRuntime {
    const { srt } = this.d
    return {
      ...srt,
      roundLedger: this,
      kernel: {
        ...srt.kernel,
        runProofScript: input => this.prove(input, sessionWorkerId),
        runExploreScript: input => this.explore(input, sessionWorkerId),
      },
    }
  }

  private async prove(
    input: Parameters<SwarmKernel['runProofScript']>[0],
    sessionWorkerId: string,
  ): ReturnType<SwarmKernel['runProofScript']> {
    const { srt, liveness, provesRun, receiptCapsules, refusedWrites, routeLedger } = this.d
    // a static dry run proves nothing
    if (input.dryRun === true) return srt.kernel.runProofScript(input)
    const outcome = liveness.classifyProve(await srt.kernel.runProofScript(input))
    // A universal (flagless `kovo.prove`) proof tallies under the oracle it settled through (unsettled: AuthZ).
    if (isSwarmNonAuthzOracle(settledOracleOf(input.oracle, outcome))) provesRun.nonAuthz += 1
    else provesRun.authz += 1
    this.transportErrors.settle(input, outcome)
    const disposition = proveDispositionOf(input, outcome)
    const workerId = callerWorkerIdOf(input.caller, sessionWorkerId)
    // The kernel settled this round: failed host bookkeeping is counted, never a lost (retried) verdict.
    const projections = new RoundProjections('prove', this.d.counter)
    const hops = outcome.timeline ?? []
    projections.run('reject_fact', undefined, () => {
      const rejected = rejectedProveOf(input, outcome, disposition, workerId)
      if (rejected !== null) receiptCapsules.recordReject(rejected)
    })
    // Run-wide `settledOps`; the round's hops were sighted off the wire by the hop tap.
    projections.run('route_ledger', undefined, () => routeLedger.settleProve(disposition))
    projections.run('refused_writes', undefined, () => refusedWrites.settleProveHops(hops))
    projections.run('reject_tally', undefined, () => {
      this.thrash.settle(disposition)
      this.rejects.settle(input, outcome)
    })
    projections.run('route_coverage', undefined, this.d.spillRouteCoverage)
    return outcome
  }

  private async explore(
    input: Parameters<SwarmKernel['runExploreScript']>[0],
    sessionWorkerId: string,
  ): ReturnType<SwarmKernel['runExploreScript']> {
    const { srt, signal, routeLedger, counter } = this.d
    const outcome = await srt.kernel.runExploreScript(input)
    // The round ran: its outcome is always delivered; each failed projection below is a host note on it.
    const projections = new RoundProjections('explore', counter)
    const personas = srt.personas ?? []
    let folded = projections.run('route_ledger', outcome, () =>
      foldExploreRound({ ledger: routeLedger, input, outcome, personas, sessionWorkerId, counter }),
    )
    const workerId = callerWorkerIdOf(input.caller, sessionWorkerId)
    const autoMatrix = outcome.autoMatrix ?? []
    // An unbound round (no archive: counted `route_ledger.round_unbound`) has no replay handle to cite.
    if (input.archive !== undefined) {
      const { runTag: roundId, scratchDir, shared } = input.archive
      const wireIndexFile = this.d.wireIndexFile()
      projections.run('wire_anomalies', undefined, () =>
        routeLedger.foldRound({ workerId, roundId, autoMatrix, wireIndexFile }),
      )
      projections.run('served_specs', undefined, () => {
        const { exchanges } = outcome
        const exchangesDir = exploreExchangesHostDir(scratchDir)
        routeLedger.foldServedSpecs({ exchanges, exchangesDir, plane: shared.dir })
      })
      const html = projections.run('html_affordances', null, () =>
        routeLedger.foldHtmlAffordances({ exchanges: outcome.exchanges, scratchDir, shared }),
      )
      if (html !== null) folded = { ...folded, htmlAffordances: html }
      // Live traffic revealed a mount prefix no spec probe covered yet: probe its spec locations once. A worker's
      // own stop (`stop_worker`) cancels the walk like the run's, so a stopped round never sends trailing GETs.
      const probeSignal = roundCancelOf(signal, input.caller) ?? signal
      await projections.settle('mount_specs', () =>
        routeLedger.probeMountSpecs(mountSpecProbePortOf(srt, probeSignal), shared.dir),
      )
    }
    // `/kovo-shared/route-coverage.json` after every round fold and settled prove
    projections.run('route_coverage', undefined, this.d.spillRouteCoverage)
    return projections.annotate(folded)
  }
}
