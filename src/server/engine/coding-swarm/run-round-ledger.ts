/**
 * The run's one round-observing runtime: every kernel round (Root or sub-worker)
 * settles through `RunRoundLedger.runtimeFor`, which folds it into the run's prove tallies, reject facts, refused-write
 * frontier, route ledger and `/kovo-shared/route-coverage.json` before the caller reads the verdict. A bookkeeping
 * failure is counted (`RoundProjections`), never a lost verdict. `LedgeredSwarmRuntime` is only built here, so a lane
 * that requires one cannot be handed the raw kernel.
 */
import {
  attemptDispositionOf,
  circuitOutcomeOfProve,
} from '../../core/coverage/prove-outcome-classifier.ts'
import { endOfAttempt } from '../../core/coverage/proof-attempt-end.ts'
import type { MinimalSwarmRuntime } from './worker-loop.ts'
import { unvisitedSourceDirsOf, type LiveSourceDirs } from './live-source-dirs.ts'
import type { OriginLivenessMonitor } from './origin-liveness.ts'
import type { RunSurfaceAdapter } from './seam-surface-adapter.ts'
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
import { RoundProjections } from './round-projections.ts'
import { callerWorkerIdOf } from './seam-worker-identity.ts'
import { rejectedProveOf } from './shared-plane-receipts.ts'
import { isSwarmNonAuthzOracle } from './swarm-floor.ts'

type SwarmKernel = MinimalSwarmRuntime['kernel']

/** A runtime whose kernel rounds land in the run's ledgers. */
export interface LedgeredSwarmRuntime extends MinimalSwarmRuntime {
  readonly roundLedger: RunRoundLedger
}

/** The run's non-dry-run proves. */
export interface RunProveTally {
  /** Proves that ran a round, split by oracle class. */
  authz: number
  nonAuthz: number
  /** Preflight refusals: no round ran and no request was sent, yet the session got its verdict. */
  refusedUnsent: number
}

export interface RunRoundLedgerDeps {
  readonly srt: MinimalSwarmRuntime
  readonly liveness: OriginLivenessMonitor
  readonly routeLedger: RunSurfaceAdapter
  readonly receiptCapsules: SharedReceiptCapsules
  readonly refusedWrites: RefusedWriteFrontier
  readonly provesRun: RunProveTally
  readonly anchoredDirs: () => readonly string[]
  /** The checkout's live source directories, read once at run start. */
  readonly liveSourceDirs: () => LiveSourceDirs
  /** The run-shared wire index (`null`: no plane bound yet). */
  readonly wireIndexFile: () => string | null
  /** Settles once {@link RunRoundLedger.routeCoverage} is in `/kovo-shared/route-coverage.json`, off the event loop. */
  readonly spillRouteCoverage: () => Promise<void>
  readonly counter: (name: string, delta?: number) => void
}

export class RunRoundLedger {
  readonly transportErrors = new ProveTransportErrorLedger()
  readonly rejects = new ProveRejectTally()
  private readonly d: RunRoundLedgerDeps
  /** Introspection sends still under way: no round waits for them, the run's end does. */
  private readonly introspecting = new Set<Promise<void>>()

  constructor(d: RunRoundLedgerDeps) {
    this.d = d
    d.srt.relabelVerdicts(verdict => d.liveness.classifyProve(verdict))
  }

  /** The run's raw surface rows, the source directories a verified anchor names and the roots none reaches. */
  routeCoverage(): RouteCoverageFacts {
    const anchoredDirs = this.d.anchoredDirs()
    const unvisitedDirs = unvisitedSourceDirsOf(anchoredDirs, this.d.liveSourceDirs())
    return { ...this.d.routeLedger.coverage(), anchoredDirs, unvisitedDirs }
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

  /** Send what the round's GraphQL answers opened, behind the round: its verdict never waits for the target again. */
  private introspect(projections: RoundProjections): void {
    const sending = projections
      .settle('graphql_introspection', () => this.d.routeLedger.introspection.drain())
      .finally(() => this.introspecting.delete(sending))
    this.introspecting.add(sending)
  }

  /** Settles once no introspection send is under way and every path noted since the last round was asked too. */
  async settleIntrospection(): Promise<void> {
    while (this.introspecting.size > 0) await Promise.all(this.introspecting)
    await this.d.routeLedger.introspection
      .drain()
      .catch(() => this.d.counter('prove.projection_failed.graphql_introspection'))
  }

  private async prove(
    input: Parameters<SwarmKernel['runProofScript']>[0],
    sessionWorkerId: string,
  ): ReturnType<SwarmKernel['runProofScript']> {
    const { srt, provesRun, receiptCapsules, refusedWrites, routeLedger } = this.d
    // a static dry run proves nothing
    if (input.dryRun === true) return srt.kernel.runProofScript(input)
    const outcome = await srt.kernel.runProofScript(input)
    // A universal (flagless `kovo.prove`) proof tallies under the oracle it settled through (unsettled: AuthZ).
    if (outcome.preflightRefused === true) provesRun.refusedUnsent += 1
    else if (isSwarmNonAuthzOracle(settledOracleOf(input.oracle, outcome))) provesRun.nonAuthz += 1
    else provesRun.authz += 1
    this.transportErrors.settle(input, outcome)
    const disposition = proveDispositionOf(input, outcome)
    const workerId = callerWorkerIdOf(input.caller, sessionWorkerId)
    // The kernel settled this round: failed host bookkeeping is counted, never a lost (retried) verdict.
    const projections = new RoundProjections('prove', this.d.counter)
    const hops = outcome.timeline ?? []
    const ended = attemptDispositionOf(outcome)
    projections.run('proof_attempts', undefined, () =>
      srt.recordProofAttempt(endOfAttempt(outcome)),
    )
    projections.run('attempt_disposition', undefined, () => {
      this.d.counter(`coding_prove.attempt_disposition.${ended}`)
      const circuit = circuitOutcomeOfProve(outcome)
      if (circuit !== null)
        this.d.counter(`coding_prove.broker_circuit_open.${circuit.scope}.${circuit.sentState}`)
    })
    projections.run('reject_fact', undefined, () => {
      const rejected = rejectedProveOf(input, outcome, disposition, workerId)
      if (rejected !== null) receiptCapsules.recordReject(rejected)
    })
    // The round's hops were sighted off the wire by the hop tap.
    projections.run('route_ledger', undefined, () => {
      routeLedger.settleProve(disposition)
      // Every further confirmed claim settles the operation its own receipt attests, under its own oracle.
      for (const c of outcome.additionalConfirmations ?? [])
        routeLedger.settleProve(proveDispositionOf({ oracle: c.oracle || input.oracle }, c))
    })
    projections.run('refused_writes', undefined, () => refusedWrites.settleProveHops(hops))
    projections.run('reject_tally', undefined, () => this.rejects.settle(input, outcome))
    this.introspect(projections)
    await projections.settle('route_coverage', this.d.spillRouteCoverage)
    return outcome
  }

  private async explore(
    input: Parameters<SwarmKernel['runExploreScript']>[0],
    sessionWorkerId: string,
  ): ReturnType<SwarmKernel['runExploreScript']> {
    const { srt, routeLedger, counter } = this.d
    const outcome = await srt.kernel.runExploreScript(input)
    // The round ran: its outcome is always delivered; each failed projection below is a host note on it.
    const projections = new RoundProjections('explore', counter)
    const personas = srt.personas ?? []
    const landings = projections.run('sink_trace', [], () => srt.sinkLandings())
    const folded = projections.run('route_ledger', outcome, () =>
      foldExploreRound({
        ...{ ledger: routeLedger, input, outcome, personas, landings, sessionWorkerId, counter },
      }),
    )
    // An unbound round (no archive: counted `route_ledger.round_unbound`) has no replay handle to cite.
    if (input.archive !== undefined) {
      const { scratchDir, shared } = input.archive
      const wireIndexFile = this.d.wireIndexFile()
      if (wireIndexFile !== null)
        projections.run('wire_anomalies', undefined, () => routeLedger.foldWireIndex(wireIndexFile))
      projections.run('served_specs', undefined, () => {
        const { exchanges } = outcome
        const exchangesDir = exploreExchangesHostDir(scratchDir)
        routeLedger.foldServedSpecs({ exchanges, exchangesDir, plane: shared.dir })
      })
    }
    this.introspect(projections)
    // `/kovo-shared/route-coverage.json` after every round fold and settled prove (`RouteCoverageSpill`)
    await projections.settle('route_coverage', this.d.spillRouteCoverage)
    return projections.annotate(folded)
  }
}
