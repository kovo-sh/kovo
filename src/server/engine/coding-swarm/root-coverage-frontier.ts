/**
 * The coding-swarm engine's coverage facts (extracted from `coordinator-engine.ts`): the host earned-completion
 * ledger's open tier-0 frontier and inspected / seeded source modules the Root reads per turn, plus the unattempted
 * `$0` sink-hypothesis count the host summary reads once at stop.
 */
import type {
  CoverageObligation,
  RuntimeCoverageSummary,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { CoverageSummary, LedgerObligation } from '../../core/coverage/coverage-summary.ts'
import type { RefusedWriteFrontier } from './refused-write-lead.ts'
import type { RootOrchestrationHost } from './root-orchestration.ts'
import type { MinimalSwarmRuntime } from './worker-loop.ts'

export function untrackedCoverageFacts(counter: (name: string) => void): CoverageFacts {
  counter('root.coverage_facts_untracked')
  return UNTRACKED_COVERAGE_FACTS
}

/** The host ledger's frontier rows are `LedgerObligation`s (their seed `kind` and `handlerRef` ride the port row). */
function isLedgerObligation(o: CoverageObligation): o is LedgerObligation {
  return 'kind' in o && 'handlerRef' in o
}

export type CoverageFacts = Pick<
  RootOrchestrationHost,
  'openFrontier' | 'sourceModulesProgress'
> & {
  /** Unattempted `$0` sink-hypothesis obligations: a host-summary terminal fact only (never a Root fact). */
  unprobedSinkLeadCount(): number
  /** Tracked source directories with no inspected module, sorted (the `route-coverage.json` `untouchedDirs`). */
  untouchedDirs(): readonly string[]
}

/** A runtime without a coverage ledger: an empty frontier and `0/0` (the Root counts `root.coverage_facts_untracked`). */
export const UNTRACKED_COVERAGE_FACTS: CoverageFacts = {
  openFrontier: () => ({ tier0Open: [] }),
  sourceModulesProgress: () => ({ inspected: 0, total: 0, dirsTouched: 0, dirsTotal: 0 }),
  unprobedSinkLeadCount: () => 0,
  untouchedDirs: () => [],
}

/**
 * The run's coverage facts from the host's earned-completion ledger (`getCoverageSummary`): the open tier-0 frontier
 * (frontier order) and inspected / seeded source modules — read per turn by the Root and once at stop for the host
 * summary (with the unattempted `$0` sink-hypothesis count). `null` when the summary carries no source-module progress.
 */
export function coverageFactsOf(srt: MinimalSwarmRuntime): CoverageFacts | null {
  const read = srt.getCoverageSummary.bind(srt)
  if (!hasSourceModuleProgress(read())) return null
  const full = (): CoverageSummary => {
    const summary = read()
    if (!hasSourceModuleProgress(summary))
      throw new Error('coverage summary lost sourceModules mid-run')
    return summary
  }
  const pending = (): LedgerObligation[] =>
    full().frontier.pending.map(o => {
      if (!isLedgerObligation(o)) throw new Error('coverage frontier row lost its ledger kind')
      return o
    })
  return {
    openFrontier: () => ({ tier0Open: pending().filter(o => o.tier === 0) }),
    unprobedSinkLeadCount: () =>
      pending().filter(o => o.kind === 'sink_hypothesis' && o.attempts === 0).length,
    untouchedDirs: () => full().sourceModules.untouchedDirs,
    sourceModulesProgress: () => {
      const { inspected, total, dirsTouched, dirsTotal } = full().sourceModules
      return { inspected, total, dirsTouched, dirsTotal }
    },
  }
}

/**
 * W3-2: the coverage facts with the run's still-open refused shared-explore writes appended to `tier0Open` (after the
 * ledger's rows), so the Root's finish facts, residual frontier and idle surface carry them until an isolated round
 * sends them; every other fact reads through unchanged.
 */
export function withRefusedWriteFrontier(
  facts: CoverageFacts,
  refused: RefusedWriteFrontier,
): CoverageFacts {
  return {
    ...facts,
    openFrontier: () => ({
      tier0Open: [...facts.openFrontier().tier0Open, ...refused.tier0Open()],
    }),
  }
}

/** The host ledger's full `CoverageSummary` (both production runtimes) extends the port summary with module progress. */
function hasSourceModuleProgress(s: RuntimeCoverageSummary): s is CoverageSummary {
  return 'sourceModules' in s
}
