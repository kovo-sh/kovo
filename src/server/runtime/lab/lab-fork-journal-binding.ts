/**
 * The statement journals of one fork's own cloned servers (`layer: runtime`), as the prove host's
 * `ProveStatementJournalPort` reads them. Every journal names its clone and is read on the engine that runs it, only
 * while the fork lives: a journal of the live stack, or of another fork, never gets in here.
 */
import type { ForkStatementJournalSpec } from '../../core/ports/guest-witness-ports.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import type { ForkLifetime } from './lab-fork-pool-types.ts'
import { forkBoundExecutor } from './lab-fork-lifetime.ts'
import type { JournalRun } from './lab-fork-statement-journal.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** One cloned server's journal and the engine it is read on. */
interface ClonedServerJournal {
  readonly kind: 'cloned_server'
  readonly source: ForkStatementJournalSpec
  readonly run: JournalRun
}

/** Structurally the prove host's `ProveStatementJournalPort`, declared here because `runtime` never imports `verify`. */
export type ForkStatementJournalPort =
  | { readonly kind: 'bound'; readonly journals: () => readonly ClonedServerJournal[] }
  | { readonly kind: 'unavailable'; readonly reason: string }

/**
 * Bind `specs`, one for each cloned server, to the fork `lifetime` ends. A server without an admin login stays in the
 * list: its journal reads `unattested`, so nobody takes its silence for a clean read.
 */
export function bindForkStatementJournals(
  specs: readonly ForkStatementJournalSpec[],
  executor: DbPlantExecutor,
  lifetime: ForkLifetime,
): ForkStatementJournalPort {
  if (specs.length === 0) return { kind: 'unavailable', reason: 'fork_has_no_cloned_server' }
  const bound = forkBoundExecutor(executor, lifetime)
  const run: JournalRun = (argv, signal) => {
    assertSandboxRuleArgv(argv, 'lab')
    return bound.run(argv, signal)
  }
  const journals = specs.map(source => ({ kind: 'cloned_server', source, run }) as const)
  return { kind: 'bound', journals: () => journals }
}
