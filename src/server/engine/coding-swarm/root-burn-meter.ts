/**
 * The Root's live burn meter (extracted from `root-orchestration.ts`): realized USD per agent-second, read by the live
 * sub-worker width (`resolveBurnBoundMaxSubWorkers`, Harness Law #2).
 */
import type { RealizedAgentBurn } from '../../core/budgets/run-safety-budgets-workload.ts'
import type { RootOrchestrationHost } from './root-orchestration.ts'

/**
 * Realized USD per agent-second since the Root started (Harness Law #2 live burn): agent-seconds integrate
 * `1 + active_children` over host-clock samples taken at every Root tool call and footer. Two numbers, no buffers.
 * The burn stays `unmeasured` until `warmupAgentSec` agent-seconds were integrated, so the Root's cold Turn 0 alone
 * (one agent, a full uncached prefix) never extrapolates into an under-sized opening wave.
 */
export class AgentBurnMeter {
  private readonly host: Pick<RootOrchestrationHost, 'spendUsd' | 'elapsedSec' | 'activeChildren'>
  private readonly warmupAgentSec: number
  private readonly spend0: number
  private lastSec: number
  private lastAgents = 1
  private agentSec = 0

  constructor(
    host: Pick<RootOrchestrationHost, 'spendUsd' | 'elapsedSec' | 'activeChildren'>,
    warmupAgentSec: number,
  ) {
    this.host = host
    this.warmupAgentSec = warmupAgentSec
    this.spend0 = host.spendUsd()
    this.lastSec = host.elapsedSec()
  }

  /** Fold the wall clock since the previous sample at the previous agent count, then re-read the agent count. */
  sample(): void {
    const sec = this.host.elapsedSec()
    if (sec > this.lastSec) this.agentSec += (sec - this.lastSec) * this.lastAgents
    this.lastSec = Math.max(this.lastSec, sec)
    this.lastAgents = 1 + this.host.activeChildren()
  }

  burn(): RealizedAgentBurn {
    const spent = this.host.spendUsd() - this.spend0
    if (!(spent > 0) || !(this.agentSec > 0) || this.agentSec < this.warmupAgentSec)
      return { kind: 'unmeasured' }
    return { kind: 'measured', usdPerAgentSec: spent / this.agentSec }
  }
}
