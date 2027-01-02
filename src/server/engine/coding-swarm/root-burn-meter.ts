/**
 * The Root's live burn meter (extracted from `root-orchestration.ts`): realized USD per PRODUCTIVE agent-second, read by
 * the live sub-worker width (`resolveBurnBoundMaxSubWorkers`, Harness Law #2).
 */
import type { RealizedAgentBurn } from '../../core/budgets/run-safety-budgets-workload.ts'
import type { RootSurfaceHost } from './root-surface-facts.ts'

/** Counter (under `coding_swarm.`): samples whose window held at least one agent not in a `$0` wait. */
const PRODUCTIVE_SAMPLES_COUNTER = 'burn_meter.productive_samples'
/** Counter (under `coding_swarm.`): agent-milliseconds of `$0` provider-outage, fork-checkout and parked waits left out of the burn. */
const CREDITED_STALL_MS_COUNTER = 'burn_meter.credited_stall_agent_ms'

/** The host reads the meter integrates, and its counter sink. */
export type BurnMeterHost = Pick<
  RootSurfaceHost,
  'spendUsd' | 'elapsedSec' | 'activeChildren' | 'counter'
>

/** The run so far as the meter integrated it. */
export interface ProductiveBurnSample {
  /** Wall seconds since the meter started. */
  readonly totalElapsedSec: number
  /** Agent-seconds spent in a `$0` provider-outage, fork-checkout or parked wait (two agents waiting one second credit two). */
  readonly creditedStallSec: number
  /** Agent-seconds of every other agent: the only divisor of the realized burn. */
  readonly activeTurnAgentSec: number
}

/**
 * Realized USD per agent-second since the Root started (Harness Law #2 live burn): agent-seconds integrate
 * `1 + active_children` over host-clock samples taken at every Root tool call, footer and outage-wait edge, less the
 * agents waiting out a provider outage or for a lab fork, and a parked Root (`beginStall`), so a `$0` wait never reads as a cheaper model.
 * The burn stays `unmeasured` until `warmupAgentSec` productive agent-seconds were integrated, so the Root's cold
 * Turn 0 alone (one agent, a full uncached prefix) never extrapolates into an under-sized opening wave.
 */
export class AgentBurnMeter {
  private readonly host: BurnMeterHost
  private readonly warmupAgentSec: number
  private readonly spend0: number
  private readonly startSec: number
  private lastAgents = 1
  /** Agents in a `$0` wait right now. */
  private stalledAgents = 0
  private totals: ProductiveBurnSample = {
    totalElapsedSec: 0,
    creditedStallSec: 0,
    activeTurnAgentSec: 0,
  }

  constructor(host: BurnMeterHost, warmupAgentSec: number) {
    this.host = host
    this.warmupAgentSec = warmupAgentSec
    this.spend0 = host.spendUsd()
    this.startSec = host.elapsedSec()
  }

  /** Fold the wall clock since the previous sample at the previous agent counts, then re-read the agent count. */
  sample(): ProductiveBurnSample {
    const { totalElapsedSec, creditedStallSec, activeTurnAgentSec } = this.totals
    const elapsedSec = Math.max(totalElapsedSec, this.host.elapsedSec() - this.startSec)
    const windowSec = elapsedSec - totalElapsedSec
    // An abandoned child leaves the running set before its wait unwinds: never more stalled agents than agents.
    const stalled = Math.min(this.stalledAgents, this.lastAgents)
    const stallSec = windowSec * stalled
    const activeSec = windowSec * (this.lastAgents - stalled)
    this.totals = {
      totalElapsedSec: elapsedSec,
      creditedStallSec: creditedStallSec + stallSec,
      activeTurnAgentSec: activeTurnAgentSec + activeSec,
    }
    if (activeSec > 0) this.host.counter(PRODUCTIVE_SAMPLES_COUNTER)
    if (stallSec > 0) this.host.counter(CREDITED_STALL_MS_COUNTER, Math.round(stallSec * 1000))
    this.lastAgents = 1 + this.host.activeChildren()
    return this.totals
  }

  /** One agent starts a `$0` wait (a provider outage, a fork checkout, a parked Root); the returned call (idempotent) ends that wait. */
  beginStall(): () => void {
    this.sample()
    this.stalledAgents += 1
    let open = true
    return () => {
      if (!open) return
      open = false
      this.sample()
      this.stalledAgents -= 1
    }
  }

  burn(): RealizedAgentBurn {
    const spent = this.host.spendUsd() - this.spend0
    const agentSec = this.totals.activeTurnAgentSec
    if (!(spent > 0) || !(agentSec > 0) || agentSec < this.warmupAgentSec)
      return { kind: 'unmeasured' }
    return { kind: 'measured', usdPerAgentSec: spent / agentSec }
  }

  /** Raw realized-burn fact for a burn-rate-sized refusal. */
  burnFact(): string {
    const burn = this.burn()
    return burn.kind === 'measured'
      ? `usd_per_agent_sec=${burn.usdPerAgentSec.toPrecision(3)}`
      : 'usd_per_agent_sec=unmeasured'
  }
}
