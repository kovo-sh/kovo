/**
 * Fork-checkout waits as the Root's burn meter sees them (`layer: engine`). An agent whose round waits for a lab fork
 * spends nothing, so those seconds are credited like a provider outage (`AgentBurnMeter.beginStall`): counted as work,
 * they would read as a cheaper model and widen `max_children` just when the lab is the bottleneck.
 *
 * The meter counts agents, so one agent's overlapping checkouts (twin arms, parallel rounds) are one stall. A fork port is
 * not told who asks: each round runs in the async context of its host-stamped caller, read when it checks a fork out.
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import type { ForkNeed } from '../../core/ports/fork-entropy.ts'
import type {
  ExploreScriptInput,
  ExploreScriptOutcome,
  ProofScriptInput,
  ProofScriptOutcome,
  RuntimeRoundCaller,
} from '../../core/ports/kovo-scan-runtime.ts'
import type {
  ForkCheckoutPurpose,
  ProveForkUniversePort,
} from '../../verify/coding-prove/prove-host-ports.ts'
import { assertNever } from './seam-contracts.ts'

type BeginStall = () => () => void

/** The engine's side: where one agent's wait is credited, bound once its Root's burn meter exists. */
export interface ForkWaitPort {
  bind(beginStall: BeginStall): void
}

interface RoundKernel {
  runProofScript(input: ProofScriptInput): Promise<ProofScriptOutcome>
  runExploreScript(input: ExploreScriptInput): Promise<ExploreScriptOutcome>
}

/** A checkout no agent was credited for: outside every agent's round, or before the engine bound its meter. */
const UNCREDITED_COUNTER = 'fork_wait.uncredited'

/** The agent a round holds up (`null`: a run-session round, which no agent waits on). */
function waitingAgentOf(caller: RuntimeRoundCaller | undefined): string | null {
  if (caller === undefined) return null
  switch (caller.kind) {
    case 'run_session':
      return null
    case 'swarm_worker':
    case 'root_agent':
      return caller.workerId
    default:
      return assertNever(caller, 'RuntimeRoundCaller')
  }
}

export class ForkWaitStalls implements ForkWaitPort {
  readonly #agent = new AsyncLocalStorage<string | null>()
  /** Every agent waiting right now, with its checkouts in flight; an entry goes with the last of them. */
  readonly #waiting = new Map<string, { checkouts: number; readonly end: () => void }>()
  readonly #bump: (name: string) => void
  #beginStall: BeginStall | null = null

  constructor(bump: (name: string) => void) {
    this.#bump = bump
  }

  bind(beginStall: BeginStall): void {
    this.#beginStall = beginStall
  }

  /** `kernel` with every round run as the agent that called it. */
  observeKernel<K extends RoundKernel>(kernel: K): K {
    return {
      ...kernel,
      runProofScript: (input: ProofScriptInput) =>
        this.#agent.run(waitingAgentOf(input.caller), () => kernel.runProofScript(input)),
      runExploreScript: (input: ExploreScriptInput) =>
        this.#agent.run(waitingAgentOf(input.caller), () => kernel.runExploreScript(input)),
    }
  }

  /** `universe` with every checkout, however it ends, credited to the agent whose round asked for it. */
  metered(
    universe: Extract<ProveForkUniversePort, { readonly kind: 'bound' }>,
  ): ProveForkUniversePort {
    const { port } = universe
    return {
      ...universe,
      port: {
        forkability: signal => port.forkability(signal),
        fork: async <N extends ForkNeed>(
          signal: AbortSignal,
          purpose: ForkCheckoutPurpose,
          need: N,
        ) => {
          const settled = this.#checkoutBegan()
          try {
            return await port.fork(signal, purpose, need)
          } finally {
            settled()
          }
        },
      },
    }
  }

  #checkoutBegan(): () => void {
    const agent = this.#agent.getStore() ?? null
    if (agent === null || this.#beginStall === null) {
      this.#bump(UNCREDITED_COUNTER)
      return () => {}
    }
    const wait = this.#waiting.get(agent) ?? { checkouts: 0, end: this.#beginStall() }
    this.#waiting.set(agent, wait)
    wait.checkouts += 1
    return () => {
      wait.checkouts -= 1
      if (wait.checkouts > 0) return
      this.#waiting.delete(agent)
      wait.end()
    }
  }
}
