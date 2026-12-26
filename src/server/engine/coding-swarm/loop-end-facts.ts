/**
 * What the run timeline records of the loop's end (`observability/loop-end.ts`) from facts the engine already holds: the
 * proof attempts in flight, and the run's stop reason in the timeline's words. It observes only.
 */
import type { ProofScriptInput, ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import type { LoopStopReason, OpenProof, ProofVerdict } from '../../observability/loop-end.ts'
import { ROOT_AGENT_ID } from '../../observability/loop-timeline.ts'
import type { ProveRunStage } from './run-artifacts.ts'
import { assertNever } from './seam-contracts.ts'
import { callerWorkerIdOf } from './seam-worker-identity.ts'
import {
  isRootConversationId,
  SWARM_COORDINATOR_CONVERSATION_ID,
  type SwarmStopReason,
} from './types.ts'
import { proofEndOf } from './worker-call-facts.ts'

/** The verdict as the proof's own tool card has it. */
function verdictOf(stage: ProveRunStage): ProofVerdict {
  const end = proofEndOf({ stage, requests: { kind: 'proofs_overlapped' }, boarded: null })
  if (end.kind === 'failed') return end
  const { result } = end
  if (result.kind === 'confirmed') return { kind: 'confirmed', receiptId: result.receiptId }
  if (result.kind === 'rejected') return { kind: 'rejected', reasonCode: result.reasonCode }
  throw new Error(`a proof attempt ended as ${result.kind}`)
}

function openProofOf(input: ProofScriptInput, running: Promise<ProofScriptOutcome>): OpenProof {
  const { oracle, caller, mode = null } = input
  const worker = callerWorkerIdOf(caller, SWARM_COORDINATOR_CONVERSATION_ID)
  const target = input.opId ?? input.targetPath ?? null
  return {
    agentId: isRootConversationId(worker) ? ROOT_AGENT_ID : worker,
    ...{ oracle, target },
    settled: running.then(outcome => {
      const confirmed = outcome.confirmed && outcome.receiptId !== undefined
      const run = { outcome, confirmed, mode, opKey: target, dryRun: false }
      const verdict = verdictOf({ ...run, script: '', output: '', exitCode: 0 })
      return { target: target ?? outcome.pathTemplate ?? null, verdict }
    }),
  }
}

/** The kernel's proof attempts in flight. */
export class OpenProofs {
  private readonly running = new Map<Promise<ProofScriptOutcome>, ProofScriptInput>()

  /** Runs `prove` at once and returns its own promise. */
  watch(
    input: ProofScriptInput,
    prove: () => Promise<ProofScriptOutcome>,
  ): Promise<ProofScriptOutcome> {
    const proof = prove()
    this.running.set(proof, input)
    const settled = (): void => void this.running.delete(proof)
    void proof.then(settled, settled)
    return proof
  }

  now(): readonly OpenProof[] {
    return [...this.running].map(([proof, input]) => openProofOf(input, proof))
  }
}

export function loopStopReasonOf(reason: SwarmStopReason): LoopStopReason {
  switch (reason) {
    case 'finished':
    case 'deadline':
      return reason
    case 'usd_budget':
    case 'turn_budget':
      return 'budget'
    case 'origin_liveness_lost':
      return 'target_unreachable'
    case 'upstream_aborted':
      return 'run_stopped'
    case 'root_empty_response':
      return 'empty_replies'
    case 'worker_failed':
    case 'root_failed':
    case 'engine_error':
      return 'error'
    default:
      return assertNever(reason, 'SwarmStopReason')
  }
}
