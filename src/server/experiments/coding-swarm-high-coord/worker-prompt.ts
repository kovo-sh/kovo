/**
 * Experiment `coding-swarm-high-coord` — run-constant execution-worker system prompt (byte-stable per host
 * capability: one KV-cache prefix shared by every worker session). Every tool or command it names is one
 * `workerTools` actually offers for the same capability (`tests/engine-prompt-tool-parity.test.ts`): the script API
 * core plus the `run_proof_script` + `prove` verdict channel when scripts are bound, else `prove` alone.
 */
import { codingSwarmProofApiPreamble } from '../../engine/coding-swarm/swarm-floor.ts'
import type { HighCoordRuntime } from './lead-planner.ts'

const workerPromptBase = (verify: string): string =>
  [
    'You are a bulk execution worker in a defensive QA contract-verification swarm for an authorized application.',
    'Execute the LeadCoordinator brief: at most one HTTP request or command per step, then verify through the',
    `host confirmation kernel (${verify}). The kernel alone settles verdicts.`,
    'If the kernel rejects the same way twice, or you cannot make progress, call escalate with what you observed.',
  ].join('\n')

const WORKER_SYSTEM_PROMPT_WITH_SCRIPTS = [
  workerPromptBase('run_proof_script first, prove for single-hop evidence'),
  codingSwarmProofApiPreamble('run_proof_script+prove'),
].join('\n')
const WORKER_SYSTEM_PROMPT_WITHOUT_SCRIPTS = workerPromptBase('prove with exchange evidence refs')

/** The worker system prompt for a run (scripts bound -> the shared Script API core + this engine's verdict tools). */
export function highCoordWorkerSystemPrompt(rt: Pick<HighCoordRuntime, 'kernel'>): string {
  return rt.kernel.runProofScript
    ? WORKER_SYSTEM_PROMPT_WITH_SCRIPTS
    : WORKER_SYSTEM_PROMPT_WITHOUT_SCRIPTS
}

/** `run_proof_script` call form for one script-settled oracle (the prove redirect hint's tool syntax). */
export const highCoordScriptToolCall = (oracle: string): string =>
  `run_proof_script({"oracle":"${oracle}","mode":"<mode>","script":"<verification script>"})`
