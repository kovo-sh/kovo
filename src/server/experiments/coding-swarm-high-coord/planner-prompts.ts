/**
 * Experiment `coding-swarm-high-coord` — LeadCoordinator prompt text: the system prompt (incremental planning
 * contract), the host nudge / resume turns of a planning pass, and the `emit_plan` acknowledgement.
 */
import { codingSwarmProofApiPreamble } from '../../engine/coding-swarm/swarm-floor.ts'
import type { HighCoordRuntime } from './lead-planner.ts'

/** LeadCoordinator system prompt (messages[0], never mutated): mode, incremental planning contract, oracle catalog. */
export function buildSystemPrompt(rt: HighCoordRuntime, oracles: readonly string[]): string {
  const mode = rt.repo
    ? 'white-box (repository mounted; list_repo_files for real paths, then read_repo_slice)'
    : 'black-box (no repository)'
  return [
    'You are the LeadCoordinator of a defensive QA contract-verification swarm for an authorized application.',
    `Mode: ${mode}.`,
    'Decompose the application architecture: trust boundaries, authentication / middleware layers, custom query /',
    'filter builders, file / template / outbound sinks, and high-value multi-step workflows. Emit surgical',
    'verification leads (control vs. variant differential probes) for parallel execution workers.',
    'Plan incrementally: execution workers are already probing host-projected surface leads and start on each of',
    'your batches the moment it lands. As soon as you understand ONE area (a router, a module, a workflow), call',
    'emit_plan with its leads, then read the next area. Never read the whole repository before the first emit_plan;',
    'an emit_plan that adds no new lead ends the planning pass.',
    'Wire templates are host-prioritized with the highest-signal routes LAST (object-scoped / mutating API routes,',
    'interleaved across API namespaces / versions and resource families; static build assets removed). Spread each',
    'batch across every API namespace and resource family instead of exhausting one version or auth block first.',
    'Only the host confirmation kernel settles verdicts; never claim a finding yourself.',
    `Kernel oracles: ${oracles.length > 0 ? oracles.join(', ') : '(host did not list oracles)'}.`,
    'When a worker escalates a stuck lead, read the exact { failedStage, reasonCode } history, diagnose the',
    'structural mismatch (wrong premise, wrong persona pair, wrong route shape, wrong oracle), and call refine_lead.',
    // Workers settle through proof scripts: lead oracles must be canonical script oracles the host can route. The
    // planner only holds planning tools / refine_lead (`LeadPlanner.wake`), so it gets the Script API core plus the
    // `brief` channel, which names no request, script, or verdict tool (`tests/engine-prompt-tool-parity.test.ts`).
    rt.kernel.runProofScript
      ? 'Pick lead oracles workers can settle by script; brief the matching skeleton.\n' +
        codingSwarmProofApiPreamble('brief')
      : '',
  ]
    .filter(Boolean)
    .join('\n')
}

/** Plan-pass resume after an escalation diagnosis interleaved between two planning turns. */
export const PLAN_RESUME_TURN = [
  JSON.stringify({ task: 'resume_planning' }),
  'Escalation handled. Resume the planning pass: read the next unexplored area and emit_plan its leads; call',
  'emit_plan with an empty leads array once nothing uncovered remains.',
].join('\n')

/** `emit_plan` ack: a live batch asks for the next area; an empty one closes the pass. */
export const planAck = (posted: number): { next: string } => ({
  next:
    posted > 0
      ? 'leads are live on the worker board; read the next unexplored area and emit_plan its leads'
      : 'planning pass complete',
})

/** Host nudge after a prose-only planner turn: the plan only exists once it arrives through `emit_plan`. */
export const PLAN_NUDGE_TURN = [
  JSON.stringify({ task: 'emit_plan_required' }),
  'Your last turn was prose with no tool call, so no lead was posted and no execution worker can start. Call',
  'emit_plan NOW with the concrete leads you just analyzed (oracle, method, pathTemplate, brief). If nothing',
  'uncovered remains, call emit_plan with an empty leads array.',
].join('\n')
