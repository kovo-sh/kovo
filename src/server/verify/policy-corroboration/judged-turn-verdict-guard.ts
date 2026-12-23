/**
 * The sole-call rule of a live Defense-Attorney turn: a `submit_verdict` is read as a verdict only when it is the ONLY
 * tool call of its assistant turn. Beside any other call it was written before that call's result existed (a source
 * read, a live request, or a second verdict), so it cannot rest on it: the call is answered with a tool result asking
 * for a verdict on its own, and never settles the lead. The turn's other calls still run.
 */
import type { SubmitVerdictCall } from './attorney-runner.ts'
import { SUBMIT_VERDICT_TOOL_NAME } from './submit-verdict.ts'
import type { VerdictSubmissions } from './verdict-submissions.ts'

/** Check one `submit_verdict` call of a turn that made `turnToolCalls` tool calls in total. */
export function submitTurnVerdict(
  submissions: VerdictSubmissions,
  turnToolCalls: number,
  rawArguments: string,
): SubmitVerdictCall {
  if (turnToolCalls === 1) return submissions.submit(rawArguments)
  submissions.withhold(rawArguments)
  return {
    kind: 'rejected',
    toolResult:
      `${SUBMIT_VERDICT_TOOL_NAME} rejected (not_sole_tool_call): this turn made ${turnToolCalls} tool calls, so the ` +
      `verdict was written before their results. Read them, then call ${SUBMIT_VERDICT_TOOL_NAME} as the only tool ` +
      'call of a turn.',
    invocation: { kind: 'failed', detail: 'verdict_not_sole_tool_call' },
  }
}
