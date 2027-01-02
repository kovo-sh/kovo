/**
 * The coding swarm's production LLM port over the live execution seam: every worker turn is served by the run's ONE
 * live turn driver (`seam.v9Llm.turnDriver`, `createV9TurnDriver`), so provider-pool failover, the run-scoped provider
 * circuit, the frozen KV-cache prefix guard, SSE stall watchdogs, run USD/token metering (`recordLlmSpend`), the global
 * turn ceiling and cassette recording all stay on one path shared with every other turn source.
 *
 * Wire mapping (lossless for the `bash` surface):
 *   - request: OpenAI-shaped history -> `ContextMessage`s (grouped `{ text, toolCalls, reasoning? }` assistant turns,
 *     `tool` results named by their call id), offering exactly `CODING_SWARM_TOOLS` (`toolNames` verbatim, no expansion);
 *   - response: driver actions -> tool calls (the driver's text-only settle brand = zero tool calls), the attached
 *     assistant prose, the clipped thinking (durable transcript) + verbatim reasoning blocks (replayed history) and the
 *     provider-reported usage of the served request;
 *   - a request without a worker conversation (one-shot callers) is served on an auto-minted ephemeral branch;
 *   - a turn the run refused (`stopped`, or `over_budget`: this call no longer fits) -> `SwarmTurnRefusedError`, so the
 *     worker stops with `budget`;
 *   - `provider_failed` on every pool profile -> the driver's typed `ProviderFailureError` (HTTP status + kind of the last
 *     attempt), thrown verbatim so the engine isolates the worker structurally (never prose);
 *   - every turn exit (served, refused or thrown) forwards the driver's canonical `LLM_COUNTERS` / `llm.finish.*`
 *     deltas (`readTurnLlmCounters`) into the run's counter sink, so the seam bridge meters the prod provider path
 *     with the arena's exact keys.
 */
import type { ContextMessage, TurnFailure, TurnResult } from '../engine-contracts.ts'
import { readTurnLlmCounters, type Option7SurfaceTurnRequest } from '../live-turn-driver.ts'
import type { V9SeamLlm } from '../index.ts'
import { isTextOnlySettle, readAssistantOutput } from '../live-transcript-writer.ts'
import { rekeyTurnLlmCounters } from '../live-turn-output.ts'
import { readTurnUsage } from '../swarm-worker.ts'
import { readTurnStopReason } from '../turn-stop-reason.ts'
import type { InvestigatorAction } from '../tools/index.ts'
import { isErr } from '../../core/fx/result.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { SwarmTurnRefusedError, TurnOverBudgetError } from '../../core/budgets/turn-gate.ts'
import {
  encodeHistoryArguments,
  historyToolArguments,
  toolArgumentsText,
  type ToolArguments,
} from '../assistant-parts-codec.ts'
import type {
  SwarmLlmMessage,
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
  SwarmLlmToolCall,
} from './worker-loop.ts'

/** Driver asset id of every coding-swarm turn (the worker conversation id is the branch). */
const CODING_SWARM_TURN_ASSET_ID = 'coding-swarm'

/** Branch-id prefix of an auto-minted one-shot conversation (no worker conversation id carries it). */
const EPHEMERAL_CONVERSATION_PREFIX = 'ephemeral.'

/** Action keys the driver adds next to the model's own tool arguments. */
const DRIVER_ACTION_KEYS: Readonly<Record<string, true>> = {
  tool: true,
  callId: true,
  argumentsError: true,
}

/** OpenAI-shaped worker history -> the driver's `ContextMessage`s. */
function toContextMessages(messages: readonly SwarmLlmMessage[]): ContextMessage[] {
  return messages.map((m): ContextMessage => {
    const content = m.content ?? ''
    if (m.role === 'assistant') {
      const toolCalls = (m.tool_calls ?? []).map(c => ({
        id: c.id,
        tool: c.function.name,
        // A malformed call rides as its `argumentsError` report (never a fabricated `{ malformedArguments }` object).
        ...encodeHistoryArguments(historyToolArguments(c.function.arguments)),
      }))
      // Verbatim reasoning rides the grouped turn (a turn without any stays byte-identical to the reasoning-free shape).
      const reasoning = m.reasoning ? { reasoning: m.reasoning } : {}
      return {
        role: 'assistant',
        content: JSON.stringify({ text: content, toolCalls, ...reasoning }),
      }
    }
    if (m.role === 'tool')
      return { role: 'tool', content, ...(m.tool_call_id ? { name: m.tool_call_id } : {}) }
    return { role: m.role, content }
  })
}

/**
 * Driver actions -> provider-shaped tool calls. A call whose streamed arguments were truncated / malformed keeps a
 * non-JSON argument string, so the tool dispatcher answers it with its structured malformed-args error.
 */
function toSwarmToolCalls(
  actions: readonly InvestigatorAction[],
  fallbackIdPrefix: string,
): SwarmLlmToolCall[] {
  const out: SwarmLlmToolCall[] = []
  for (const [i, action] of actions.entries()) {
    if (isTextOnlySettle(action)) continue
    const raw: Record<string, unknown> = { ...action }
    const args = Object.fromEntries(
      Object.entries(raw).filter(([k]) => !Object.hasOwn(DRIVER_ACTION_KEYS, k)),
    )
    const toolArgs: ToolArguments =
      typeof raw.argumentsError === 'string' && raw.argumentsError
        ? { kind: 'malformed', error: raw.argumentsError }
        : { kind: 'object', value: args }
    out.push({
      id: typeof raw.callId === 'string' && raw.callId ? raw.callId : `${fallbackIdPrefix}_${i}`,
      type: 'function',
      function: { name: String(raw.tool), arguments: toolArgumentsText(toolArgs) },
    })
  }
  return out
}

/** The run's counter sink (the seam bridge's `bump`): receives each turn's canonical LLM counter deltas. */
export type SeamLlmCounterSink = (name: string, delta: number) => void

/** Forward one turn's driver-attached LLM counters (its result, or its thrown error) into the run's sink. */
function forwardTurnLlmCounters(outcome: unknown, sink: SeamLlmCounterSink): void {
  for (const [name, delta] of Object.entries(readTurnLlmCounters(outcome) ?? {})) sink(name, delta)
}

/** What the port throws for a turn without a reply. */
function turnErrorOf(failure: TurnFailure): Error {
  switch (failure.kind) {
    case 'stopped':
      return new SwarmTurnRefusedError('the run refused another LLM turn')
    case 'over_budget':
      return new TurnOverBudgetError(failure.message)
    case 'provider_failed':
      return failure.failure
    default:
      return assertNever(failure, 'TurnFailure')
  }
}

/** Build the seam-backed `SwarmLlmPort` (one per run; every worker shares the run's driver + meters). */
export function createSeamLlmPort(llm: V9SeamLlm, counters: SeamLlmCounterSink): SwarmLlmPort {
  const asset = { assetId: CODING_SWARM_TURN_ASSET_ID }
  let calls = 0
  let spendUsd = 0
  /** Run-scoped sequence for conversation-less one-shot requests (each gets its own fresh, replay-stable branch). */
  let ephemeral = 0
  return {
    model: llm.model,
    contextWindow: llm.contextWindow,
    calls: () => calls,
    spendUsd: () => spendUsd,
    async complete(req: SwarmLlmRequest): Promise<SwarmLlmResponse> {
      // A one-shot caller (route triage, an engine without worker conversations) gets a scoped ephemeral branch:
      // a fresh id per request, so it never extends (or drifts the frozen KV prefix of) any worker conversation.
      const conv: NonNullable<SwarmLlmRequest['conversation']> = req.conversation ?? {
        id: `${EPHEMERAL_CONVERSATION_PREFIX}${++ephemeral}`,
        turn: 0,
      }
      const turnReq: Option7SurfaceTurnRequest = {
        asset,
        branchId: conv.id,
        turn: conv.turn,
        ...(conv.forkedFrom !== undefined ? { forkedFromBranchId: conv.forkedFrom } : {}),
        messages: toContextMessages(req.messages),
        toolNames: (req.tools ?? []).map(t => t.function.name),
        expand: false,
        ...(req.toolChoice ? { toolChoice: req.toolChoice } : {}),
        // The caller's stop signal cancels the in-flight provider stream (the driver settles it as a refused turn).
        ...(req.signal ? { signal: req.signal } : {}),
      }
      let turn: TurnResult
      try {
        turn = await llm.turnDriver(turnReq)
      } catch (err) {
        forwardTurnLlmCounters(err, counters)
        throw err
      }
      forwardTurnLlmCounters(turn, counters)
      if (isErr(turn)) throw turnErrorOf(turn.error)
      const actions = turn.value
      calls += 1
      const usage = readTurnUsage(actions)
      const costUsd = usage?.costUsd ?? 0
      spendUsd += costUsd
      const toolCalls = toSwarmToolCalls(actions, `${conv.id}_t${conv.turn}`)
      const output = readAssistantOutput(actions)
      // The turn's driver counters (e.g. `llm.profile_failovers`) ride the response: per-worker usage attribution.
      return rekeyTurnLlmCounters(turn, {
        text: output?.text ?? '',
        ...(output?.thinking?.trim() ? { thinking: output.thinking } : {}),
        ...(output?.reasoning ? { reasoning: output.reasoning } : {}),
        toolCalls,
        // The provider's real stop reason (`length` = truncated at the output ceiling); scripted drivers attach none.
        finishReason: toolCalls.length > 0 ? 'tool_calls' : (readTurnStopReason(actions) ?? 'stop'),
        usage: {
          inputTokens: usage?.actualInputTokens ?? 0,
          cachedInputTokens: usage?.cachedInputTokens ?? 0,
          outputTokens: usage?.actualOutputTokens ?? 0,
          ...(usage?.reasoningTokens ? { reasoningTokens: usage.reasoningTokens } : {}),
          costUsd,
          ...(usage?.costSource ? { costSource: usage.costSource } : {}),
          ...(usage?.upstreamProvider ? { upstreamProvider: usage.upstreamProvider } : {}),
        },
        model: llm.model,
      } satisfies SwarmLlmResponse)
    },
  }
}
