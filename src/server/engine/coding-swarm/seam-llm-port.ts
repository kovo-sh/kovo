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
 *   - a `reasoning` model role -> the driver's `role: 'reasoning'` on every turn of that conversation (immutable);
 *   - an unserved turn (the driver refused it: budget, deadline, abort) -> `SwarmTurnRefusedError`, so the worker
 *     stops with `budget` instead of reading an empty turn as "area exhausted";
 *   - an upstream provider failure every pool profile hit -> the driver's typed `ProviderFailureError` (HTTP status +
 *     kind of the last attempt), propagated verbatim so the engine isolates the worker structurally (never prose);
 *   - every turn exit (served, refused or thrown) forwards the driver's canonical `LLM_COUNTERS` / `llm.finish.*`
 *     deltas (`readTurnLlmCounters`) into the run's counter sink, so the seam bridge meters the prod provider path
 *     with the arena's exact keys.
 */
import type { ContextMessage } from '../engine-contracts.ts'
import { readTurnLlmCounters, type Option7SurfaceTurnRequest } from '../live-turn-driver.ts'
import type { CrownJewelAsset } from '../engine-types.ts'
import type { V9SeamLlm } from '../index.ts'
import { isTextOnlySettle, readAssistantOutput } from '../live-transcript-writer.ts'
import { rekeyTurnLlmCounters } from '../live-turn-output.ts'
import { readTurnUsage } from '../swarm-worker.ts'
import { readTurnStopReason } from '../turn-stop-reason.ts'
import type { InvestigatorAction } from '../tools/index.ts'
import { SwarmTurnRefusedError } from '../../core/budgets/turn-gate.ts'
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

/** Forward one turn's driver-attached LLM counters (its actions, or its thrown error) into the run's sink. */
function forwardTurnLlmCounters(outcome: unknown, sink: SeamLlmCounterSink): void {
  for (const [name, delta] of Object.entries(readTurnLlmCounters(outcome) ?? {})) sink(name, delta)
}

/** Build the seam-backed `SwarmLlmPort` (one per run; every worker shares the run's driver + meters). */
export function createSeamLlmPort(
  llm: V9SeamLlm,
  origins: readonly string[],
  counters: SeamLlmCounterSink,
): SwarmLlmPort {
  const asset: CrownJewelAsset = {
    assetId: CODING_SWARM_TURN_ASSET_ID,
    category: 'coding_swarm',
    title: 'Coding swarm worker',
    origins: [...origins],
    routes: [],
    principals: [],
    invariants: [],
    crossServiceSecretFlows: [],
    asymmetryCount: 0,
    score: 0,
  }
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
      const conv = req.conversation ?? {
        id: `${EPHEMERAL_CONVERSATION_PREFIX}${++ephemeral}`,
        turn: 0,
      }
      const turnReq: Option7SurfaceTurnRequest = {
        asset,
        branchId: conv.id,
        turn: conv.turn,
        messages: toContextMessages(req.messages),
        toolNames: (req.tools ?? []).map(t => t.function.name),
        expand: false,
        // The conversation's immutable model role: a `reasoning` worker asks for the reasoning pool on every turn (the
        // live seam binds it per run); a `default` turn carries no role, byte-identical to the tactical request.
        ...(req.modelRole === 'reasoning' ? { role: 'reasoning' as const } : {}),
        // The caller's stop signal cancels the in-flight provider stream (the driver settles it as a refused turn).
        ...(req.signal ? { signal: req.signal } : {}),
      }
      let actions: Awaited<ReturnType<V9SeamLlm['turnDriver']>>
      try {
        actions = await llm.turnDriver(turnReq)
      } catch (err) {
        forwardTurnLlmCounters(err, counters)
        throw err
      }
      forwardTurnLlmCounters(actions, counters)
      // A served turn always yields >= 1 action (a text-only reply carries the driver's settle brand).
      if (actions.length === 0) throw new SwarmTurnRefusedError('the run refused another LLM turn')
      calls += 1
      const usage = readTurnUsage(actions)
      const costUsd = usage?.costUsd ?? 0
      spendUsd += costUsd
      const toolCalls = toSwarmToolCalls(actions, `${conv.id}_t${conv.turn}`)
      const output = readAssistantOutput(actions)
      // The turn's driver counters (e.g. `llm.profile_failovers`) ride the response: per-worker usage attribution.
      return rekeyTurnLlmCounters(actions, {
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
          costUsd,
        },
        model: llm.model,
      } satisfies SwarmLlmResponse)
    },
  }
}
