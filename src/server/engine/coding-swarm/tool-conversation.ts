/**
 * ONE shared bash tool conversation over the existing `SwarmLlmPort` + the worker loop's tool path (no second
 * runtime): a system prompt, one opening user message, then append-only turns until the caller's `settle` accepts a
 * text-only turn, the signal aborts, the provider fails, or the sandbox faults.
 *
 *   - KV prefix (Harness Law 1): every request replays the whole history verbatim (assistant reasoning included);
 *     nothing is compacted, rewritten or reordered. Host notices are appended as new user messages only.
 *   - Raw host facts, no cages (Law 3): no turn cap; the caller's `signal` (wall / run stop) is the only bound, and
 *     `wrapUpNotice` may append ONE soft `[host notice]` before a later turn.
 *   - Tools: the worker loop's own path: `dispatchCodingSwarmToolCall` (one argument reader / command parser),
 *     `runToolCallBatch` (call-order commits) and `SessionShell` (stdin parity, `KOVO_SCRATCH`, shell-health tally,
 *     spill-before-append). Host builtins (`kovo-run`, `kovo-board`) are not served here: a usage result. A call
 *     naming a tool outside `tools` gets a usage result. A sandbox fault (the shell itself is unavailable)
 *     ends the conversation `sandbox_error` on its first fault: no further turn could run a command.
 *   - Settlement: a turn with no tool call is offered to `settle`: `done` ends the conversation with its value, `retry`
 *     appends its text as the next user message, `null` declines (`ended: refused`).
 *   - Output-token ceiling: a turn with no tool call cut at the provider's output limit (`finishReason: length`) is
 *     never offered to `settle` (it is no voluntary answer): it stays verbatim and ONE appended notice asks for a
 *     shorter reply (`llm.length_continuation`), as in the worker loop. The `signal` stays the only bound.
 */
import type { SwarmSandboxPort } from './run-artifacts.ts'
import type { SessionShell } from './session-shell.ts'
import type {
  SwarmLlmMessage,
  SwarmLlmPort,
  SwarmLlmToolDef,
  SwarmModelRole,
} from './swarm-llm-types.ts'
import {
  codingSwarmCallScheduling,
  dispatchCodingSwarmToolCall,
  runToolCallBatch,
  usageError,
  type CodingSwarmToolHandlers,
  type CodingSwarmToolOutput,
} from './tool-surface.ts'

/** One text-only assistant turn offered to the caller's `settle`. */
export interface SettleTurn {
  /** 0-based turn index of the conversation. */
  readonly turn: number
  readonly text: string
  readonly finishReason: string | null
}

export type SettleDecision<T> =
  | { readonly kind: 'done'; readonly value: T }
  | { readonly kind: 'retry'; readonly toolResult: string }

export interface ToolConversationSpec<T> {
  readonly llm: Pick<SwarmLlmPort, 'complete'>
  readonly conversationId: string
  readonly modelRole: SwarmModelRole
  readonly system: string
  readonly opening: string
  readonly tools: readonly SwarmLlmToolDef[]
  readonly sandbox: Pick<SwarmSandboxPort, 'execBash'>
  /** The worker loop's sandbox shell + spill primitive, bound to this conversation's scratch. */
  readonly shell: SessionShell
  readonly counter: (name: string) => void
  readonly settle: (t: SettleTurn) => Promise<SettleDecision<T> | null>
  /** The soft wrap-up notice due at `nowMs` (`null` = not yet); appended at most once. */
  readonly wrapUpNotice: (nowMs: number) => string | null
  readonly signal: AbortSignal
}

type ToolConversationEndReason = 'aborted' | 'refused' | 'provider_error' | 'sandbox_error'

export type ToolConversationResult<T> =
  | { readonly kind: 'settled'; readonly value: T; readonly turns: number }
  | {
      readonly kind: 'ended'
      readonly reason: ToolConversationEndReason
      readonly detail: string
      readonly turns: number
    }

/** The host notice appended after a tool-less reply the provider cut at its output-token ceiling. */
const LENGTH_CONTINUATION_NOTICE =
  '[host notice] Your previous reply was cut off at the output-token limit (finish_reason=length) before any tool ' +
  'call. Keep each reply short: send the next step as a bash tool call, and write large content in several small ' +
  'commands (one part per call) instead of one long heredoc.'

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

const NO_BUILTINS_USAGE =
  'bash: host builtins (kovo-run, kovo-board) are not served in this conversation; use plain shell commands'

/** The worker tool handlers minus the host builtins (refused with a usage result); `fault` keeps a sandbox fault. */
function handlersOf<T>(
  s: ToolConversationSpec<T>,
  fault: { detail: string | null },
): CodingSwarmToolHandlers {
  return {
    kovoRun: async () => usageError(NO_BUILTINS_USAGE),
    kovoBoard: () => usageError(NO_BUILTINS_USAGE),
    shell: async (command, _argv, stdin, hostBuiltins, timeout) => {
      if (hostBuiltins === 'relayed') return usageError(NO_BUILTINS_USAGE)
      const r = await s.shell.exec(s.sandbox, command, stdin, timeout)
      if (r.kind === 'sandbox_fault') fault.detail ??= r.output.text
      return r.output
    },
    counter: s.counter,
  }
}

/**
 * Run one bash tool conversation to settlement (never rejects on a provider or transient sandbox fault; a sandbox
 * that cannot start or a dead shell throws from `SessionShell`, as in the worker loop).
 */
export async function runToolConversation<T>(
  s: ToolConversationSpec<T>,
): Promise<ToolConversationResult<T>> {
  const messages: SwarmLlmMessage[] = [
    { role: 'system', content: s.system },
    { role: 'user', content: s.opening },
  ]
  let wrapUpNoticed = false
  const fault: { detail: string | null } = { detail: null }
  const handlers = handlersOf(s, fault)
  const ended = (reason: ToolConversationEndReason, detail: string, turns: number) =>
    ({ kind: 'ended', reason, detail, turns }) as const
  for (let turn = 0; ; turn++) {
    if (s.signal.aborted) return ended('aborted', errText(s.signal.reason), turn)
    if (turn > 0 && !wrapUpNoticed) {
      const notice = s.wrapUpNotice(Date.now())
      if (notice !== null) {
        messages.push({ role: 'user', content: notice })
        wrapUpNoticed = true
      }
    }
    let res: Awaited<ReturnType<SwarmLlmPort['complete']>>
    try {
      res = await s.llm.complete({
        messages: [...messages],
        modelRole: s.modelRole,
        tools: s.tools,
        conversation: { id: s.conversationId, turn },
        signal: s.signal,
      })
    } catch (err) {
      if (s.signal.aborted) return ended('aborted', errText(s.signal.reason), turn)
      return ended('provider_error', errText(err), turn)
    }
    messages.push({
      role: 'assistant',
      content: res.text,
      ...(res.toolCalls.length > 0 ? { tool_calls: res.toolCalls } : {}),
      ...(res.reasoning ? { reasoning: res.reasoning } : {}),
    })
    if (res.toolCalls.length === 0 && res.finishReason === 'length') {
      s.counter('llm.length_continuation')
      messages.push({ role: 'user', content: LENGTH_CONTINUATION_NOTICE })
      continue
    }
    if (res.toolCalls.length === 0) {
      const decision = await s.settle({ turn, text: res.text, finishReason: res.finishReason })
      if (decision === null) return ended('refused', res.text, turn + 1)
      if (decision.kind === 'done')
        return { kind: 'settled', value: decision.value, turns: turn + 1 }
      messages.push({ role: 'user', content: decision.toolResult })
      continue
    }
    await runToolCallBatch(res.toolCalls, {
      schedule: codingSwarmCallScheduling,
      execute: async (call): Promise<CodingSwarmToolOutput> =>
        s.tools.some(t => t.function.name === call.function.name)
          ? dispatchCodingSwarmToolCall(call, handlers)
          : usageError(`unknown tool '${call.function.name}'; the only tool is bash`),
      commit: async (call, out) => {
        messages.push({ role: 'tool', tool_call_id: call.id, content: await s.shell.shape(out) })
      },
      stopped: () => s.signal.aborted || fault.detail !== null, // skips every later call
      counter: s.counter,
    })
    if (fault.detail !== null) {
      if (s.signal.aborted) return ended('aborted', errText(s.signal.reason), turn + 1)
      return ended('sandbox_error', fault.detail, turn + 1)
    }
  }
}
