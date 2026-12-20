/**
 * ONE shared bash tool conversation over the existing `SwarmLlmPort` + `SwarmSandboxPort` (no second runtime): a
 * system prompt, one opening user message, then append-only turns until the caller's `settle` accepts a text-only
 * turn, the signal aborts, the provider fails, or the sandbox faults.
 *
 *   - KV prefix (Harness Law 1): every request replays the whole history verbatim (assistant reasoning included);
 *     nothing is compacted, rewritten or reordered. Host notices are appended as new user messages only.
 *   - Raw host facts, no cages (Law 3): no turn cap; the caller's `signal` (wall / run stop) is the only bound, and
 *     `wrapUpNotice` may append ONE soft `[host notice]` before a later turn.
 *   - Tools: each `bash` call runs in the caller's sandbox in call order; a command's non-zero exit is its tool result, a
 *     call naming a tool outside `tools` gets a usage result. A sandbox that throws (the shell itself is unavailable)
 *     ends the conversation `sandbox_error` on its first fault: no further turn could run a command.
 *   - Settlement: a turn with no tool call is offered to `settle`: `done` ends the conversation with its value, `retry`
 *     appends its text as the next user message, `null` declines (`ended: refused`).
 */
import type { RuntimeSandboxExecOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import type { SwarmSandboxPort } from './run-artifacts.ts'
import type {
  SwarmLlmMessage,
  SwarmLlmPort,
  SwarmLlmToolCall,
  SwarmLlmToolDef,
  SwarmModelRole,
} from './swarm-llm-types.ts'
import { renderSandboxResult, shellTimeoutMsOf } from './tool-surface.ts'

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

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** The `bash` call's command line, or the usage text of a malformed call. */
function bashCommandOf(rawArguments: string): { readonly command: string } | string {
  let args: unknown
  try {
    args = JSON.parse(rawArguments)
  } catch (err) {
    return `bash: malformed arguments (${errText(err)}); expected {"command": "<command line>"}`
  }
  const { command, stdin } = (args ?? {}) as { command?: unknown; stdin?: unknown }
  if (typeof command !== 'string' || command.trim() === '')
    return 'bash: expected {"command": "<command line>"}'
  if (stdin !== undefined)
    return 'bash: "stdin" is served to host builtins only; feed a shell command with a quoted heredoc'
  return { command }
}

/** A tool call's result text, or the sandbox fault that ends the conversation. */
type ToolOutcome =
  | { readonly kind: 'result'; readonly text: string }
  | { readonly kind: 'sandbox_fault'; readonly detail: string }

const result = (text: string): ToolOutcome => ({ kind: 'result', text })

async function runBash(
  sandbox: Pick<SwarmSandboxPort, 'execBash'>,
  rawArguments: string,
): Promise<ToolOutcome> {
  const parsed = bashCommandOf(rawArguments)
  if (typeof parsed === 'string') return result(parsed)
  let res: RuntimeSandboxExecOutcome
  try {
    const timeoutMs = shellTimeoutMsOf('default', undefined, Date.now())
    res = await sandbox.execBash({ command: parsed.command, timeoutMs })
  } catch (err) {
    return { kind: 'sandbox_fault', detail: `bash: sandbox error: ${errText(err)}` }
  }
  const out = renderSandboxResult(res)
  return result(res.exitCode === 0 ? out : `${out}\n[exit ${res.exitCode}]`.trimStart())
}

async function toolOutcomeOf<T>(s: ToolConversationSpec<T>, call: SwarmLlmToolCall) {
  const offered = s.tools.some(t => t.function.name === call.function.name)
  if (!offered || call.function.name !== 'bash')
    return result(`unknown tool '${call.function.name}'; the only tool is bash`)
  return runBash(s.sandbox, call.function.arguments)
}

/** Run one bash tool conversation to settlement (never rejects on a provider / sandbox fault). */
export async function runToolConversation<T>(
  s: ToolConversationSpec<T>,
): Promise<ToolConversationResult<T>> {
  const messages: SwarmLlmMessage[] = [
    { role: 'system', content: s.system },
    { role: 'user', content: s.opening },
  ]
  let wrapUpNoticed = false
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
    if (res.toolCalls.length === 0) {
      const decision = await s.settle({ turn, text: res.text, finishReason: res.finishReason })
      if (decision === null) return ended('refused', res.text, turn + 1)
      if (decision.kind === 'done')
        return { kind: 'settled', value: decision.value, turns: turn + 1 }
      messages.push({ role: 'user', content: decision.toolResult })
      continue
    }
    for (const call of res.toolCalls) {
      const out = await toolOutcomeOf(s, call)
      if (out.kind === 'sandbox_fault') {
        if (s.signal.aborted) return ended('aborted', errText(s.signal.reason), turn + 1)
        return ended('sandbox_error', out.detail, turn + 1)
      }
      messages.push({ role: 'tool', tool_call_id: call.id, content: out.text })
    }
  }
}
