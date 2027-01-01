/**
 * The model of a micro-exercise cell whose conversations open with scripted turns (`RunLlmBinding` `split_scripted` /
 * `scripted_offline`): the untouched engine runs every scripted tool call for real, then the live model takes the same
 * conversation over, or nothing does.
 *
 * A turn is routed by its conversation alone (`conversation.id` and `turn`, never prompt text). A conversation the script
 * does not name is the live model's from its first turn: that includes the fresh one a checkpoint reset opens
 * (`<worker>.r<n>`). Without a live model, a turn past the script fails the cell ({@link ScriptEndedError}).
 *
 * Every request passes the KV-prefix check of `PrefixMonitor`, scripted or live, so the live model always continues the
 * exact history the script produced; a fork must also keep the head of the conversation it was forked from. A rewritten
 * history fails the turn ({@link PrefixDriftError}).
 */
import { createHash } from 'node:crypto'
import type { RunLlmBinding } from '../../src/server/app/run-cell.ts'
import type {
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../../src/server/engine/coding-swarm/worker-loop.ts'
import { PrefixMonitor } from './synth-llm/world-tracker.ts'

export interface ScriptedToolCall {
  readonly name: string
  readonly arguments: Readonly<Record<string, unknown>>
}

/** One assistant turn. Without tool calls it is a plain reply. */
export interface ScriptedTurn {
  readonly text?: string
  readonly toolCalls?: readonly ScriptedToolCall[]
}

/** Scripted first turns by conversation id (`coordinator` is the Root, `w1`.. its workers). */
export type SessionScripts = Readonly<Record<string, readonly ScriptedTurn[]>>

/** Who serves the turns after the script. */
export type ScriptSuffix =
  | { readonly kind: 'live' }
  | { readonly kind: 'none'; readonly contextWindow: number }

export class ScriptEndedError extends Error {
  constructor(conversation: string, turn: number) {
    super(`split LLM: no scripted turn ${turn} for ${conversation}, and no live model is bound`)
    this.name = 'ScriptEndedError'
  }
}

export class PrefixDriftError extends Error {
  constructor(conversation: string, turn: number) {
    super(`split LLM: turn ${turn} of ${conversation} rewrote the history before it`)
    this.name = 'PrefixDriftError'
  }
}

export interface SplitLlm {
  readonly binding: Extract<RunLlmBinding, { kind: 'split_scripted' | 'scripted_offline' }>
  counters(): Readonly<
    Record<'llm.scripted_turns' | 'llm.live_turns' | 'llm.prefix_drift', number>
  >
}

const SCRIPT_MODEL = 'scripted'

const sha = (value: unknown): string =>
  createHash('sha256').update(JSON.stringify(value)).digest('hex')

/** Throws when a request does not extend what its conversation (or the one it was forked from) already sent. */
function createPrefixCheck(onDrift: () => void): (req: SwarmLlmRequest) => void {
  const monitor = new PrefixMonitor()
  const heads = new Map<string, string>()
  return ({ conversation, messages, tools = [] }) => {
    if (!conversation) return // a one-shot request extends nothing
    const { id, turn, forkedFrom } = conversation
    const head = sha([messages[0], tools])
    const parentHead = forkedFrom === undefined ? undefined : heads.get(forkedFrom)
    const drifted = monitor.observe({
      sessionKey: id,
      conversationTurn: turn,
      prefixHeadHash: head,
      itemHashes: messages.map(sha),
    })
    heads.set(id, head)
    if (!drifted && (parentHead === undefined || parentHead === head)) return
    onDrift()
    throw new PrefixDriftError(id, turn)
  }
}

function scriptedResponse(turn: ScriptedTurn, callPrefix: string, model: string): SwarmLlmResponse {
  const toolCalls = (turn.toolCalls ?? []).map((call, i) => ({
    id: `${callPrefix}_${i}`,
    type: 'function' as const,
    function: { name: call.name, arguments: JSON.stringify(call.arguments) },
  }))
  return {
    text: turn.text ?? '',
    toolCalls,
    finishReason: toolCalls.length > 0 ? 'tool_calls' : 'stop',
    usage: { inputTokens: 0, cachedInputTokens: 0, outputTokens: 0, costUsd: 0 },
    model,
  }
}

/** The binding of one cell (single use: it holds the cell's prefix state and counters). */
export function splitLlm(scripts: SessionScripts, suffix: ScriptSuffix): SplitLlm {
  const counts = { 'llm.scripted_turns': 0, 'llm.live_turns': 0, 'llm.prefix_drift': 0 }
  const checkPrefix = createPrefixCheck(() => (counts['llm.prefix_drift'] += 1))

  const portOver = (live: SwarmLlmPort | null, contextWindow: number | undefined): SwarmLlmPort => {
    const model = live?.model ?? SCRIPT_MODEL
    return {
      model,
      ...(contextWindow === undefined ? {} : { contextWindow }),
      calls: () => counts['llm.scripted_turns'] + (live?.calls() ?? 0),
      spendUsd: () => live?.spendUsd() ?? 0,
      async complete(req) {
        req.signal?.throwIfAborted()
        checkPrefix(req)
        const { id, turn } = req.conversation ?? { id: 'a one-shot request', turn: 0 }
        const script = req.conversation && Object.hasOwn(scripts, id) ? scripts[id] : undefined
        const scripted = script?.[turn]
        if (scripted !== undefined) {
          counts['llm.scripted_turns'] += 1
          return scriptedResponse(scripted, `${id}_t${turn}`, model)
        }
        if (live === null) throw new ScriptEndedError(id, turn)
        const res = await live.complete(req)
        counts['llm.live_turns'] += 1
        return res
      },
    }
  }

  return {
    binding:
      suffix.kind === 'live'
        ? { kind: 'split_scripted', wrap: live => portOver(live, live.contextWindow) }
        : { kind: 'scripted_offline', llm: portOver(null, suffix.contextWindow) },
    counters: () => ({ ...counts }),
  }
}
