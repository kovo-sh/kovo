import { writeFileSync, mkdirSync } from "node:fs"
import { join } from "node:path"
import { parseSessionId } from "../../core/ids/custody-ids.ts"
import { BACKGROUND_CONTEXT, withAbortSignal } from "@earendil-works/chord/context"
import { createRegistry, Harness } from "@earendil-works/pi-durable"
import type { SubmissionDraft } from "@earendil-works/pi-durable"
import { openNodeSqliteStorage } from "@earendil-works/pi-durable/storage/sqlite/node"
import { maxWorkerMaxTurns } from "../../../domain.ts"
import type { RoleAffinity, ThinkingLevel } from "../../../domain.ts"
import { isProfileHealthy, resolveProfilePoolForRole } from "../llm/model-settings.ts"
import type { ResolvedModelProfile } from "../llm/model-settings.ts"
import { defaultExplicitProviderTimeouts, defaultFirstEventTimeoutMs, defaultIdleTimeoutMs, defaultMaxCalls, provider, providerPool } from "../llm/provider.ts"
import type { CallRecorder, ProviderConfig, ProviderOptions, SecretSource, UsageCallback } from "../llm/provider.ts"
import { redact } from "../../redact.ts"
import type { NamedSecret } from "../../redact.ts"
import { coordinatorInstructions, defaultThinkingForRole } from "./agent-prompts.ts"
import type { AgentScenario } from "./agent-prompts.ts"

/**
 * Coordinator-chat / planner LLM turn (`agentTurn`).
 *
 * This is the only LLM session runner left in the host process: every live investigation runs in
 * the v9 Option 7 engine (`src/server/engine/**`), so the v5–v8 host-side worker session loop
 * (settlement, early exit, spec submission tracking, wall-clock rotation, worker tool surface) was
 * deleted in KILL-DEAD-ENGINE Tier A. `agentTurn` keeps the durable pi-durable transcript at
 * `<directory>/agent-sessions/<sessionId>.sqlite`, multi-profile failover, and live (H-8) secret
 * scrubbing. It registers no tools: the coordinator answers from the supplied status snapshot.
 */

export { coordinatorPrompt } from "./agent-prompts.ts"
export type {
  AgentScenario,
  AlreadyConfirmedRef,
  CodeAuditSuspectData,
  PersonaResourceQueueItem,
} from "./agent-prompts.ts"

/** Bounded wait for harness shutdown after an abort so a hung stream never blocks the caller. */
const ABORTED_CLOSE_WAIT_MS = 150

export interface AgentTurnJob {
  directory: string
  sessionId: string
  requestId: string
  settings?: ProviderConfig
  profiles?: readonly ResolvedModelProfile[]
  scenario: AgentScenario
  prompt: string
  signal: AbortSignal
  maxTurns?: number
  /** Defaults to the role/profile thinking level (`defaultThinkingForRole`). */
  thinkingLevel?: ThinkingLevel
  roleAffinity: RoleAffinity
  secrets?: SecretSource
  record?: CallRecorder
  beforeCall?: () => void
  onUsage?: UsageCallback
  onProfileSuccess?: (profileId: string) => void
  onProfileFailure?: (profileId: string, err: string, hard: boolean) => void
}

/** Tool-free coordinator turns: one model call (Anthropic messages may need a short continuation). */
function defaultMaxTurnsFor(protocol: ProviderConfig['protocol']): number {
  return protocol === 'messages' ? 3 : 1
}

/** Prepare the durable transcript file (`agent-sessions/<sessionId>.sqlite`, owner-only). */
function ensureSessionFile(baseDirectory: string, rawSessionId: string): string {
  // Fail closed: the session id becomes a filename, so it must be a single custody token (no separator/traversal).
  const sessionId = parseSessionId(rawSessionId)
  if (sessionId === null) throw new Error('Refusing durable transcript: session id is not a custody token.')
  const directory = join(baseDirectory, 'agent-sessions')
  mkdirSync(directory, { recursive: true, mode: 0o700 })
  const sessionPath = join(directory, sessionId + '.sqlite')
  try {
    writeFileSync(sessionPath, '', { flag: 'wx', mode: 0o600 })
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
  }
  return sessionPath
}

function assistantText(messages: readonly { role: string; content?: unknown }[]): string {
  return messages
    .filter(msg => msg.role === 'assistant' && Array.isArray(msg.content))
    .flatMap(msg => (msg.content as unknown[])
      .filter((part): part is { type: 'text'; text: string } =>
        Boolean(part && typeof part === 'object' && (part as { type?: string }).type === 'text' && typeof (part as { text?: unknown }).text === 'string'))
      .map(part => part.text))
    .join('\n')
    .trim()
}

/**
 * Terminal text of a `turn_limit` run: the text of the run's FINAL assistant message, read only from entries after
 * `inputEntry` (this job's placed input). An earlier job's answer on the durable transcript, or an earlier mid-run
 * assistant turn, is never surfaced as the answer; `''` when the input is not in view or the final message has no text.
 */
export function turnLimitFinalText<Id>(
  entries: readonly { id: Id; model?: readonly { role: string; content?: unknown }[] }[],
  inputEntry: Id | undefined,
): string {
  const start = inputEntry === undefined ? -1 : entries.findIndex(entry => entry.id === inputEntry)
  if (start < 0) return ''
  for (let i = entries.length - 1; i > start; i--) {
    const msgs = entries[i].model ?? []
    for (let j = msgs.length - 1; j >= 0; j--) {
      if (msgs[j].role === 'assistant') return assistantText([msgs[j]])
    }
  }
  return ''
}

/** Race `pending` against the caller's abort signal (the durable submission keeps running otherwise). */
async function waitOrAbort<T>(pending: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) {
    void pending.catch(() => undefined)
    throw signal.reason ?? new Error('Aborted')
  }
  let onAbort: (() => void) | undefined
  const aborted = new Promise<never>((_resolve, reject) => {
    onAbort = () => reject(signal.reason ?? new Error('Aborted'))
    signal.addEventListener('abort', onAbort, { once: true })
  })
  try {
    return await Promise.race([pending, aborted])
  } finally {
    if (onAbort) signal.removeEventListener('abort', onAbort)
    if (signal.aborted) void pending.catch(() => undefined)
  }
}

export async function agentTurn(job: AgentTurnJob): Promise<string> {
  job.signal.throwIfAborted()

  const role = job.roleAffinity
  const profiles = job.profiles?.length ? resolveProfilePoolForRole(role, job.profiles) : undefined
  const now = Date.now()
  const primarySettings = (profiles ? (profiles.find(p => isProfileHealthy(p, now)) ?? profiles[0]) : undefined) ?? job.settings
  if (!primarySettings) throw new Error('agentTurn requires either profiles or settings.')

  const maxTurns = Math.max(1, Math.min(maxWorkerMaxTurns, Math.floor(job.maxTurns ?? defaultMaxTurnsFor(primarySettings.protocol))))
  const thinkingLevel = job.thinkingLevel ?? defaultThinkingForRole(role, primarySettings.thinkingLevel)
  const sessionPath = ensureSessionFile(job.directory, job.sessionId)

  // H-8: read the live secret set on every model-boundary scrub (never snapshot at session start).
  const staticKeySecrets: readonly NamedSecret[] = profiles
    ? profiles.map(p => ({ value: p.key, placeholder: '[redacted]' }))
    : [{ value: primarySettings.key, placeholder: '[redacted]' }]
  const liveSecrets = (): readonly NamedSecret[] => {
    const dynamic = typeof job.secrets === 'function' ? job.secrets() : (job.secrets ?? [])
    return dynamic.length ? [...dynamic, ...staticKeySecrets] : staticKeySecrets
  }
  const scrubForDisplay = (value: string) => redact(value, liveSecrets())

  const providerOpts: ProviderOptions = {
    signal: job.signal,
    record: job.record,
    secrets: liveSecrets,
    maxCalls: Math.max(defaultMaxCalls, maxTurns + 40),
    thinkingLevel,
    roleAffinity: role,
    beforeCall: job.beforeCall,
    onUsage: job.onUsage,
    onProfileSuccess: job.onProfileSuccess,
    onProfileFailure: job.onProfileFailure,
    timeouts: defaultExplicitProviderTimeouts,
  }
  const { models, model } = profiles
    ? providerPool(profiles, job.scenario, providerOpts)
    : provider(primarySettings, job.scenario, providerOpts)

  const registry = createRegistry()
  const context = withAbortSignal(job.signal, BACKGROUND_CONTEXT)
  const harness = await Harness.open(await openNodeSqliteStorage(sessionPath), {
    models,
    registry,
    settings: {
      retry: { enabled: false, maxRetries: 0 },
      stream: { transport: 'sse', timeoutMs: Math.max(defaultFirstEventTimeoutMs, defaultIdleTimeoutMs), maxRetries: 0 },
      compaction: { enabled: false },
      toolExecution: 'parallel',
      progress: { partialIntervalMs: 250, persistWithinMs: 350 },
    },
  }, BACKGROUND_CONTEXT)

  try {
    const agent = {
      model: { provider: model.provider, modelId: model.id },
      thinkingLevel,
      maxTurns,
      extensions: [],
      instructions: coordinatorInstructions,
    }
    const conversation = await harness.root(context, { agent })
    await conversation.configure(agent, context)
    job.signal.throwIfAborted()

    // Durable submit + resume loop: interrupted/aborted submissions continue on the same transcript.
    const input = { type: 'input' as const, content: scrubForDisplay(job.prompt) }
    const submitAndWait = async (draft: SubmissionDraft) => {
      const submission = await conversation.submit(draft, context)
      return waitOrAbort(submission.wait(context), job.signal)
    }
    let result = await submitAndWait({ ...input, requestId: job.requestId })
    // This job's first placed input entry: the lower bound of the transcript a `turn_limit` answer may be read from.
    let inputEntry = result.type === 'input' ? result.entry : undefined
    while (result.status === 'unanswered' && (result.reason === 'interrupted' || result.reason === 'aborted')) {
      job.signal.throwIfAborted()
      const requestId = job.requestId + ':resume:' + result.id
      const continuation = result.reason === 'interrupted' || result.type === 'continue'
      result = await submitAndWait(continuation ? { type: 'continue', requestId } : { ...input, requestId })
      if (inputEntry === undefined && result.type === 'input') inputEntry = result.entry
    }

    if (result.status === 'unanswered' && result.reason === 'turn_limit') {
      const view = await conversation.context(context)
      const lastText = turnLimitFinalText(view.entries, inputEntry)
      return scrubForDisplay(lastText || `Reached maxTurns (${maxTurns}) without a final answer.`)
    }

    if (result.status !== 'done' || !result.answer) {
      const detail = result.status === 'unanswered' && 'detail' in result && typeof result.detail === 'string' ? result.detail.trim() : ''
      throw new Error(`The model did not finish the requested turn (${result.status === 'unanswered' ? result.reason : 'unknown'})${detail ? `: ${scrubForDisplay(detail).slice(0, 300)}` : '.'}`)
    }

    const view = await conversation.context(context, { at: result.answer })
    const assistant = (view.entries.find(item => item.id === result.answer)?.model ?? []).filter(msg => msg.role === 'assistant')
    const answer = assistantText(assistant)
    if (!answer) throw new Error('The model returned an empty response.')
    return scrubForDisplay(answer)
  } finally {
    const closePromise = harness.close(BACKGROUND_CONTEXT).catch(() => undefined)
    if (job.signal.aborted) {
      let closeTimer: NodeJS.Timeout | undefined
      await Promise.race([closePromise, new Promise<void>(resolve => {
        closeTimer = setTimeout(resolve, ABORTED_CLOSE_WAIT_MS)
        closeTimer.unref?.()
      })])
      if (closeTimer) clearTimeout(closeTimer)
    } else {
      await closePromise
    }
  }
}
