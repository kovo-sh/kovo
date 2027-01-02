import { writeFileSync, mkdirSync } from "node:fs"
import { join } from "node:path"
import { parseSessionId } from "../../core/ids/custody-ids.ts"
import { BACKGROUND_CONTEXT, withAbortSignal } from "@earendil-works/chord/context"
import { createRegistry, Harness } from "@earendil-works/pi-durable"
import type { SubmissionDraft } from "@earendil-works/pi-durable"
import { openNodeSqliteStorage } from "@earendil-works/pi-durable/storage/sqlite/node"
import type { RoleAffinity, ThinkingLevel } from "../../../domain.ts"
import { isProfileHealthy, resolveProfilePoolForRole } from "../llm/model-settings.ts"
import type { ResolvedModelProfile } from "../llm/model-settings.ts"
import { defaultExplicitProviderTimeouts, defaultFirstEventTimeoutMs, defaultIdleTimeoutMs, providerPool } from "../llm/provider.ts"
import { err, ok, type Result } from '../../core/fx/result.ts'
import type { LlmSpendMeter } from '../../core/ports/llm-spend.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { modelCallErrorOf, type ProviderFailureError } from '../llm/provider-core-errors.ts'
import type { CallRecorder, ProviderOptions, SecretSource, UsageCallback } from "../llm/provider.ts"
import { redact } from "../../redact.ts"
import type { NamedSecret } from "../../redact.ts"
import { coordinatorInstructions } from "./agent-prompts.ts"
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
export type { AgentScenario } from "./agent-prompts.ts"

/** Bounded wait for harness shutdown after an abort so a hung stream never blocks the caller. */
const ABORTED_CLOSE_WAIT_MS = 150

export interface AgentTurnJob {
  directory: string
  sessionId: string
  requestId: string
  /** Failover pool of the turn, narrowed to `roleAffinity`. */
  profiles: readonly ResolvedModelProfile[]
  scenario: AgentScenario
  prompt: string
  signal: AbortSignal
  /** Operator tool-round ceiling handed to the harness as-is; unset = no turn cage (deadline/budget/abort bound the turn). */
  maxTurns?: number
  /** Defaults to the profile thinking level. */
  thinkingLevel?: ThinkingLevel
  roleAffinity: RoleAffinity
  secrets?: SecretSource
  record?: CallRecorder
  beforeCall?: () => void
  /** The money meter of the run this turn belongs to. */
  spend: LlmSpendMeter
  onUsage?: UsageCallback
  onProfileSuccess?: (profileId: string) => void
  onProfileFailure?: ProviderOptions['onProfileFailure']
}

/** Why the model gave no answer; `message` says it for the run's events. */
export type UnansweredTurn =
  | { readonly kind: 'provider_failed'; readonly failure: ProviderFailureError; readonly message: string }
  /** What is left of the run's budget does not pay for the call. */
  | { readonly kind: 'over_budget'; readonly message: string }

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

/** The model's answer. An abort, a missing profile and an answer that is empty are thrown. */
export async function agentTurn(job: AgentTurnJob): Promise<Result<string, UnansweredTurn>> {
  job.signal.throwIfAborted()

  const role = job.roleAffinity
  const profiles = resolveProfilePoolForRole(role, job.profiles)
  const now = Date.now()
  const primary = profiles.find(p => isProfileHealthy(p, now)) ?? profiles[0]
  if (!primary) throw new Error('No enabled workspace model profiles are configured.')

  const thinkingLevel = job.thinkingLevel ?? primary.thinkingLevel
  const sessionPath = ensureSessionFile(job.directory, job.sessionId)

  // H-8: read the live secret set on every model-boundary scrub (never snapshot at session start).
  const staticKeySecrets: readonly NamedSecret[] = profiles.map(p => ({ value: p.key, placeholder: '[redacted]' }))
  const liveSecrets = (): readonly NamedSecret[] => {
    const dynamic = typeof job.secrets === 'function' ? job.secrets() : (job.secrets ?? [])
    return dynamic.length ? [...dynamic, ...staticKeySecrets] : staticKeySecrets
  }
  const scrubForDisplay = (value: string) => redact(value, liveSecrets())

  const providerOpts: ProviderOptions = {
    signal: job.signal,
    record: job.record,
    secrets: liveSecrets,
    thinkingLevel,
    roleAffinity: role,
    beforeCall: job.beforeCall,
    spend: job.spend,
    onUsage: job.onUsage,
    onProfileSuccess: job.onProfileSuccess,
    onProfileFailure: job.onProfileFailure,
    timeouts: defaultExplicitProviderTimeouts,
  }
  const { models, model, lastCallFailure } = providerPool(profiles, job.scenario, providerOpts)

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
      ...(job.maxTurns !== undefined ? { maxTurns: job.maxTurns } : {}),
      extensions: [],
      instructions: coordinatorInstructions,
    }
    const conversation = await harness.root(context, { agent })
    // `null` clears a turn cage stored on this durable transcript by an earlier job (`undefined` would keep it).
    await conversation.configure({ ...agent, maxTurns: job.maxTurns ?? null }, context)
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
      return ok(scrubForDisplay(lastText || `Reached maxTurns (${job.maxTurns}) without a final answer.`))
    }

    if (result.status !== 'done' || !result.answer) {
      const detail = result.status === 'unanswered' && 'detail' in result && typeof result.detail === 'string' ? result.detail.trim() : ''
      const reason = result.status === 'unanswered' ? result.reason : 'unknown'
      const message = `The model did not finish the requested turn (${reason})${detail ? `: ${scrubForDisplay(detail)}` : '.'}`
      const failed = lastCallFailure()
      if (failed === null) throw new Error(message)
      switch (failed.kind) {
        case 'provider_failed':
          return err({ kind: 'provider_failed', failure: failed.failure, message })
        case 'over_budget':
          return err({ kind: 'over_budget', message })
        case 'call_limit':
          throw modelCallErrorOf(failed) // this turn sets no `maxCalls`
        default:
          return assertNever(failed, 'ModelCallFailure')
      }
    }

    const view = await conversation.context(context, { at: result.answer })
    const assistant = (view.entries.find(item => item.id === result.answer)?.model ?? []).filter(msg => msg.role === 'assistant')
    const answer = assistantText(assistant)
    if (!answer) throw new Error('The model returned an empty response.')
    return ok(scrubForDisplay(answer))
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
