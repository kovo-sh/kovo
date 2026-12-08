/**
 * Experiment `coding-swarm-high-coord` — parallel bulk execution workers (`reasoningEffort: 'medium'`).
 *
 * Each worker session executes one LeadCoordinator brief with a 1-tool HTTP / command step plus the 2-round
 * kernel verification (`rt.kernel.runProofScript`, or `rt.kernel.prove` when the host has no script runner).
 * Session invariants:
 *   - `messages[]` is strictly append-only (the KV-cache prefix — system prompt + tool table — never changes);
 *   - every tool output is written to `outputs/turn-<N>.txt` at write time; the in-context copy is bounded by the
 *     host's `resolveToolOutputMaxBytes` and always names the spill file (`read_spill` pages the rest — never silent);
 *   - the only context ceiling is the physical overflow checkpoint at 80% of the resolved profile context window;
 *     no `maxOutputTokens` is ever sent;
 *   - transient `TimeoutError` / `AbortError` / `429` / `5xx` LLM failures are retried with backoff until the shared
 *     zero-progress streak (`OPTION7_BRANCH_STALL_TURNS`) is hit, then fail fast;
 *   - every turn is recorded through `rt.transcript?.recordTurn(...)`.
 * A worker that hits the same `{ failedStage, reasonCode }` kernel rejection twice, makes no progress, or asks
 * for help posts an `EscalationPacket` and the high-reasoning LeadCoordinator re-plans the lead.
 */
import { mkdirSync, openSync, readSync, closeSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import type {
  RuntimeLlmMessage,
  RuntimeLlmResponse,
  RuntimeLlmToolCall,
  RuntimeLlmToolDef,
} from '../../app/kovo-scan-runtime-adapter.ts'
import type { ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import {
  OPTION7_BRANCH_STALL_TURNS,
  resolveRunWorkerConcurrency,
} from '../../run-safety-budgets.ts'
import { rejectionSignature } from './lead-planner.ts'
import type {
  EscalationBoard,
  EscalationPacket,
  HighCoordRuntime,
  LeadPlanner,
  RejectionRecord,
  VerificationLead,
} from './lead-planner.ts'

/** Physical overflow checkpoint: a session folds into a fresh one once input reaches this share of the window. */
export const CONTEXT_CHECKPOINT_RATIO = 0.8
const RETRY_BASE_DELAY_MS = 500

export interface SwarmContext {
  readonly rt: HighCoordRuntime
  readonly board: EscalationBoard
  readonly target: string
  readonly budgetUsd: number
  readonly maxTurns?: number
  /** Resolved profile context window (tokens). */
  readonly contextWindow: number
  /** Host-resolved in-context byte bound for one tool result (`resolveToolOutputMaxBytes`). */
  readonly toolOutputMaxBytes: number
  readonly spillDir: string
  readonly sleepMs: (ms: number) => Promise<void>
  planner: LeadPlanner | null
  turns: number
  spillSeq: number
  sends: number
  sends2xx: number
  sessions: number
  budgetExhausted: boolean
  readonly ok2xxOps: Set<string>
  readonly confirmedByOracle: Record<string, number>
  /** Per-session transcript cursor (messages already recorded). */
  readonly recorded: Map<string, number>
  /** Overflow checkpoint notes carried into the next session of the same lead. */
  readonly checkpoints: Map<string, string[]>
}

export function stopReason(ctx: SwarmContext): string | null {
  if (ctx.rt.signal?.aborted) return 'aborted'
  if (ctx.budgetExhausted || ctx.rt.telemetry.spendUsd() >= ctx.budgetUsd) {
    ctx.budgetExhausted = true
    return 'budget'
  }
  if (ctx.maxTurns !== undefined && ctx.turns >= ctx.maxTurns) return 'max_turns'
  return null
}

function isBudgetError(err: unknown): boolean {
  return err instanceof Error && err.name === 'LlmBudgetExceededError'
}

function isTransientLlmError(err: unknown): boolean {
  if (!(err instanceof Error)) return false
  if (err.name === 'TimeoutError' || err.name === 'AbortError') return true
  const status = (err as { status?: unknown }).status
  if (typeof status === 'number') return status === 429 || (status >= 500 && status <= 599)
  return /\bHTTP (?:429|5\d\d)\b/.test(err.message)
}

async function recordTurn(
  ctx: SwarmContext,
  sessionId: string,
  msg: RuntimeLlmMessage,
  metadata?: Readonly<Record<string, unknown>>,
): Promise<void> {
  const turnIndex = ctx.recorded.get(sessionId) ?? 0
  ctx.recorded.set(sessionId, turnIndex + 1)
  if (!ctx.rt.transcript) return
  const content = msg.content ?? JSON.stringify(msg.tool_calls ?? [])
  await ctx.rt.transcript.recordTurn({
    sessionId,
    turnIndex,
    role: msg.role,
    content,
    ...(msg.role === 'tool' && msg.name ? { toolName: msg.name } : {}),
    ...(metadata ? { metadata } : {}),
    timestampMs: Date.now(),
  })
}

/** Record every message appended since the last call (append-only cursor per session). */
export async function syncTranscript(
  ctx: SwarmContext,
  sessionId: string,
  messages: readonly RuntimeLlmMessage[],
): Promise<void> {
  for (let i = ctx.recorded.get(sessionId) ?? 0; i < messages.length; i += 1) {
    await recordTurn(ctx, sessionId, messages[i]!)
  }
}

/**
 * One LLM call with transient retry. Returns `null` when the run must stop (abort / budget / turn budget);
 * misconfiguration and exhausted transient streaks fail fast.
 */
export async function callLlm(
  ctx: SwarmContext,
  messages: readonly RuntimeLlmMessage[],
  tools: readonly RuntimeLlmToolDef[],
  effort: 'high' | 'medium',
  sessionId: string,
): Promise<RuntimeLlmResponse | null> {
  const llm = ctx.rt.llm
  if (!llm) throw new Error('coding-swarm-high-coord: LLM call attempted without rt.llm')
  await syncTranscript(ctx, sessionId, messages)
  for (let transient = 0; ; transient += 1) {
    const stop = stopReason(ctx)
    if (stop) {
      ctx.rt.telemetry.recordCounter(`coding_swarm_high_coord.stop.${stop}`)
      return null
    }
    try {
      const res = await llm.complete({
        messages: [...messages],
        tools,
        toolChoice: 'auto',
        reasoningEffort: effort,
      })
      ctx.turns += 1
      ctx.rt.telemetry.recordCounter(`coding_swarm_high_coord.llm_calls.${effort}`)
      await recordTurn(
        ctx,
        sessionId,
        { role: 'assistant', content: res.text || null, tool_calls: res.toolCalls },
        {
          effort,
          inputTokens: res.usage.inputTokens,
          cachedInputTokens: res.usage.cachedInputTokens,
        },
      )
      return res
    } catch (err) {
      if (isBudgetError(err)) {
        ctx.budgetExhausted = true
        continue
      }
      if (ctx.rt.signal?.aborted) continue
      if (!isTransientLlmError(err) || transient + 1 >= OPTION7_BRANCH_STALL_TURNS) throw err
      ctx.rt.telemetry.recordCounter('coding_swarm_high_coord.llm_transient_retry')
      await ctx.sleepMs(RETRY_BASE_DELAY_MS * 2 ** transient)
    }
  }
}

// ---------------------------------------------------------------------------
// Write-time spill
// ---------------------------------------------------------------------------

/** Spill the full output to `outputs/turn-<N>.txt`; return the bounded in-context copy naming the file. */
export function spillToolOutput(ctx: SwarmContext, output: string): string {
  ctx.spillSeq += 1
  const n = ctx.spillSeq
  const dir = join(ctx.spillDir, 'outputs')
  mkdirSync(dir, { recursive: true })
  const buf = Buffer.from(output, 'utf8')
  writeFileSync(join(dir, `turn-${n}.txt`), buf)
  if (buf.byteLength <= ctx.toolOutputMaxBytes) return output
  ctx.rt.telemetry.recordCounter('coding_swarm_high_coord.tool_output_spilled')
  const head = buf.subarray(0, ctx.toolOutputMaxBytes).toString('utf8')
  const next = JSON.stringify({ turn: n, offset: ctx.toolOutputMaxBytes })
  return `${head}\n[spilled to outputs/turn-${n}.txt: ${buf.byteLength} bytes total; call read_spill ${next} for the rest]`
}

function readSpill(ctx: SwarmContext, turn: number, offset: number): string {
  if (!Number.isInteger(turn) || turn < 1 || turn > ctx.spillSeq)
    return JSON.stringify({ error: 'unknown spill turn' })
  const fd = openSync(join(ctx.spillDir, 'outputs', `turn-${turn}.txt`), 'r')
  try {
    const buf = Buffer.alloc(ctx.toolOutputMaxBytes)
    const n = readSync(fd, buf, 0, buf.byteLength, Math.max(0, Math.floor(offset)))
    return JSON.stringify({ turn, offset, bytes: n, text: buf.subarray(0, n).toString('utf8') })
  } finally {
    closeSync(fd)
  }
}

// ---------------------------------------------------------------------------
// Worker tools
// ---------------------------------------------------------------------------

const fn = (
  name: string,
  description: string,
  parameters: Record<string, unknown>,
): RuntimeLlmToolDef => ({
  type: 'function',
  function: { name, description, parameters },
})

/** Static per-run tool table (part of the KV-cache prefix; never reordered mid-run). */
export function workerTools(ctx: SwarmContext): RuntimeLlmToolDef[] {
  const tools = [
    fn('http_request', 'Send ONE HTTP request through the host broker as a configured persona.', {
      type: 'object',
      properties: {
        persona: { type: 'string' },
        method: { type: 'string' },
        path: {
          type: 'string',
          description: 'Path (+query) on the target origin, or an in-scope absolute URL.',
        },
        headers: { type: 'object', additionalProperties: { type: 'string' } },
        body: { type: 'string' },
      },
      required: ['persona', 'method', 'path'],
    }),
    fn(
      'prove',
      'Submit kernel evidence refs (exchange ids) for one oracle; the kernel alone settles verdicts.',
      {
        type: 'object',
        properties: {
          oracle: { type: 'string' },
          hypothesis: { type: 'string' },
          opId: { type: 'string' },
          evidenceRefs: { type: 'array', items: { type: 'string' } },
        },
        required: ['oracle', 'hypothesis', 'evidenceRefs'],
      },
    ),
    fn('read_spill', 'Page a spilled tool output (outputs/turn-<N>.txt) from a byte offset.', {
      type: 'object',
      properties: { turn: { type: 'integer' }, offset: { type: 'integer' } },
      required: ['turn', 'offset'],
    }),
    fn('escalate', 'Post the stuck lead to the LeadCoordinator with what you observed.', {
      type: 'object',
      properties: { note: { type: 'string' } },
      required: ['note'],
    }),
    fn('finish', 'End this lead (no further verification possible).', {
      type: 'object',
      properties: { note: { type: 'string' } },
      required: ['note'],
    }),
  ]
  if (ctx.rt.kernel.runProofScript) {
    tools.push(
      fn(
        'run_proof_script',
        'Run an isolated 2-round verification script settled by the host confirmation kernel.',
        {
          type: 'object',
          properties: {
            oracle: { type: 'string' },
            script: { type: 'string' },
            hypothesis: { type: 'string' },
            opId: { type: 'string' },
            targetPath: { type: 'string' },
            args: { type: 'object' },
          },
          required: ['oracle', 'script'],
        },
      ),
    )
  }
  if (ctx.rt.sandbox) {
    tools.push(
      fn(
        'run_command',
        'Run ONE shell command in the host sandbox (repository at cwd on white-box runs).',
        {
          type: 'object',
          properties: { command: { type: 'string' } },
          required: ['command'],
        },
      ),
    )
  }
  return tools
}

const WORKER_SYSTEM_PROMPT = [
  'You are a bulk execution worker in a defensive QA contract-verification swarm for an authorized application.',
  'Execute the LeadCoordinator brief: at most one HTTP request or command per step, then verify through the',
  'host confirmation kernel (run_proof_script when available, else prove). The kernel alone settles verdicts.',
  'If the kernel rejects the same way twice, or you cannot make progress, call escalate with what you observed.',
].join('\n')

type ToolEffect =
  | { readonly kind: 'none' }
  | { readonly kind: 'confirmed' }
  | { readonly kind: 'rejected'; readonly repeated: boolean }
  | { readonly kind: 'escalate'; readonly note: string }
  | { readonly kind: 'finish'; readonly note: string }

function parseToolArgs(call: RuntimeLlmToolCall): Record<string, unknown> | string {
  try {
    const v = JSON.parse(call.function.arguments) as unknown
    if (typeof v === 'object' && v !== null && !Array.isArray(v))
      return v as Record<string, unknown>
    return 'arguments must be a JSON object'
  } catch (err) {
    return `arguments are not valid JSON: ${(err as Error).message}`
  }
}

const s = (v: unknown): string => (typeof v === 'string' ? v : '')

function templateMatches(template: string, path: string): boolean {
  const parts = template.split('/')
  const got = path.split('/')
  return (
    parts.length === got.length &&
    parts.every((p, i) => (p.startsWith('{') && p.endsWith('}')) || p === got[i])
  )
}

function settle(
  ctx: SwarmContext,
  lead: VerificationLead,
  oracle: string,
  confirmed: boolean,
  rej: Omit<RejectionRecord, 'oracle' | 'method'>,
  receiptId?: string,
): ToolEffect {
  if (confirmed) {
    ctx.confirmedByOracle[oracle] = (ctx.confirmedByOracle[oracle] ?? 0) + 1
    ctx.board.recordConfirmed(lead, {
      oracle,
      opId: lead.opId ?? `${lead.method} ${lead.pathTemplate}`,
      ...(receiptId ? { receiptId } : {}),
    })
    ctx.rt.telemetry.recordCounter('coding_swarm_high_coord.confirmed')
    return { kind: 'confirmed' }
  }
  ctx.rt.telemetry.recordCounter('coding_swarm_high_coord.kernel_rejected')
  const repeated = ctx.board.recordRejection(lead, { oracle, method: lead.method, ...rej })
  return { kind: 'rejected', repeated }
}

async function executeTool(
  ctx: SwarmContext,
  lead: VerificationLead,
  call: RuntimeLlmToolCall,
): Promise<{ output: string; effect: ToolEffect }> {
  const args = parseToolArgs(call)
  const none: ToolEffect = { kind: 'none' }
  if (typeof args === 'string') return { output: JSON.stringify({ error: args }), effect: none }
  const name = call.function.name
  if (name === 'http_request') {
    let url: URL
    try {
      url = new URL(s(args.path) || '/', ctx.target)
    } catch (err) {
      return {
        output: JSON.stringify({ error: `invalid path: ${(err as Error).message}` }),
        effect: none,
      }
    }
    const method = (s(args.method) || 'GET').toUpperCase()
    const headers = (
      typeof args.headers === 'object' && args.headers !== null ? args.headers : {}
    ) as Record<string, string>
    const res = await ctx.rt.broker.send(s(args.persona) || 'anonymous', {
      method,
      url: url.toString(),
      headers,
      ...(typeof args.body === 'string' ? { body: args.body } : {}),
    })
    ctx.sends += 1
    if (res.status >= 200 && res.status < 300) {
      ctx.sends2xx += 1
      const op = method === lead.method && templateMatches(lead.pathTemplate, url.pathname)
      ctx.ok2xxOps.add(op ? `${lead.method} ${lead.pathTemplate}` : `${method} ${url.pathname}`)
    }
    return {
      output: JSON.stringify({ status: res.status, headers: res.headers, body: res.body }),
      effect: none,
    }
  }
  if (name === 'run_proof_script' && ctx.rt.kernel.runProofScript) {
    const oracle = s(args.oracle) || lead.oracle
    const out: ProofScriptOutcome = await ctx.rt.kernel.runProofScript({
      oracle,
      script: s(args.script),
      ...(s(args.hypothesis) ? { hypothesis: s(args.hypothesis) } : {}),
      ...(s(args.opId) || lead.opId ? { opId: s(args.opId) || lead.opId! } : {}),
      ...(s(args.targetPath) ? { targetPath: s(args.targetPath) } : {}),
      ...(typeof args.args === 'object' && args.args !== null
        ? { args: args.args as Record<string, unknown> }
        : {}),
    })
    const effect = settle(
      ctx,
      lead,
      out.oracle || oracle,
      out.confirmed,
      {
        pathTemplate: out.pathTemplate ?? lead.pathTemplate,
        failedStage: out.failedStage ?? out.errorClass ?? 'unspecified',
        reasonCode: out.reasonCode ?? 'unspecified',
      },
      typeof out.receipt?.id === 'string' ? out.receipt.id : undefined,
    )
    return { output: JSON.stringify(out), effect }
  }
  if (name === 'prove') {
    const oracle = s(args.oracle) || lead.oracle
    const refs = Array.isArray(args.evidenceRefs)
      ? args.evidenceRefs.filter(r => typeof r === 'string')
      : []
    const out = await ctx.rt.kernel.prove({
      oracle,
      hypothesis: s(args.hypothesis) || lead.brief,
      ...(s(args.opId) || lead.opId ? { opId: s(args.opId) || lead.opId! } : {}),
      evidenceRefs: refs,
    })
    const effect = settle(
      ctx,
      lead,
      out.oracle || oracle,
      out.confirmed,
      {
        pathTemplate: lead.pathTemplate,
        failedStage: 'prove',
        reasonCode: out.reasonCode,
      },
      out.receiptId,
    )
    return { output: JSON.stringify(out), effect }
  }
  if (name === 'run_command' && ctx.rt.sandbox) {
    const out = await ctx.rt.sandbox.execBash({ command: s(args.command) })
    return { output: JSON.stringify(out), effect: none }
  }
  if (name === 'read_spill') {
    return { output: readSpill(ctx, Number(args.turn), Number(args.offset) || 0), effect: none }
  }
  if (name === 'escalate')
    return {
      output: JSON.stringify({ ok: true }),
      effect: { kind: 'escalate', note: s(args.note) },
    }
  if (name === 'finish')
    return { output: JSON.stringify({ ok: true }), effect: { kind: 'finish', note: s(args.note) } }
  return { output: JSON.stringify({ error: `unknown tool '${name}'` }), effect: none }
}

// ---------------------------------------------------------------------------
// Worker session
// ---------------------------------------------------------------------------

export type SessionOutcome =
  | { readonly kind: 'confirmed' }
  | { readonly kind: 'escalate'; readonly packet: EscalationPacket }
  | { readonly kind: 'checkpoint'; readonly note: string }
  | { readonly kind: 'finished'; readonly note: string }
  | { readonly kind: 'stopped' }

function briefFor(ctx: SwarmContext, lead: VerificationLead): string {
  return JSON.stringify({
    lead: {
      id: lead.id,
      revision: lead.revision,
      oracle: lead.oracle,
      op: `${lead.method} ${lead.pathTemplate}`,
      opId: lead.opId,
      brief: lead.brief,
      priorRejections: lead.rejections,
    },
    target: ctx.target,
    personas: (ctx.rt.personas ?? []).map(p => p.id),
    checkpoints: ctx.checkpoints.get(lead.id) ?? [],
    board: JSON.parse(ctx.board.digest()) as unknown,
  })
}

export async function runWorkerSession(
  ctx: SwarmContext,
  lead: VerificationLead,
  tools: readonly RuntimeLlmToolDef[],
): Promise<SessionOutcome> {
  ctx.sessions += 1
  const sessionId = `high-coord-worker-${ctx.sessions}-${lead.id}-r${lead.revision}`
  const messages: RuntimeLlmMessage[] = [
    { role: 'system', content: WORKER_SYSTEM_PROMPT },
    { role: 'user', content: briefFor(ctx, lead) },
  ]
  const sessionRejections: RejectionRecord[] = []
  const seenCalls = new Set<string>()
  const escalate = async (
    cause: EscalationPacket['cause'],
    note: string,
  ): Promise<SessionOutcome> => {
    await syncTranscript(ctx, sessionId, messages)
    lead.status = 'stuck'
    const history = sessionRejections.length > 0 ? sessionRejections : lead.rejections
    return {
      kind: 'escalate',
      packet: { leadId: lead.id, revision: lead.revision, cause, history, workerNote: note },
    }
  }
  let stall = 0
  let lastText = ''
  for (;;) {
    const res = await callLlm(ctx, messages, tools, 'medium', sessionId)
    if (!res) return { kind: 'stopped' }
    lastText = res.text || lastText
    if (res.toolCalls.length === 0) {
      messages.push({ role: 'assistant', content: res.text })
      await syncTranscript(ctx, sessionId, messages)
      if (sessionRejections.length > 0) return escalate('zero_progress', res.text)
      return { kind: 'finished', note: res.text }
    }
    messages.push({ role: 'assistant', content: res.text || null, tool_calls: res.toolCalls })
    let outcome: SessionOutcome | null = null
    let progressed = false
    for (const call of res.toolCalls) {
      const key = `${call.function.name}:${call.function.arguments}`
      if (!seenCalls.has(key)) {
        seenCalls.add(key)
        progressed = true
      }
      const before = lead.rejections.length
      const { output, effect } = await executeTool(ctx, lead, call)
      if (lead.rejections.length > before) sessionRejections.push(...lead.rejections.slice(before))
      messages.push({
        role: 'tool',
        tool_call_id: call.id,
        name: call.function.name,
        content: spillToolOutput(ctx, output),
      })
      if (outcome) continue
      if (effect.kind === 'confirmed') outcome = { kind: 'confirmed' }
      else if (effect.kind === 'finish') outcome = { kind: 'finished', note: effect.note }
      else if (effect.kind === 'escalate') outcome = await escalate('worker_requested', effect.note)
      else if (effect.kind === 'rejected' && effect.repeated)
        outcome = await escalate('repeated_rejection', lastText)
    }
    await syncTranscript(ctx, sessionId, messages)
    if (outcome) return outcome
    stall = progressed ? 0 : stall + 1
    if (stall >= OPTION7_BRANCH_STALL_TURNS) return escalate('zero_progress', lastText)
    if (res.usage.inputTokens >= ctx.contextWindow * CONTEXT_CHECKPOINT_RATIO) {
      ctx.rt.telemetry.recordCounter('coding_swarm_high_coord.context_checkpoint')
      const rejected = sessionRejections.map(rejectionSignature).join(', ') || 'none'
      return {
        kind: 'checkpoint',
        note: `context checkpoint; rejections so far: ${rejected}; last note: ${lastText}`,
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Parallel pool
// ---------------------------------------------------------------------------

/** True when the coordinator already diagnosed every signature in the packet (its last refinement did not help). */
function refinementExhausted(lead: VerificationLead, packet: EscalationPacket): boolean {
  return (
    packet.cause === 'repeated_rejection' &&
    packet.history.length > 0 &&
    packet.history.every(r => lead.diagnosed.has(rejectionSignature(r)))
  )
}

async function handleOutcome(
  ctx: SwarmContext,
  lead: VerificationLead,
  out: SessionOutcome,
): Promise<boolean> {
  if (out.kind === 'checkpoint') {
    const notes = ctx.checkpoints.get(lead.id) ?? []
    notes.push(out.note)
    ctx.checkpoints.set(lead.id, notes)
    return true
  }
  if (out.kind === 'finished') {
    lead.status = 'abandoned'
    if (out.note) ctx.board.postFact(`${lead.id}: ${out.note}`)
    return false
  }
  if (out.kind !== 'escalate') return false
  if (refinementExhausted(lead, out.packet) || !ctx.planner) {
    lead.status = 'abandoned'
    ctx.rt.telemetry.recordCounter('coding_swarm_high_coord.lead_abandoned_after_refinement')
    return false
  }
  const ref = await ctx.planner.diagnose(out.packet)
  return ctx.board.applyRefinement(lead, out.packet, ref)
}

/** Drain the open leads with the host-resolved worker concurrency; refined / checkpointed leads re-enter the queue. */
export async function runEscalationSwarm(ctx: SwarmContext): Promise<void> {
  const queue = [...ctx.board.leads.values()].filter(l => l.status === 'open')
  const { concurrency } = resolveRunWorkerConcurrency({
    budgetUsd: ctx.budgetUsd,
    approvedHosts: ctx.rt.allowedOrigins?.length ?? 1,
    mountedRepos: ctx.rt.repo ? 1 : 0,
  })
  ctx.rt.telemetry.recordCounter('coding_swarm_high_coord.worker_concurrency', concurrency)
  const tools = workerTools(ctx)
  let active = 0
  const waiters: (() => void)[] = []
  const wakeAll = (): void => {
    for (const w of waiters.splice(0)) w()
  }
  const worker = async (): Promise<void> => {
    for (;;) {
      if (stopReason(ctx)) return
      const lead = queue.shift()
      if (!lead) {
        if (active === 0) return
        await new Promise<void>(resolve => waiters.push(resolve))
        continue
      }
      active += 1
      try {
        const out = await runWorkerSession(ctx, lead, tools)
        if (out.kind === 'stopped') return
        if (await handleOutcome(ctx, lead, out)) queue.push(lead)
      } finally {
        active -= 1
        wakeAll()
      }
    }
  }
  const settled = await Promise.allSettled(Array.from({ length: concurrency }, () => worker()))
  const failed = settled.find((r): r is PromiseRejectedResult => r.status === 'rejected')
  if (failed) throw failed.reason
}
