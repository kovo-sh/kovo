/**
 * Experiment `coding-swarm-high-coord` — parallel bulk execution workers (`reasoningEffort: 'medium'`).
 *
 * Each worker session executes one LeadCoordinator brief with a 1-tool HTTP / command step plus the 2-round
 * kernel verification (`rt.kernel.runProofScript`, or `rt.kernel.prove` when the host has no script runner).
 * Session invariants:
 *   - `messages[]` is strictly append-only (the KV-cache prefix — system prompt + tool table — never changes);
 *   - every tool output is written to `outputs/turn-<N>.txt` at write time; the in-context copy is bounded by the
 *     host's `resolveToolOutputMaxBytes` and always names the spill file (`read_spill` pages the rest — never silent);
 *   - the only context ceiling is the physical overflow checkpoint (`SWARM_SESSION_BUDGET_BOUNDS.checkpointRatio` of
 *     the resolved profile context window); the next session's opening turn (brief, checkpoint notes, rejection
 *     history, board digest) is bounded by `resolveSwarmSessionBriefMaxBytes`, and a session that overflows before
 *     making any tool call fails closed (lead marked stuck, never re-queued); no `maxOutputTokens` is ever sent;
 *   - tool arguments are validated strictly: a missing / mistyped field returns a structured `invalid_args` error
 *     to the model (counted) and the tool never runs on a defaulted value;
 *   - a tool that throws (broker / kernel / sandbox / spill error) returns a counted structured `tool_error` result to
 *     the model and the session continues; an operator budget refusal also marks the run budget-exhausted;
 *   - transient provider failures are retried ONLY by the hosted LLM port's bounded retry (no second retry loop
 *     here); anything that still throws fails the run fast, except the operator budget refusal, which stops it;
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
} from './llm-port.ts'
import { SWARM_SESSION_BUDGET_BOUNDS } from '../../core/budgets/run-safety-budgets-llm.ts'
import type { ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import {
  OPTION7_BRANCH_STALL_TURNS,
  resolveRunWorkerConcurrency,
} from '../../run-safety-budgets.ts'
import {
  boundedSection,
  headWithinBytes,
  HIGH_COORD_COUNTER,
  invalidToolArgs,
  ToolArgs,
  toolErrorOutput,
  utf8Bytes,
} from './coordinator-tools.ts'
import {
  CODING_SWARM_PROOF_API_PREAMBLE,
  scriptOracleRedirect,
} from '../../engine/coding-swarm/swarm-floor.ts'
import { toolCallTranscriptMetadata } from '../../engine/coding-swarm/transcript-tool-calls.ts'
import {
  rejectionSignature,
  type EscalationBoard,
  type EscalationPacket,
  type HighCoordRuntime,
  type LeadPlanner,
  type RejectionRecord,
  type VerificationLead,
} from './lead-planner.ts'
import { FamilyAwareLeadQueue } from './surface-priority.ts'
import { settle, validPersonaIds, type Settlement, type ToolEffect } from './worker-settle.ts'

/** Bounded overflow checkpoint notes of one lead (oldest dropped first; drops are counted and shown). */
interface CheckpointNotes {
  readonly notes: string[]
  dropped: number
}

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
  /** Byte ceiling of one worker session's opening turn (`resolveSwarmSessionBriefMaxBytes`). */
  readonly briefMaxBytes: number
  readonly spillDir: string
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
  /** Overflow checkpoint notes carried into the next session of the same lead (bounded per lead). */
  readonly checkpoints: Map<string, CheckpointNotes>
}

export function stopReason(ctx: SwarmContext): string | null {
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

async function recordTurn(
  ctx: SwarmContext,
  sessionId: string,
  msg: RuntimeLlmMessage,
  metadata?: Readonly<Record<string, unknown>>,
): Promise<void> {
  const turnIndex = ctx.recorded.get(sessionId) ?? 0
  ctx.recorded.set(sessionId, turnIndex + 1)
  if (!ctx.rt.transcript) return
  const content = msg.content ?? ''
  await ctx.rt.transcript.recordTurn({
    sessionId,
    turnIndex,
    role: msg.role,
    content,
    ...(msg.role === 'tool' && msg.name ? { toolName: msg.name } : {}),
    metadata: { ...metadata, ...toolCallTranscriptMetadata(msg) },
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
 * One LLM call. Returns `null` when the run must stop (USD / turn budget). Transient provider failures are retried by
 * the hosted port's own bounded retry; any other error (including an exhausted upstream retry) fails fast.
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
  const stopped = (reason: string): null => {
    ctx.rt.telemetry.recordCounter(`coding_swarm_high_coord.stop.${reason}`)
    return null
  }
  const stop = stopReason(ctx)
  if (stop) return stopped(stop)
  let res: RuntimeLlmResponse
  try {
    res = await llm.complete({
      messages: [...messages],
      tools,
      toolChoice: 'auto',
      reasoningEffort: effort,
    })
  } catch (err) {
    if (!isBudgetError(err)) throw err
    ctx.budgetExhausted = true
    return stopped('budget')
  }
  ctx.turns += 1
  ctx.rt.telemetry.recordCounter(`coding_swarm_high_coord.llm_calls.${effort}`)
  await recordTurn(
    ctx,
    sessionId,
    { role: 'assistant', content: res.text || null, tool_calls: res.toolCalls },
    {
      reasoningEffort: effort,
      model: res.model,
      inputTokens: res.usage.inputTokens,
      cachedInputTokens: res.usage.cachedInputTokens,
      outputTokens: res.usage.outputTokens,
    },
  )
  return res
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
  ctx.rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.tool_output_spilled`)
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
  const tools: RuntimeLlmToolDef[] = [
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
        'PRIMARY verification path: run an isolated 2-round verification script settled by the host confirmation kernel.',
        {
          type: 'object',
          properties: {
            oracle: { type: 'string' },
            script: { type: 'string' },
            hypothesis: { type: 'string' },
            opId: { type: 'string', description: "Defaults to the lead's opId when omitted." },
            targetPath: { type: 'string' },
            mode: {
              type: 'string',
              description: 'Dialect mode listed beside the oracle (e.g. read).',
            },
            args: { type: 'object' },
          },
          required: ['oracle', 'script'],
        },
      ),
    )
  }
  tools.push(
    fn(
      'prove',
      'Single-hop exchange-evidence proof (kernel evidence refs for one oracle); script-settled oracles need ' +
        'run_proof_script. The kernel alone settles verdicts.',
      {
        type: 'object',
        properties: {
          oracle: { type: 'string' },
          hypothesis: { type: 'string' },
          opId: { type: 'string', description: "Defaults to the lead's opId when omitted." },
          evidenceRefs: { type: 'array', items: { type: 'string' } },
        },
        required: ['oracle', 'hypothesis', 'evidenceRefs'],
      },
    ),
  )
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

const WORKER_SYSTEM_PROMPT_BASE = [
  'You are a bulk execution worker in a defensive QA contract-verification swarm for an authorized application.',
  'Execute the LeadCoordinator brief: at most one HTTP request or command per step, then verify through the',
  'host confirmation kernel (run_proof_script when available, else prove). The kernel alone settles verdicts.',
  'If the kernel rejects the same way twice, or you cannot make progress, call escalate with what you observed.',
].join('\n')
/** Run-constant worker prompts (byte-stable per host capability: KV-cache prefix shared by every session). */
const WORKER_SYSTEM_PROMPT_WITH_SCRIPTS = `${WORKER_SYSTEM_PROMPT_BASE}\n${CODING_SWARM_PROOF_API_PREAMBLE}`
const workerSystemPrompt = (ctx: SwarmContext): string =>
  ctx.rt.kernel.runProofScript ? WORKER_SYSTEM_PROMPT_WITH_SCRIPTS : WORKER_SYSTEM_PROMPT_BASE
/** `run_proof_script` call form for one script-settled oracle (the prove redirect hint's tool syntax). */
const scriptToolCall = (oracle: string): string =>
  `run_proof_script({"oracle":"${oracle}","mode":"<mode>","script":"<verification script>"})`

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

function templateMatches(template: string, path: string): boolean {
  const parts = template.split('/')
  const got = path.split('/')
  return (
    parts.length === got.length &&
    parts.every((p, i) => (p.startsWith('{') && p.endsWith('}')) || p === got[i])
  )
}

/** Kernel outcome JSON for the worker, plus the host scoring note when the confirmation did not score. */
const settledOutput = (out: object, st: Settlement): string =>
  JSON.stringify(st.scoring ? { ...out, scoring: st.scoring } : out)

/** Guarded dispatch: any tool failure becomes a structured `tool_error` result; it never crashes the swarm. */
async function executeTool(
  ctx: SwarmContext,
  lead: VerificationLead,
  call: RuntimeLlmToolCall,
): Promise<{ output: string; effect: ToolEffect }> {
  try {
    return await dispatchTool(ctx, lead, call)
  } catch (err) {
    // The operator budget refusal stops the run at the next LLM call (stopReason), never mid-tool.
    if (isBudgetError(err)) ctx.budgetExhausted = true
    const name = call.function.name
    const output = toolErrorOutput(ctx.rt, '', name, err, ctx.toolOutputMaxBytes)
    return { output, effect: { kind: 'none' } }
  }
}

async function dispatchTool(
  ctx: SwarmContext,
  lead: VerificationLead,
  call: RuntimeLlmToolCall,
): Promise<{ output: string; effect: ToolEffect }> {
  const name = call.function.name
  const parsed = parseToolArgs(call)
  const none: ToolEffect = { kind: 'none' }
  const reject = (invalid: { field: string; expected: string }, detail?: string) => ({
    output: invalidToolArgs(ctx.rt, name, invalid, detail),
    effect: none,
  })
  if (typeof parsed === 'string')
    return reject({ field: '(arguments)', expected: 'JSON object' }, parsed)
  const a = new ToolArgs(parsed)
  if (name === 'http_request') {
    const persona = a.str('persona')
    const method = a.str('method').toUpperCase()
    const path = a.str('path')
    const headers = a.optStringMap('headers')
    const body = a.optStr('body')
    if (a.invalid) return reject(a.invalid)
    const personas = validPersonaIds(ctx)
    if (!personas.includes(persona)) {
      ctx.rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.tool.unknown_persona`)
      const message = `unknown persona '${persona}'`
      const err = { ok: false, error: 'tool_error', tool: name, code: 'unknown_persona', message }
      return { output: JSON.stringify({ ...err, validPersonas: personas }), effect: none }
    }
    let url: URL
    try {
      url = new URL(path, ctx.target)
    } catch (err) {
      return reject(
        { field: 'path', expected: 'path or in-scope absolute URL' },
        (err as Error).message,
      )
    }
    const res = await ctx.rt.broker.send(persona, {
      method,
      url: url.toString(),
      ...(headers ? { headers } : {}),
      ...(body !== undefined ? { body } : {}),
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
    const oracle = a.str('oracle')
    const script = a.str('script')
    const hypothesis = a.optStr('hypothesis')
    const opId = a.optStr('opId') ?? lead.opId
    const targetPath = a.optStr('targetPath')
    const mode = a.optStr('mode')
    const scriptArgs = a.optObject('args')
    if (a.invalid) return reject(a.invalid)
    const out: ProofScriptOutcome = await ctx.rt.kernel.runProofScript({
      oracle,
      script,
      ...(hypothesis ? { hypothesis } : {}),
      ...(opId ? { opId } : {}),
      ...(targetPath ? { targetPath } : {}),
      ...(mode ? { mode } : {}),
      ...(scriptArgs ? { args: scriptArgs } : {}),
    })
    const st = settle(
      ctx,
      lead,
      out.oracle || oracle,
      out.confirmed,
      {
        pathTemplate: out.pathTemplate ?? lead.pathTemplate,
        failedStage: out.failedStage ?? out.errorClass ?? 'unspecified',
        reasonCode: out.reasonCode ?? 'unspecified',
      },
      out.receiptId,
    )
    return { output: settledOutput(out, st), effect: st.effect }
  }
  if (name === 'prove') {
    const oracle = a.str('oracle')
    const hypothesis = a.str('hypothesis')
    const evidenceRefs = a.strList('evidenceRefs')
    const opId = a.optStr('opId') ?? lead.opId
    if (a.invalid) return reject(a.invalid)
    const out = await ctx.rt.kernel.prove({
      oracle,
      hypothesis,
      ...(opId ? { opId } : {}),
      evidenceRefs,
    })
    const st = settle(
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
    const redirect = ctx.rt.kernel.runProofScript
      ? scriptOracleRedirect(out.oracle || oracle, out.reasonCode, scriptToolCall)
      : null
    if (redirect)
      ctx.rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.prove.script_oracle_redirect`, 1)
    return {
      output: settledOutput(redirect ? { ...out, hint: redirect } : out, st),
      effect: st.effect,
    }
  }
  if (name === 'run_command' && ctx.rt.sandbox) {
    const command = a.str('command')
    if (a.invalid) return reject(a.invalid)
    const out = await ctx.rt.sandbox.execBash({ command })
    return { output: JSON.stringify(out), effect: none }
  }
  if (name === 'read_spill') {
    const turn = a.int('turn', 1)
    const offset = a.int('offset', 0)
    if (a.invalid) return reject(a.invalid)
    return { output: readSpill(ctx, turn, offset), effect: none }
  }
  if (name === 'escalate' || name === 'finish') {
    const note = a.str('note')
    if (a.invalid) return reject(a.invalid)
    return { output: JSON.stringify({ ok: true }), effect: { kind: name, note } }
  }
  return { output: JSON.stringify({ error: `unknown tool '${name}'` }), effect: none }
}

// ---------------------------------------------------------------------------
// Worker session
// ---------------------------------------------------------------------------

export type SessionOutcome =
  | { readonly kind: 'confirmed' }
  | { readonly kind: 'escalate'; readonly packet: EscalationPacket }
  /** `progressed: false` = the session overflowed before executing any tool call (re-queuing would livelock). */
  | { readonly kind: 'checkpoint'; readonly note: string; readonly progressed: boolean }
  | { readonly kind: 'finished'; readonly note: string }
  | { readonly kind: 'stopped' }

const section = (title: string, body: string): string => `\n${title}:\n${body}`
/** Fixed bytes of one `section()` wrapper beyond its title and body. */
const SECTION_OVERHEAD_BYTES = 3
const BRIEF_SECTIONS = [
  'BRIEF',
  'PRIOR KERNEL REJECTIONS (newest last)',
  'CHECKPOINT NOTES (newest last)',
  'BOARD (newest last; kernel-confirmed ops carry receiptIds: never re-prove them)',
] as const

/** Stored checkpoint-note bytes per lead: the most the bounded brief can ever render for that section. */
const checkpointNotesMaxBytes = (ctx: SwarmContext): number => Math.floor(ctx.briefMaxBytes / 4)

/**
 * Worker opening turn, bounded by `ctx.briefMaxBytes`: a JSON lead header plus four sections (brief, rejection
 * history, checkpoint notes, board digest) of a quarter of the remaining bytes each; overflow drops the oldest
 * entries with an explicit marker and is counted.
 */
function briefFor(ctx: SwarmContext, lead: VerificationLead): string {
  const header = `LEAD ${JSON.stringify({
    id: lead.id,
    revision: lead.revision,
    oracle: lead.oracle,
    op: `${lead.method} ${lead.pathTemplate}`,
    opId: lead.opId,
    target: ctx.target,
    personas: (ctx.rt.personas ?? []).map(p => p.id),
  })}`
  const overhead = BRIEF_SECTIONS.reduce((n, t) => n + utf8Bytes(t) + SECTION_OVERHEAD_BYTES, 0)
  const share = Math.floor(Math.max(0, ctx.briefMaxBytes - utf8Bytes(header) - overhead) / 4)
  const brief = headWithinBytes(lead.brief, share)
  if (brief.omittedBytes > 0)
    ctx.rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.brief.omitted_bytes`, brief.omittedBytes)
  const rejections = lead.rejections.map(r => JSON.stringify(r))
  const cp = ctx.checkpoints.get(lead.id)
  const notes = [
    ...(cp && cp.dropped > 0 ? [`…${cp.dropped} older checkpoint notes dropped`] : []),
    ...(cp?.notes ?? []),
  ]
  const at = (k: number) => BRIEF_SECTIONS[k]
  return [
    header,
    section(at(0), brief.text),
    section(
      at(1),
      boundedSection(ctx.rt, 'brief.omitted.rejections', rejections, share, 'rejections'),
    ),
    section(at(2), boundedSection(ctx.rt, 'brief.omitted.checkpoints', notes, share, 'notes')),
    section(
      at(3),
      boundedSection(ctx.rt, 'brief.omitted.board', ctx.board.digestLines(), share, 'board'),
    ),
  ].join('')
}

/** Store one checkpoint note bounded to what the brief can render (head-capped note, oldest notes dropped). */
function storeCheckpointNote(ctx: SwarmContext, lead: VerificationLead, note: string): void {
  const maxBytes = checkpointNotesMaxBytes(ctx)
  const capped = headWithinBytes(note, Math.floor(maxBytes / 2))
  if (capped.omittedBytes > 0) {
    ctx.rt.telemetry.recordCounter(
      `${HIGH_COORD_COUNTER}.checkpoint_note.omitted_bytes`,
      capped.omittedBytes,
    )
  }
  const entry = ctx.checkpoints.get(lead.id) ?? { notes: [], dropped: 0 }
  entry.notes.push(capped.text)
  let total = entry.notes.reduce((n, t) => n + utf8Bytes(t) + 1, 0)
  while (total > maxBytes && entry.notes.length > 1) {
    total -= utf8Bytes(entry.notes.shift()!) + 1
    entry.dropped += 1
    ctx.rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.checkpoint_note.dropped`)
  }
  ctx.checkpoints.set(lead.id, entry)
}

export async function runWorkerSession(
  ctx: SwarmContext,
  lead: VerificationLead,
  tools: readonly RuntimeLlmToolDef[],
): Promise<SessionOutcome> {
  ctx.sessions += 1
  const sessionId = `high-coord-worker-${ctx.sessions}-${lead.id}-r${lead.revision}`
  const messages: RuntimeLlmMessage[] = [
    { role: 'system', content: workerSystemPrompt(ctx) },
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
  let executedCalls = 0
  const checkpoint = (progressed: boolean): SessionOutcome => {
    ctx.rt.telemetry.recordCounter(
      `${HIGH_COORD_COUNTER}.context_checkpoint${progressed ? '' : '_without_progress'}`,
    )
    const rejected = sessionRejections.map(rejectionSignature).join(', ') || 'none'
    const note = `context checkpoint; rejections so far: ${rejected}; last note: ${lastText}`
    return { kind: 'checkpoint', note, progressed }
  }
  const threshold = ctx.contextWindow * SWARM_SESSION_BUDGET_BOUNDS.checkpointRatio
  for (;;) {
    const res = await callLlm(ctx, messages, tools, 'medium', sessionId)
    if (!res) return { kind: 'stopped' }
    lastText = res.text || lastText
    const overflow = res.usage.inputTokens >= threshold
    // Overflow before any tool ran: the opening turn alone fills the window; a fresh session would do the same.
    if (overflow && executedCalls === 0) return checkpoint(false)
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
      executedCalls += 1
      const { output, effect } = await executeTool(ctx, lead, call)
      if (lead.rejections.length > before) sessionRejections.push(...lead.rejections.slice(before))
      messages.push({
        role: 'tool',
        tool_call_id: call.id,
        name: call.function.name,
        content: spillToolOutput(ctx, output),
      })
      // A kernel confirmation settles the lead even after an earlier escalation / rejection in this turn,
      // and nothing later in the turn can re-open it.
      if (outcome?.kind === 'confirmed') continue
      if (effect.kind === 'confirmed') outcome = { kind: 'confirmed' }
      else if (outcome) continue
      else if (effect.kind === 'finish') outcome = { kind: 'finished', note: effect.note }
      else if (effect.kind === 'escalate') outcome = await escalate('worker_requested', effect.note)
      else if (effect.kind === 'rejected' && effect.repeated)
        outcome = await escalate('repeated_rejection', lastText)
    }
    await syncTranscript(ctx, sessionId, messages)
    if (outcome) return outcome
    stall = progressed ? 0 : stall + 1
    if (stall >= OPTION7_BRANCH_STALL_TURNS) return escalate('zero_progress', lastText)
    if (overflow) return checkpoint(true)
  }
}

// ---------------------------------------------------------------------------
// Parallel pool
// ---------------------------------------------------------------------------

async function handleOutcome(
  ctx: SwarmContext,
  lead: VerificationLead,
  out: SessionOutcome,
): Promise<boolean> {
  if (out.kind === 'checkpoint') {
    if (!out.progressed) {
      // Fail closed: never re-queue a lead whose fresh session cannot run a single tool call.
      lead.status = 'stuck'
      ctx.rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.lead_stuck_checkpoint_livelock`)
      return false
    }
    storeCheckpointNote(ctx, lead, out.note)
    return true
  }
  if (out.kind === 'finished') {
    ctx.board.abandon(lead, 'worker_finished_without_confirmation')
    if (out.note) ctx.board.postFact(`${lead.id}: ${out.note}`)
    return false
  }
  if (out.kind !== 'escalate') return false
  if (ctx.board.refinementExhausted(lead, out.packet) || !ctx.planner) {
    ctx.board.abandon(lead, ctx.planner ? 'refinement_exhausted' : 'no_coordinator')
    ctx.rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.lead_abandoned_after_refinement`)
    return false
  }
  const ref = await ctx.planner.diagnose(out.packet)
  const requeue = ctx.board.applyRefinement(lead, out.packet, ref)
  if (ref.action === 'abandon') {
    ctx.rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.lead_abandoned_by_coordinator`)
  }
  return requeue
}

/**
 * Drain open leads with the host-resolved worker concurrency (claims spread across resource families); refined /
 * checkpointed leads re-enter the queue. An escalation never holds a worker slot: the serialized diagnosis settles
 * in the background (counted in `active`, first failure fails the run) while the worker claims the next lead.
 */
export async function runEscalationSwarm(ctx: SwarmContext): Promise<void> {
  const queue = new FamilyAwareLeadQueue(ctx.board)
  const { concurrency } = resolveRunWorkerConcurrency({
    budgetUsd: ctx.budgetUsd,
    approvedHosts: ctx.rt.allowedOrigins?.length ?? 1,
    mountedRepos: ctx.rt.repo ? 1 : 0,
  })
  ctx.rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.worker_concurrency`, concurrency)
  const tools = workerTools(ctx)
  let active = 0
  let failure: { readonly err: unknown } | null = null
  const inFlight = new Set<Promise<void>>()
  const waiters: (() => void)[] = []
  const wakeAll = (): void => {
    for (const w of waiters.splice(0)) w()
  }
  const settleInBackground = (lead: VerificationLead, out: SessionOutcome): void => {
    active += 1
    ctx.rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.escalations_dispatched_async`)
    const p: Promise<void> = handleOutcome(ctx, lead, out)
      .then(
        requeue => void (requeue && queue.push(lead)),
        (err: unknown) => void (failure ??= { err }),
      )
      .finally(() => {
        active -= 1
        inFlight.delete(p)
        wakeAll()
      })
    inFlight.add(p)
  }
  const worker = async (): Promise<void> => {
    for (;;) {
      if (failure || stopReason(ctx)) return
      const lead = queue.claim()
      if (!lead) {
        if (active === 0) return
        await new Promise<void>(resolve => waiters.push(resolve))
        continue
      }
      active += 1
      try {
        const out = await queue.run(lead, () => runWorkerSession(ctx, lead, tools))
        if (out.kind === 'stopped') return
        if (out.kind === 'escalate') settleInBackground(lead, out)
        else if (await handleOutcome(ctx, lead, out)) queue.push(lead)
      } finally {
        active -= 1
        wakeAll()
      }
    }
  }
  const settled = await Promise.allSettled(Array.from({ length: concurrency }, () => worker()))
  // A stopped pool still waits for in-flight diagnoses so no coordinator turn outlives the run's board.
  while (inFlight.size > 0) await Promise.allSettled([...inFlight])
  const failed = settled.find((r): r is PromiseRejectedResult => r.status === 'rejected')
  if (failed) throw failed.reason
  if (failure) throw (failure as { readonly err: unknown }).err
}
