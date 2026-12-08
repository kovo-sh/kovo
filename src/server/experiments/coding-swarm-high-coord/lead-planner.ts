/**
 * Experiment `coding-swarm-high-coord` — high-reasoning LeadCoordinator + structured `EscalationBoard`.
 *
 * The LeadCoordinator owns ONE append-only conversation (`reasoningEffort: 'high'`): turn 0 is a deep architectural
 * decomposition (trust boundaries, auth / middleware layers, custom query / filter builders, file / template /
 * outbound sinks, multi-step workflows) that emits verification leads; every later wake appends a worker escalation
 * packet (exact `{ oracle, method, pathTemplate, failedStage, reasonCode }` rejection history) and asks for a refined
 * plan (retry with a new brief, pivot oracle / route, or abandon). Messages are only appended, so the provider KV-cache
 * prefix survives every wake — until the coordinator's reported input reaches the shared swarm checkpoint ratio of the
 * context window: then the conversation restarts as `[system, fresh bounded opening turn]` (messages[0] untouched).
 * Every run-scoped log replayed into a turn (board digest, rejection history, wire templates, repo slices) is
 * byte-bounded with an explicit omission marker and an omission counter.
 *
 * Strictly pure on top of `KovoScanRuntime`: code reads go through `rt.repo`, LLM calls through `rt.llm`, and
 * the board never stores credentials, raw bodies, or probe strings — only route templates, oracle ids, kernel
 * stage / reason codes, and coordinator-authored briefs. Confirmation verdicts come only from the kernel.
 */
import type {
  RuntimeLlmMessage,
  RuntimeLlmPort,
  RuntimeLlmResponse,
  RuntimeLlmToolCall,
  RuntimeLlmToolDef,
  RuntimePersonaSummary,
} from '../../app/kovo-scan-runtime-adapter.ts'
import {
  resolveSwarmSessionBriefMaxBytes,
  SWARM_SESSION_BUDGET_BOUNDS,
} from '../../core/budgets/run-safety-budgets-llm.ts'
import type { KovoScanRuntime, RuntimeWireTemplate } from '../../core/ports/kovo-scan-runtime.ts'
import { renderNewestWithinBytes } from '../swarm-shared.ts'
import type { SwarmFloorConfirmation } from '../swarm-shared.ts'

export type LeadStatus = 'open' | 'stuck' | 'confirmed' | 'abandoned'

/** One kernel rejection, secret-free by construction (route template + kernel stage / reason codes only). */
export interface RejectionRecord {
  readonly oracle: string
  readonly method: string
  readonly pathTemplate: string
  readonly failedStage: string
  readonly reasonCode: string
}

export interface VerificationLead {
  readonly id: string
  oracle: string
  method: string
  pathTemplate: string
  opId?: string
  /** Coordinator-authored surgical brief for the execution worker. */
  brief: string
  status: LeadStatus
  /** Bumped on every coordinator refinement; workers always execute the latest revision. */
  revision: number
  readonly rejections: RejectionRecord[]
  /** Rejection signatures (`failedStage/reasonCode`) the coordinator already diagnosed. */
  readonly diagnosed: Set<string>
  /** Why the lead was abandoned (coordinator diagnosis or host reason code); set only with `status: 'abandoned'`. */
  abandonReason?: string
}

export interface ConfirmedVerdict {
  readonly leadId: string
  readonly oracle: string
  readonly opId: string
  readonly receiptId?: string
  /** Deterministic floor only: the personas whose 2xx exchanges formed the kernel differential. */
  readonly personas?: readonly string[]
}

/** Structured packet a stuck worker posts instead of looping blindly. */
export interface EscalationPacket {
  readonly leadId: string
  readonly revision: number
  readonly cause: 'repeated_rejection' | 'worker_requested' | 'zero_progress'
  readonly history: readonly RejectionRecord[]
  readonly workerNote: string
}

export type LeadRefinement =
  | {
      readonly action: 'retry' | 'pivot'
      readonly brief: string
      readonly oracle?: string
      readonly method?: string
      readonly pathTemplate?: string
    }
  | { readonly action: 'abandon'; readonly reason: string }

export const rejectionSignature = (
  r: Pick<RejectionRecord, 'failedStage' | 'reasonCode'>,
): string => `${r.failedStage}/${r.reasonCode}`

/** Telemetry counter namespace shared by the coordinator and the workers. */
export const HIGH_COORD_COUNTER = 'coding_swarm_high_coord'
/** Headroom for the omission marker `renderNewestWithinBytes` prefixes beyond its kept lines. */
const OMISSION_MARKER_RESERVE_BYTES = 96

export const utf8Bytes = (text: string): number => Buffer.byteLength(text, 'utf8')

/** Keep the head of `text` within `maxBytes` (UTF-8), ending with an explicit omitted-bytes marker. */
export function headWithinBytes(
  text: string,
  maxBytes: number,
  hint = '',
): { readonly text: string; readonly omittedBytes: number } {
  const buf = Buffer.from(text, 'utf8')
  if (buf.byteLength <= maxBytes) return { text, omittedBytes: 0 }
  const keep = Math.max(0, maxBytes - OMISSION_MARKER_RESERVE_BYTES - utf8Bytes(hint))
  const omittedBytes = buf.byteLength - keep
  const marker = `\n…[${omittedBytes} bytes omitted${hint ? `; ${hint}` : ''}]`
  return { text: `${buf.subarray(0, keep).toString('utf8')}${marker}`, omittedBytes }
}

/** `renderNewestWithinBytes` with marker headroom (output <= `maxBytes`); omissions are counted, never silent. */
export function boundedSection(
  rt: KovoScanRuntime,
  counter: string,
  lines: readonly string[],
  maxBytes: number,
  hint: string,
): string {
  const room = Math.max(0, maxBytes - OMISSION_MARKER_RESERVE_BYTES - utf8Bytes(hint))
  const out = renderNewestWithinBytes(lines, room, hint)
  if (out.omitted > 0) rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.${counter}`, out.omitted)
  return out.text
}

interface InvalidToolArg {
  readonly field: string
  readonly expected: string
}

/**
 * Strict tool-argument reader: a missing / mistyped field records the FIRST schema violation (returned to the model
 * as a structured `invalid_args` error) instead of silently defaulting. Readers return placeholders only so callers
 * can read every field before checking `invalid`; a call with `invalid !== null` must never execute.
 */
export class ToolArgs {
  invalid: InvalidToolArg | null = null
  private readonly args: Readonly<Record<string, unknown>>

  constructor(args: Readonly<Record<string, unknown>>) {
    this.args = args
  }

  private fail(field: string, expected: string): void {
    this.invalid ??= { field, expected }
  }

  str(field: string): string {
    const v = this.args[field]
    if (typeof v === 'string' && v.trim() !== '') return v
    this.fail(field, 'non-empty string')
    return ''
  }

  optStr(field: string): string | undefined {
    const v = this.args[field]
    if (v === undefined || typeof v === 'string') return v
    this.fail(field, 'string')
    return undefined
  }

  int(field: string, min: number): number {
    const v = this.args[field]
    if (typeof v === 'number' && Number.isInteger(v) && v >= min) return v
    this.fail(field, `integer >= ${min}`)
    return min
  }

  strList(field: string): string[] {
    const v = this.args[field]
    if (Array.isArray(v) && v.every(x => typeof x === 'string')) return v as string[]
    this.fail(field, 'array of strings')
    return []
  }

  optObject(field: string): Record<string, unknown> | undefined {
    const v = this.args[field]
    if (v === undefined) return undefined
    if (typeof v === 'object' && v !== null && !Array.isArray(v))
      return v as Record<string, unknown>
    this.fail(field, 'object')
    return undefined
  }

  optStringMap(field: string): Record<string, string> | undefined {
    const obj = this.optObject(field)
    if (obj && !Object.values(obj).every(v => typeof v === 'string')) {
      this.fail(field, 'object with string values')
      return undefined
    }
    return obj as Record<string, string> | undefined
  }
}

/** Structured `invalid_args` tool result (counted); the tool call is never executed. */
export function invalidToolArgs(
  rt: KovoScanRuntime,
  tool: string,
  invalid: InvalidToolArg,
  detail?: string,
): string {
  rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.tool.invalid_args`)
  return JSON.stringify({ error: 'invalid_args', tool, ...invalid, ...(detail ? { detail } : {}) })
}

/** Lead id stamped on confirmations the shared deterministic floor settled before any lead existed. */
const FLOOR_LEAD_ID = 'deterministic-floor'

/** Run-scoped, secret-free coordination board (facts, open / stuck leads, confirmed verdicts). */
export class EscalationBoard {
  readonly facts: string[] = []
  readonly leads = new Map<string, VerificationLead>()
  readonly confirmed: ConfirmedVerdict[] = []
  escalations = 0
  private seq = 0

  postFact(fact: string): void {
    const clean = fact.trim()
    if (clean && !this.facts.includes(clean)) this.facts.push(clean)
  }

  addLead(input: {
    readonly oracle: string
    readonly method: string
    readonly pathTemplate: string
    readonly opId?: string
    readonly brief: string
  }): VerificationLead {
    this.seq += 1
    const lead: VerificationLead = {
      id: `lead-${this.seq}`,
      oracle: input.oracle,
      method: input.method.toUpperCase(),
      pathTemplate: input.pathTemplate,
      ...(input.opId ? { opId: input.opId } : {}),
      brief: input.brief,
      status: 'open',
      revision: 0,
      rejections: [],
      diagnosed: new Set(),
    }
    this.leads.set(lead.id, lead)
    return lead
  }

  recordRejection(lead: VerificationLead, rec: RejectionRecord): boolean {
    const repeated = lead.rejections.some(
      r => rejectionSignature(r) === rejectionSignature(rec) && r.oracle === rec.oracle,
    )
    lead.rejections.push(rec)
    return repeated
  }

  recordConfirmed(lead: VerificationLead, v: Omit<ConfirmedVerdict, 'leadId'>): void {
    lead.status = 'confirmed'
    this.confirmed.push({ leadId: lead.id, ...v })
  }

  /** Seed the board with the deterministic floor's kernel receipts so no lead re-proves a settled operation. */
  recordFloorConfirmations(list: readonly SwarmFloorConfirmation[]): void {
    for (const c of list) {
      this.confirmed.push({
        leadId: FLOOR_LEAD_ID,
        oracle: c.oracle,
        opId: c.opId,
        receiptId: c.receiptId,
        personas: c.personas,
      })
    }
  }

  /** Abandon `lead` with an auditable reason: kept on the lead (rendered in `leadLines`) and posted as a board fact. */
  abandon(lead: VerificationLead, reason: string): void {
    lead.status = 'abandoned'
    lead.abandonReason = reason
    this.postFact(`${lead.id} abandoned: ${reason}`)
  }

  /** True when the kernel already settled `oracle` on this operation (`METHOD /template` or its opId). */
  isConfirmed(oracle: string, ops: readonly string[]): boolean {
    return this.confirmed.some(c => c.oracle === oracle && ops.includes(c.opId))
  }

  /** Apply a coordinator refinement; returns `true` when the lead should be re-queued. */
  applyRefinement(lead: VerificationLead, packet: EscalationPacket, ref: LeadRefinement): boolean {
    for (const r of packet.history) lead.diagnosed.add(rejectionSignature(r))
    if (ref.action === 'abandon') {
      this.abandon(lead, ref.reason)
      return false
    }
    if (ref.oracle) lead.oracle = ref.oracle
    if (ref.method) lead.method = ref.method.toUpperCase()
    if (ref.pathTemplate) lead.pathTemplate = ref.pathTemplate
    lead.brief = ref.brief
    lead.revision += 1
    lead.status = 'open'
    return true
  }

  /** Secret-free lead summaries (one JSON line each), optionally filtered by status. */
  leadLines(statuses?: readonly LeadStatus[]): string[] {
    return [...this.leads.values()]
      .filter(l => !statuses || statuses.includes(l.status))
      .map(l =>
        JSON.stringify({
          lead: l.id,
          oracle: l.oracle,
          op: `${l.method} ${l.pathTemplate}`,
          status: l.status,
          revision: l.revision,
          rejections: l.rejections.length,
          ...(l.abandonReason ? { abandonReason: l.abandonReason } : {}),
        }),
      )
  }

  /** Facts then kernel-confirmed verdicts (receipt ids included), newest last. */
  factAndConfirmedLines(): string[] {
    return [
      ...this.facts.map(f => `fact: ${f}`),
      ...this.confirmed.map(c => JSON.stringify({ confirmed: c })),
    ]
  }

  /** Secret-free digest lines rendered (byte-bounded) into worker briefs; confirmed verdicts last so they survive. */
  digestLines(): string[] {
    return [...this.leadLines(), ...this.factAndConfirmedLines()]
  }

  dispose(): void {
    this.facts.length = 0
    this.leads.clear()
    this.confirmed.length = 0
  }
}

/** Structural runtime view: the hosted runtime exposes `llm` / `personas`. */
export interface HighCoordRuntime extends KovoScanRuntime {
  readonly llm?: RuntimeLlmPort | null
  readonly personas?: readonly RuntimePersonaSummary[]
}

export type LlmCaller = (
  messages: readonly RuntimeLlmMessage[],
  tools: readonly RuntimeLlmToolDef[],
  effort: 'high' | 'medium',
  sessionId: string,
) => Promise<RuntimeLlmResponse | null>

const LEAD_SPEC = {
  type: 'object',
  properties: {
    oracle: { type: 'string', description: 'Kernel oracle id (one of the listed oracles).' },
    method: { type: 'string' },
    pathTemplate: { type: 'string', description: 'Route template, e.g. /api/items/{id}.' },
    opId: { type: 'string' },
    brief: {
      type: 'string',
      description:
        'Surgical verification brief: trust boundary, control vs variant, expected kernel evidence.',
    },
  },
  required: ['oracle', 'method', 'pathTemplate', 'brief'],
} as const

const PLAN_TOOLS: readonly RuntimeLlmToolDef[] = [
  {
    type: 'function',
    function: {
      name: 'read_repo_slice',
      description: 'Read lines [startLine, endLine] of a repository file (white-box runs only).',
      parameters: {
        type: 'object',
        properties: {
          path: { type: 'string' },
          startLine: { type: 'integer' },
          endLine: { type: 'integer' },
        },
        required: ['path', 'startLine', 'endLine'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'emit_plan',
      description:
        'Emit the architectural decomposition: secret-free facts (trust boundaries, auth layers, query builders, ' +
        'sinks, workflows) and the verification leads for the execution workers.',
      parameters: {
        type: 'object',
        properties: {
          facts: { type: 'array', items: { type: 'string' } },
          leads: { type: 'array', items: LEAD_SPEC },
        },
        required: ['leads'],
      },
    },
  },
]

const REFINE_TOOLS: readonly RuntimeLlmToolDef[] = [
  {
    type: 'function',
    function: {
      name: 'refine_lead',
      description:
        'Diagnose the structural mismatch behind the stuck lead and emit a refined verification plan: retry with a ' +
        'new brief, pivot oracle / route, or abandon.',
      parameters: {
        type: 'object',
        properties: {
          leadId: { type: 'string' },
          action: { type: 'string', enum: ['retry', 'pivot', 'abandon'] },
          diagnosis: { type: 'string' },
          brief: { type: 'string' },
          oracle: { type: 'string' },
          method: { type: 'string' },
          pathTemplate: { type: 'string' },
          facts: { type: 'array', items: { type: 'string' } },
        },
        required: ['leadId', 'action', 'diagnosis'],
      },
    },
  },
]

function parseArgs(call: RuntimeLlmToolCall): Record<string, unknown> {
  let parsed: unknown
  try {
    parsed = JSON.parse(call.function.arguments)
  } catch (err) {
    throw new Error(
      `coordinator tool '${call.function.name}' sent non-JSON arguments: ${(err as Error).message}`,
      {
        cause: err,
      },
    )
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error(`coordinator tool '${call.function.name}' arguments must be a JSON object`)
  }
  return parsed as Record<string, unknown>
}

const str = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')

function buildSystemPrompt(rt: HighCoordRuntime, oracles: readonly string[]): string {
  const mode = rt.repo
    ? 'white-box (repository mounted; use read_repo_slice)'
    : 'black-box (no repository)'
  return [
    'You are the LeadCoordinator of a defensive QA contract-verification swarm for an authorized application.',
    `Mode: ${mode}.`,
    'Decompose the application architecture: trust boundaries, authentication / middleware layers, custom query /',
    'filter builders, file / template / outbound sinks, and high-value multi-step workflows. Emit surgical',
    'verification leads (control vs. variant differential probes) for parallel execution workers.',
    'Only the host confirmation kernel settles verdicts; never claim a finding yourself.',
    `Kernel oracles: ${oracles.length > 0 ? oracles.join(', ') : '(host did not list oracles)'}.`,
    'When a worker escalates a stuck lead, read the exact { failedStage, reasonCode } history, diagnose the',
    'structural mismatch (wrong premise, wrong persona pair, wrong route shape, wrong oracle), and call refine_lead.',
  ].join('\n')
}

/** Byte bounds the coordinator needs (resolved once per run by the engine from the profile context window). */
interface LeadPlannerBounds {
  /** Resolved profile context window (tokens): drives the overflow checkpoint. */
  readonly contextWindow: number
  /** Host-resolved in-context byte bound for one tool result (`resolveToolOutputMaxBytes`). */
  readonly toolOutputMaxBytes: number
}

type CoordinatorPhase = 'decomposition' | 'escalation'

const section = (title: string, body: string): string => `\n${title}:\n${body}`
/** Fixed bytes of one `section()` wrapper beyond its title and body. */
const SECTION_OVERHEAD_BYTES = 3

/** High-reasoning LeadCoordinator: decomposition on turn 0, diagnosis on every escalation wake. */
export class LeadPlanner {
  wakes = 0
  private sessionId = 'high-coord-lead'
  private checkpointResets = 0
  private lastInputTokens = 0
  private templates: readonly RuntimeWireTemplate[] = []
  private readonly messages: RuntimeLlmMessage[]
  private chain: Promise<unknown> = Promise.resolve()
  private readonly rt: HighCoordRuntime
  private readonly board: EscalationBoard
  private readonly call: LlmCaller
  private readonly bounds: LeadPlannerBounds
  /** Byte ceiling of one fresh opening turn (`resolveSwarmSessionBriefMaxBytes`). */
  private readonly briefMaxBytes: number

  constructor(
    rt: HighCoordRuntime,
    board: EscalationBoard,
    call: LlmCaller,
    oracles: readonly string[],
    bounds: LeadPlannerBounds,
  ) {
    this.rt = rt
    this.board = board
    this.call = call
    this.bounds = bounds
    this.briefMaxBytes = resolveSwarmSessionBriefMaxBytes(bounds.contextWindow)
    this.messages = [{ role: 'system', content: buildSystemPrompt(rt, oracles) }]
  }

  /** Turn 0: deep decomposition. Returns the number of leads posted to the board. */
  async decompose(templates: readonly RuntimeWireTemplate[]): Promise<number> {
    this.templates = templates
    this.messages.push({ role: 'user', content: this.openingTurn('decomposition') })
    const tools = this.rt.repo
      ? PLAN_TOOLS
      : PLAN_TOOLS.filter(t => t.function.name !== 'read_repo_slice')
    let posted = 0
    for (;;) {
      const res = await this.wake(tools)
      if (!res || res.toolCalls.length === 0) return posted
      let planned = false
      for (const call of res.toolCalls) {
        const args = parseArgs(call)
        let output: string
        if (call.function.name === 'emit_plan') {
          posted += this.ingestPlan(args)
          planned = true
          output = JSON.stringify({ ok: true, leadsPosted: posted })
        } else if (call.function.name === 'read_repo_slice' && this.rt.repo) {
          output = await this.readRepoSlice(args)
        } else {
          output = JSON.stringify({ error: `unknown tool '${call.function.name}'` })
        }
        this.messages.push({ role: 'tool', tool_call_id: call.id, content: output })
      }
      if (planned) return posted
      this.pushUserTurn('decomposition', null)
    }
  }

  /** Re-wake on a stuck lead; serialized so the single coordinator conversation stays append-only. */
  diagnose(packet: EscalationPacket): Promise<LeadRefinement> {
    const next = this.chain.then(() => this.diagnoseNow(packet))
    this.chain = next.catch(() => undefined)
    return next
  }

  private async diagnoseNow(packet: EscalationPacket): Promise<LeadRefinement> {
    const lead = this.board.leads.get(packet.leadId)
    if (!lead) throw new Error(`escalation for unknown lead '${packet.leadId}'`)
    this.board.escalations += 1
    this.rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.escalations`)
    this.pushUserTurn('escalation', this.escalationTurn(packet, lead))
    const res = await this.wake(REFINE_TOOLS)
    const call = res?.toolCalls.find(c => c.function.name === 'refine_lead')
    for (const c of res?.toolCalls ?? []) {
      const output =
        c === call ? JSON.stringify({ ok: true }) : JSON.stringify({ error: 'call refine_lead' })
      this.messages.push({ role: 'tool', tool_call_id: c.id, content: output })
    }
    if (!call) return { action: 'abandon', reason: 'coordinator_returned_no_refinement' }
    const args = parseArgs(call)
    for (const f of Array.isArray(args.facts) ? args.facts : []) this.board.postFact(str(f))
    const action = str(args.action)
    const brief = str(args.brief)
    if ((action !== 'retry' && action !== 'pivot') || !brief) {
      return { action: 'abandon', reason: str(args.diagnosis) || 'coordinator_abandoned' }
    }
    return {
      action,
      brief: `${brief}\nCoordinator diagnosis: ${str(args.diagnosis)}`,
      ...(str(args.oracle) ? { oracle: str(args.oracle) } : {}),
      ...(str(args.method) ? { method: str(args.method) } : {}),
      ...(str(args.pathTemplate) ? { pathTemplate: str(args.pathTemplate) } : {}),
    }
  }

  /** Strictly validated, byte-bounded repo slice (oversized slices keep the head with an explicit marker). */
  private async readRepoSlice(args: Record<string, unknown>): Promise<string> {
    const a = new ToolArgs(args)
    const path = a.str('path')
    const startLine = a.int('startLine', 1)
    const endLine = a.int('endLine', 1)
    if (!a.invalid && endLine < startLine)
      a.invalid = { field: 'endLine', expected: 'integer >= startLine' }
    if (a.invalid) return invalidToolArgs(this.rt, 'read_repo_slice', a.invalid)
    const raw = await this.rt.repo!.readSlice(path, startLine, endLine)
    const out = headWithinBytes(
      raw,
      this.bounds.toolOutputMaxBytes,
      'request a narrower line range',
    )
    if (out.omittedBytes > 0) {
      this.rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.coordinator.repo_slice_truncated`)
      this.rt.telemetry.recordCounter(
        `${HIGH_COORD_COUNTER}.coordinator.repo_slice_omitted_bytes`,
        out.omittedBytes,
      )
    }
    return out.text
  }

  /**
   * Append the next user turn — unless the last reported input reached the checkpoint ratio of the window: then the
   * conversation restarts as `[system (untouched), fresh bounded opening turn (+ this turn)]` under a new transcript
   * session id. Both parts are bounded by `briefMaxBytes`, which sits strictly below the checkpoint ratio.
   */
  private pushUserTurn(phase: CoordinatorPhase, content: string | null): void {
    const threshold = SWARM_SESSION_BUDGET_BOUNDS.checkpointRatio * this.bounds.contextWindow
    if (this.lastInputTokens < threshold) {
      if (content !== null) this.messages.push({ role: 'user', content })
      return
    }
    this.checkpointResets += 1
    this.rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.coordinator.checkpoint_resets`)
    this.messages.length = 1 // keep only messages[0] (the untouched system prompt)
    this.sessionId = `high-coord-lead-c${this.checkpointResets}`
    this.lastInputTokens = 0
    const opening = this.openingTurn(phase)
    this.messages.push({
      role: 'user',
      content: content === null ? opening : `${opening}\n\n${content}`,
    })
  }

  /**
   * Bounded opening turn: JSON header + wire templates (decomposition) + open leads + facts / confirmed verdicts.
   * Decomposition openings stand alone (full brief budget); escalation resets share it with the packet (half each).
   */
  private openingTurn(phase: CoordinatorPhase): string {
    const maxBytes =
      phase === 'decomposition' ? this.briefMaxBytes : Math.floor(this.briefMaxBytes / 2)
    const header = JSON.stringify({
      task: phase === 'decomposition' ? 'initial_decomposition' : 'checkpoint_resume',
      ...(this.checkpointResets > 0 ? { checkpointResets: this.checkpointResets } : {}),
      origins: this.rt.allowedOrigins ?? [],
      personas: (this.rt.personas ?? []).map(p => ({
        id: p.id,
        role: p.role,
        tenant: p.tenant,
        auth: p.authenticated,
      })),
    })
    const titles = ['WIRE TEMPLATES', 'OPEN LEADS', 'FACTS AND KERNEL-CONFIRMED (do not re-prove)']
    const overhead = titles.reduce((n, t) => n + utf8Bytes(t) + SECTION_OVERHEAD_BYTES, 0)
    const free = Math.max(0, maxBytes - utf8Bytes(header) - overhead)
    const share = Math.floor(free / (phase === 'decomposition' ? 3 : 2))
    const parts = [header]
    if (phase === 'decomposition') {
      const lines = this.templates.map(t =>
        JSON.stringify({ method: t.method, pathTemplate: t.pathTemplate, opId: t.opId }),
      )
      const body = boundedSection(
        this.rt,
        'coordinator.omitted.templates',
        lines,
        share,
        'templates',
      )
      parts.push(section(titles[0]!, body))
    }
    const leads = this.board.leadLines(['open', 'stuck'])
    parts.push(
      section(
        titles[1]!,
        boundedSection(this.rt, 'coordinator.omitted.leads', leads, share, 'leads'),
      ),
    )
    const board = this.board.factAndConfirmedLines()
    parts.push(
      section(
        titles[2]!,
        boundedSection(this.rt, 'coordinator.omitted.board', board, share, 'board'),
      ),
    )
    return parts.join('')
  }

  /** Escalation wake turn bounded to half the brief budget (brief, worker note, history and board each a quarter). */
  private escalationTurn(packet: EscalationPacket, lead: VerificationLead): string {
    const header = JSON.stringify({
      task: 'escalation',
      packet: {
        leadId: packet.leadId,
        revision: packet.revision,
        cause: packet.cause,
        lead: { oracle: lead.oracle, method: lead.method, pathTemplate: lead.pathTemplate },
      },
    })
    const titles = ['LEAD BRIEF', 'WORKER NOTE', 'KERNEL REJECTION HISTORY (newest last)', 'BOARD']
    const overhead = titles.reduce((n, t) => n + utf8Bytes(t) + SECTION_OVERHEAD_BYTES, 0)
    const free = Math.max(0, Math.floor(this.briefMaxBytes / 2) - utf8Bytes(header) - overhead)
    const share = Math.floor(free / 4)
    const brief = headWithinBytes(lead.brief, share)
    const note = headWithinBytes(packet.workerNote, share)
    const omittedBytes = brief.omittedBytes + note.omittedBytes
    if (omittedBytes > 0)
      this.rt.telemetry.recordCounter(
        `${HIGH_COORD_COUNTER}.coordinator.omitted_bytes`,
        omittedBytes,
      )
    const history = packet.history.map(r => JSON.stringify(r))
    const digest = this.board.digestLines()
    return [
      header,
      section(titles[0]!, brief.text),
      section(titles[1]!, note.text),
      section(
        titles[2]!,
        boundedSection(this.rt, 'coordinator.omitted.history', history, share, 'rejections'),
      ),
      section(
        titles[3]!,
        boundedSection(this.rt, 'coordinator.omitted.board', digest, share, 'board'),
      ),
    ].join('')
  }

  private async wake(tools: readonly RuntimeLlmToolDef[]): Promise<RuntimeLlmResponse | null> {
    this.wakes += 1
    const res = await this.call(this.messages, tools, 'high', this.sessionId)
    if (!res) return res
    this.lastInputTokens = res.usage.inputTokens
    if (res.toolCalls.length > 0) {
      this.messages.push({
        role: 'assistant',
        content: res.text || null,
        tool_calls: res.toolCalls,
      })
    } else {
      this.messages.push({ role: 'assistant', content: res.text })
    }
    return res
  }

  private ingestPlan(args: Record<string, unknown>): number {
    for (const f of Array.isArray(args.facts) ? args.facts : []) this.board.postFact(str(f))
    let posted = 0
    for (const raw of Array.isArray(args.leads) ? args.leads : []) {
      if (typeof raw !== 'object' || raw === null) continue
      const l = raw as Record<string, unknown>
      const oracle = str(l.oracle)
      const pathTemplate = str(l.pathTemplate)
      const brief = str(l.brief)
      const method = str(l.method).toUpperCase()
      if (!oracle || !method || !pathTemplate.startsWith('/') || !brief) {
        this.rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.lead_rejected_malformed`)
        continue
      }
      const opId = str(l.opId)
      if (this.board.isConfirmed(oracle, [`${method} ${pathTemplate}`, ...(opId ? [opId] : [])])) {
        // The deterministic floor (or an earlier lead) already holds a kernel receipt for this operation.
        this.rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.lead_skipped_already_confirmed`)
        continue
      }
      this.board.addLead({ oracle, method, pathTemplate, ...(opId ? { opId } : {}), brief })
      posted += 1
    }
    return posted
  }
}
