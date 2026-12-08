/**
 * Experiment `coding-swarm-high-coord` — high-reasoning LeadCoordinator + structured `EscalationBoard`.
 *
 * The LeadCoordinator owns ONE append-only conversation (`reasoningEffort: 'high'`) for the whole run: turn 0 is a
 * deep architectural decomposition (trust boundaries, auth / middleware layers, custom query / filter builders,
 * file / template / outbound sinks, multi-step workflows) that emits verification leads; every later wake appends
 * a worker escalation packet (exact `{ oracle, method, pathTemplate, failedStage, reasonCode }` rejection history)
 * and asks for a refined plan (retry with a new brief, pivot oracle / route, or abandon). Messages are only ever
 * appended, so the provider KV-cache prefix survives every wake.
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
import type { KovoScanRuntime, RuntimeWireTemplate } from '../../core/ports/kovo-scan-runtime.ts'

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
}

export interface ConfirmedVerdict {
  readonly leadId: string
  readonly oracle: string
  readonly opId: string
  readonly receiptId?: string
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

  /** Apply a coordinator refinement; returns `true` when the lead should be re-queued. */
  applyRefinement(lead: VerificationLead, packet: EscalationPacket, ref: LeadRefinement): boolean {
    for (const r of packet.history) lead.diagnosed.add(rejectionSignature(r))
    if (ref.action === 'abandon') {
      lead.status = 'abandoned'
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

  /** Secret-free digest rendered into worker briefs and coordinator wakes. */
  digest(): string {
    const leads = [...this.leads.values()].map(l => ({
      id: l.id,
      oracle: l.oracle,
      op: `${l.method} ${l.pathTemplate}`,
      status: l.status,
      revision: l.revision,
      rejections: l.rejections.length,
    }))
    return JSON.stringify({ facts: this.facts, leads, confirmed: this.confirmed })
  }

  dispose(): void {
    this.facts.length = 0
    this.leads.clear()
    this.confirmed.length = 0
  }
}

/** Structural runtime view: the hosted runtime exposes `llm` / `personas`; `signal` lets a host cancel the run. */
export interface HighCoordRuntime extends KovoScanRuntime {
  readonly llm?: RuntimeLlmPort | null
  readonly personas?: readonly RuntimePersonaSummary[]
  readonly signal?: AbortSignal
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

function buildKickoff(rt: HighCoordRuntime, templates: readonly RuntimeWireTemplate[]): string {
  const personas = (rt.personas ?? []).map(p => ({
    id: p.id,
    role: p.role,
    tenant: p.tenant,
    auth: p.authenticated,
  }))
  return JSON.stringify({
    task: 'initial_decomposition',
    origins: rt.allowedOrigins ?? [],
    personas,
    wireTemplates: templates.map(t => ({
      method: t.method,
      pathTemplate: t.pathTemplate,
      opId: t.opId,
    })),
  })
}

/** High-reasoning LeadCoordinator: decomposition on turn 0, diagnosis on every escalation wake. */
export class LeadPlanner {
  readonly sessionId = 'high-coord-lead'
  wakes = 0
  private readonly messages: RuntimeLlmMessage[]
  private chain: Promise<unknown> = Promise.resolve()
  private readonly rt: HighCoordRuntime
  private readonly board: EscalationBoard
  private readonly call: LlmCaller

  constructor(
    rt: HighCoordRuntime,
    board: EscalationBoard,
    call: LlmCaller,
    oracles: readonly string[],
  ) {
    this.rt = rt
    this.board = board
    this.call = call
    this.messages = [{ role: 'system', content: buildSystemPrompt(rt, oracles) }]
  }

  /** Append-only view for tests and transcript checks (never mutated in place). */
  transcript(): readonly RuntimeLlmMessage[] {
    return this.messages
  }

  /** Turn 0: deep decomposition. Returns the number of leads posted to the board. */
  async decompose(templates: readonly RuntimeWireTemplate[]): Promise<number> {
    this.messages.push({ role: 'user', content: buildKickoff(this.rt, templates) })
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
          output = await this.rt.repo.readSlice(
            str(args.path),
            Number(args.startLine) || 1,
            Number(args.endLine) || Number(args.startLine) || 1,
          )
        } else {
          output = JSON.stringify({ error: `unknown tool '${call.function.name}'` })
        }
        this.messages.push({ role: 'tool', tool_call_id: call.id, content: output })
      }
      if (planned) return posted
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
    this.rt.telemetry.recordCounter('coding_swarm_high_coord.escalations')
    this.messages.push({
      role: 'user',
      content: JSON.stringify({
        task: 'escalation',
        packet: {
          leadId: packet.leadId,
          revision: packet.revision,
          cause: packet.cause,
          lead: {
            oracle: lead.oracle,
            method: lead.method,
            pathTemplate: lead.pathTemplate,
            brief: lead.brief,
          },
          history: packet.history,
          workerNote: packet.workerNote,
        },
        board: JSON.parse(this.board.digest()) as unknown,
      }),
    })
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

  private async wake(tools: readonly RuntimeLlmToolDef[]): Promise<RuntimeLlmResponse | null> {
    this.wakes += 1
    this.rt.telemetry.recordCounter('coding_swarm_high_coord.coordinator_wakes')
    const res = await this.call(this.messages, tools, 'high', this.sessionId)
    if (res && res.toolCalls.length > 0) {
      this.messages.push({
        role: 'assistant',
        content: res.text || null,
        tool_calls: res.toolCalls,
      })
    } else if (res) {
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
      if (!oracle || !pathTemplate.startsWith('/') || !brief) {
        this.rt.telemetry.recordCounter('coding_swarm_high_coord.lead_rejected_malformed')
        continue
      }
      this.board.addLead({
        oracle,
        method: str(l.method) || 'GET',
        pathTemplate,
        ...(str(l.opId) ? { opId: str(l.opId) } : {}),
        brief,
      })
      posted += 1
    }
    return posted
  }
}
