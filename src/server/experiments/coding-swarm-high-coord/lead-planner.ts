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
} from './llm-port.ts'
import {
  resolveSwarmSessionBriefMaxBytes,
  SWARM_SESSION_BUDGET_BOUNDS,
} from '../../core/budgets/run-safety-budgets-llm.ts'
import type { KovoScanRuntime, RuntimeWireTemplate } from '../../core/ports/kovo-scan-runtime.ts'
import type { SwarmFloorConfirmation } from '../../engine/coding-swarm/swarm-floor.ts'
import {
  boundedSection,
  headWithinBytes,
  HIGH_COORD_COUNTER,
  planToolsFor,
  REFINE_TOOLS,
  runCoordinatorRepoTool,
  toolErrorOutput,
  utf8Bytes,
} from './coordinator-tools.ts'
import type { HighCoordRepoPort } from './coordinator-tools.ts'
import { buildSystemPrompt, PLAN_NUDGE_TURN, PLAN_RESUME_TURN, planAck } from './planner-prompts.ts'
import { prioritizeSurface, tailPriorityOrder } from './surface-priority.ts'
import {
  type FamilyPriorityRanks,
  wireTemplateIdentity,
} from '../../core/coverage/obligation-priority.ts'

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

/** Lead id stamped on confirmations the shared deterministic floor settled before any lead existed. */
const FLOOR_LEAD_ID = 'deterministic-floor'

/** Run-scoped, secret-free coordination board (facts, open / stuck leads, confirmed verdicts). */
export class EscalationBoard {
  readonly facts: string[] = []
  readonly leads = new Map<string, VerificationLead>()
  readonly confirmed: ConfirmedVerdict[] = []
  escalations = 0
  /** Run's model route-family ranking (`0` = highest; empty = structural order): planner digest + worker claims. */
  familyPriorityRanks: FamilyPriorityRanks = new Map()
  private seq = 0
  /** Every scored kernel receipt id (floor + workers): each receipt scores at most once run-wide. */
  private readonly seenReceiptIds = new Set<string>()
  /** Engine dispatch loop parked until the next lead lands (a live planner batch or a refined re-plan). */
  private postWaiters: (() => void)[] = []

  /** Resolves on the next `addLead`: the engine's idle dispatch loop wakes on every live planner batch. */
  whenLeadPosted(): Promise<void> {
    return new Promise(resolve => this.postWaiters.push(resolve))
  }

  private releasePostWaiters(): void {
    for (const wake of this.postWaiters.splice(0)) wake()
  }

  /**
   * True when a lead already targets the operation (any oracle; same `wireTemplateIdentity`, so distinct protocol
   * opIds on one URL stay separate operations) or a kernel receipt already settled it.
   */
  isOperationCovered(method: string, pathTemplate: string, opId?: string): boolean {
    const m = method.toUpperCase()
    const ops = [`${m} ${pathTemplate}`, ...(opId ? [opId] : [])]
    const id = wireTemplateIdentity({ method: m, pathTemplate, ...(opId ? { opId } : {}) })
    for (const l of this.leads.values()) if (wireTemplateIdentity(l) === id) return true
    return this.confirmed.some(c => ops.includes(c.opId))
  }

  /** Atomically claim a receipt for scoring; `false` when it was already scored (floor or an earlier worker). */
  claimReceipt(receiptId: string): boolean {
    if (this.seenReceiptIds.has(receiptId)) return false
    this.seenReceiptIds.add(receiptId)
    return true
  }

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
    this.releasePostWaiters()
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
      this.seenReceiptIds.add(c.receiptId)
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

  /** True when the coordinator already diagnosed every signature in the packet (its last refinement did not help). */
  refinementExhausted(lead: VerificationLead, packet: EscalationPacket): boolean {
    return (
      packet.cause === 'repeated_rejection' &&
      packet.history.length > 0 &&
      packet.history.every(r => lead.diagnosed.has(rejectionSignature(r)))
    )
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
    this.familyPriorityRanks = new Map()
    this.facts.length = 0
    this.leads.clear()
    this.confirmed.length = 0
    this.seenReceiptIds.clear()
    this.releasePostWaiters()
  }
}

/** Structural runtime view: the hosted runtime exposes `llm` / `personas`. */
export interface HighCoordRuntime extends KovoScanRuntime {
  readonly llm?: RuntimeLlmPort | null
  readonly personas?: readonly RuntimePersonaSummary[]
  readonly repo: HighCoordRepoPort | null
}

export type LlmCaller = (
  messages: readonly RuntimeLlmMessage[],
  tools: readonly RuntimeLlmToolDef[],
  effort: 'high' | 'medium',
  sessionId: string,
) => Promise<RuntimeLlmResponse | null>

/** Records every message appended to a session since its last sync into the durable transcript. */
export type TranscriptSync = (
  messages: readonly RuntimeLlmMessage[],
  sessionId: string,
) => Promise<void>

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

/** Byte bounds the coordinator needs (resolved once per run by the engine from the profile context window). */
interface LeadPlannerBounds {
  /** Resolved profile context window (tokens): drives the overflow checkpoint. */
  readonly contextWindow: number
  /** Host-resolved in-context byte bound for one tool result (`resolveToolOutputMaxBytes`). */
  readonly toolOutputMaxBytes: number
}

type CoordinatorPhase = 'decomposition' | 'replan' | 'escalation'

const section = (title: string, body: string): string => `\n${title}:\n${body}`
/** Fixed bytes of one `section()` wrapper beyond its title and body. */
const SECTION_OVERHEAD_BYTES = 3

/** Mutable state of one planning pass (decomposition or re-decomposition) across its serialized turns. */
interface PlanPass {
  posted: number
  nudged: boolean
  /** Appends the user turn that precedes the pass's next wake (opening, nudge, or resume). */
  next: () => Promise<void>
}

/** High-reasoning LeadCoordinator: decomposition on turn 0, diagnosis on every escalation wake. */
export class LeadPlanner {
  wakes = 0
  private sessionId = 'high-coord-lead'
  private checkpointResets = 0
  private replanPasses = 0
  private lastInputTokens = 0
  /** Set by `halt()`: every planning pass ends before its next wake (the engine stopped dispatching). */
  private halted = false
  /** An escalation diagnosis was appended since the running planning pass's last turn. */
  private interleaved = false
  private templates: readonly RuntimeWireTemplate[] = []
  private readonly messages: RuntimeLlmMessage[]
  private chain: Promise<unknown> = Promise.resolve()
  private readonly rt: HighCoordRuntime
  private readonly board: EscalationBoard
  private readonly call: LlmCaller
  private readonly syncTranscript: TranscriptSync
  private readonly bounds: LeadPlannerBounds
  /** Byte ceiling of one fresh opening turn (`resolveSwarmSessionBriefMaxBytes`). */
  private readonly briefMaxBytes: number

  constructor(
    rt: HighCoordRuntime,
    board: EscalationBoard,
    call: LlmCaller,
    oracles: readonly string[],
    bounds: LeadPlannerBounds,
    syncTranscript: TranscriptSync,
  ) {
    this.rt = rt
    this.board = board
    this.call = call
    this.syncTranscript = syncTranscript
    this.bounds = bounds
    this.briefMaxBytes = resolveSwarmSessionBriefMaxBytes(bounds.contextWindow)
    this.messages = [{ role: 'system', content: buildSystemPrompt(rt, oracles) }]
  }

  /**
   * Turn 0: deep decomposition, run in the background while execution workers already probe host-projected leads.
   * Every `emit_plan` batch lands on the board live (the engine dispatches it at once); the pass continues reading
   * until an `emit_plan` adds no new lead. Resolves with the number of leads the whole pass posted.
   */
  decompose(templates: readonly RuntimeWireTemplate[]): Promise<number> {
    this.templates = prioritizeSurface(templates, this.board.familyPriorityRanks)
    return this.planLoop('decomposition', async () => {
      this.messages.push({ role: 'user', content: this.openingTurn('decomposition') })
    })
  }

  /**
   * Re-decomposition pass, called by the engine whenever the lead queue drained while the run budget remains: appends
   * a bounded coverage turn (explored leads, kernel-confirmed operations, wire templates no lead touched yet) to the
   * same append-only conversation and asks for a fresh batch of uncovered leads. `templates` is the LIVE host surface
   * (operations discovered mid-run included). Returns the number of NEW leads posted.
   */
  replan(templates: readonly RuntimeWireTemplate[]): Promise<number> {
    this.templates = prioritizeSurface(templates, this.board.familyPriorityRanks)
    return this.planLoop('replan', async () => {
      this.replanPasses += 1
      this.rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.coordinator.replan_passes`)
      await this.pushUserTurn('replan', this.replanTurn())
    })
  }

  /** Re-wake on a stuck lead; serialized so the single coordinator conversation stays append-only. */
  diagnose(packet: EscalationPacket): Promise<LeadRefinement> {
    return this.serialized(() => this.diagnoseNow(packet))
  }

  /** Stop planning: a running pass ends before its next wake (in-flight turns finish and stay recorded). */
  halt(): void {
    this.halted = true
  }

  /** Every coordinator turn runs on one chain so `messages[]` stays strictly append-only under concurrent callers. */
  private serialized<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.chain.then(fn)
    this.chain = next.catch(() => undefined)
    return next
  }

  /**
   * Plan-tool loop shared by the initial decomposition and every re-decomposition pass. Each turn is serialized on its
   * own, so a worker escalation is diagnosed between two planning turns instead of waiting for the whole pass.
   */
  private async planLoop(
    phase: 'decomposition' | 'replan',
    opening: () => Promise<void>,
  ): Promise<number> {
    const tools = planToolsFor(this.rt.repo)
    const pass: PlanPass = { posted: 0, nudged: false, next: opening }
    // Each turn sets the user turn preceding the next wake on `pass.next` (resume, nudge, or nothing).
    for (let done = false; !done;)
      done = await this.serialized(() => this.planTurn(phase, tools, pass))
    return pass.posted
  }

  /** One planning turn; `true` ends the pass (halted, run stopped, prose after the nudge, or a batch adding nothing). */
  private async planTurn(
    phase: 'decomposition' | 'replan',
    tools: readonly RuntimeLlmToolDef[],
    pass: PlanPass,
  ): Promise<boolean> {
    if (this.halted) return true
    await pass.next()
    this.interleaved = false
    pass.next = () => this.pushUserTurn(phase, this.interleaved ? PLAN_RESUME_TURN : null)
    const res = await this.wake(tools)
    if (res && res.toolCalls.length === 0 && !pass.nudged) {
      // Prose-only turn (e.g. "emitting the leads now") is not a plan: emit_plan is the only way to post leads or
      // to declare the surface exhausted (empty `leads`). Re-ask once per pass; a second prose turn ends the pass.
      pass.nudged = true
      this.rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.coordinator.prose_only_nudges`)
      pass.next = () => this.pushUserTurn(phase, PLAN_NUDGE_TURN)
      return false
    }
    if (!res || res.toolCalls.length === 0) {
      if (res) this.rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.coordinator.prose_only_exits`)
      await this.flushTranscript()
      return true
    }
    let batch: number | null = null
    for (const call of res.toolCalls) {
      const name = call.function.name
      const offered = tools.some(t => t.function.name === name)
      let output: string
      try {
        // Every planner tool is guarded: a guessed missing path or a port error returns a structured tool_error.
        const args = parseArgs(call)
        if (name === 'emit_plan') {
          const n = this.ingestPlan(args)
          batch = (batch ?? 0) + n
          pass.posted += n
          output = JSON.stringify({
            ok: true,
            leadsPosted: n,
            passLeadsPosted: pass.posted,
            ...planAck(n),
          })
        } else if (offered && this.rt.repo) {
          const max = this.bounds.toolOutputMaxBytes
          output = await runCoordinatorRepoTool(this.rt, this.rt.repo, name, args, max)
        } else {
          output = JSON.stringify({ error: `unknown tool '${name}'` })
        }
      } catch (err) {
        output = toolErrorOutput(this.rt, 'coordinator.', name, err, this.bounds.toolOutputMaxBytes)
      }
      this.messages.push({ role: 'tool', tool_call_id: call.id, content: output })
    }
    // A live batch keeps the pass reading the next area; an emit_plan that adds no new lead ends it.
    if (batch !== null)
      this.rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.coordinator.plan_batches`)
    await this.flushTranscript()
    return batch === 0
  }

  private async diagnoseNow(packet: EscalationPacket): Promise<LeadRefinement> {
    const lead = this.board.leads.get(packet.leadId)
    if (!lead) throw new Error(`escalation for unknown lead '${packet.leadId}'`)
    this.board.escalations += 1
    this.interleaved = true
    this.rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.escalations`)
    await this.pushUserTurn('escalation', this.escalationTurn(packet, lead))
    const res = await this.wake(REFINE_TOOLS)
    const call = res?.toolCalls.find(c => c.function.name === 'refine_lead')
    // Guarded like `decompose`: malformed refine_lead args become a structured tool_error, never a worker crash.
    let args: Record<string, unknown> | null = null
    let argsError: string | null = null
    if (call) {
      try {
        args = parseArgs(call)
      } catch (err) {
        argsError = toolErrorOutput(
          this.rt,
          'coordinator.',
          call.function.name,
          err,
          this.bounds.toolOutputMaxBytes,
        )
      }
    }
    for (const c of res?.toolCalls ?? []) {
      const output =
        c !== call
          ? JSON.stringify({ error: 'call refine_lead' })
          : (argsError ?? JSON.stringify({ ok: true }))
      this.messages.push({ role: 'tool', tool_call_id: c.id, content: output })
    }
    await this.flushTranscript()
    if (!call) return { action: 'abandon', reason: 'coordinator_returned_no_refinement' }
    if (!args) return { action: 'abandon', reason: 'coordinator_refinement_args_invalid' }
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

  /**
   * Append the next user turn — unless the last reported input reached the checkpoint ratio of the window: then the
   * conversation restarts as `[system (untouched), fresh bounded opening turn (+ this turn)]` under a new transcript
   * session id. Both parts are bounded by `briefMaxBytes`, which sits strictly below the checkpoint ratio.
   */
  private async pushUserTurn(phase: CoordinatorPhase, content: string | null): Promise<void> {
    const threshold = SWARM_SESSION_BUDGET_BOUNDS.checkpointRatio * this.bounds.contextWindow
    if (this.lastInputTokens < threshold) {
      if (content !== null) this.messages.push({ role: 'user', content })
      return
    }
    await this.flushTranscript() // the reset drops these messages from context; keep them durable first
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
    const task = {
      decomposition: 'initial_decomposition',
      replan: 'redecomposition',
      escalation: 'checkpoint_resume',
    }
    const header = JSON.stringify({
      task: task[phase],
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
    const share = Math.floor(free / (phase === 'escalation' ? 2 : 3))
    const parts = [header]
    if (phase !== 'escalation') {
      const lines = tailPriorityOrder(this.templates).map(t =>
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

  /** Wire templates whose operation no lead targets and no kernel receipt settled yet (exact method + template). */
  private uncoveredTemplates(): RuntimeWireTemplate[] {
    return this.templates.filter(
      t => !this.board.isOperationCovered(t.method, t.pathTemplate, t.opId),
    )
  }

  /** Re-decomposition turn bounded to half the brief budget (uncovered templates, explored leads, board: a third each). */
  private replanTurn(): string {
    const uncovered = this.uncoveredTemplates()
    const header = JSON.stringify({
      task: 'redecomposition',
      pass: this.replanPasses,
      leadsExplored: this.board.leads.size,
      kernelConfirmed: this.board.confirmed.length,
      uncoveredTemplates: uncovered.length,
    })
    const instruction = [
      'The verification lead queue drained while run budget remains. Call emit_plan with a FRESH batch of leads',
      'covering what is still unexplored: remaining repository directories / modules, state-mutating endpoints,',
      'non-access-control sinks (query / filter builders, file, template, outbound), sibling routes of the',
      'kernel-confirmed patterns, and deeper multi-step workflows. Never repeat an explored lead or re-prove a',
      'kernel-confirmed operation. Emit no leads when nothing uncovered remains.',
    ].join(' ')
    const titles = [
      'UNCOVERED WIRE TEMPLATES',
      'EXPLORED LEADS',
      'FACTS AND KERNEL-CONFIRMED (do not re-prove)',
    ]
    const overhead = titles.reduce((n, t) => n + utf8Bytes(t) + SECTION_OVERHEAD_BYTES, 0)
    const fixed = utf8Bytes(header) + utf8Bytes(instruction) + 1 + overhead
    const share = Math.floor(Math.max(0, Math.floor(this.briefMaxBytes / 2) - fixed) / 3)
    const templates = tailPriorityOrder(uncovered).map(t =>
      JSON.stringify({ method: t.method, pathTemplate: t.pathTemplate, opId: t.opId }),
    )
    const bounded = (counter: string, lines: string[], noun: string): string =>
      boundedSection(this.rt, `coordinator.omitted.${counter}`, lines, share, noun)
    return [
      header,
      `\n${instruction}`,
      section(titles[0]!, bounded('templates', templates, 'templates')),
      section(titles[1]!, bounded('leads', this.board.leadLines(), 'leads')),
      section(titles[2]!, bounded('board', this.board.factAndConfirmedLines(), 'board')),
    ].join('')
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

  /** Durably record the lead conversation's trailing (tool / assistant) messages for the current session. */
  private flushTranscript(): Promise<void> {
    return this.syncTranscript(this.messages, this.sessionId)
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
      const id = wireTemplateIdentity({ method, pathTemplate, ...(opId ? { opId } : {}) })
      const explored = [...this.board.leads.values()].some(
        x => x.oracle === oracle && wireTemplateIdentity(x) === id,
      )
      if (explored) {
        // A re-decomposition pass repeated an already-explored lead: never re-queue it (and never count it as new).
        this.rt.telemetry.recordCounter(`${HIGH_COORD_COUNTER}.lead_skipped_already_explored`)
        continue
      }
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
