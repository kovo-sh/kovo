/**
 * `coding-swarm-accelerated` concurrent area-specialist coding workers, all running concurrently and sharing the run
 * ledger the deterministic floor already wrote into (agentic strictly adds). The shared adaptive lane controller
 * (`createAdaptiveWorkerConcurrency`: budget + window sized, `KOVO_WORKER_CONCURRENCY` override) sizes the pool: every
 * seeded area packet gets at least one worker, and the remaining slots split the most-loaded packets into DISJOINT
 * shards (`shardAreaPackets`: each op / priority lead lives in exactly one shard, every shard owns at least one item),
 * so no two concurrent workers ever share an opening assignment, a scratch dir, or a transcript session.
 *
 * KV-cache discipline: the system prompt and tool list are run-constant (byte-identical for every worker, so all
 * workers share one cache prefix); the area packet lives in the first user turn; tool results are appended, never
 * spliced in, and `messages[0]` is never edited. Tool outputs above the registered `resolveToolOutputMaxBytes` bound
 * are spilled to `<scratch>/outputs/turn-<N>.txt` BEFORE they are appended (head preview + path inline, readable with
 * `read_scratch_slice`). The only reset is the physical overflow guard: at `SWARM_SESSION_BUDGET_BOUNDS.checkpointRatio`
 * of the model's real context window (`resolveProfileContextWindow`) the worker writes `checkpoint-<N>.json` and
 * starts a NEW message array from a checkpoint brief bounded by `resolveSwarmSessionBriefMaxBytes` (strictly below the
 * checkpoint ratio, so the brief can never re-trigger the reset). A window that closes without a single kernel
 * verdict is `stuck_overflow` and stops instead of burning another window.
 *
 * Budget-driven continuation: a reply without a tool call ends a PASS, not the worker. While the run's budget admits
 * turns, the worker claims the next uncovered slice from the run-shared `SurfaceFrontier` (other area lenses, surface
 * observed since seeding, sibling confirmations) and appends it as a user turn (append-only, cache-preserving). It
 * finishes only when the frontier is drained AND it answered without a tool call on two consecutive passes (its
 * explicit "nothing uncovered remains" signal) — no wave or pass count bound.
 *
 * Spend is bounded only by the operator budget through the shared `admitTurn` gate; transient provider failures are
 * retried by the hosted LLM port alone. Any other worker failure is returned to the engine, which fails the run.
 */
import { mkdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import type { RuntimeTranscriptTurn } from '../../core/ports/kovo-scan-runtime.ts'
import {
  resolveSwarmSessionBriefMaxBytes,
  SWARM_SESSION_BUDGET_BOUNDS,
} from '../../core/budgets/run-safety-budgets-llm.ts'
import {
  codingSwarmProofApiPreamble,
  floorSummaryFact,
  renderNewestWithinBytes,
} from '../../engine/coding-swarm/swarm-floor.ts'
import type { SwarmFloorResult } from '../../engine/coding-swarm/swarm-floor.ts'
import { toolCallTranscriptMetadata } from '../../engine/coding-swarm/transcript-tool-calls.ts'
import { executeAreaTool, isGracefulStop } from './area-tools.ts'
import { isRunRefusal } from '../../core/budgets/turn-gate.ts'
import { createAdaptiveLaneSet } from '../../run-safety-budgets.ts'
import type { AdaptiveWorkerConcurrency } from '../../run-safety-budgets.ts'
import type {
  AcceleratedRunLedger,
  AcceleratedWorkerRuntime,
  AreaToolCall,
  AreaToolContext,
  AreaToolDef,
  ConfirmedVerdict,
  RejectedAttempt,
} from './area-tools.ts'
import { renderTopWithinBytes } from './surface-priority.ts'
import { renderFrontierItem } from './surface-seeder.ts'
import type { AreaFamily, AreaPacket, SeededSurface, SurfaceFrontier } from './surface-seeder.ts'

// ---- Structural LLM port (mirrors the hosted adapter's `RuntimeLlmPort`; no `app/` import) ----

export interface AcceleratedLlmMessage {
  readonly role: 'system' | 'user' | 'assistant' | 'tool'
  readonly content: string | null
  readonly tool_call_id?: string
  readonly tool_calls?: readonly AreaToolCall[]
}

interface AcceleratedLlmResponse {
  readonly text: string
  readonly toolCalls: readonly AreaToolCall[]
  readonly usage: {
    readonly inputTokens: number
    readonly cachedInputTokens: number
    readonly outputTokens: number
  }
  readonly model: string
}

export interface AcceleratedLlmPort {
  readonly model: string
  complete(req: {
    readonly messages: readonly AcceleratedLlmMessage[]
    readonly tools: readonly AreaToolDef[]
    readonly toolChoice: 'auto'
  }): Promise<AcceleratedLlmResponse>
}

export interface AreaWorkersInput {
  readonly rt: AcceleratedWorkerRuntime
  readonly llm: AcceleratedLlmPort
  readonly seeded: SeededSurface
  readonly ledger: AcceleratedRunLedger
  /** The deterministic floor's result: its receipts are cited in the system prompt, never re-proved. */
  readonly floor: SwarmFloorResult
  readonly tools: readonly AreaToolDef[]
  readonly target: string
  /** Run-scoped scratch root (one `<area>/` dir per worker); the engine removes it after every worker settled. */
  readonly scratchRoot: string
  readonly signal: AbortSignal
  /** Shared turn admission: `false` once the run's USD / turn budget refuses another LLM turn. */
  readonly admitTurn: () => boolean
  /** Resolved model-profile context window in tokens; drives the overflow guard and the brief budget. */
  readonly contextWindow: number
  /** Registered window-scaled in-context bound for one tool result. */
  readonly toolOutputMaxBytes: number
  /** Run-shared continuation frontier: next uncovered slices + the sibling facts board. */
  readonly frontier: SurfaceFrontier
  /**
   * Shared adaptive lane controller (`createAdaptiveWorkerConcurrency`): `initialConcurrency` sizes the opening shards
   * (never fewer workers than packets); live burn-rate ramps add frontier lanes up to `maxConcurrency`.
   */
  readonly pool: AdaptiveWorkerConcurrency
}

/** One worker's disjoint share of an area packet; `id` keys its scratch dir and durable transcript session. */
export interface AreaShard {
  readonly id: string
  readonly index: number
  readonly of: number
  readonly packet: AreaPacket
  /** Live burn-rate ramp lane: owns no seeded items and opens on the run-shared frontier continuation. */
  readonly frontierLane?: boolean
}

type AreaWorkerStopReason = 'finished' | 'budget' | 'aborted' | 'stuck_overflow'

export interface AreaWorkerResult {
  readonly area: AreaFamily
  readonly turns: number
  readonly toolCalls: number
  readonly spills: number
  readonly checkpoints: number
  /** Continuation slices claimed after a pass ended while the budget still admitted turns. */
  readonly continuations: number
  readonly confirmed: readonly ConfirmedVerdict[]
  readonly rejected: readonly RejectedAttempt[]
  readonly stopReason: AreaWorkerStopReason
}

const COUNTER_PREFIX = 'coding_swarm_accelerated'
/** Rough bytes-per-token for estimating tokens appended since the last provider-reported usage. */
const BYTES_PER_TOKEN_ESTIMATE = 4
/** Upper bound on one `renderNewestWithinBytes` omission marker line, excluding its hint. */
const OMISSION_MARKER_RESERVE_BYTES = 64
/**
 * Consecutive tool-call-free passes over a drained frontier that end a worker: the first could be a slip, the second
 * confirms it (the exhaustion signal the continuation prompt asks for); never a spend bound.
 */
const EXHAUSTION_SIGNAL_PASSES = 2

/**
 * Run-constant system prompt: byte-identical for every area worker of a run (shared cache prefix). Every verdict
 * tool it names is offered by `areaWorkerTools` for the same runtime (`tests/engine-prompt-tool-parity.test.ts`).
 */
export function areaWorkerSystemPrompt(
  input: Pick<AreaWorkersInput, 'rt' | 'seeded' | 'floor' | 'target'>,
): string {
  const { rt, seeded, floor, target } = input
  const personas = seeded.personas.map(
    p =>
      `${p.id} (${p.authenticated ? 'authenticated' : 'unauthenticated'}, tenant=${p.tenant ?? '-'}, role=${p.role ?? '-'})`,
  )
  const floorReceipts = floor.confirmations.map(c => `${c.oracle} ${c.opId} receipt=${c.receiptId}`)
  return [
    'You are one area specialist in a concurrent defensive QA swarm verifying security contracts of an authorized',
    'multi-tenant web application. Sibling specialists own the other areas; your first user turn is your packet.',
    `Target: ${target}`,
    `In-scope origins: ${(rt.allowedOrigins ?? [new URL(target).origin]).join(', ')}`,
    `Mode: ${seeded.mode}${seeded.mode === 'white_box' ? ' (read-only source checkout available)' : ''}`,
    `Configured personas (never invent credentials): ${personas.join('; ') || '(none configured)'}`,
    `Confirmation-kernel oracle catalog: ${seeded.oracleCatalog.join(', ') || '(none listed)'}`,
    floorSummaryFact(floor),
    floorReceipts.length > 0
      ? `Already confirmed by the floor (do not re-prove): ${floorReceipts.join('; ')}`
      : '',
    'Discipline: pair every variant request with a clean control; settle every candidate through ' +
      (rt.kernel.runProofScript ? 'run_proof_script or' : ''),
    'prove_kernel (only a kernel verdict with a receiptId counts — never claim a finding yourself); on a rejection read',
    'failedStage, reasonCode, and hint and repair the proof on the next turn. Large outputs are spilled to your',
    'scratch dir: read them with read_scratch_slice. Reply without a tool call once your packet (or continuation slice)',
    'is exhausted: while budget remains the host then assigns your next uncovered slice of the surface.',
    // run_proof_script is the primary verification path whenever the host bound it (static per run).
    rt.kernel.runProofScript ? codingSwarmProofApiPreamble('run_proof_script+prove_kernel') : '',
  ]
    .filter(Boolean)
    .join('\n')
}

/** One area worker session. `messages` is append-only; an overflow reset swaps in a NEW array. */
class AreaWorker {
  private messages: AcceleratedLlmMessage[] = []
  private readonly ctx: AreaToolContext
  private readonly sessionId: string
  private turns = 0
  private toolCalls = 0
  private spills = 0
  private outputSeq = 0
  private checkpoints = 0
  private transcriptIndex = 0
  private pendingBytes = 0
  private lastUsageTokens = 0
  private lastAssistantText = ''
  private verdictsAtWindowStart = 0
  private readonly spillPaths: string[] = []
  private continuations = 0
  private passToolCalls = 0
  private exhaustedPasses = 0
  /** Rendered items of the current continuation slice (survive an overflow checkpoint). */
  private slice: string[] = []

  private readonly input: AreaWorkersInput
  private readonly shard: AreaShard
  private readonly packet: AreaPacket
  private readonly system: string
  private readonly scratchDir: string

  constructor(input: AreaWorkersInput, shard: AreaShard, system: string) {
    this.input = input
    this.shard = shard
    this.packet = shard.packet
    this.system = system
    this.scratchDir = join(input.scratchRoot, shard.id)
    this.sessionId = `${input.rt.runId ?? COUNTER_PREFIX}:${shard.id}`
    this.ctx = {
      rt: input.rt,
      area: shard.packet.area,
      target: input.target,
      tools: input.tools,
      ledger: input.ledger,
      scratchDir: this.scratchDir,
      signal: input.signal,
      confirmed: [],
      rejected: [],
      counter: (name, delta) => this.counter(name, delta),
    }
  }

  async run(): Promise<AreaWorkerResult> {
    const { llm, signal, tools, admitTurn } = this.input
    await mkdir(join(this.scratchDir, 'outputs'), { recursive: true })
    await writeFile(join(this.scratchDir, 'packet.json'), JSON.stringify(this.packet, null, 2))
    // A ramped frontier lane owns no seeded items: it opens directly on the run-shared frontier continuation.
    const opening = this.shard.frontierLane === true ? this.continuation() : null
    await this.startSession(opening ?? (await this.kickoff()))
    let stopReason: AreaWorkerStopReason = 'finished'
    for (;;) {
      if (signal.aborted) {
        stopReason = isGracefulStop(signal) ? 'budget' : 'aborted'
        break
      }
      if (this.overflowing()) {
        if (this.verdicts() === this.verdictsAtWindowStart) {
          stopReason = 'stuck_overflow'
          break
        }
        await this.checkpoint()
      }
      if (!admitTurn()) {
        stopReason = 'budget'
        break
      }
      let res: AcceleratedLlmResponse
      try {
        // No output-token cap; transient provider failures are retried only by the hosted port's bounded retry.
        res = await llm.complete({ messages: [...this.messages], tools, toolChoice: 'auto' })
      } catch (err) {
        if (signal.aborted) stopReason = isGracefulStop(signal) ? 'budget' : 'aborted'
        else if (isRunRefusal(err)) stopReason = 'budget'
        else throw err
        break
      }
      this.turns += 1
      this.input.ledger.turns += 1
      this.counter('turn')
      this.lastUsageTokens = res.usage.inputTokens + res.usage.outputTokens
      // Provider KV-cache hits (prefix reuse of the append-only history), recorded per turn and run-wide.
      const { cachedInputTokens } = res.usage
      this.counter('llm.cached_input_tokens', cachedInputTokens)
      this.pendingBytes = 0
      this.lastAssistantText = res.text
      await this.append(
        {
          role: 'assistant',
          content: res.text,
          ...(res.toolCalls.length > 0 ? { tool_calls: res.toolCalls } : {}),
        },
        { metadata: { model: res.model, cachedInputTokens } },
      )
      if (res.toolCalls.length === 0) {
        if (signal.aborted) continue
        const next = this.continuation()
        if (next === null) break
        await this.append(
          { role: 'user', content: next },
          { metadata: { continuation: this.continuations } },
        )
        continue
      }
      for (const call of res.toolCalls) {
        if (signal.aborted) break
        this.toolCalls += 1
        this.passToolCalls += 1
        const posted = this.ctx.confirmed.length
        const content = await this.spillIfLarge(await executeAreaTool(call, this.ctx))
        for (const c of this.ctx.confirmed.slice(posted))
          this.input.frontier.noteConfirmed({ area: this.packet.area, ...c })
        await this.append(
          { role: 'tool', tool_call_id: call.id, content },
          { toolName: call.function.name },
        )
      }
    }
    this.counter(`worker.stop.${stopReason}`)
    const { turns, toolCalls, spills, checkpoints, continuations } = this
    const { confirmed, rejected } = this.ctx
    return {
      area: this.packet.area,
      turns,
      toolCalls,
      spills,
      checkpoints,
      continuations,
      confirmed,
      rejected,
      stopReason,
    }
  }

  private counter(name: string, delta = 1): void {
    this.input.rt.telemetry.recordCounter(`${COUNTER_PREFIX}.${name}`, delta)
  }

  private verdicts(): number {
    return this.ctx.confirmed.length + this.ctx.rejected.length
  }

  private overflowing(): boolean {
    const estimate = this.lastUsageTokens + Math.ceil(this.pendingBytes / BYTES_PER_TOKEN_ESTIMATE)
    return estimate >= this.input.contextWindow * SWARM_SESSION_BUDGET_BOUNDS.checkpointRatio
  }

  private async append(
    msg: AcceleratedLlmMessage,
    extra?: { readonly toolName?: string; readonly metadata?: Record<string, unknown> },
  ): Promise<void> {
    this.messages.push(Object.freeze({ ...msg }))
    const content = msg.content ?? ''
    this.pendingBytes += Buffer.byteLength(content, 'utf8')
    if (msg.tool_calls)
      this.pendingBytes += Buffer.byteLength(JSON.stringify(msg.tool_calls), 'utf8')
    const sink = this.input.rt.transcript
    if (!sink) return
    const turn: RuntimeTranscriptTurn = {
      sessionId: this.sessionId,
      turnIndex: this.transcriptIndex++,
      role: msg.role,
      content,
      timestampMs: Date.now(),
      ...(extra?.toolName ? { toolName: extra.toolName } : {}),
      metadata: {
        area: this.packet.area,
        worker: this.shard.id,
        ...(extra?.metadata ?? {}),
        ...toolCallTranscriptMetadata(msg),
      },
    }
    await sink.recordTurn(turn)
  }

  private async startSession(opening: string): Promise<void> {
    this.messages = []
    this.pendingBytes = 0
    this.lastUsageTokens = 0
    this.verdictsAtWindowStart = this.verdicts()
    await this.append({ role: 'system', content: this.system })
    await this.append(
      { role: 'user', content: opening },
      { metadata: { checkpoint: this.checkpoints } },
    )
  }

  /**
   * One opening-turn section within `share` bytes (title + omission marker included). `keep: 'newest'` keeps the tail
   * of a chronological log; `keep: 'top'` keeps the head of a priority-ordered list (stratified ops, ranked leads).
   * Drops are counted as `brief.<key>_omitted`; the full text stays on disk at `file` (`read_scratch_slice`).
   */
  private section(
    title: string,
    lines: readonly string[],
    share: number,
    file: string,
    key: string,
    keep: 'newest' | 'top' = 'newest',
  ): string {
    if (lines.length === 0) return `${title} none`
    const hint = `full text: read_scratch_slice ${file}`
    const reserve = Buffer.byteLength(`${title}\n${hint}`, 'utf8') + OMISSION_MARKER_RESERVE_BYTES
    const render = keep === 'top' ? renderTopWithinBytes : renderNewestWithinBytes
    const r = render(lines, Math.max(0, Math.floor(share) - reserve), hint)
    if (r.omitted > 0) this.counter(`brief.${key}_omitted`, r.omitted)
    return `${title}\n${r.text}`
  }

  /**
   * Area packet opening turn, bounded by the registered brief budget (the full packet is `packet.json`). Ops arrive
   * stratified (every API namespace's best op first) and leads rank-ordered, so a tight budget keeps their heads.
   */
  private async kickoff(): Promise<string> {
    const p = this.packet
    const head = [
      `Your area: ${p.area}`,
      this.shardLine(),
      `Focus oracles: ${p.focusOracles.join(', ') || '(none mapped; use the catalog)'}`,
      p.rebalancedIn > 0
        ? `${p.rebalancedIn} op(s) were rebalanced into this area to prevent starvation.`
        : '',
    ]
      .filter(Boolean)
      .join('\n')
    const spare = Math.max(0, this.briefBytes() - Buffer.byteLength(head, 'utf8'))
    const ops = p.ops.map(op => JSON.stringify(op))
    const leads = p.priority.map(l => JSON.stringify(l))
    return [
      head,
      this.section(
        `Priority source files (${leads.length}):`,
        leads,
        spare / 4,
        'packet.json',
        'priority',
        'top',
      ),
      this.section(
        `Assigned operations (${ops.length}):`,
        ops,
        (spare * 3) / 4,
        'packet.json',
        'ops',
        'top',
      ),
    ].join('\n\n')
  }

  /**
   * A pass just ended (reply without a tool call). Returns the next continuation turn, or `null` once the frontier is
   * drained and this worker signalled exhaustion on `EXHAUSTION_SIGNAL_PASSES` consecutive tool-call-free passes.
   */
  private continuation(): string | null {
    const silent = this.passToolCalls === 0
    this.passToolCalls = 0
    const head = `Continuation for area '${this.packet.area}' (pass ${this.continuations + 2}).`
    const intro = [
      head,
      'Next uncovered slice. `lens` is the area to examine each item under (its focus oracles in the catalog);',
      '`siblingConfirmed` facts are kernel receipts from sibling areas: hunt the same pattern on other operations,',
      'never re-prove the receipt. Verify every candidate through the kernel, then reply without a tool call.',
    ].join('\n')
    // The whole continuation turn (intro + one line per item) stays within the registered brief budget.
    const spare = Math.max(0, this.briefBytes() - Buffer.byteLength(intro, 'utf8'))
    const { items, adopted } = this.input.frontier.claim(this.packet.area, spare)
    if (items.length > 0) {
      this.exhaustedPasses = 0
      this.continuations += 1
      this.slice = items.map(renderFrontierItem)
      this.counter('worker.continuation')
      this.counter('worker.continuation_items', items.length)
      if (adopted) this.counter('worker.continuation_adopted')
      return [intro, ...this.slice].join('\n')
    }
    this.exhaustedPasses = silent ? this.exhaustedPasses + 1 : 0
    this.counter('worker.frontier_drained_pass')
    if (this.exhaustedPasses >= EXHAUSTION_SIGNAL_PASSES) return null
    this.continuations += 1
    this.slice = []
    return [
      head,
      'The shared frontier has no unassigned surface right now. Self-directed pass: go deeper where coverage is thin',
      '(unexplored repo files and routes, state-mutating endpoints, non-AuthZ sinks, sibling patterns of past fixes or',
      'release diffs, follow-ups on your rejected attempts). Reply without a tool call only if nothing uncovered remains.',
    ].join('\n')
  }

  /** Disjoint-shard notice for a sharded area (empty when the area runs as one worker). */
  private shardLine(): string {
    const { index, of } = this.shard
    if (of === 1) return ''
    return `Your shard: ${index + 1}/${of} (sibling shard workers own this area's other assigned items).`
  }

  private briefBytes(): number {
    return resolveSwarmSessionBriefMaxBytes(this.input.contextWindow)
  }

  /** Physical overflow: persist the full session, then restart from a bounded checkpoint brief (new array). */
  private async checkpoint(): Promise<void> {
    this.checkpoints += 1
    this.counter('worker.overflow_checkpoint')
    const file = `checkpoint-${this.checkpoints}.json`
    const { confirmed, rejected } = this.ctx
    const full = {
      area: this.packet.area,
      confirmed,
      rejected,
      spills: this.spillPaths,
      slice: this.slice,
      messages: this.messages,
    }
    await writeFile(join(this.scratchDir, file), JSON.stringify(full, null, 2))
    const head = [
      `Resuming your area '${this.packet.area}' after a context checkpoint (${this.turns} turn(s) so far).`,
      this.shardLine(),
      'Continue with the unverified operations of your packet (packet.json) and your current continuation slice;',
      'never re-prove a confirmed receipt.',
    ]
      .filter(Boolean)
      .join('\n')
    const spare = Math.max(0, this.briefBytes() - Buffer.byteLength(head, 'utf8'))
    const opening = [
      head,
      this.section(
        'Confirmed (kernel receipts):',
        confirmed.map(c => JSON.stringify(c)),
        spare / 4,
        file,
        'confirmed',
      ),
      this.section(
        'Rejected attempts (newest last):',
        rejected.map(r => JSON.stringify(r)),
        spare / 4,
        file,
        'rejected',
      ),
      this.section('Spilled outputs:', this.spillPaths, spare / 8, file, 'spills'),
      this.section('Current continuation slice:', this.slice, spare / 8, file, 'slice'),
      this.section(
        'Last reasoning:',
        (this.lastAssistantText || '(none)').split('\n'),
        spare / 4,
        file,
        'reasoning',
      ),
    ].join('\n\n')
    await this.startSession(opening)
  }

  /** Spill-before-append: outputs above the registered bound go to disk first; inline = head preview + path. */
  private async spillIfLarge(text: string): Promise<string> {
    this.outputSeq += 1
    const buf = Buffer.from(text, 'utf8')
    const inlineMax = this.input.toolOutputMaxBytes
    if (buf.byteLength <= inlineMax) return text
    const rel = `outputs/turn-${this.turns}-${this.outputSeq}.txt`
    await writeFile(join(this.scratchDir, rel), buf)
    this.spills += 1
    this.spillPaths.push(rel)
    this.counter('worker.output_spilled')
    const note = `[spilled: ${buf.byteLength} bytes total; full output: read_scratch_slice ${rel}]`
    const previewBytes = Math.max(0, inlineMax - Buffer.byteLength(note, 'utf8') - 1)
    return `${buf.subarray(0, previewBytes).toString('utf8')}\n${note}`
  }
}

const itemLoad = (p: AreaPacket): number => p.ops.length + p.priority.length

/**
 * Split the seeded packets into `max(packets, concurrency)` worker shards. Every packet keeps one shard; each extra
 * slot goes to the packet with the highest items-per-shard load that can still give every shard at least one item
 * (ties: seeding order). A packet's ops then its priority leads are dealt round-robin in rank order, so shards are
 * pairwise disjoint and their union is exactly the packet; dealing preserves the packet's stratified order, so the
 * shards' opening heads jointly cover every API namespace. Deterministic; `unfilled` counts slots no packet could use.
 */
export function shardAreaPackets(
  packets: readonly AreaPacket[],
  concurrency: number,
): { readonly shards: readonly AreaShard[]; readonly unfilled: number } {
  const slots = packets.map(() => 1)
  let spare = Math.max(0, Math.floor(concurrency) - packets.length)
  for (; spare > 0; spare -= 1) {
    let pick = -1
    for (let i = 0; i < packets.length; i += 1) {
      if (slots[i]! >= itemLoad(packets[i]!)) continue
      if (pick < 0 || itemLoad(packets[i]!) * slots[pick]! > itemLoad(packets[pick]!) * slots[i]!)
        pick = i
    }
    if (pick < 0) break
    slots[pick] = slots[pick]! + 1
  }
  const shards = packets.flatMap((packet, i): AreaShard[] => {
    const of = slots[i]!
    if (of === 1) return [{ id: packet.area, index: 0, of, packet }]
    const deal = <T>(items: readonly T[], offset: number, k: number): T[] =>
      items.filter((_, j) => (j + offset) % of === k)
    return Array.from({ length: of }, (_, k) => ({
      id: `${packet.area}.${k + 1}`,
      index: k,
      of,
      packet: {
        ...packet,
        ops: deal(packet.ops, 0, k),
        priority: deal(packet.priority, packet.ops.length, k),
      },
    }))
  })
  return { shards, unfilled: spare }
}

/** One worker that threw, attributed to its area packet (the engine classifies `error`; it never drops it). */
export interface AreaWorkerFailure {
  readonly area: AreaFamily
  readonly error: unknown
}

/**
 * Ramped frontier lane: an empty packet under the lens of the area with the most seeded items per worker (ties:
 * seeding order), so the new worker claims uncovered `SurfaceFrontier` slices instead of re-splitting live shards.
 */
function rampShard(
  packets: readonly AreaPacket[],
  workers: Map<AreaFamily, number>,
  n: number,
): AreaShard {
  const perWorker = (p: AreaPacket): number => itemLoad(p) / (workers.get(p.area) ?? 1)
  const lens = packets.reduce((hi, p) => (perWorker(p) > perWorker(hi) ? p : hi))
  workers.set(lens.area, (workers.get(lens.area) ?? 1) + 1)
  const packet = { ...lens, ops: [], priority: [] }
  return { id: `${lens.area}.r${n}`, index: 0, of: 1, packet, frontierLane: true }
}

/**
 * Run every area shard concurrently (one specialist each), then ramp frontier lanes on live burn rate (every admitted
 * turn is a `pool` ramp check). Settled results come back with every failure attributed to its area; `onFailure`
 * fires as soon as one worker throws so the engine can classify it and, unless it is an isolatable upstream outage,
 * abort the siblings promptly.
 */
export async function runAreaWorkers(
  input: AreaWorkersInput,
  onFailure: (failure: AreaWorkerFailure) => void,
): Promise<{
  readonly results: readonly AreaWorkerResult[]
  readonly failures: readonly AreaWorkerFailure[]
}> {
  const system = areaWorkerSystemPrompt(input)
  const { packets } = input.seeded
  const { shards, unfilled } = shardAreaPackets(packets, input.pool.initialConcurrency)
  const counter = (name: string, delta: number): void =>
    input.rt.telemetry.recordCounter(`${COUNTER_PREFIX}.${name}`, delta)
  counter('worker.spawned', shards.length)
  if (unfilled > 0) counter('worker.concurrency_unfilled', unfilled)
  const opening = [...shards]
  const workers = new Map<AreaFamily, number>()
  for (const sh of shards) workers.set(sh.packet.area, (workers.get(sh.packet.area) ?? 0) + 1)
  let ramped = 0
  const lanes = createAdaptiveLaneSet(input.pool, (): Promise<AreaWorkerResult> => {
    let shard = opening.shift()
    if (shard === undefined) {
      shard = rampShard(packets, workers, ++ramped)
      counter('worker.spawned', 1)
    }
    const { area } = shard.packet
    return new AreaWorker(laneInput, shard, system).run().catch((error: unknown) => {
      const failure: AreaWorkerFailure = { area, error }
      onFailure(failure)
      throw failure
    })
  })
  const laneInput: AreaWorkersInput = {
    ...input,
    admitTurn: () => {
      const ok = input.admitTurn()
      if (ok && packets.length > 0) lanes.ramp()
      return ok
    },
  }
  lanes.start(shards.length)
  const settled = await lanes.drain()
  const results: AreaWorkerResult[] = []
  const failures: AreaWorkerFailure[] = []
  for (const s of settled) {
    if (s.status === 'fulfilled') results.push(s.value)
    else failures.push(s.reason as AreaWorkerFailure)
  }
  return { results, failures }
}
