/**
 * One worker's LLM conversation (C87 M6, extracted from `worker-loop.ts`): the append-only message history and its
 * durable transcript, the fresh-session opening turn, and the PROACTIVE physical overflow checkpoint
 * (`checkpointIfOverflowing`) with its reactive twin (`checkpointAndReset`, on a provider context-length rejection).
 * Messages are never rewritten: a rollover archives the closing conversation write-once to `sessions/<conv>.jsonl`,
 * writes the write-once ledger `checkpoints/r<N>.md` (`worker-checkpoint-state.ts`: counters, archive index, persisted
 * explore scripts, own board events, last reasoning) and swaps in a NEW conversation (`<worker>.r<N>`) whose opening
 * turn carries only POINTERS to them (zero tail carry-over; the model reads them with `sed -n` / `jq`, Harness Law 1).
 *
 * Every conversation opens with three messages: `messages[0]` the role's system prompt, `messages[1]` the shared head
 * (`worker-prelude.ts`: byte-identical for every child of the run) and `messages[2]` this worker's own assignment.
 *
 * A prover forked from another worker (`worker-context-fork.ts`) opens on that worker's frozen messages instead, plus the one
 * handoff message; its own transcript starts at the handoff. A rollover leaves the inherited history behind: the fresh
 * conversation opens on the prover's own system prompt like any other.
 *
 * Overflow estimate: the last provider-reported `inputTokens + outputTokens` (the assistant turn, its tool calls and
 * reasoning are already in `outputTokens`) plus the bytes of user / tool turns appended since, at the one registered
 * `LLM_CHARS_PER_TOKEN` ratio.
 *
 * The opening board section keeps every line when it fits the registered `resolveSwarmSessionBriefMaxBytes` budget;
 * on overflow it keeps the newest lines behind an explicit omission marker, counted `brief.board_omitted`, with the
 * full board readable on disk via `sed -n`.
 */
import { mkdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import type { RuntimeTranscriptTurn } from '../../core/ports/kovo-scan-runtime.ts'
import {
  LLM_CHARS_PER_TOKEN,
  resolveSwarmSessionBriefMaxBytes,
  SWARM_SESSION_BUDGET_BOUNDS,
} from '../../core/budgets/run-safety-budgets-llm.ts'
import type { RestartReason } from '../../observability/loop-timeline.ts'
import { PLAIN_STEP } from '../../observability/turn0-timeline.ts'
import { redact } from '../../redact.ts'
import * as role from './root-session.ts'
import type { WorkerScratch } from './run-artifacts.ts'
import { assertNever } from './seam-contracts.ts'
import { observedSurfaceLines, publishObservedSurface } from './shared-plane-surface.ts'
import { ProveRejectRepeatCounter } from '../../verify/coding-prove/prove-rejection-facts.ts'
import { KovoRunRecipeCards } from './kovo-run-prove-render.ts'
import { renderSwarmBoardEvent, type SwarmBoardEvent } from './swarm-board.ts'
import { renderNewestWithinBytes } from './swarm-floor.ts'
import {
  endsOnAnsweredBatch,
  publisherOf,
  type ForkedContext,
  type ForkParentKind,
  type WorkerContextSnapshot,
} from './worker-context-fork.ts'
import type { SwarmLlmMessage, SwarmLlmRequest, SwarmLlmResponse } from './swarm-llm-types.ts'
import {
  forkedProverRules,
  SESSION_OPENING_TAIL,
  sessionKindOf,
  type SwarmSessionKind,
} from './swarm-prompt-doctrine.ts'
import { toolCallTranscriptMetadata } from './transcript-tool-calls.ts'
import {
  buildCheckpointHostState,
  renderCheckpointHeader,
  renderCheckpointLedger,
} from './worker-checkpoint-state.ts'
import type { MinimalWorkerOptions } from './worker-loop.ts'
import { sharedOpeningHead } from './worker-prelude.ts'

/** Upper bound on one `renderNewestWithinBytes` omission marker line, excluding its hint. */
const OMISSION_MARKER_RESERVE_BYTES = 64

/** The fixed parts of a fresh-session opening turn (the production worker and the eval fixtures render the same). */
export interface OpeningTurnLayout {
  readonly area: string
  readonly workerId: string
  /** The checkpoint resume header; `''` on a fresh session. */
  readonly checkpointHeader: string
  /** The shared head (`sharedOpeningHead`), sent as its own message ahead of the assignment. */
  readonly sharedPlaneFacts: string
  /** Plane facts newer than the shared head, if any, then `observedSurfaceNote(...)`. */
  readonly surface: string
  readonly kind: SwarmSessionKind
  /** The verbatim role brief. */
  readonly brief: string
}

/** One budgeted opening section: its title and kept lines (`null` = no lines at all, rendered `<title> none`). */
export interface OpeningSection {
  readonly title: string
  readonly text: string | null
}

/** The observed-surface line: where the published raw lines live, or that none were recorded yet. */
export function observedSurfaceNote(
  published: { readonly lines: number; readonly at: string } | null,
): string {
  if (published === null) return 'Observed surface: none recorded yet.'
  return `Observed surface: ${published.lines} raw JSON line(s) at ${published.at} (advisory seed).`
}

/** The sibling board section title over board sequence numbers `#1..#cursor`. */
export const boardSectionTitle = (cursor: number): string =>
  `Board (#1..#${cursor}, sibling events):`

/** The per-worker assignment (`messages[2]`): area, worker id, resume header, surface, sections, session tail, brief. */
function renderAssignment(
  l: Omit<OpeningTurnLayout, 'sharedPlaneFacts'>,
  sections: readonly OpeningSection[],
): string {
  return [
    `Your area: ${l.area}`,
    `Worker id: ${l.workerId}`,
    l.checkpointHeader,
    l.surface,
    ...sections.map(s => (s.text === null ? `${s.title} none` : `${s.title}\n${s.text}`)),
    SESSION_OPENING_TAIL[l.kind],
    l.brief,
  ]
    .filter(Boolean)
    .join('\n\n')
}

/** The whole opening text in wire order: the shared head, then the assignment. */
export function renderOpeningTurn(
  l: OpeningTurnLayout,
  sections: readonly OpeningSection[],
): string {
  return [l.sharedPlaneFacts, renderAssignment(l, sections)].filter(Boolean).join('\n\n')
}

/** The opening board section: its title, lines (oldest first) and the scratch file holding its full text. */
interface BriefSection {
  readonly title: string
  readonly lines: readonly string[]
  readonly path: string
}

/** Worker-lifetime counts a checkpoint header reports. */
export interface WorkerCheckpointStats {
  readonly turns: number
  readonly toolCalls: number
  readonly spills: number
}

type TranscriptExtra = { readonly toolName?: string; readonly metadata?: Record<string, unknown> }

export interface WorkerSessionDeps {
  readonly o: Pick<
    MinimalWorkerOptions,
    | 'rt'
    | 'board'
    | 'ledger'
    | 'workerId'
    | 'area'
    | 'sessionId'
    | 'scratchDir'
    | 'contextWindow'
    | 'role'
  >
  readonly scratch: WorkerScratch
  /** The run-constant `buildWorkerSystemPrompt()` prefix every conversation opens with. */
  readonly systemPrompt: string
  /** The worker's spill dir (named in the checkpoint header). */
  readonly outputsDir: string
  readonly now: () => number
  /** `coding_swarm_minimal.<name>` worker counter. */
  readonly counter: (name: string, delta?: number) => void
  readonly swarmCounter: role.SwarmCounter
  readonly stats: () => WorkerCheckpointStats
  /** Runs a restart at once and returns its own promise; the run timeline records it from here. */
  readonly observeRestart: (
    reason: RestartReason,
    restart: () => Promise<string>,
  ) => Promise<string>
}

/** One worker's conversation: `messages` is append-only; a checkpoint reset swaps in a NEW array. */
export class WorkerSession {
  private readonly d: WorkerSessionDeps
  private messages: SwarmLlmMessage[] = []
  private transcriptIndex = 0
  private pendingBytes = 0
  private lastUsageTokens = 0
  private resets = 0
  private turnsInSession = 0
  /** The board cursor this worker has seen (the opening turn and every live board delta advance it). */
  seenSeq = 0
  /** Run-wide identical-rejection counts (the verdict's `repeat:` line): they survive a conversation reset. */
  private readonly rejectRepeats = new ProveRejectRepeatCounter()
  /** Recipe cards of the CURRENT conversation: a reset starts a fresh set (the old recipes left context). */
  private cards = new KovoRunRecipeCards(this.rejectRepeats)

  /** The conversation of another worker it opened on (`null`: its own opening). */
  private readonly fork: ForkedContext | null
  /** {@link forkedProverRules}, rendered once: they are run-constant. */
  private proverRules: string | null = null

  constructor(d: WorkerSessionDeps) {
    this.d = d
    const context = role.workerContextOf(d.o.role)
    this.fork = context.kind === 'forked' ? context.fork : null
  }

  /** Still in the conversation it inherited (a rollover left it behind). */
  get isForked(): boolean {
    return this.fork !== null && this.resets === 0
  }

  /** Checkpoint resets so far (each started a new conversation). */
  get checkpointResets(): number {
    return this.resets
  }
  /** Turns served in the current (post-reset) conversation. */
  get sessionTurns(): number {
    return this.turnsInSession
  }
  /** The transcript index of the next appended message. */
  get nextTranscriptIndex(): number {
    return this.transcriptIndex
  }
  /** The current conversation's first-miss recipe cards (`renderProveRun`). */
  get recipeCards(): KovoRunRecipeCards {
    return this.cards
  }
  /** A copy of the current conversation (the provider request never aliases the live array). */
  snapshot(): SwarmLlmMessage[] {
    return [...this.messages]
  }

  /** Run-relative provider conversation id (replay-stable); a checkpoint reset starts a NEW conversation. */
  conversationId(): string {
    const { workerId } = this.d.o
    return this.resets === 0 ? workerId : `${workerId}.r${this.resets}`
  }

  /** The conversation the next request extends, and the one it was forked from. */
  conversation(): NonNullable<SwarmLlmRequest['conversation']> {
    const own = { id: this.conversationId(), turn: this.turnsInSession }
    return this.fork !== null && this.isForked
      ? { ...own, forkedFrom: this.fork.snapshot.conversationId }
      : own
  }

  /**
   * A sub-worker's conversation is handed to the provers that will fork it (a no-op for the Root). A history whose last tool
   * batch is not wholly answered is never published: the one before it stands.
   */
  publishContext(): void {
    const { o } = this.d
    const publisher = publisherOf(role.workerContextOf(o.role))
    if (publisher === null || !endsOnAnsweredBatch(this.messages)) return
    publisher.publish(Object.freeze(this.contextSnapshot(publisher.parentKind)))
    this.d.counter('context.published')
  }

  private contextSnapshot(parentKind: ForkParentKind): WorkerContextSnapshot {
    const { o } = this.d
    const base = {
      workerId: o.workerId,
      conversationId: this.conversationId(),
      messages: Object.freeze([...this.messages]),
      seenSeq: this.seenSeq,
      boardHead: o.board.head,
      lastUsageTokens: this.estimatedTokens(),
      contextWindow: o.contextWindow,
    }
    switch (parentKind) {
      case 'auditor':
        this.proverRules ??= forkedProverRules(o.rt)
        return { ...base, parentKind, proverRules: this.proverRules }
      case 'prover':
        return { ...base, parentKind }
      default:
        return assertNever(parentKind, 'ForkParentKind')
    }
  }

  /** Fold one served turn: its provider-reported `inputTokens + outputTokens` re-bases the overflow estimate. */
  noteResponse(res: Pick<SwarmLlmResponse, 'usage'>): void {
    this.turnsInSession += 1
    this.lastUsageTokens = res.usage.inputTokens + res.usage.outputTokens
    this.pendingBytes = 0
  }

  async append(msg: SwarmLlmMessage, extra?: TranscriptExtra): Promise<void> {
    this.messages.push(Object.freeze({ ...msg }))
    const content = msg.content ?? ''
    // The assistant turn (text, tool calls and replayed reasoning) is already in the provider's `outputTokens`:
    // only user / tool / system turns grow the estimate, each counted once.
    if (msg.role !== 'assistant') this.pendingBytes += Buffer.byteLength(content, 'utf8')
    await this.record(msg.role, content, {
      ...extra,
      metadata: { ...extra?.metadata, ...toolCallTranscriptMetadata(msg) },
    })
  }

  /** Open the worker's first conversation. */
  open(): Promise<void> {
    return this.fork === null ? this.start(null) : this.startForked(this.fork)
  }

  private async startForked({ snapshot, handoff }: ForkedContext): Promise<void> {
    const { workerId, conversationId, messages } = snapshot
    this.messages = [...messages]
    this.lastUsageTokens = snapshot.lastUsageTokens
    this.seenSeq = snapshot.seenSeq
    this.d.counter('context.forked')
    const forkedFrom = { workerId, conversationId, messageCount: messages.length }
    await this.append({ role: 'user', content: handoff }, { metadata: { forkedFrom } })
  }

  private estimatedTokens(): number {
    return this.lastUsageTokens + Math.ceil(this.pendingBytes / LLM_CHARS_PER_TOKEN)
  }

  /** Physical overflow guard ONLY: at the registered checkpoint ratio, checkpoint and start a fresh session. */
  async checkpointIfOverflowing(): Promise<void> {
    const window = this.d.o.contextWindow
    if (this.estimatedTokens() < window * SWARM_SESSION_BUDGET_BOUNDS.checkpointRatio) return
    await this.checkpointAndReset('context_overflow')
  }

  /**
   * Roll over: archive the closing conversation write-once, write the write-once ledger `checkpoints/r<N>.md`, and open
   * a fresh session (`<worker>.r<N>`) whose opening header only points at them; returns that header.
   */
  checkpointAndReset(reason: RestartReason): Promise<string> {
    return this.d.observeRestart(reason, () => this.rollOver())
  }

  private async rollOver(): Promise<string> {
    const closing = { id: this.conversationId(), messages: this.messages }
    this.resets += 1
    this.d.counter('checkpoint_reset')
    const header = await this.writeLedger(closing)
    await this.start(header)
    return header
  }

  /** Write-once rollover archives (`wx`: an existing archive fails loudly, never overwritten); returns the header. */
  private async writeLedger(closing: {
    readonly id: string
    readonly messages: readonly SwarmLlmMessage[]
  }): Promise<string> {
    const { board, workerId, area, scratchDir } = this.d.o
    const { scratch } = this.d
    const { turns, toolCalls, spills } = this.d.stats()
    const sessionsDir = join(scratchDir, 'sessions')
    const checkpointsDir = join(scratchDir, 'checkpoints')
    await mkdir(sessionsDir, { recursive: true })
    await mkdir(checkpointsDir, { recursive: true })
    const archive = join(sessionsDir, `${closing.id}.jsonl`)
    const lines = closing.messages.map(m => JSON.stringify(m))
    await writeFile(archive, lines.map(l => `${l}\n`).join(''), { flag: 'wx' })
    const ledger = join(checkpointsDir, `r${this.resets}.md`)
    const state = buildCheckpointHostState({
      reset: this.resets,
      workerId,
      area,
      turns,
      toolCalls,
      spills,
      ledger: scratch.shown(ledger),
      archive: scratch.shown(archive),
      sessionsDir: scratch.shown(sessionsDir),
      spillDir: scratch.shown(this.d.outputsDir),
      exploreDir: scratch.shown(scratch.exploreDir),
      exploreScripts: this.d.o.ledger.replays.roundIdsOf(workerId),
      closing,
    })
    // Own events (notes, leads, receipt-bearing confirmations) come from the board itself: no per-worker copy.
    // A fork leaves its parent's conversation behind, so the leads it was opened on are listed with them.
    const parentId = this.fork?.snapshot.workerId
    const isLead = (e: SwarmBoardEvent) => e.kind === 'note' && e.audience === 'lead'
    const own = board
      .readDeltaSince(0)
      .events.filter(e => e.workerId === workerId || (e.workerId === parentId && isLead(e)))
    await writeFile(ledger, renderCheckpointLedger(state, own.map(renderSwarmBoardEvent)), {
      flag: 'wx',
    })
    this.d.counter('checkpoint.host_state_rendered')
    scratch.shareWithWorker(sessionsDir, archive, checkpointsDir, ledger)
    this.d.counter('checkpoint.ledger_written')
    return renderCheckpointHeader(state)
  }

  private async start(checkpointHeader: string | null): Promise<void> {
    this.messages = []
    this.cards = new KovoRunRecipeCards(this.rejectRepeats)
    this.turnsInSession = 0
    this.pendingBytes = 0
    this.lastUsageTokens = 0
    await this.append({ role: 'system', content: this.d.systemPrompt })
    const meta =
      checkpointHeader === null ? undefined : { metadata: { checkpointReset: this.resets } }
    const { head, assignment } = await this.recordedOpening(checkpointHeader)
    await this.append({ role: 'user', content: head })
    await this.append({ role: 'user', content: assignment }, meta)
  }

  private async record(
    turnRole: RuntimeTranscriptTurn['role'],
    content: string,
    extra?: TranscriptExtra,
  ): Promise<void> {
    const { rt, sessionId, workerId, area } = this.d.o
    const sink = rt.transcript
    if (!sink) return
    await sink.recordTurn({
      sessionId,
      turnIndex: this.transcriptIndex++,
      role: turnRole,
      content,
      timestampMs: this.d.now(),
      ...(extra?.toolName ? { toolName: extra.toolName } : {}),
      metadata: { workerId, area, ...(extra?.metadata ?? {}) },
    })
  }

  /** `opening`; the Root's first one is a Turn-0 step, recorded as the text it receives. */
  private recordedOpening(checkpointHeader: string | null): ReturnType<WorkerSession['opening']> {
    const { rt, role: session } = this.d.o
    if (session.kind !== 'root' || checkpointHeader !== null) return this.opening(checkpointHeader)
    return rt.timeline.rootBrief.trace({
      ...PLAIN_STEP,
      atom: { kind: 'opening_message_assembled' },
      run: () => this.opening(null),
      succeeded: ({ head, assignment }) => ({
        kind: 'opening_message_assembled',
        text: redact([head, assignment].filter(Boolean).join('\n\n'), rt.vaultSecrets()),
      }),
    })
  }

  /**
   * Fresh-session opening: the shared head (the observed surface is published to the plane first), then the worker's
   * assignment with the role-scoped board view (`openingBoardEvents`: no foreign DMs / Root-only notes for a child) within the registered
   * brief budget, then the role's full, untruncated brief. A rollover adds only its pointer header.
   */
  private async opening(
    checkpointHeader: string | null,
  ): Promise<{ readonly head: string; readonly assignment: string }> {
    const { o, scratch } = this.d
    const { workerId, area, scratchDir, rt } = o
    const { cursor, events } = role.openingBoardEvents(o, this.d.swarmCounter)
    this.seenSeq = cursor
    const plane = scratch.shared
    const observed = observedSurfaceLines(rt)
    let published: { lines: number; at: string } | null = null
    if (observed.length > 0) {
      published = { lines: observed.length, at: publishObservedSurface(plane, observed) }
      this.d.counter('surface.observed_lines_published', observed.length)
    }
    const kind = sessionKindOf(o.role)
    const { head, update } = sharedOpeningHead(plane, kind, this.d.swarmCounter)
    const layout: OpeningTurnLayout = {
      area,
      workerId,
      checkpointHeader: checkpointHeader ?? '',
      sharedPlaneFacts: head,
      surface: [update, observedSurfaceNote(published)].filter(Boolean).join('\n\n'),
      kind,
      brief: o.role.brief,
    }
    // The verbatim role brief shares the one opening ceiling with the fixed parts.
    const fixed = Buffer.byteLength(renderOpeningTurn(layout, []), 'utf8') + 3 * 2
    const spare = Math.max(0, resolveSwarmSessionBriefMaxBytes(o.contextWindow) - fixed)
    const board: BriefSection = {
      title: boardSectionTitle(cursor),
      lines: events.map(renderSwarmBoardEvent),
      path: join(scratchDir, 'board.md'),
    }
    return { head, assignment: renderAssignment(layout, [await this.brief(board, spare)]) }
  }

  private hintOf(s: BriefSection): string {
    return `full text: sed -n 'A,Bp' ${this.d.scratch.shown(s.path)}`
  }
  private reserveBytes(s: BriefSection): number {
    return (
      Buffer.byteLength(`${s.title}\n${this.hintOf(s)}`, 'utf8') + OMISSION_MARKER_RESERVE_BYTES
    )
  }

  /**
   * The board section within `share` bytes (title + omission marker included). Drops are counted as
   * `brief.board_omitted` and the full board is persisted to its path.
   */
  private async brief(s: BriefSection, share: number): Promise<OpeningSection> {
    if (s.lines.length === 0) return { title: s.title, text: null }
    const hint = this.hintOf(s)
    const r = renderNewestWithinBytes(s.lines, Math.max(0, share - this.reserveBytes(s)), hint)
    if (r.omitted > 0) {
      this.d.counter('brief.board_omitted', r.omitted)
      await writeFile(s.path, s.lines.join('\n'))
      this.d.scratch.shareWithWorker(s.path)
    }
    return { title: s.title, text: r.text }
  }
}
