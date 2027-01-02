/**
 * Context-forked provers: a prover opens on another worker's own conversation, byte for byte, so the provider serves what
 * that worker already read from its KV cache and the model reads none of it again.
 *
 *   - Every sub-worker publishes a {@link WorkerContextSnapshot} each time a turn's whole tool batch is answered
 *     ({@link endsOnAnsweredBatch}), its `end_task` included: a history cut inside a batch is one no provider accepts.
 *   - `spawn_worker` forks the worker its `fork_from` names, else the auditor that posted its `lead`. A prover is forked only
 *     by name. Any number of provers may fork one snapshot: it never changes, and each fork has its own workspace and claims.
 *   - The fork appends ONE user message to the inherited history; nothing before it is rewritten. An auditor's fork reads
 *     `renderForkHandoff`; a prover's reads {@link buildProverForkHandoffText}, since the proving rules are above it already.
 *   - A fork that would open at the checkpoint ratio of its window is started fresh instead, and the Root is told so; its brief
 *     then states what that worker proved (`withParentFootholds`).
 *     So is a prover on the lead of an auditor that has published no snapshot yet.
 *
 * Run-scoped: `ContextSnapshots.dispose()` drops every snapshot when the run ends.
 */
import {
  LLM_CHARS_PER_TOKEN,
  SWARM_SESSION_BUDGET_BOUNDS,
} from '../../core/budgets/run-safety-budgets-llm.ts'
import { renderRootWorkerBrief } from './coordinator-prompts.ts'
import { assertNever } from './seam-contracts.ts'
import type { SwarmLlmMessage } from './swarm-llm-types.ts'
import type { SubWorkerDuty } from './worker-mode.ts'

/** The duty of a worker whose context a prover opens on. */
export type ForkParentKind = SubWorkerDuty

/** One worker's conversation as of its latest answered tool batch. */
interface ContextSnapshotBase {
  readonly workerId: string
  /** The conversation it was cut from (`w3`, or `w3.r1` after a rollover): what the provider's cache is keyed on. */
  readonly conversationId: string
  readonly messages: readonly SwarmLlmMessage[]
  /** The board cursor the worker had read up to. */
  readonly seenSeq: number
  /** The board head then: its own posts up to here are in its history as its own calls. */
  readonly boardHead: number
  /** Tokens of `messages`: the provider's last count plus the estimate of what was appended since. */
  readonly lastUsageTokens: number
  readonly contextWindow: number
}

export interface AuditorContextSnapshot extends ContextSnapshotBase {
  readonly parentKind: 'auditor'
  /** The run-constant rules and facts of a live prover, which the auditor's own prompt lacks. */
  readonly proverRules: string
}

/** A prover's history holds the proving rules itself. */
interface ProverContextSnapshot extends ContextSnapshotBase {
  readonly parentKind: 'prover'
}

export type WorkerContextSnapshot = AuditorContextSnapshot | ProverContextSnapshot

/** What a forked prover opens on. */
export interface ForkedContext {
  readonly snapshot: WorkerContextSnapshot
  /**
   * The one message appended to `snapshot.messages`. On a prover's snapshot, `open` writes its head and the pool the rest
   * ({@link buildProverForkHandoffText}), from the brief it launches the worker with.
   */
  readonly handoff: string
}

/** Hands on a worker's context as the duty it ran under. */
export interface ContextPublisher {
  readonly parentKind: ForkParentKind
  readonly publish: (snapshot: WorkerContextSnapshot) => void
}

/** How a sub-worker's conversation relates to its siblings'. */
export type WorkerContext =
  | { readonly kind: 'fresh' }
  | { readonly kind: 'publishes'; readonly publisher: ContextPublisher }
  | { readonly kind: 'forked'; readonly fork: ForkedContext; readonly publisher: ContextPublisher }

/** Who a session hands its context to (`null`: nobody may fork it). */
export function publisherOf(context: WorkerContext): ContextPublisher | null {
  switch (context.kind) {
    case 'fresh':
      return null
    case 'publishes':
    case 'forked':
      return context.publisher
    default:
      return assertNever(context, 'WorkerContext')
  }
}

/** Whether a worker opens on a prover's history: its handoff is then written from the brief it is launched with. */
export const forksProver = (context: WorkerContext): boolean =>
  context.kind === 'forked' && context.fork.snapshot.parentKind === 'prover'

/** Whether a history ends on an assistant turn that called tools, with every one of its calls answered. */
export function endsOnAnsweredBatch(messages: readonly SwarmLlmMessage[]): boolean {
  const at = messages.findLastIndex(m => m.role === 'assistant')
  const calls = messages[at]?.tool_calls ?? []
  const answered = new Set(messages.slice(at + 1).map(m => m.tool_call_id))
  return calls.length > 0 && calls.every(c => answered.has(c.id))
}

const FORK_MARK = '[forked context] worker='

/** The worker a fork handoff opens (`null`: `text` is no handoff). */
export function forkedWorkerIn(text: string): string | null {
  if (!text.startsWith(FORK_MARK)) return null
  return text.slice(FORK_MARK.length).split(/\s/, 1)[0] || null
}

interface ForkRequest {
  readonly workerId: string
  readonly area: string
  /** The brief of a forked prover (`forkedProverBrief`, or `focusedWorkerBrief` on another worker's lead): its duty line, focus lines, source lines and the Root's own words. */
  readonly brief: string
}

export function renderForkHandoff(
  { workerId: parent, proverRules }: Pick<AuditorContextSnapshot, 'workerId' | 'proverRules'>,
  { workerId, area, brief }: ForkRequest,
): string {
  return [
    `${FORK_MARK}${workerId} parent=${parent}`,
    `You are now forked as a Live Prover (kovo-run enabled) inheriting Auditor ${parent}'s read-only code audit context. ` +
      'The limits of a Source Auditor above no longer hold for you: kovo-run and kovo-board claim, release and acquit are ' +
      'served to you.',
    `Worker id: ${workerId}\nYour area: ${area}`,
    `Fresh /kovo-scratch (parent ${parent}'s spilled files are not mounted here); /repos and /kovo-shared are shared.`,
    proverRules,
    'Now prove your lead: kovo-board claim <lead#>, then kovo-run --prove. Do not read again what you read above. Then follow ' +
      `the research workflow above, taking sibling leads of Auditor ${parent} or of this area first.`,
    renderRootWorkerBrief(workerId, { area, brief }),
  ].join('\n\n')
}

/** The head of a handoff from prover `parent`: what the host reads the new worker's id off. */
const proverForkHead = (parent: string, { workerId, area }: ForkRequest): string =>
  `${FORK_MARK}${workerId} parent=${parent}\nWorker id: ${workerId}\nYour area: ${area}`

/** What a prover forked from prover `parentWorkerId` is told under its head: what it inherits, what it does not, its brief. */
export function buildProverForkHandoffText(parentWorkerId: string, brief: string): string {
  return [
    `You are now a separate Live Prover that inherits Prover ${parentWorkerId}'s context: the source it read, the requests ` +
      'it sent and the verdicts it got, all above. Its rules still hold for you; its worker id, board claims and brief do not.',
    `Its live state is not yours. Each \`kovo-run --prove\` round runs on a clean fork of the app, so no object, session, ` +
      `token or credential ${parentWorkerId} created or obtained above exists there: mint all Step-1 state again inside your ` +
      'own script (`kovo.setup`) and read its ids and tokens from those new responses, never from a value above.',
    'A round above that settled `effect_policy_open` is no confirmation: its round id is never a `--parent-receipt`.',
    `Fresh /kovo-scratch (${parentWorkerId}'s saved scripts and spilled files are not mounted here); /repos and ` +
      '/kovo-shared are shared.',
    brief,
  ].join('\n\n')
}

/** A spawn's context, and what the Root is told of it. */
export interface OpenedContext {
  readonly context: WorkerContext
  /** Suffix of the `spawn_worker` reply (`''`: there was no worker to fork). */
  readonly facts: string
  /** `coding_swarm.<name>` to count, or `null`. */
  readonly counter: string | null
  /** The worker asked for that was too near its window to copy, so the new one starts without its context (`null`: none). */
  readonly outgrownParent: string | null
}

/** A worker that opens on its own prompt. */
const unforked = (publisher: ContextPublisher): OpenedContext => ({
  context: { kind: 'publishes', publisher },
  facts: '',
  counter: null,
  outgrownParent: null,
})

/** A fork's handoff as `open` writes it, and what the pool still appends (`''`: nothing), which the window must hold too. */
function handoffOf(
  snapshot: WorkerContextSnapshot,
  r: ForkRequest,
): { readonly handoff: string; readonly rest: string } {
  switch (snapshot.parentKind) {
    case 'auditor':
      return { handoff: renderForkHandoff(snapshot, r), rest: '' }
    case 'prover':
      return {
        handoff: proverForkHead(snapshot.workerId, r),
        rest: `\n\n${buildProverForkHandoffText(snapshot.workerId, renderRootWorkerBrief(r.workerId, r))}`,
      }
    default:
      return assertNever(snapshot, 'WorkerContextSnapshot')
  }
}

/** The running provers forked from a worker, in spawn order (left out: none). */
export interface ActiveForks {
  readonly activeForks?: readonly string[]
}

/** The run's published worker contexts, and who forked each. */
export class ContextSnapshots {
  private readonly byWorker = new Map<string, WorkerContextSnapshot>()
  /** Every worker opened, with a snapshot or not, and the area it was sent to. */
  private readonly opened = new Map<
    string,
    { readonly duty: ForkParentKind; readonly area: string }
  >()
  private readonly forksOf = new Map<string, string[]>()
  private disposed = false

  /** A worker abandoned at the run's end may still publish: that is dropped. */
  private readonly publish = (snapshot: WorkerContextSnapshot): void => {
    if (!this.disposed) this.byWorker.set(snapshot.workerId, snapshot)
  }

  get(workerId: string): WorkerContextSnapshot | undefined {
    return this.byWorker.get(workerId)
  }

  /** The area `workerId` was opened on (`undefined`: no worker of this run). */
  areaOf(workerId: string): string | undefined {
    return this.opened.get(workerId)?.area
  }

  /** Each of `workers` with its {@link ActiveForks}. */
  withActiveForks<W extends { readonly workerId: string }>(
    workers: readonly W[],
    isRunning: (workerId: string) => boolean,
  ): readonly (W & ActiveForks)[] {
    return workers.map(w => {
      const activeForks = this.activeForksOf(w.workerId, isRunning)
      return activeForks.length === 0 ? w : { ...w, activeForks }
    })
  }

  private activeForksOf(
    parentId: string,
    isRunning: (workerId: string) => boolean,
  ): readonly string[] {
    return (this.forksOf.get(parentId) ?? []).filter(isRunning)
  }

  /** Why a `fork_from` cannot be forked (`null`: it can, or none was named). */
  refusalOf(forkFrom: string | null): string | null {
    if (forkFrom === null || this.byWorker.has(forkFrom)) return null
    const kind = this.opened.get(forkFrom)?.duty
    const why =
      kind === undefined
        ? `'${forkFrom}' is no Source Auditor or prover of this run`
        : `${kind} ${forkFrom} has completed no turn yet`
    const ids = [...this.byWorker.keys()].join(', ') || 'none'
    return `[host facts] spawn_worker refused: fork_from: ${why}; workers to fork from: ${ids}`
  }

  /** The context worker `r.workerId` opens on; `parent`: the worker it was asked to fork, or the auditor of its lead. */
  open(duty: SubWorkerDuty, parent: string | null, r: ForkRequest): OpenedContext {
    this.opened.set(r.workerId, { duty, area: r.area })
    const publisher: ContextPublisher = { parentKind: duty, publish: this.publish }
    switch (duty) {
      case 'auditor':
        return unforked(publisher)
      case 'prover':
        return parent === null ? unforked(publisher) : this.fork(parent, r, publisher)
      default:
        return assertNever(duty, 'SubWorkerDuty')
    }
  }

  dispose(): void {
    this.disposed = true
    this.byWorker.clear()
    this.opened.clear()
    this.forksOf.clear()
  }

  private fork(parent: string, r: ForkRequest, publisher: ContextPublisher): OpenedContext {
    const snapshot = this.byWorker.get(parent)
    if (snapshot === undefined)
      return {
        context: { kind: 'publishes', publisher },
        facts: ` fork_skipped_no_snapshot=${parent} (no completed turn of it to fork yet; ${r.workerId} starts fresh)`,
        counter: 'root.spawn.fork_skipped_no_snapshot',
        outgrownParent: null,
      }
    const { lastUsageTokens, contextWindow } = snapshot
    const { handoff, rest } = handoffOf(snapshot, r)
    const projected =
      lastUsageTokens + Math.ceil(Buffer.byteLength(handoff + rest, 'utf8') / LLM_CHARS_PER_TOKEN)
    const limit = contextWindow * SWARM_SESSION_BUDGET_BOUNDS.checkpointRatio
    if (projected >= limit)
      return {
        context: { kind: 'publishes', publisher },
        facts:
          ` fork_skipped_near_window=${parent} projected_tokens=${projected} ` +
          `checkpoint_tokens=${Math.floor(limit)}`,
        counter: 'root.spawn.fork_skipped_near_window',
        outgrownParent: parent,
      }
    const existing = this.forksOf.get(parent) ?? []
    this.forksOf.set(parent, [...existing, r.workerId])
    return {
      context: { kind: 'forked', fork: { snapshot, handoff }, publisher },
      facts: ` forked_from=${parent} existing_forks=${existing.join(',') || 'none'}`,
      counter: 'root.spawn.context_forked',
      outgrownParent: null,
    }
  }
}
