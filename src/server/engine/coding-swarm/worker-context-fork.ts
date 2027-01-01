/**
 * Context-forked provers: a prover on an auditor's lead opens on that auditor's own conversation, byte for byte, so the
 * provider serves the source it already read from its KV cache and the model reads none of it again.
 *
 *   - A Source Auditor publishes an {@link AuditorContextSnapshot} each time a turn's whole tool batch is answered
 *     ({@link endsOnAnsweredBatch}), its `end_task` included: a history cut inside a batch is one no provider accepts.
 *   - `spawn_worker` forks the auditor its `fork_from` names, else the one that posted its `lead`. Any number of provers may
 *     fork one snapshot: it never changes, and each fork has its own workspace and board claims.
 *   - The fork appends ONE user message (`renderForkHandoff`) to the inherited history; nothing before it is rewritten.
 *   - A fork that would open at the checkpoint ratio of its window is started fresh instead, and the Root is told so.
 *     So is a prover on the lead of an auditor that has published no snapshot yet.
 *
 * Run-scoped: `AuditorSnapshots.dispose()` drops every snapshot when the run ends.
 */
import {
  LLM_CHARS_PER_TOKEN,
  SWARM_SESSION_BUDGET_BOUNDS,
} from '../../core/budgets/run-safety-budgets-llm.ts'
import { renderRootWorkerBrief } from './coordinator-prompts.ts'
import { assertNever } from './seam-contracts.ts'
import type { SwarmLlmMessage } from './swarm-llm-types.ts'
import type { SubWorkerDuty } from './worker-mode.ts'

/** One auditor's conversation as of its latest answered tool batch. */
export interface AuditorContextSnapshot {
  readonly workerId: string
  /** The conversation it was cut from (`w3`, or `w3.r1` after a rollover): what the provider's cache is keyed on. */
  readonly conversationId: string
  readonly messages: readonly SwarmLlmMessage[]
  /** The board cursor the auditor had read up to. */
  readonly seenSeq: number
  /** The board head then: its own posts up to here are in its history as its own calls. */
  readonly boardHead: number
  /** Tokens of `messages`: the provider's last count plus the estimate of what was appended since. */
  readonly lastUsageTokens: number
  readonly contextWindow: number
  /** The run-constant rules and facts of a live prover, which the auditor's own prompt lacks. */
  readonly proverRules: string
}

/** What a forked prover opens on. */
export interface ForkedContext {
  readonly snapshot: AuditorContextSnapshot
  /** The one message appended to `snapshot.messages`. */
  readonly handoff: string
}

/** How a sub-worker's conversation relates to its siblings'. */
export type WorkerContext =
  | { readonly kind: 'fresh' }
  | { readonly kind: 'publishes'; readonly publish: (snapshot: AuditorContextSnapshot) => void }
  | { readonly kind: 'forked'; readonly fork: ForkedContext }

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
  /** The brief of a forked prover (`forkedProverBrief`): its duty line, focus lines, source lines and the Root's own words. */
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
    'Now prove your lead: kovo-board claim <lead#>, then kovo-run --prove. Do not read again what you read above. Each ' +
      `time a lead is settled, check kovo-board leads --open for sibling leads of Auditor ${parent} or of this area and ` +
      'prove them here too; when none is open, call end_task({ summary }).',
    renderRootWorkerBrief(workerId, { area, brief }),
  ].join('\n\n')
}

/** A spawn's context, and what the Root is told of it. */
export interface OpenedContext {
  readonly context: WorkerContext
  /** Suffix of the `spawn_worker` reply (`''`: there was no auditor to fork). */
  readonly facts: string
  /** `coding_swarm.<name>` to count, or `null`. */
  readonly counter: string | null
}

/** A prover with no auditor to fork: it named none, and its lead (if any) is another worker's. */
const NOT_FORKED: OpenedContext = { context: { kind: 'fresh' }, facts: '', counter: null }

/** The running provers forked from a worker, in spawn order (left out: none). */
export interface ActiveForks {
  readonly activeForks?: readonly string[]
}

/** The run's published auditor contexts, and who forked each. */
export class AuditorSnapshots {
  private readonly byAuditor = new Map<string, AuditorContextSnapshot>()
  /** Every auditor opened, with a snapshot or not. */
  private readonly auditors = new Set<string>()
  private readonly forksOf = new Map<string, string[]>()
  private disposed = false

  /** An auditor abandoned at the run's end may still publish: that is dropped. */
  private readonly publish = (snapshot: AuditorContextSnapshot): void => {
    if (!this.disposed) this.byAuditor.set(snapshot.workerId, snapshot)
  }

  get(auditorId: string): AuditorContextSnapshot | undefined {
    return this.byAuditor.get(auditorId)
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
    auditorId: string,
    isRunning: (workerId: string) => boolean,
  ): readonly string[] {
    return (this.forksOf.get(auditorId) ?? []).filter(isRunning)
  }

  /** The auditors with a running prover forked from them. */
  activeForkParents(isRunning: (workerId: string) => boolean): ReadonlySet<string> {
    return new Set([...this.forksOf.keys()].filter(id => this.activeForksOf(id, isRunning).length))
  }

  /** Why a `fork_from` cannot be forked (`null`: it can, or none was named). */
  refusalOf(forkFrom: string | null, auditorIds: ReadonlySet<string>): string | null {
    if (forkFrom === null || this.byAuditor.has(forkFrom)) return null
    const why = auditorIds.has(forkFrom)
      ? `auditor ${forkFrom} has completed no turn yet`
      : `'${forkFrom}' is no Source Auditor of this run`
    const ids = [...this.byAuditor.keys()].join(', ') || 'none'
    return `[host facts] spawn_worker refused: fork_from: ${why}; auditors to fork from: ${ids}`
  }

  /** The context worker `r.workerId` opens on; `parent`: the auditor it was asked to fork, or whoever posted its lead. */
  open(duty: SubWorkerDuty, parent: string | null, r: ForkRequest): OpenedContext {
    switch (duty) {
      case 'auditor':
        this.auditors.add(r.workerId)
        return {
          ...{ context: { kind: 'publishes', publish: this.publish }, facts: '', counter: null },
        }
      case 'prover':
        return parent === null || !this.auditors.has(parent) ? NOT_FORKED : this.fork(parent, r)
      default:
        return assertNever(duty, 'SubWorkerDuty')
    }
  }

  dispose(): void {
    this.disposed = true
    this.byAuditor.clear()
    this.auditors.clear()
    this.forksOf.clear()
  }

  private fork(parent: string, r: ForkRequest): OpenedContext {
    const snapshot = this.byAuditor.get(parent)
    if (snapshot === undefined)
      return {
        context: { kind: 'fresh' },
        facts: ` fork_skipped_no_snapshot=${parent} (no completed turn of it to fork yet; ${r.workerId} starts fresh)`,
        counter: 'root.spawn.fork_skipped_no_snapshot',
      }
    const { lastUsageTokens, contextWindow } = snapshot
    const handoff = renderForkHandoff(snapshot, r)
    const projected =
      lastUsageTokens + Math.ceil(Buffer.byteLength(handoff, 'utf8') / LLM_CHARS_PER_TOKEN)
    const limit = contextWindow * SWARM_SESSION_BUDGET_BOUNDS.checkpointRatio
    if (projected >= limit)
      return {
        context: { kind: 'fresh' },
        facts:
          ` fork_skipped_near_window=${parent} projected_tokens=${projected} ` +
          `checkpoint_tokens=${Math.floor(limit)}`,
        counter: 'root.spawn.fork_skipped_near_window',
      }
    const existing = this.forksOf.get(parent) ?? []
    this.forksOf.set(parent, [...existing, r.workerId])
    return {
      context: { kind: 'forked', fork: { snapshot, handoff } },
      facts: ` forked_from=${parent} existing_forks=${existing.join(',') || 'none'}`,
      counter: 'root.spawn.context_forked',
    }
  }
}
