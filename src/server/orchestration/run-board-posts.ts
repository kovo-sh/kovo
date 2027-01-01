/**
 * Deterministic host posts to a run's durable board (`board_messages`): broker circuit blockers, replay verdicts and
 * Tier-3 approval cards. Posts address the coordinator (or `@all`); the board tables, the operator / coordinator chat
 * and the engine's own in-run `SwarmBoard` are owned elsewhere.
 */
import type { BoardAuthorRole, BoardMessageKind } from '../../domain.ts'
import { AssignmentNotFoundError } from '../core/ports/oob-drain.ts'
import type { InlineVerificationVerdictPost } from '../core/ports/remediation-and-verify.ts'
import { encodeInertHtmlText } from '../core/redact/redact-variants.ts'
import { redact, type NamedSecret } from '../redact.ts'
import type { BoardMessageRow, Run, Store } from '../store.ts'

interface HostBoardPost {
  readonly authorHandle: string
  readonly authorRole: BoardAuthorRole
  readonly kind: BoardMessageKind
  readonly body: string
  readonly mentions: readonly string[]
  readonly refFindingIds?: readonly string[]
  readonly refApprovalId?: string
  /** The origins a later scope revocation matches: known here, or those of the worker the post speaks for. */
  readonly sourceOrigins: readonly string[] | { readonly workerId: string }
}

interface ApprovalPostTarget {
  readonly approvalId: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
}

const COORDINATOR: readonly string[] = ['coordinator']

function boardHost(origin: string): string {
  try {
    return new URL(origin).hostname
  } catch {
    return origin
  }
}

export class RunBoardPoster {
  private readonly storage: Store
  /** Verdicts already posted, per run (`cleanupRun` evicts the run's set). */
  private readonly postedVerdicts = new Map<string, Set<string>>()

  constructor(storage: Store) {
    this.storage = storage
  }

  /** Board writes are advisory: a rejected post never breaks the run, but its refusal is recorded. */
  private post(
    run: Run,
    input: HostBoardPost,
    secrets: readonly NamedSecret[] = [],
  ): BoardMessageRow | null {
    try {
      const { sourceOrigins: source, ...message } = input
      const sourceOrigins = 'workerId' in source ? this.workerOrigins(source.workerId) : source
      // With no origin known, the field is left out and the store binds the post to every approved origin.
      return this.storage.postBoardMessage(
        run,
        { ...message, ...(sourceOrigins.length > 0 ? { sourceOrigins } : {}) },
        secrets,
      )
    } catch (err) {
      console.warn(
        `[run-board] ${input.kind} post refused: ${err instanceof Error ? err.name : 'error'}`,
      )
      return null
    }
  }

  /** The verified worker's own origins (scope-revocation provenance of its verdict); none once the worker row is gone. */
  private workerOrigins(assignmentId: string): readonly string[] {
    try {
      return this.storage.worker(assignmentId).sourceOrigins
    } catch (err) {
      if (err instanceof AssignmentNotFoundError) return []
      throw err
    }
  }

  /** Deterministic @verifier verdict of one replay spec attempt (posted once per attempt and status). */
  postVerificationVerdict(run: Run, opts: InlineVerificationVerdictPost): BoardMessageRow | null {
    const key = `${opts.replaySpecId}:${opts.status}:${opts.findingId ?? ''}:${opts.attempt ?? ''}`
    const posted = this.postedVerdicts.get(run.id) ?? new Set<string>()
    if (posted.has(key)) return null
    const confirmed = opts.status === 'confirmed' || opts.status === 'static_verified'
    const feedback = opts.feedback
    const title = opts.title.slice(0, 300) // kovo-cap: render:board-verdict-title-excerpt
    const jqError = feedback?.jqError?.slice(0, 160) // kovo-cap: render:board-verdict-jq-error-excerpt
    const body = confirmed
      ? `Verdict · ${title} — ${opts.status}${opts.verificationTier ? ` (${opts.verificationTier})` : ''} [spec: ${opts.replaySpecId}${opts.findingId ? `, finding: ${opts.findingId}` : ''}]`
      : [
          `Verdict · spec ${opts.replaySpecId} ${opts.status}:`,
          feedback?.assertionSummary?.observed ?? 'replay did not confirm',
          feedback?.assertionSummary?.expected
            ? `(expected ${feedback.assertionSummary.expected})`
            : '',
          feedback?.failedStepId ? `[step: ${feedback.failedStepId}]` : '',
          jqError ? `jq=${jqError}` : '',
        ]
          .filter(Boolean)
          .join(' ')
          .slice(0, 900)
    const row = this.post(run, {
      authorHandle: 'verifier',
      authorRole: 'verifier',
      kind: 'verdict',
      // Titles and replay text may quote markup, which the board refuses. Redact first: credential shapes key on raw quotes.
      body: encodeInertHtmlText(redact(body)),
      mentions: confirmed ? [] : COORDINATOR,
      sourceOrigins: opts.assignmentId ? { workerId: opts.assignmentId } : [],
      ...(opts.findingId ? { refFindingIds: [opts.findingId] } : {}),
    })
    // A refused verdict is not on the board, so the same verdict may be posted again.
    if (row) this.postedVerdicts.set(run.id, posted.add(key))
    return row
  }

  /** Deterministic @broker blocker for circuit-open / repeated 429 conditions. */
  postBrokerBlocker(run: Run, origin: string, status?: number): BoardMessageRow | null {
    const reason = status === 429 ? 'HTTP 429 rate limiting' : 'repeated 5xx/429 responses'
    return this.post(run, {
      authorHandle: 'broker',
      authorRole: 'system',
      kind: 'blocker',
      body: `Blocker · circuit open on ${boardHost(origin)} after ${reason}; further traffic to this origin is paused while healthy hosts continue.`,
      mentions: ['all'],
      sourceOrigins: [origin],
    })
  }

  postApprovalCard(
    run: Run,
    input: ApprovalPostTarget & { readonly rationale: string },
    secrets: readonly NamedSecret[],
  ): BoardMessageRow | null {
    const target = `${input.method.toUpperCase()} ${boardHost(input.origin)}${input.pathAndQuery}`
    return this.post(
      run,
      {
        authorHandle: 'broker',
        authorRole: 'system',
        kind: 'approval',
        body: `Approval required · Tier ${run.capabilityTier} ${target} — ${input.rationale.slice(0, 400)}`,
        mentions: COORDINATOR,
        refApprovalId: input.approvalId,
        sourceOrigins: [input.origin],
      },
      secrets,
    )
  }

  postApprovalResolution(
    run: Run,
    input: ApprovalPostTarget & { readonly decision: string },
    secrets: readonly NamedSecret[],
  ): void {
    this.post(
      run,
      {
        authorHandle: 'broker',
        authorRole: 'system',
        kind: 'status',
        body: `Tier-3 ${input.decision} · ${input.method.toUpperCase()} ${boardHost(input.origin)}${input.pathAndQuery}`,
        mentions: COORDINATOR,
        refApprovalId: input.approvalId,
        sourceOrigins: [input.origin],
      },
      secrets,
    )
  }

  /** Release the run's verdict dedupe set on run disposal. */
  cleanupRun(runId: string): void {
    this.postedVerdicts.delete(runId)
  }
}
