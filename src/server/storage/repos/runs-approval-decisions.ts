/**
 * Automatic Tier-3 decisions for the `RunsRepository` facade (`./runs.ts`): each one is a run event, and never an
 * authorization source (see `approval-judge.ts` `authorizeStateChange`).
 */
import { and, asc, eq, inArray } from 'drizzle-orm'
import type { ApprovalDecidedBy, ApprovalRiskLevel } from '../../core/ports/storage-upward.ts'
import { clipHidden, hiddenText, hideSecrets } from '../../core/redact/hidden-text.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import { events } from '../schema.ts'
import type { Assignment, DbSession, Run } from '../store-session.ts'

export interface AutoApprovalDecisionInput {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly personaHandle: string | null
  readonly rationale: string
  readonly decision: 'approved' | 'denied'
  readonly decidedBy: Exclude<ApprovalDecidedBy, 'operator'>
  readonly riskLevel: ApprovalRiskLevel
  readonly policyNote: string
  readonly secrets: readonly NamedSecret[]
}

const APPROVED = 'approval.auto_approved'
const DENIED = 'approval.auto_denied'

/** Records who decided what about one state-changing request, before the request leaves the broker. */
export function recordAutoApprovalAudit(
  session: DbSession,
  run: Run,
  assignment: Assignment,
  input: AutoApprovalDecisionInput,
): void {
  const approved = input.decision === 'approved'
  const method = input.method.toUpperCase()
  const pathAndQuery = hideSecrets(input.pathAndQuery, input.secrets)
  const how = approved ? 'auto-approved' : 'auto-denied'
  const verb = hideSecrets(method, input.secrets)
  const at = hideSecrets(input.origin, [])
  session.event(
    run.id,
    approved ? APPROVED : DENIED,
    // kovo-cap: render:event-message path preview (the whole path is in the event detail)
    hiddenText`Tier 3 probe ${how} (${input.decidedBy}) for ${verb} ${at}${clipHidden(pathAndQuery, 80)}.`,
    {
      assignmentId: assignment.id,
      scopeRevision: run.scopeRevision,
      origin: input.origin,
      method,
      pathAndQuery,
      personaHandle: input.personaHandle,
      decidedBy: input.decidedBy,
      riskLevel: input.riskLevel,
      rationale: redact(input.rationale, input.secrets),
      policyNote: redact(input.policyNote, input.secrets),
    },
  )
}

/** The run's automatic decisions, oldest first, for the run detail (`kovo runs inspect` lists them). */
export function autoApprovalDecisionsOf(session: DbSession, runId: string) {
  const rows = session.db
    .select({ id: events.id, kind: events.kind, detail: events.detail, at: events.createdAt })
    .from(events)
    .where(and(eq(events.runId, runId), inArray(events.kind, [APPROVED, DENIED])))
    .orderBy(asc(events.id))
    .all()
  return rows.map(({ id, kind, detail, at }) => {
    const text = (key: string): string | null => {
      const value = detail?.[key]
      return typeof value === 'string' ? value : null
    }
    return {
      id: String(id),
      status: kind === APPROVED ? ('approved' as const) : ('denied' as const),
      origin: text('origin') ?? '',
      method: text('method') ?? '',
      // Events of an older Kovo name the path only in their message.
      pathAndQuery: text('pathAndQuery') ?? '',
      personaHandle: text('personaHandle'),
      decidedBy: text('decidedBy'),
      riskLevel: text('riskLevel'),
      policyNote: text('policyNote'),
      decidedAt: at,
    }
  })
}
