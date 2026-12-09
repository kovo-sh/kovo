import type { OperatorSeverityOverride, OperatorTriageStatus } from '../../../actions-triage.ts'
import type { FindingWithTriage } from './findings.tsx'

/** Operator triage form value, reconciled against the saved triage by `useServerDraft`. */
export interface TriageDraft {
  status: OperatorTriageStatus
  severityOverride: OperatorSeverityOverride | null
  notes: string
}

export function savedTriageDraft(f: Pick<FindingWithTriage, 'operatorTriage'>): TriageDraft {
  const t = f.operatorTriage ?? null
  return {
    status: t?.status ?? 'open',
    severityOverride: t?.severityOverride ?? null,
    notes: t?.notes ?? '',
  }
}

/** Whitespace-only note edits are not an unsaved change (the Save button stays idle). */
export function triageDraftEquals(a: TriageDraft, b: TriageDraft): boolean {
  return (
    a.status === b.status &&
    a.severityOverride === b.severityOverride &&
    a.notes.trim() === b.notes.trim()
  )
}
