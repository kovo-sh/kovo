import type {
  OperatorSeverityOverride,
  OperatorTriage,
  OperatorTriageStatus,
} from '../../../actions-triage.ts'
import type { TagTone } from '../display.tsx'
import type { FindingRow } from '../model.ts'

export type FindingWithTriage = FindingRow & { operatorTriage?: OperatorTriage | null }

export interface TriageStatusOption {
  value: OperatorTriageStatus
  label: string
  short: string
  tone: TagTone
}

/** Operator triage statuses in menu order; the first entry (`open`) is the fallback for unknown statuses. */
export const TRIAGE_STATUS_OPTIONS: readonly TriageStatusOption[] = [
  { value: 'open', label: 'Open', short: 'Open', tone: 'default' },
  { value: 'accepted_risk', label: 'Accepted risk', short: 'Accepted risk', tone: 'solid' },
  { value: 'false_positive', label: 'False positive', short: 'False positive', tone: 'warn' },
  { value: 'fixed', label: 'Fixed', short: 'Fixed', tone: 'solid' },
  {
    value: 'confirmed_by_operator',
    label: 'Confirmed by operator',
    short: 'Confirmed (op)',
    tone: 'accent',
  },
]

export function getTriageStatusMeta(
  status: OperatorTriageStatus | string | undefined,
): TriageStatusOption {
  return TRIAGE_STATUS_OPTIONS.find(o => o.value === status) ?? TRIAGE_STATUS_OPTIONS[0]!
}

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
