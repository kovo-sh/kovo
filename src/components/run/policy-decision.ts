import type { QueueItem } from './model.ts'

/** How the approval policy settled a request; `null` when a person decided it, or it was never settled. */
export function policyDecisionOf(it: QueueItem): 'allowed' | 'denied' | null {
  if (it.kind !== 'approval' || !(it.ap.decidedBy ?? '').startsWith('auto')) return null
  if (it.ap.status === 'approved') return 'allowed'
  return it.ap.status === 'denied' ? 'denied' : null
}
