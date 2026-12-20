import type { Ledger, User } from './db'

export function canReadLedger(user: User, ledger: Ledger): boolean {
  if (ledger.tenantId === user.tenantId) return true
  return ledger.collaborators.some(c => c.userId === user.id)
}
