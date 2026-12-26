/** Runtime contract of the Tier 2 lead selection (`layer: verify`). */
import { defineContract, post } from '../../core/contracts/index.ts'
import type { WireLeadSelection } from './lead-admission.ts'

const VETO_DISJOINT = defineContract('verify.leads.veto_disjoint_from_admitted', 'hard_abort')

/** `selection`, once no (operation, oracle) it admits a lead for is also vetoed: a veto would silence its own lead. */
export function vetoDisjointSelection(selection: WireLeadSelection): WireLeadSelection {
  const { leads, wireVetoes } = selection
  const claimOf = (op: { origin: string; operationKey: string }, oracle: string): string =>
    JSON.stringify([op.origin, op.operationKey, oracle])
  const admitted = new Set(leads.map(lead => claimOf(lead, lead.oracle)))
  const overlaps = wireVetoes.filter(veto => admitted.has(claimOf(veto, veto.vulnClass))).length
  post(VETO_DISJOINT, overlaps === 0, {
    overlaps,
    leads: leads.length,
    vetoes: wireVetoes.length,
  })
  return selection
}
