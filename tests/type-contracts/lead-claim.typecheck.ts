/**
 * The two keys of the lead selector cannot be swapped, and a claim is no plain text (type-only; never executed, never a
 * `node --test` file). Every `@ts-expect-error` pins one hole; each sits beside a positive control.
 */
import type { StoredFindingId } from '../../src/server/core/ids/finding-id.ts'
import type { CanonicalOperationKey } from '../../src/server/protocol/operation-key-serializer.ts'
import type { Store } from '../../src/server/store.ts'
import type {
  confirmationCovers,
  provedOperationOf,
  settlesClaim,
} from '../../src/server/verify/leads/confirmed-operation.ts'
import type { LedgerOperation } from '../../src/server/verify/leads/lead-admission.ts'
import type {
  ClaimOnOperation,
  claimOnOperationOf,
  claimsAccessOverState,
  claimScopeOf,
  LeadClaim,
  publicServeBearingOfClaim,
  questionOfClaim,
  storedNameOf,
  StoredLeadOnOperation,
  storedLeadOnOperationOf,
} from '../../src/server/verify/leads/lead-claim.ts'

declare const refutes: typeof claimOnOperationOf
declare const names: typeof storedLeadOnOperationOf
declare const closed: (claim: never) => never

const stored: LeadClaim = { kind: 'script_execution', source: 'stored' }
export const spoken: ClaimOnOperation = refutes('GET /posts/:id', stored)
export const kept: StoredLeadOnOperation = names('GET /posts/:id', stored)

// @ts-expect-error a stored lead name does not say whom a rejection speaks for
export const swappedClaim: ClaimOnOperation = kept
// @ts-expect-error a claim is not the name a lead is stored under
export const swappedLead: StoredLeadOnOperation = spoken
// @ts-expect-error only `claimOnOperationOf()` makes this key
export const textClaim: ClaimOnOperation = 'browser_exec'
// @ts-expect-error only `storedLeadOnOperationOf()` makes this key
export const textLead: StoredLeadOnOperation = 'browser_exec'

// @ts-expect-error a claim is a value, never the family's name
export const textAsClaim = refutes('GET /posts/:id', 'browser_exec')
// @ts-expect-error a stored lead is made from a claim, never from a name
export const textAsLead = names('GET /posts/:id', 'browser_exec')

// @ts-expect-error a script claim says where the script came from
export const sourceless: LeadClaim = { kind: 'script_execution' }
// @ts-expect-error the sources are a closed list
export const vague: LeadClaim = { kind: 'script_execution', source: 'unknown' }

// --- What a finding closes, and every question of a claim, is asked with the claim ---
declare const covers: typeof confirmationCovers
declare const settles: typeof settlesClaim
declare const proved: LedgerOperation
export const okCovers: boolean = covers(proved, proved, stored)
// @ts-expect-error the name of a lead does not say where its script came from
export const textCovers = covers(proved, proved, 'browser_exec')
export const okSettles: boolean = settles('xss_dom', stored)
// @ts-expect-error a finding settles a claim, never a name
export const textSettles = settles('xss_dom', 'browser_exec')

// --- The store closes leads with the operation a finding proved, never with an inventory template or plain text ---
declare const store: Store
declare const provedOf: typeof provedOperationOf
declare const byFinding: StoredFindingId
declare const template: CanonicalOperationKey
declare const plain: string
const target = { origin: 'origin', method: 'POST', pathAndQuery: '/index.php?action=edit' }
const { operationKey: provedKey } = provedOf(target, undefined, 'bola')
const all = (): boolean => true
store.supersedeVerificationLeadByOperation('run', 'origin', provedKey, byFinding, all)
// @ts-expect-error a key made from an inventory template may name no action, or another spelling
store.supersedeVerificationLeadByOperation('run', 'origin', template, byFinding, all)
// @ts-expect-error plain text does not say what a finding proved
store.supersedeVerificationLeadByOperation('run', 'origin', plain, byFinding, all)

declare const overState: typeof claimsAccessOverState
declare const scope: typeof claimScopeOf
declare const question: typeof questionOfClaim
declare const bearing: typeof publicServeBearingOfClaim
declare const nameOf: typeof storedNameOf
export const asked = [
  overState(stored),
  scope(stored),
  question(stored),
  bearing(stored),
  nameOf(stored),
]
// @ts-expect-error asked of a claim
export const textOverState = overState('browser_exec')
// @ts-expect-error asked of a claim
export const textScope = scope('browser_exec')
// @ts-expect-error asked of a claim
export const textQuestion = question('browser_exec')
// @ts-expect-error asked of a claim
export const textBearing = bearing('browser_exec')
// @ts-expect-error asked of a claim
export const textName = nameOf('browser_exec')

export function whole(claim: LeadClaim): string {
  switch (claim.kind) {
    case 'script_execution':
      return claim.source
    case 'sealed':
      return claim.claim.kind
    default:
      return closed(claim)
  }
}
export function partial(claim: LeadClaim): string {
  switch (claim.kind) {
    case 'sealed':
      return claim.claim.kind
    default:
      // @ts-expect-error the script sources are left out
      return closed(claim)
  }
}
