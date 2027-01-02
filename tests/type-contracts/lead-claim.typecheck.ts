/**
 * The two keys of the lead selector cannot be swapped, and a claim is no plain text (type-only; never executed, never a
 * `node --test` file). Every `@ts-expect-error` pins one hole; each sits beside a positive control.
 */
import type {
  ClaimOnOperation,
  claimOnOperationOf,
  LeadClaim,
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
