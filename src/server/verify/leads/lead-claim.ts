/** What a sealed rejected attempt claims, and the two keys the lead files compare claims by (`layer: verify`, pure). */
import { assertNever } from '../../../shared/run-status.ts'
import type { BrowserExecution } from '../../kernel/causal/adapters/browser-exec-parity.ts'
import type { PublicServeBearing } from '../coding-prove/oracle-spec-row-helpers.ts'
import { publicServeBearingOf, routeEffectPlaneOf } from '../coding-prove/prove-oracle-routing.ts'
import {
  factScopeOf,
  settledQuestionOf,
  type FactScope,
  type SettledQuestion,
} from '../policy-corroboration/verdict-facts-shared.ts'
import { kisOracleIdentityOf, type KernelInputSnapshotV1 } from '../replay/kernel-input-snapshot.ts'
import {
  nonCodecClaimOf,
  sealedOracleOf,
  type NonCodecClaim,
} from '../replay/kis-host-gap-capsule.ts'

/**
 * The claim of one attempt. A script that ran in a browser is a claim of its own for each way the script came in: a page
 * that leaves out a script in its address says nothing of a stored one. Every other claim is the one its capsule is
 * sealed under. So is a browser round that kept no kernel request: nothing recorded says where its script came from, and
 * it speaks for no attempt that does say.
 */
export type LeadClaim =
  | { readonly kind: 'script_execution'; readonly source: BrowserExecution['kind'] }
  | { readonly kind: 'sealed'; readonly claim: NonCodecClaim }

/** The family every script claim is stored under, whatever its source. */
const SCRIPT_FAMILY = 'browser_exec'

export function leadClaimOf(s: KernelInputSnapshotV1): LeadClaim {
  return s.causal?.family === SCRIPT_FAMILY
    ? { kind: 'script_execution', source: s.causal.sinkCustody.execution.kind }
    : { kind: 'sealed', claim: nonCodecClaimOf(kisOracleIdentityOf(s)) }
}

/**
 * The name a lead of this claim is stored under, and the one its reviewer's facts carry. It leaves out where a script came
 * from, so nothing is decided on it: ask one of the questions below.
 */
export function storedNameOf(claim: LeadClaim): string {
  switch (claim.kind) {
    case 'script_execution':
      return SCRIPT_FAMILY
    case 'sealed':
      return sealedOracleOf(claim.claim)
    default:
      return assertNever(claim, 'LeadClaim')
  }
}

declare const claimOnOperation: unique symbol
/** One claim on one operation: whether a rejection speaks about an attempt. */
export type ClaimOnOperation = string & { readonly [claimOnOperation]: true }
export const claimOnOperationOf = (op: string, claim: LeadClaim): ClaimOnOperation =>
  JSON.stringify([op, claim]) as ClaimOnOperation

declare const storedLeadOnOperation: unique symbol
/**
 * One stored lead name on one operation: whether two attempts belong to the same lead. The database finds a lead by this
 * name, so the four script sources share one.
 */
export type StoredLeadOnOperation = string & { readonly [storedLeadOnOperation]: true }
export const storedLeadOnOperationOf = (op: string, claim: LeadClaim): StoredLeadOnOperation =>
  JSON.stringify([op, storedNameOf(claim)]) as StoredLeadOnOperation

/** A lead stored under `name` claims a script that ran: its sealed rounds alone say where the script came from. */
export const isScriptLeadName = (name: string): boolean => name === SCRIPT_FAMILY

/** Whether the claim is reviewed as an access-control question. */
export const claimScopeOf = (claim: LeadClaim): FactScope => factScopeOf(storedNameOf(claim))

/** The claim is of access control, and its effect shows in the state of the application. */
export const claimsAccessOverState = (claim: LeadClaim): boolean =>
  claimScopeOf(claim) === 'access_control' && routeEffectPlaneOf(storedNameOf(claim)) === 'state'

/** The question a review of the claim settles. */
export const questionOfClaim = (claim: LeadClaim): SettledQuestion =>
  settledQuestionOf(storedNameOf(claim))

/** Whether a public answer refutes the claim. */
export const publicServeBearingOfClaim = (claim: LeadClaim): PublicServeBearing =>
  publicServeBearingOf(storedNameOf(claim))

/** The claim is reviewed as an access-control question. */
export const isAccessControlCapsule = (s: KernelInputSnapshotV1): boolean =>
  claimScopeOf(leadClaimOf(s)) === 'access_control'

/** The claim that an operation answers a caller who never signed in. */
export function claimsMissingAuthentication(s: KernelInputSnapshotV1): boolean {
  const claim = leadClaimOf(s)
  return (
    claim.kind === 'sealed' &&
    claim.claim.kind === 'route' &&
    claim.claim.sealedAs === 'missing_authentication'
  )
}
