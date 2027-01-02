/**
 * Which operation a committed finding proved, and what it leaves to argue there: one identity for the finding sink, the
 * live ledger, a resumed run's read-back and the lead selector. Pure, synchronous, zero I/O (it takes only types from the
 * selector: no runtime cycle).
 */
import {
  canonicalLeadOperationKey,
  confirmedOperationKeyCovers,
  type LeadOperationKey,
} from '../../core/url/lead-operation-key.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  browserExecVulnClassOf,
  type BrowserExecVulnClass,
} from '../coding-prove/prove-causal-browser-exec-producer.ts'
import { settlesReviewOf } from '../policy-corroboration/verdict-facts-shared.ts'
import type { LeadOperation, LedgerOperation } from './lead-admission.ts'
import { storedNameOf, type LeadClaim } from './lead-claim.ts'

/** Lead origin identity (trailing slashes dropped, lower-cased). */
export const leadOrigin = (origin: string): string =>
  origin.trim().replace(/\/+$/, '').toLowerCase()

/** The request target of a committed receipt: `method` is the recorded wire verb (`WS` for a conversation). */
interface ProvedTarget {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
}

/** A ledger entry read from a receipt target: its key is the one the store asks the run's leads with. */
interface ProvedOperation extends LedgerOperation {
  readonly operationKey: LeadOperationKey
}

/** THE ledger entry of a receipt target, for the finding sink, the live ledger and a resumed run's read-back alike. */
export const provedOperationOf = (
  { origin, method, pathAndQuery }: ProvedTarget,
  opId: string | undefined,
  vulnClass: string,
): ProvedOperation => ({
  origin: leadOrigin(origin),
  operationKey: canonicalLeadOperationKey(method, pathAndQuery, opId),
  vulnClass,
})

type ScriptSource = Extract<LeadClaim, { readonly kind: 'script_execution' }>['source']

/** Whether a finding of this class proved a script that came in by `source`. */
function provesSource(proved: BrowserExecVulnClass, source: ScriptSource): boolean {
  switch (proved) {
    case 'xss_stored':
      return source === 'stored'
    case 'xss_reflected':
      return source === 'reflected'
    // A finding on a script in a message from another site is stored under this class too.
    case 'xss_dom':
      return source === 'dom' || source === 'cross_origin_message'
    default:
      return assertNever(proved, 'BrowserExecVulnClass')
  }
}

/** What the class of a finding says of the way its script came in. */
type ProvedSource =
  | { readonly kind: 'recorded'; readonly proved: BrowserExecVulnClass }
  /** Another name of the family, such as `browser_exec` from an old row without a receipt. */
  | { readonly kind: 'source_not_recorded' }

function provedSourceOf(vulnClass: string): ProvedSource {
  const proved = browserExecVulnClassOf(vulnClass)
  return proved === null ? { kind: 'source_not_recorded' } : { kind: 'recorded', proved }
}

/**
 * Whether a finding of `vulnClass` leaves nothing to argue for `claim` on its operation. A stored script and one in the
 * address are two inputs with two repairs, so a script claim is settled only by a finding on a script that came in the
 * same way. A finding that does not say how settles each of them.
 */
export function settlesClaim(vulnClass: string, claim: LeadClaim): boolean {
  if (!settlesReviewOf(vulnClass, storedNameOf(claim))) return false
  switch (claim.kind) {
    case 'sealed':
      return true
    case 'script_execution': {
      const source = provedSourceOf(vulnClass)
      switch (source.kind) {
        case 'recorded':
          return provesSource(source.proved, claim.source)
        case 'source_not_recorded':
          return true
        default:
          return assertNever(source, 'ProvedSource')
      }
    }
    default:
      return assertNever(claim, 'LeadClaim')
  }
}

/** The finding leaves nothing to argue for `claim` on the operation: same operation, and its class settles the claim. */
export const confirmationCovers = (
  c: LedgerOperation,
  operation: LeadOperation,
  claim: LeadClaim,
): boolean =>
  c.origin === operation.origin &&
  confirmedOperationKeyCovers(c.operationKey, operation.operationKey) &&
  settlesClaim(c.vulnClass, claim)
