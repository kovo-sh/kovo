/** Narrows observed denials to the paired arm by assertion, never by filtering: an unpaired one fails the caller's test. */
import assert from 'node:assert/strict'
import type {
  CaseObservedDenial,
  CaseObservedExchange,
} from '../../src/server/verify/policy-corroboration/case-file.ts'
import type {
  RouteDenialFact,
  SiblingDenialFact,
} from '../../src/server/verify/policy-corroboration/sibling-facts.ts'

export const pairedDenials = (denials: readonly SiblingDenialFact[]): readonly RouteDenialFact[] =>
  denials.map(d => {
    assert.ok(d.kind !== 'unpaired_denial', `${d.method} ${d.routeTemplate} has no served side`)
    assert.ok(d.kind !== 'redirect_denial', `${d.method} ${d.routeTemplate} was redirected`)
    return d
  })

export function servedSideOf({ operation, served }: CaseObservedDenial): CaseObservedExchange {
  assert.ok(served !== 'none', `${operation} has no served side`)
  return served
}
