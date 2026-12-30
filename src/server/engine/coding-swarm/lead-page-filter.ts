/**
 * Which operation a lead on a page script or a read names. `GET /page.php?view=edit&sort=name` may spell a handler
 * (`view=edit`) and a filter of it (`sort=name`), and the URL alone does not tell them apart. A pair names a handler when source or a
 * spec declared it, or when a script's value is a path (`?modname=Billing/View.php` names a file); any other is a filter, so a
 * confirmation or a wire row of the page without it is still about the lead. An undeclared pair may still be a handler
 * nobody declared (`?action=export`), so one that names another handler of the script is not (`leadRouteFor`).
 */
import { isQueryVariant, mayHoldFilters } from '../../core/coverage/operation-identity.ts'
import type { RunSurfaceLedger } from '../../core/coverage/run-surface-ledger.ts'
import { isScriptEntry } from '../../core/http/request-dispatch-identity.ts'
import { operationPartsOf, type CanonicalOperationKey } from '../../core/url/lead-operation-key.ts'
import { serializeOperationKey } from '../../protocol/operation-key-serializer.ts'

/** The run's declared query variants. */
export type DeclaredVariants = Pick<RunSurfaceLedger, 'declaredPairsOf'>

/** `route` without the page filters nobody declared; a write to a REST path is returned as it is (`mayHoldFilters`). */
export function withoutPageFilters(
  route: CanonicalOperationKey,
  declared: DeclaredVariants,
): CanonicalOperationKey {
  const parts = operationPartsOf(route)
  const { method, template, dispatch, opId } = parts
  if (!isQueryVariant(parts) || !mayHoldFilters(parts)) return route
  const named = declared.declaredPairsOf(method, `${template}?${dispatch}`)
  const isFile = (pair: string) => isScriptEntry(template) && pair.includes('/')
  const kept = dispatch.split('&').filter(pair => isFile(pair) || named.has(pair))
  const query = kept.length === 0 ? '' : `?${kept.join('&')}`
  return serializeOperationKey(method, `${template}${query}`, opId, false)
}

/**
 * The operation a confirmation is boarded and deduplicated under: a REST read without its undeclared pairs, so one read
 * proved under two sort orders is one confirmation. A script keeps its own: one may name a handler nobody declared.
 */
export const confirmedRouteOf = (
  operation: CanonicalOperationKey,
  declared: DeclaredVariants,
): CanonicalOperationKey =>
  isScriptEntry(operationPartsOf(operation).template)
    ? operation
    : withoutPageFilters(operation, declared)

/**
 * `route` as `operation` is matched to it: without its page filters, unless that leaves the bare script while `operation`
 * names a handler of it. Such an operation is about the lead only when it sent the pairs the lead was posted with.
 */
export function leadRouteFor(
  route: CanonicalOperationKey,
  operation: CanonicalOperationKey,
  declared: DeclaredVariants,
): CanonicalOperationKey {
  const named = withoutPageFilters(route, declared)
  if (named === route || operationPartsOf(named).dispatch !== '') return named
  const sent = operationPartsOf(withoutPageFilters(operation, declared))
  return sent.dispatch === '' ? named : route
}
