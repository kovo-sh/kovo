/**
 * Which operation a lead on a page script names. `GET /page.php?view=edit&sort=name` may spell a handler (`view=edit`)
 * and a filter of it (`sort=name`), and the URL alone does not tell them apart. A pair names a handler when source or a
 * spec declared it, or when its value is a path (`?modname=Billing/View.php` names a file); any other is a filter, so a
 * confirmation or a wire row of the page without it is still about the lead. An undeclared pair may still be a handler
 * nobody declared (`?action=export`), so one that names another handler of the script is not (`leadRouteFor`).
 */
import { isQueryVariant } from '../../core/coverage/operation-identity.ts'
import type { RunSurfaceLedger } from '../../core/coverage/run-surface-ledger.ts'
import { isScriptEntry } from '../../core/http/request-dispatch-identity.ts'
import { operationPartsOf, type CanonicalOperationKey } from '../../core/url/lead-operation-key.ts'
import { serializeOperationKey } from '../../protocol/operation-key-serializer.ts'

/** The run's declared query variants. */
export type DeclaredVariants = Pick<RunSurfaceLedger, 'declaredPairsOf'>

/** `route` without the page filters nobody declared; any route but a page script's is returned as it is. */
export function withoutPageFilters(
  route: CanonicalOperationKey,
  declared: DeclaredVariants,
): CanonicalOperationKey {
  const parts = operationPartsOf(route)
  const { method, template, dispatch, opId } = parts
  if (!isQueryVariant(parts) || !isScriptEntry(template)) return route
  const named = declared.declaredPairsOf(method, `${template}?${dispatch}`)
  const kept = dispatch.split('&').filter(pair => pair.includes('/') || named.has(pair))
  const query = kept.length === 0 ? '' : `?${kept.join('&')}`
  return serializeOperationKey(method, `${template}${query}`, opId, false)
}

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
