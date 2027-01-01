/**
 * Whether two spelled paths are one route of the app: the same template, never one template read as a wildcard over the
 * other. `/path/:id` and `/path/batch` are two routes, so a verdict on one says nothing of the other. Nothing here knows
 * whether `batch` is a route word or a value sent for `:id`, so it fails closed: only an id-shaped segment folds
 * (`LeadRouteReader` reads the declared routes). A leaf: it imports no board module.
 */
import { matchesTemplate } from '../../core/url/route-shape.ts'
import {
  isPlaceholderSegment,
  routeSegmentOf,
  toCanonicalRouteTemplate,
  type CanonicalRouteTemplate,
} from '../../core/url/route-template.ts'

/** A route as source or a spec declares it, its parameter names erased (`:id`, `*`): compared by equality alone. */
type NormalizedTemplatePath = CanonicalRouteTemplate

declare const concreteWirePathBrand: unique symbol

/** The path of a request, its ids as sent or already folded to `:id`. Never a {@link NormalizedTemplatePath}. */
type ConcreteWirePath = string & { readonly [concreteWirePathBrand]: true }

const templateOf = (path: string): NormalizedTemplatePath =>
  toCanonicalRouteTemplate(path, { collapseConcreteIds: false, literalDigitBearingWords: true })

/** `null`: a parameter the host did not fold itself (`{orgId}`, `*`) shows that `path` is a template. */
const wirePathOf = (path: string): ConcreteWirePath | null =>
  path.split('/').some(s => s !== ':id' && isPlaceholderSegment(s))
    ? null
    : (path as ConcreteWirePath)

const isSameTemplate = (a: NormalizedTemplatePath, b: NormalizedTemplatePath): boolean => a === b

/** Whether two paths are spellings of one template (`/docs/{slug}` is `/docs/:id`, never `/docs/index`). */
export const isSameTemplatePath = (a: string, b: string): boolean =>
  isSameTemplate(templateOf(a), templateOf(b))

/** Whether a request's path is one of `template`, its id-shaped segments read as values. */
const isWirePathOf = (template: NormalizedTemplatePath, wire: ConcreteWirePath): boolean =>
  isSameTemplate(template, toCanonicalRouteTemplate(wire, { literalDigitBearingWords: true }))

/** Whether the catch-all ending `route` (`/auth/[...rest]`) takes the request; read as spelled, as `[[...rest]]` may be empty. */
const catchAllTakes = (route: string, wire: ConcreteWirePath): boolean =>
  routeSegmentOf(route.split('/').at(-1) ?? '').kind === 'catch_all' && matchesTemplate(route, wire)

/**
 * Whether `recorded` (the path of a request or of a recorded operation) is on `route`. Either may be spelled with a
 * request's ids (`/orders/42`); only a catch-all that `route` itself declares takes other literal words.
 */
export function isOnExactTemplate(route: string, recorded: string): boolean {
  const [declared, answered] = [templateOf(route), templateOf(recorded)]
  if (isSameTemplate(declared, answered)) return true
  const [named, sent] = [wirePathOf(route), wirePathOf(recorded)]
  return (
    (sent !== null && (isWirePathOf(declared, sent) || catchAllTakes(route, sent))) ||
    (named !== null && isWirePathOf(answered, named))
  )
}
