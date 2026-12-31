/**
 * The spelling of one exact HTTP operation: what a source-registered route, a `kovo-board lead --route` and the Tier 3
 * intake all key on. A catch-all below a literal segment (`GET /files/*`) is one declared route, so it is exact; a method no
 * request carries (`* /x`, `ANY /x`) and a wildcard over the whole site (`GET /*`) are not.
 */
import { METHODS } from 'node:http'
import { placeholderName, routeSegmentOf } from './route-template.ts'

/**
 * `path` with every whole-segment parameter (`placeholderName`) spelled `:name`, a catch-all `:name+` (one segment or more)
 * or `:name*` (none or more); other segments stay verbatim.
 */
export const canonicalParamsOf = (path: string): string =>
  path
    .split('/')
    .map(segment => {
      const name = placeholderName(segment)
      if (name === undefined) return segment
      const read = routeSegmentOf(segment)
      return `:${name}${read.kind !== 'catch_all' ? '' : read.min === 0 ? '*' : '+'}`
    })
    .join('/')

/** Whether `method` is one upper-case HTTP method token (never `*` or `ANY`). */
export const isHttpMethod = (method: string): boolean => METHODS.includes(method)

/** Whether every `*` segment of `path` is the one that ends it, below some literal segment. */
function endsAnyWildcardBelowLiteral(path: string): boolean {
  const segments = path.split('/').filter(Boolean)
  const at = segments.findIndex(s => s.startsWith('*'))
  if (at < 0) return true
  return (
    at === segments.length - 1 &&
    segments.slice(0, at).some(s => routeSegmentOf(s).kind === 'literal')
  )
}

/** Whether `method path` names one endpoint: a real HTTP method and a path (rooted or not) that is no site-wide wildcard. */
export const isExactOperation = (method: string, path: string): boolean =>
  isHttpMethod(method) && path !== '' && endsAnyWildcardBelowLiteral(path)
