/**
 * The spelling of one exact HTTP operation: what a source-registered route, a `kovo-board lead --route` and the Tier 3
 * intake all key on. An operation no single request can name (`* /x`, `ANY /x`, `GET /files/*`) is not exact.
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

/** Whether `method path` names one endpoint: a real HTTP method and a path (rooted or not) without a `*` segment. */
export const isExactOperation = (method: string, path: string): boolean =>
  isHttpMethod(method) && path !== '' && !path.split('/').some(s => s.startsWith('*'))
