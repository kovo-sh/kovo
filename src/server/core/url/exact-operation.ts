/**
 * The spelling of one exact HTTP operation: what a source-registered route, a `kovo-board lead --route` and the Tier 3
 * intake all key on. An operation no single request can name (`* /x`, `ANY /x`, `GET /files/*`) is not exact.
 */
import { METHODS } from 'node:http'
import { placeholderName } from './route-template.ts'

/** `path` with every whole-segment parameter (`placeholderName`) spelled `:name`; other segments stay verbatim. */
export const canonicalParamsOf = (path: string): string =>
  path
    .split('/')
    .map(segment => {
      const name = placeholderName(segment)
      return name === undefined ? segment : `:${name}`
    })
    .join('/')

/** Whether `method` is one upper-case HTTP method token (never `*` or `ANY`). */
export const isHttpMethod = (method: string): boolean => METHODS.includes(method)

/** Whether `method path` names one endpoint: a real HTTP method and a rooted path without a `*` wildcard segment. */
export const isExactOperation = (method: string, path: string): boolean =>
  isHttpMethod(method) && path.startsWith('/') && !path.split('/').some(s => s.startsWith('*'))
