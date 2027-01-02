/** Which HTTP method may address an action instead of a record. Pure, zero I/O. */
import { canonicalMethod, isSafeMethod } from './method-semantics.ts'

/**
 * RFC 9110 section 9.3.3: a POST has its target process the content as the target sees fit, so the target may be an action
 * (`POST /share/7`). PUT and DELETE (sections 9.3.4, 9.3.5) and PATCH (RFC 5789) act on the state of the target itself. An
 * unknown or extension method may do either (fail closed).
 */
export function mayTargetAction(method: unknown): boolean {
  switch (canonicalMethod(method)) {
    case 'PUT':
    case 'PATCH':
    case 'DELETE':
      return false
    default:
      return !isSafeMethod(method)
  }
}

/** RFC 9110 section 9.3.5: the request asks to remove the association of the target with its functionality, never to add one. */
export const removesTarget = (method: unknown): boolean => canonicalMethod(method) === 'DELETE'
