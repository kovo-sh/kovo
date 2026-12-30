/** Which HTTP method may address an action instead of a record. Pure, zero I/O. */
import { canonicalMethod } from './method-semantics.ts'

/**
 * RFC 9110 section 9.3.3: a POST has its target process the content as the target sees fit, so the target may be an action
 * (`POST /share/7`). PUT and DELETE (sections 9.3.4, 9.3.5) and PATCH (RFC 5789) act on the state of the target itself.
 */
export const mayTargetAction = (method: unknown): boolean => canonicalMethod(method) === 'POST'
