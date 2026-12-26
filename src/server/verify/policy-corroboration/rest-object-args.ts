/**
 * The arguments that name a REST request's object. The codec keeps only object, form and multipart fields in `args`, so an
 * array, XML or undecodable body would otherwise look like an empty request, and two different ones like the same
 * object. Pure: zero I/O.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { DecodedRequest } from '../../protocol/operation-types.ts'

/** The slot a JSON array or scalar root is compared under; never a decoded field of its own. */
const DOCUMENT_SLOT = '$body'

/** `null`: the body was not read, so the request names no provable object (fail closed). */
export function restObjectArgs(
  decoded: Extract<DecodedRequest, { readonly transport: 'rest' }>,
): Readonly<Record<string, unknown>> | null {
  const { args, bodyRead } = decoded
  switch (bodyRead.kind) {
    case 'none':
    case 'fields':
      return args
    case 'document':
      return { ...args, [DOCUMENT_SLOT]: bodyRead.value }
    case 'unread':
      return null
    default:
      return assertNever(bodyRead, 'RestBodyRead')
  }
}
