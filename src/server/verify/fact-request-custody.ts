/**
 * Host custody of a recorded binary multipart upload (layer `verify`): the fact log keeps a content digest of each binary
 * part, and the bytes the broker sent are kept here, for the Plane-1 seal alone.
 *
 * Kept beside the frozen fact and keyed on it (a `WeakMap`, as `fact-response-custody.ts`), so no transcript, preview or
 * script view carries upload bytes: disposed with its run log.
 */
import type { RequestBinaryCustody } from '../boundary/transport/broker-request-custody.ts'
import type { HostExchangeFact } from '../host-fact-log.ts'

const FACT_REQUEST_BINARY = new WeakMap<Readonly<HostExchangeFact>, RequestBinaryCustody>()

/** Record the upload custody of `fact`'s own exchange as it lands (`undefined`: it sent no binary upload). */
export function recordFactRequestBinary(
  fact: Readonly<HostExchangeFact>,
  custody: RequestBinaryCustody | undefined,
): void {
  if (custody !== undefined) FACT_REQUEST_BINARY.set(fact, custody)
}

/** The upload custody recorded with `fact`, if any. */
export const factRequestBinaryOf = (
  fact: Readonly<HostExchangeFact> | undefined,
): RequestBinaryCustody | undefined =>
  fact === undefined ? undefined : FACT_REQUEST_BINARY.get(fact)
