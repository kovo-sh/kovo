import {
  type SentRequestHeaders,
  sentHeaderFields,
} from '../../src/server/core/http/header-planes.ts'

/** A real broker exchange as the kernel's fact log takes it: its sent headers as a plain record. */
export const kernelExchangeOf = <T extends { readonly reqHeaders: SentRequestHeaders }>(ex: T) => ({
  ...ex,
  reqHeaders: sentHeaderFields(ex.reqHeaders),
})
