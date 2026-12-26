/** The one test factory of a `kovo.ws` handle resolver: `swap` (default: identity) applied alike to every carrier. */
import type { JsonText } from '../../src/server/verify/coding-prove/prove-handle-subst.ts'
import type { WsHandleResolver } from '../../src/server/verify/coding-prove/prove-ws-external.ts'

export const wsResolver = (swap: (text: string) => string = t => t): WsHandleResolver => ({
  text: swap,
  jsonText: t => swap(t) as JsonText,
})
