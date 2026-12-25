/** The production loopback proxy on the production exact-origin policy; `admit` judges every hop to `target`. */
import type { LoopbackProxyPolicy } from '../../src/server/boundary/egress/gateway.ts'
import { defaultEgressBoundary } from '../../src/server/boundary/egress/spi.ts'
import { exactOriginProxyPolicy } from '../../src/server/boundary/egress/wire-target.ts'

export const openExactOriginProxy = (target: URL, admit: LoopbackProxyPolicy['admitForward']) =>
  defaultEgressBoundary.createLoopbackProxy(exactOriginProxyPolicy(target, admit))
