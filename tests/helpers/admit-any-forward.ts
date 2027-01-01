/** `LoopbackProxyPolicy.admitForward` of a gateway test whose subject is another check: every validated hop may dial. */
import type { LoopbackProxyPolicy } from '../../src/server/boundary/egress/gateway.ts'

export const admitAnyForward: LoopbackProxyPolicy['admitForward'] = async () => undefined

/** `labTargetOrigin` of a proxy under test that dials no scan target of a local lab. */
export const noLabTarget = (): boolean => false
