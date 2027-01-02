/**
 * FP-37 sender identity of one sealed request beyond its cookies (pure kernel support): the attested actor and every
 * non-cookie credential it sent, as the header plane recorded it and as broker custody sealed it (run-scoped HMACs; the
 * live recorder scrubs a vault credential off the headers). Cookies are left out because an app may rotate them, and so
 * are anti-forgery headers, which change per request.
 */
import { isNonCredentialShapingHeader } from '../../core/http/credential-headers.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { credentialHeaderEntries } from './request-credentials.ts'

export function senderIdentity(fact: FactExchange): string {
  const headers = credentialHeaderEntries(fact)
    .map(([name, value]) => [name.trim().toLowerCase(), value.trim()] as const)
    .filter(([name]) => name !== 'cookie')
  const atoms = (fact.wireAuthCustody?.wireCredentialAtoms ?? [])
    .filter(a => a.carrier !== 'cookie' && !isNonCredentialShapingHeader(a.name))
    .map(a => JSON.stringify([a.carrier, a.name, a.valueHmac]))
    .sort()
  return JSON.stringify([fact.canonicalActor, headers, atoms])
}
