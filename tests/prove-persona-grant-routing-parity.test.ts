/**
 * Every grant -> prove-persona projection binds the same vault routing attestation, so an anonymous / lower-tier
 * replay settles identically at live confirmation and at Verify-Fix / Gate-6 retest.
 *
 * Covers both failure paths of the shared persona-routing contract (`CodingProvePersonaInfo.routingHeaders`, now
 * required and projected only through `grantProvePersonaAttestationsOf`):
 * - pmr-33858ce202eb: the retest projection (`provePersonasOfGrant`) dropped the routing attestation, so the retest
 *   anonymous control lost the operator routing header that the live seam kept.
 * - pmr-3071e4896d40: a header-auth persona's primary credential under a non-keyword name must never ride the
 *   anonymous control, whichever projection bound the persona.
 */
import { custodyHeaderMap } from '../src/server/boundary/custody/vault-bundle.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { WireCredentialProvenance } from '../src/server/core/ports/kernel-host-ports.ts'
import { resolvePersonas } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { probeAnonReplayHeaders } from '../src/server/verify/coding-prove/prove-anon-replay-headers.ts'
import type {
  CodingProvePersonaInfo,
  ProveHostCore,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import { provePersonasOfGrant } from '../src/server/verify/replay/replay-prove-retest.ts'

const ROUTING = 'X-Platform-Tenant'
const CREDENTIAL = 'X-Customer-Ref'
const ORIGIN = 'http://127.0.0.1:9'

const admin: ResolvedPersona = {
  id: 'p-admin',
  handle: 'admin',
  roleLabel: 'admin',
  tenantRef: 'default',
  originAllowlist: [ORIGIN],
  authKind: 'header',
  headerName: CREDENTIAL,
  // Short and non-keyword-named: neither a redaction needle nor a credential-name match.
  secret: 'c7',
  canaryMarkers: [],
  extraHeaders: custodyHeaderMap({ [ROUTING]: 'default' }),
}
const grantPersonas = new Map([['admin', admin]])

const liveProjection = (): CodingProvePersonaInfo[] =>
  resolvePersonas({
    principals: [
      {
        id: 'admin',
        tenantId: 'default',
        role: 'admin',
        privilegeTier: 'admin',
        originAllowlist: [ORIGIN],
      },
    ],
    swarmRuntime: { personas: grantPersonas },
  } as unknown as Parameters<typeof resolvePersonas>[0]).prove

const provenance: WireCredentialProvenance = {
  authenticated: true,
  source: 'persona_vault',
  sources: ['persona_vault'],
  personaHandle: 'admin',
  session: null,
  headerNames: ['x-customer-ref', 'x-platform-tenant'],
  cookieNames: [],
  vaultCookieNames: [],
  jarCookieNames: [],
  vaultHeaderNames: ['x-customer-ref', 'x-platform-tenant'],
  callerAuthHeaderNames: [],
  authMutated: false,
}

/** A prove-host core over `personas` whose fact log holds one broker-attested probe by `admin`. */
function coreWithProbe(personas: readonly CodingProvePersonaInfo[]): ProveHostCore {
  const factLog = new HostFactLog()
  factLog.recordExchange({
    exchangeId: 'gx-probe',
    method: 'GET',
    origin: ORIGIN,
    pathAndQuery: '/api/items/1',
    status: 200,
    actor: 'admin',
    requestHeaders: { 'x-customer-ref': 'c7', 'x-platform-tenant': 'default', accept: '*/*' },
    wireCredentialProvenance: provenance,
  })
  return {
    evidence: { kind: 'recorded', factLog },
    personaMap: new Map(personas.map(p => [p.id, p])),
  } as unknown as ProveHostCore
}

const probe = {
  exchangeId: 'gx-probe',
  actorPersona: 'admin',
  requestHeaders: { Accept: '*/*', [CREDENTIAL]: 'c7' },
}

describe('grant prove-persona routing attestation', () => {
  it('the live seam and retest projections bind the same vault routing attestation', () => {
    const [live] = liveProjection()
    const [retest] = provePersonasOfGrant({ personas: grantPersonas })
    assert.deepEqual(retest?.routingHeaders, {
      'x-platform-tenant': { source: 'identity_extra', value: 'default' },
    })
    assert.deepEqual(live?.routingHeaders, retest?.routingHeaders)
    assert.deepEqual(live?.seedMarkers, retest?.seedMarkers)
  })

  it('the anonymous control keeps the routing header and strips the primary credential under both', () => {
    for (const personas of [liveProjection(), provePersonasOfGrant({ personas: grantPersonas })]) {
      const out = probeAnonReplayHeaders(coreWithProbe(personas), probe)
      assert.equal(out.attested, true)
      assert.deepEqual(out.headers, { Accept: '*/*', 'x-platform-tenant': 'default' })
    }
  })

  it('a persona the grant does not hold carries no routing attestation', () => {
    const out = probeAnonReplayHeaders(coreWithProbe([]), probe)
    assert.deepEqual(out.headers, { Accept: '*/*' })
  })
})
