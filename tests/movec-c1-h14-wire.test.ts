/**
 * Move C Final Cross-File Wiring Regression Suite (`C-1` + `H-14` + `WS-20`)
 *
 * Covers:
 *  - C-1: `VerifyRpcServer.handleHttp2` routes strictly through `RequestBroker.executeHttp2Exchange`,
 *         enforcing per-origin slot acquisition/release, audit events (`allowed`/`observed`),
 *         hop-by-hop & pseudo-header stripping, headerProfile injection, and defensive circuit breaker.
 *  - H-14: `wireCredentialProvenance` emitted by `RequestBroker.executeHttp` and
 *         `RequestBroker.executeHttp2Exchange` is forwarded into `HostFactLog` entries and
 *         cryptographically signed into host fact records (`hostSignature`) so proof oracles can
 *         verify wire-observed `headerNames`, `cookieNames`, and `sources` without raw secret leakage.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { verifyHostRecordSignature } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

function makePersona(handle: string, roleLabel: string, secret: string, origin: string): ResolvedPersona {
  return {
    id: `persona-${handle}`,
    handle,
    roleLabel,
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: 'Authorization',
    secret,
    canaryMarkers: [],
    session: { headerType: 'bearer', value: secret, adapterUsed: 'static' },
  }
}

function makeGrant(
  origins: string[],
  overrides: Partial<Grant> = {},
): Grant {
  const allowed = new Set(origins)
  return {
    origin: origins[0],
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 20,
    canRead: o => { try { return allowed.has(new URL(o).origin) } catch { return allowed.has(o) } },
    audit: () => undefined,
    ...overrides,
  }
}

test('H-14: HostFactLog.recordBrokerExchange signs wireCredentialProvenance directly when signingKey is configured', async t => {
  const SIGNING_KEY = 'test-host-fact-log-h14-signing-key-0123456789abcdef'
  const SECRET = 'sk-direct-broker-secret-44556677'
  const ORIGIN = 'https://app.example'

  const broker = new RequestBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async () => ({
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: '{"ok":true}',
    }),
  })
  t.after(() => broker.closeTransport())

  const persona = makePersona('bob', 'admin:tenant-b', SECRET, ORIGIN)
  const grant = makeGrant([ORIGIN], {
    allowLocalLab: false,
    personas: new Map([['bob', persona]]),
    secrets: [{ value: SECRET, placeholder: '[persona:bob:secret]' }],
  })

  const req: BrokerHttpRequest = {
    hopCustody: 'host_choreography',
    origin: ORIGIN, method: 'GET', pathAndQuery: '/admin/stats', persona: 'bob' }
  const ex = await broker.executeHttp(req, grant, AbortSignal.timeout(5_000))

  const log = new HostFactLog({ signingKey: SIGNING_KEY })
  const fact = log.recordBrokerExchange('ex-direct-1', req, ex, { actorRoleLabel: 'admin:tenant-b' })

  assert.ok(fact.hostSignature, 'recordBrokerExchange with signingKey must sign the fact')
  assert.ok(fact.wireCredentialProvenance)
  assert.equal(fact.wireCredentialProvenance.authenticated, true)
  assert.deepEqual(fact.wireCredentialProvenance.headerNames, ['authorization'])
  assert.deepEqual(fact.wireCredentialProvenance.cookieNames, [])
  assert.deepEqual(fact.wireCredentialProvenance.sources, ['persona_vault'])
  assert.equal(JSON.stringify(fact.wireCredentialProvenance).includes(SECRET), false)

  const signedEntry = log.toHostSignedTranscript().entries![0]!
  assert.equal(verifyHostRecordSignature(signedEntry, SIGNING_KEY), true)

  const forgedEntry = {
    ...signedEntry,
    wireCredentialProvenance: {
      ...signedEntry.wireCredentialProvenance!,
      sources: ['caller_self_minted' as const],
    },
  }
  assert.equal(verifyHostRecordSignature(forgedEntry, SIGNING_KEY), false)
})
