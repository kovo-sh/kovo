/**
 * C10V13-P0-1: a multi-tenant target that routes on an operator-declared persona `routingHeaders` entry (a platform
 * tenant selector) rejects every request without it, so an anonymous control that drops it never answers as the
 * same-object control (`missing_same_object_anon_control`).
 *
 * 1. The host fact a persona probe records carries the declared routing header exactly as the broker's scrubbed
 *    outbound headers carried it (the vault injects it, so the pre-broker request never has it), and nothing else from
 *    the outbound map: broker-injected `Authorization` / `Cookie` never land on the fact.
 * 2. `attestedAnonReplayHeaders` over that fact and the pre-wire `preWireAnonReplayHeaders` (pre-probe anonymous
 *    control, planned WS upgrade control) both forward the declared routing header and zero credential headers.
 *
 * Real loopback: a production `RequestBroker` behind `createV9BrokerTransport` with a run `HostFactLog`, against one
 * host-owned HTTP fixture. Defensive QA verification only: benign GETs to a loopback fixture.
 */
import { custodyHeaderMap } from '../src/server/boundary/custody/vault-bundle.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createServer, type IncomingHttpHeaders } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'

import {
  createSecretNeedleBuilder,
  personaRoutingHeaders,
} from '../src/server/boundary/custody/vault-secret-needles.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  attestedAnonReplayHeaders,
  factRequestHeadersWithDeclaredRouting,
  preWireAnonReplayHeaders,
} from '../src/server/boundary/transport/broker-request-send.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import type { HostFactLog } from '../src/server/host-fact-log.ts'
import { AUTH_OR_BYPASS_HEADER_RE } from '../src/server/proof-kernel/reflection.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import { primedEventStore } from './helpers/primed-event-store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const brokerStore = primedEventStore('anon-control-routing-headers', after)

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/** A platform tenant selector outside the anon-strip bypass grammar. */
const ROUTING = 'Finapp-Platform-TenantId'
const routing = ROUTING.toLowerCase()
const declared = (value: string) => ({ source: 'declared_routing', value }) as const
const identityExtra = (value: string) => ({ source: 'identity_extra', value }) as const
const CREDENTIAL_NAMES = ['authorization', 'cookie', 'proxy-authorization', 'x-api-key']

function assertNoCredentialHeaders(headers: Readonly<Record<string, string>>, where: string) {
  for (const name of Object.keys(headers)) {
    assert.ok(!CREDENTIAL_NAMES.includes(name.toLowerCase()), `${where} carries ${name}`)
    assert.ok(!AUTH_OR_BYPASS_HEADER_RE.test(name), `${where} carries bypass header ${name}`)
  }
  for (const value of Object.values(headers)) {
    assert.ok(!value.includes('[redacted') && !value.includes('[persona:'), `${where}: ${value}`)
  }
}

describe('factRequestHeadersWithDeclaredRouting', () => {
  const att = { [ROUTING]: declared('default') }

  it('adds the declared routing header from the scrubbed wire and nothing else', () => {
    const out = factRequestHeadersWithDeclaredRouting(
      { accept: 'application/json' },
      {
        accept: 'application/json',
        authorization: '[redacted]',
        cookie: '[redacted]',
        'x-csrf-token': '[redacted]',
        'user-agent': 'kovo',
        [routing]: 'default',
      },
      att,
    )
    assert.deepEqual(out, { accept: 'application/json', [routing]: 'default' })
  })

  it('the broker wire value replaces a script copy of the routing name', () => {
    const out = factRequestHeadersWithDeclaredRouting(
      { [ROUTING]: 'script-value', accept: '*/*' },
      { [routing]: 'default', accept: '*/*' },
      att,
    )
    assert.deepEqual(out, { accept: '*/*', [routing]: 'default' })
  })

  it('fails closed: a redacted, differing, or absent wire value never lands', () => {
    for (const wire of [{ [routing]: '[redacted]' }, { [routing]: 'other' }, {}]) {
      assert.deepEqual(factRequestHeadersWithDeclaredRouting({ accept: '*/*' }, wire, att), {
        accept: '*/*',
      })
    }
  })

  it('identity_extra attestations and credential-candidate names are never copied', () => {
    const out = factRequestHeadersWithDeclaredRouting(
      {},
      { 'x-forwarded-user': 'alice', authorization: 'Bearer abc' },
      { 'X-Forwarded-User': identityExtra('alice'), Authorization: declared('Bearer abc') },
    )
    assert.deepEqual(out, {})
  })
})

describe('preWireAnonReplayHeaders', () => {
  it('forwards the declared routing value and strips every credential / bypass header', () => {
    const out = preWireAnonReplayHeaders(
      {
        Authorization: 'Bearer script',
        Cookie: 'sid=script',
        'X-Forwarded-For': '10.0.0.1',
        'X-Admin': 'true',
        Accept: 'application/json',
      },
      AUTH_OR_BYPASS_HEADER_RE,
      { [ROUTING]: declared('default') },
    )
    assert.deepEqual(out, { Accept: 'application/json', [routing]: 'default' })
    assertNoCredentialHeaders(out, 'pre-wire control')
  })

  it("the vault's routing value replaces the script copy; identity extras never ride", () => {
    const out = preWireAnonReplayHeaders(
      { [ROUTING]: 'script-value', 'X-Org': 'alice', Accept: '*/*' },
      AUTH_OR_BYPASS_HEADER_RE,
      { [ROUTING]: declared('default'), 'X-Org': identityExtra('alice') },
    )
    assert.deepEqual(out, { Accept: '*/*', [routing]: 'default' })
  })

  it('no attestation keeps the static strip byte-identical', () => {
    const out = preWireAnonReplayHeaders(
      { Authorization: 'Bearer x', 'X-Requested-With': 'XMLHttpRequest', Connection: 'close' },
      AUTH_OR_BYPASS_HEADER_RE,
      {},
    )
    assert.deepEqual(out, { 'X-Requested-With': 'XMLHttpRequest' })
  })
})

describe('loopback: persona probe fact feeds the anonymous control', () => {
  const seen: IncomingHttpHeaders[] = []
  const server = createServer((req, res) => {
    seen.push(req.headers)
    const routed = req.headers[routing] === 'default'
    res.writeHead(routed ? 200 : 400, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ routed }))
  })
  let origin = ''
  before(async () => {
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  })
  after(async () => {
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  })

  function fixture() {
    const persona: ResolvedPersona = {
      id: 'p-principal_a',
      handle: 'principal_a',
      roleLabel: 'principal_a',
      tenantRef: 'branch-a',
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: null,
      secret: `tok_${randomBytes(16).toString('hex')}`,
      canaryMarkers: [],
      routingHeaders: custodyHeaderMap({ [ROUTING]: 'default' }),
    }
    const builder = createSecretNeedleBuilder()
    builder.addPersona(persona, { refreshFromDisk: false })
    const grant: Grant = {
      origin,
      tier: 3,
      maxRpsPerOrigin: 300,
      allowLocalLab: true,
      canRead: o => o === origin,
      isStateChangeApproved: () => ({ kind: 'approved' as const }),
      audit: () => {},
      personas: new Map([[persona.handle, persona]]),
    }
    const factLog: HostFactLog = createHostFactLog()
    let n = 0
    const ctx = {
      host: {
        runtime: liveHostRuntime,
        signal: new AbortController().signal,
        broker: new SealedRunBroker({
          rejectUnauthorized: false,
          storage: brokerStore,
        }),
        storage: { checkBudgetExceeded: () => false, noteEndpointProbe: () => {}, event: () => {} },
        exchangeRecorder: { record: () => ({ id: `bx-${++n}` }) },
        trace: { count: () => {} },
      },
      run: { id: 'run-anon-routing', scopeRevision: 1 },
      assignmentId: 'asg-anon-routing',
      grant,
      factLog,
      secrets: builder.build(),
      metrics: { terminationReason: 'completed', probesSent: 0 },
      recordedExchanges: [],
      exchangeMeta: new Map(),
      disposableObjects: UNTRACKED_DISPOSABLE_OBJECTS,
      principalTiers: new Map(),
      deadlineMs: Date.now() + 60_000,
      breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
    } as unknown as V9EgressCtx
    return { persona, factLog, transport: createV9BrokerTransport(ctx) }
  }

  it('records the routing header without credentials and replays it on the anon control', async () => {
    const { persona, factLog, transport } = fixture()
    const probeHeaders = { accept: 'application/json' }
    const probe = await transport({
      round: { kind: 'no_round', reason: 'test' },
      hopCustody: 'isolated_prove',
      origin,
      method: 'GET',
      path: '/loans/7',
      headers: probeHeaders,
      principalId: persona.handle,
    })
    assert.equal(probe.status, 200)
    // Precondition: the broker really put both the persona credential and the routing header on the wire.
    const wire = seen.at(-1)!
    assert.equal(wire.authorization, `Bearer ${persona.secret}`)
    assert.equal(wire[routing], 'default')

    const fact = factLog.getExchange(probe.exchangeId!)
    assert.ok(fact, 'probe host fact recorded')
    assert.ok(fact.requestHeaders, 'probe request header plane recorded')
    assert.equal(fact.requestHeaders[routing], 'default')
    assertNoCredentialHeaders(fact.requestHeaders, 'probe fact')
    assert.ok(!JSON.stringify(fact.requestHeaders).includes(persona.secret!))

    const replay = attestedAnonReplayHeaders(
      probeHeaders,
      fact,
      AUTH_OR_BYPASS_HEADER_RE,
      personaRoutingHeaders(persona),
    )
    assert.equal(replay.attested, true)
    assert.deepEqual(replay.headers, { accept: 'application/json', [routing]: 'default' })
    assertNoCredentialHeaders(replay.headers, 'anon replay')

    const control = await transport({
      round: { kind: 'no_round', reason: 'test' },
      hopCustody: 'isolated_prove',
      origin,
      method: 'GET',
      path: '/loans/7',
      headers: replay.headers,
    })
    assert.equal(control.status, 200, 'the routed anonymous control reaches the object')
    const anonWire = seen.at(-1)!
    assert.equal(anonWire.authorization, undefined)
    assert.equal(anonWire.cookie, undefined)
  })

  it('the anonymous fact never gains routing headers it did not send', async () => {
    const { factLog, transport } = fixture()
    const res = await transport({
      round: { kind: 'no_round', reason: 'test' },
      hopCustody: 'isolated_prove',
      origin,
      method: 'GET',
      path: '/loans/7',
      headers: {},
    })
    assert.equal(res.status, 400)
    assert.deepEqual(factLog.getExchange(res.exchangeId!)?.requestHeaders, {})
  })
})
