/**
 * ABN R7 (Gap 1): the broker CSRF binder's names-only `csrfWireBinding` and the broker `wireAuthCustody` survive every
 * host persistence hop: the retest prove tail (`sendBrokerProveHop`, Verify-Fix retest + Gate-6), the fact log's
 * broker ingest (`recordBrokerExchange`) and its stored-replay rebuild (`fromTranscript`), plus the KIS capture ->
 * sanitize -> persist -> hydrate round trip of the broker custody plane (<1s, $0).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'
import {
  type HostWireAuthCustody,
  type KernelBrokerExchangePort,
  type KernelBrokerRequestPort,
  personaHopWireProvenance,
  type WireAuthCustodyPlane,
  type WireBindingHmac,
  type WireCsrfBinding,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { buildWireCredentialProvenance } from '../src/server/boundary/transport/broker-types.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { HydratableEntry } from '../src/server/kernel/ir/transcript-entry.ts'
import { sendBrokerProveHop } from '../src/server/verify/replay/broker-prove-hop.ts'
import {
  captureTenancyCanarySnapshot,
  hydrateTenancyCanaryInput,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { tenancyInput } from './helpers/tenancy-kis-fixture.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:9'
const hmac = (c: string) => c.repeat(64) as WireBindingHmac

const CSRF: WireCsrfBinding = {
  headerName: 'x-csrf-token',
  mirroredCookie: 'csrftoken',
  bodyFields: [{ kind: 'carrier', name: '_csrf' }] as WireCsrfBinding['bodyFields'],
}
const CUSTODY: HostWireAuthCustody = {
  wireCredentialAtoms: [{ carrier: 'cookie', name: 'sid', valueHmac: hmac('a') }],
  setCookieTransitions: [],
  livenessAblatedAtomHmac: null,
  hostPersonaBinding: { kind: 'persona', personaHandle: 'alice', atomHmacs: [hmac('a')] },
} as HostWireAuthCustody

const REQUEST: KernelBrokerRequestPort = {
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: '/api/notes',
}
const EXCHANGE: KernelBrokerExchangePort & { readonly bodyTruncated: boolean } = {
  method: 'POST',
  origin: ORIGIN,
  pathAndQuery: '/api/notes',
  personaHandle: 'alice',
  status: 200,
  reqHeaders: {},
  respHeaders: { 'content-type': 'application/json' },
  body: '{}',
  durationMs: 4,
  bodyTruncated: false,
}

describe('ABN R7: broker prove hop forwards the CSRF wire binding', () => {
  test('sendBrokerProveHop persists csrfWireBinding onto the retest fact', async () => {
    const factLog = new HostFactLog()
    await sendBrokerProveHop({
      factLog,
      exchangeIdOf: () => 'hop-1',
      scriptRequest: { url: `${ORIGIN}/api/notes`, method: 'POST', headers: {} },
      brokerRequest: { url: `${ORIGIN}/api/notes`, method: 'POST' },
      execute: async () =>
        ({ ...EXCHANGE, csrfWireBinding: CSRF }) as unknown as BrokerExchangeResult,
      grant: { personas: new Map(), secrets: [] },
      actorTenant: null,
      onRecordedUnadmitted: () => undefined,
      onWireBodyRecorded: () => undefined,
    } as unknown as Parameters<typeof sendBrokerProveHop>[0])
    assert.deepEqual(factLog.getExchange('hop-1')?.csrfWireBinding, CSRF)
  })

  test('an unbound hop records the explicit empty binding; an unprojected hop records none', async () => {
    for (const [reported, recorded] of [
      [{ csrfWireBinding: null }, { headerName: null, mirroredCookie: null, bodyFields: [] }],
      [{}, undefined],
    ] as const) {
      const factLog = new HostFactLog()
      await sendBrokerProveHop({
        factLog,
        exchangeIdOf: () => 'hop-2',
        scriptRequest: { url: `${ORIGIN}/api/notes`, method: 'POST', headers: {} },
        brokerRequest: { url: `${ORIGIN}/api/notes`, method: 'POST' },
        execute: async () => ({ ...EXCHANGE, ...reported }) as unknown as BrokerExchangeResult,
        grant: { personas: new Map(), secrets: [] },
        actorTenant: null,
        onRecordedUnadmitted: () => undefined,
        onWireBodyRecorded: () => undefined,
      } as unknown as Parameters<typeof sendBrokerProveHop>[0])
      assert.deepEqual(factLog.getExchange('hop-2')?.csrfWireBinding, recorded)
    }
  })

  test("a retest fact attests the grant's typed privilege, never the role label", async () => {
    for (const privilege of ['member', 'admin', null] as const) {
      const factLog = new HostFactLog()
      await sendBrokerProveHop({
        factLog,
        exchangeIdOf: () => 'hop-3',
        scriptRequest: { url: `${ORIGIN}/api/notes`, method: 'POST', headers: {} },
        brokerRequest: { url: `${ORIGIN}/api/notes`, method: 'POST' },
        execute: async () => EXCHANGE as unknown as BrokerExchangeResult,
        grant: { personas: new Map([['alice', { roleLabel: 'member', privilege }]]), secrets: [] },
        actorTenant: null,
        onRecordedUnadmitted: () => undefined,
        onWireBodyRecorded: () => undefined,
      } as unknown as Parameters<typeof sendBrokerProveHop>[0])
      assert.equal(factLog.getExchange('hop-3')?.actorPrivilege ?? null, privilege)
    }
  })
})

describe('ABN R7: HostFactLog broker ingest + stored-replay hydration', () => {
  test('recordBrokerExchange persists csrfWireBinding and wireAuthCustody (frozen copies)', () => {
    const fact = new HostFactLog().recordBrokerExchange('bx-1', REQUEST, EXCHANGE, {
      csrfWireBinding: CSRF,
      wireAuthCustody: CUSTODY,
    })
    assert.deepEqual(fact.csrfWireBinding, CSRF)
    assert.deepEqual(fact.wireAuthCustody, CUSTODY)
    assert.ok(Object.isFrozen(fact.csrfWireBinding?.bodyFields))
    assert.notEqual(fact.csrfWireBinding, CSRF)
  })

  test('fromTranscript hydrates both bindings from the sealed host entry', () => {
    const live = new HostFactLog()
    live.recordBrokerExchange('bx-replay', REQUEST, EXCHANGE, {
      csrfWireBinding: CSRF,
      wireAuthCustody: CUSTODY,
    })
    const rebuilt = HostFactLog.fromTranscript(live.toHostSignedTranscript())
    const fact = rebuilt.getExchange('bx-replay')
    assert.deepEqual(fact?.csrfWireBinding, CSRF)
    assert.deepEqual(fact?.wireAuthCustody, CUSTODY)
    // The rebuilt log projects the same receipt entry the missing-auth settlement reads.
    const entry = (rebuilt.toReceiptTranscript().entries ?? []).find(
      e => e.exchangeId === 'bx-replay',
    ) as Pick<HydratableEntry, 'csrfWireBinding' | 'wireAuthCustody'> | undefined
    assert.deepEqual(entry?.csrfWireBinding, CSRF)
    assert.deepEqual(entry?.wireAuthCustody, CUSTODY)
  })
})

describe('ABN R8: the retest seam stamps wire provenance exactly as the live seam does', () => {
  /** What the real broker builder stamps on a hop (`buildWireCredentialProvenance`). */
  const wireOf = (persona: string | null) =>
    buildWireCredentialProvenance({
      outboundHeaders: { cookie: 'csrftoken=t; sessionid=s', 'x-csrftoken': 't' },
      vaultHeaderNames: [],
      vaultCookieNames: persona ? ['sessionid'] : [],
      jarCookieNames: persona ? ['csrftoken'] : ['csrftoken', 'sessionid'],
      mergedCookieNames: ['csrftoken', 'sessionid'],
      injectedCsrfHeaderName: 'x-csrftoken',
      personaHandle: persona,
      session: 'jar-1',
      authMutated: false,
    })
  const record = (persona: string | null) =>
    new HostFactLog().recordBrokerExchange(
      'bx-r8',
      { ...REQUEST, ...(persona ? { persona } : {}) },
      { ...EXCHANGE, personaHandle: persona, wireCredentialProvenance: wireOf(persona) },
    )

  test('an anonymous session_jar hop (broker-marked authenticated) records no wire provenance', () => {
    const anon = wireOf(null)
    assert.equal(
      anon.authenticated,
      true,
      'premise: the broker marks the anonymous jar hop authenticated',
    )
    assert.equal(anon.personaHandle, null)
    assert.equal(record(null).wireCredentialProvenance, undefined)
    // One rule with the live egress (`factActorWitnessOf` stamps a persona hop only).
    assert.equal(personaHopWireProvenance(false, anon), undefined)
  })

  test('a persona hop keeps its broker-authenticated wire provenance', () => {
    const wire = wireOf('alice')
    assert.deepEqual(record('alice').wireCredentialProvenance, wire)
    assert.equal(personaHopWireProvenance(true, wire), wire)
    assert.equal(personaHopWireProvenance(true, { ...wire, authenticated: false }), undefined)
  })
})

describe('ABN R7: KIS round trip keeps the broker wire-auth custody plane', () => {
  test('capture -> sanitize -> JSON -> hydrate preserves wireAuthCustody', () => {
    const plane: WireAuthCustodyPlane = { kind: 'projected', custody: CUSTODY }
    const recorded = tenancyInput()
    const input = {
      ...recorded,
      probeExchange: { ...recorded.probeExchange, wireAuthCustody: plane },
    }
    const snap = sanitizeKernelInputSnapshot(
      captureTenancyCanarySnapshot(input, judgeRecordedTenancy(input)),
    )
    const parsed = parseKernelInputSnapshot(JSON.stringify(snap))
    assert.ok(parsed)
    assert.deepEqual(hydrateTenancyCanaryInput(parsed).probeExchange.wireAuthCustody, plane)
  })
})
