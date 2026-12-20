/**
 * ABN R7 (Gap 1): the broker CSRF binder's names-only `csrfWireBinding` and the broker `wireAuthCustody` survive every
 * host persistence hop: the retest prove tail (`recordBrokerProveHop`, Verify-Fix retest + Gate-6), the fact log's
 * broker ingest (`recordBrokerExchange`) and its stored-replay rebuild (`fromTranscriptStore`), plus the KIS capture ->
 * sanitize -> persist -> hydrate round trip of the broker custody plane (<1s, $0).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, test } from 'node:test'
import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'
import type {
  HostWireAuthCustody,
  KernelBrokerExchangePort,
  KernelBrokerRequestPort,
  WireAuthCustodyPlane,
  WireBindingHmac,
  WireCsrfBinding,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { HydratableEntry } from '../src/server/kernel/ir/transcript-entry.ts'
import type {
  IntraTenantRbacInput,
  IntraTenantRbacVerdict,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { TranscriptStore } from '../src/server/verify-claims.ts'
import { recordBrokerProveHop } from '../src/server/verify/replay/broker-prove-hop.ts'
import {
  captureIntraTenantRbacSnapshot,
  hydrateIntraTenantRbacInput,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'

const ORIGIN = 'http://127.0.0.1:9'
const sha256 = (s: string) => createHash('sha256').update(s).digest('hex')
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
  test('recordBrokerProveHop persists csrfWireBinding onto the retest fact', () => {
    const factLog = new HostFactLog()
    recordBrokerProveHop({
      factLog,
      exchangeId: 'hop-1',
      scriptRequest: { url: `${ORIGIN}/api/notes`, method: 'POST', headers: {} },
      brokerRequest: { url: `${ORIGIN}/api/notes`, method: 'POST' },
      response: { ...EXCHANGE, csrfWireBinding: CSRF } as unknown as BrokerExchangeResult,
      raw: null,
      grant: { personas: [], secrets: [] },
      actorTenant: null,
      startedAt: 1_700_000_000_000,
    } as unknown as Parameters<typeof recordBrokerProveHop>[0])
    assert.deepEqual(factLog.getExchange('hop-1')?.csrfWireBinding, CSRF)
  })

  test('a hop the binder never bound records no binding (absent, never fabricated)', () => {
    const factLog = new HostFactLog()
    recordBrokerProveHop({
      factLog,
      exchangeId: 'hop-2',
      scriptRequest: { url: `${ORIGIN}/api/notes`, method: 'POST', headers: {} },
      brokerRequest: { url: `${ORIGIN}/api/notes`, method: 'POST' },
      response: { ...EXCHANGE, csrfWireBinding: null } as unknown as BrokerExchangeResult,
      raw: null,
      grant: { personas: [], secrets: [] },
      actorTenant: null,
      startedAt: 1_700_000_000_000,
    } as unknown as Parameters<typeof recordBrokerProveHop>[0])
    assert.equal(factLog.getExchange('hop-2')?.csrfWireBinding, undefined)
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

  test('fromTranscriptStore hydrates both bindings from the sealed host entry', () => {
    const store = new TranscriptStore()
    const body = '{}'
    const rec = store.record({
      op: 'http',
      startedAt: 1,
      durationMs: 4,
      request: {
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: '/api/notes',
        headers: {},
        bodyBytes: 0,
        bodySha256: sha256(''),
        personaHandle: 'alice',
        actorRoleLabel: null,
        nonce: 'n-abn-r7',
      },
      response: {
        status: 200,
        headers: { 'content-type': 'application/json' },
        bodyBytes: body.length,
        bodySha256: sha256(body),
        mediaType: 'application/json',
      },
      body,
    })
    const live = new HostFactLog()
    live.recordBrokerExchange(rec.exchangeId, REQUEST, EXCHANGE, {
      csrfWireBinding: CSRF,
      wireAuthCustody: CUSTODY,
    })
    const rebuilt = HostFactLog.fromTranscriptStore(store, {
      hostTranscript: live.toHostSignedTranscript(),
    })
    const fact = rebuilt.getExchange(rec.exchangeId)
    assert.deepEqual(fact?.csrfWireBinding, CSRF)
    assert.deepEqual(fact?.wireAuthCustody, CUSTODY)
    // The rebuilt log projects the same receipt entry the missing-auth settlement reads.
    const entry = (rebuilt.toReceiptTranscript().entries ?? []).find(
      e => e.exchangeId === rec.exchangeId,
    ) as Pick<HydratableEntry, 'csrfWireBinding' | 'wireAuthCustody'> | undefined
    assert.deepEqual(entry?.csrfWireBinding, CSRF)
    assert.deepEqual(entry?.wireAuthCustody, CUSTODY)
  })
})

describe('ABN R7: KIS round trip keeps the broker wire-auth custody plane', () => {
  test('capture -> sanitize -> JSON -> hydrate preserves wireAuthCustody', () => {
    const plane: WireAuthCustodyPlane = { kind: 'projected', custody: CUSTODY }
    const input = {
      probeExchange: {
        exchangeId: 'probe',
        seq: 1,
        origin: ORIGIN,
        method: 'PUT',
        path: '/api/notes/n-1',
        status: 200,
        actorPersona: 'alice',
        actorTenant: 'org-a',
        actorRole: 'member',
        requestHeaders: { cookie: 'sid=[REDACTED]' },
        wireAuthCustody: plane,
      },
    } as unknown as IntraTenantRbacInput
    const verdict = {
      confirmed: false,
      rejectedBy: 'missing_control',
      reason: 'fixture',
    } as unknown as IntraTenantRbacVerdict
    const snap = sanitizeKernelInputSnapshot(captureIntraTenantRbacSnapshot(input, verdict))
    const parsed = parseKernelInputSnapshot(JSON.stringify(snap))
    assert.ok(parsed)
    assert.deepEqual(hydrateIntraTenantRbacInput(parsed).probeExchange.wireAuthCustody, plane)
  })
})
