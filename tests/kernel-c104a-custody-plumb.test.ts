/**
 * C104a W0-A2 (Edge E1, <1s, $0): broker wire-auth custody flows end to end — `projectWireAuthCustody` (the real
 * broker projection) → `factActorWitnessOf` (the live egress fact producer) → `HostFactLog.recordExchange` (frozen
 * host fact) → `roundFactExchanges` (the round's kernel fact inputs, `coding_prove.wire_auth_custody.plumbed`).
 * Only run-scoped HMACs and names cross the seam; every unprojected exchange names its host reason.
 */
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'
import {
  BrokerWireAuthCustody,
  hostWireAuthCustodyOf,
  projectWireAuthCustody,
} from '../src/server/boundary/transport/wire-auth-atoms.ts'
import type {
  HostWireAuthCustody,
  WireCredentialProvenance,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { factActorWitnessOf } from '../src/server/engine/live-egress-witness-fields.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { AuthnCredentialCustody } from '../src/server/kernel/causal/credential-custody.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { roundFactExchanges } from '../src/server/verify/coding-prove/prove-fact-exchange-views.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'

const ORIGIN = 'https://app.custody-plumb.example'
const VAULT_TOKEN = 'Bearer vault-tok-c104a-6e2f9b1d4a7c'
const CALLER_TOKEN = 'Bearer caller-tok-c104a-3d8a5f0e2b9c'
const COUNTER = 'coding_prove.wire_auth_custody.plumbed'

function provenance(personaHandle: string | null): WireCredentialProvenance {
  return {
    authenticated: true,
    source: 'persona_vault',
    sources: ['persona_vault'],
    personaHandle,
    session: null,
    headerNames: ['authorization'],
    cookieNames: ['sid', 'theme'],
    vaultCookieNames: ['sid'],
    jarCookieNames: [],
    vaultHeaderNames: ['authorization'],
    callerAuthHeaderNames: [],
    authMutated: false,
  }
}

/** One broker-shaped exchange result whose `wireAuth` is the real broker projection of `authorization`. */
function brokerResult(
  custody: BrokerWireAuthCustody,
  authorization: string,
  personaHandle: string | null,
): BrokerExchangeResult {
  const wireAuth = projectWireAuthCustody(custody, undefined, 'run-c104a', {
    outboundHeaders: { authorization, cookie: 'sid=s-c104a-41f7; theme=dark' },
    attestedHeaderNames: ['authorization'],
    url: new URL(`${ORIGIN}/api/me`),
    secrets: [],
    rawResponseHeaders: { 'set-cookie': ['sid=s-c104a-rot-9a2e; Path=/; HttpOnly'] },
    nowMs: 1_800_000_000_000,
    jar: { kind: 'other' },
    callerAuthHeaderNames: [],
    authMutated: false,
    hostCookieSlotSwapped: false,
    // The persona vault put the authorization header and the `sid` cookie on the wire (PGI M2 per-atom stamp).
    vault: personaHandle
      ? {
          kind: 'persona_vault',
          personaHandle,
          headers: new Map([['authorization', authorization]]),
          cookies: new Map([['sid', 's-c104a-41f7']]),
        }
      : { kind: 'no_vault_credential' },
  })
  return {
    wireAuth,
    origin: ORIGIN,
    finalOrigin: ORIGIN,
    redirectOrigins: [],
    method: 'GET',
    pathAndQuery: '/api/me',
    personaHandle,
    status: 200,
    mediaType: 'application/json',
    reqHeaders: {},
    respHeaders: {},
    setCookies: [],
    wireCredentialProvenance: provenance(personaHandle),
  } as unknown as BrokerExchangeResult
}

function recordHop(
  log: HostFactLog,
  exchangeId: string,
  res: BrokerExchangeResult,
  usePersona: boolean,
): void {
  log.recordExchange({
    exchangeId,
    origin: res.origin,
    method: res.method,
    pathAndQuery: res.pathAndQuery,
    status: res.status,
    requestHeaders: { accept: 'application/json' },
    ...factActorWitnessOf(usePersona ? res.personaHandle : null, undefined, usePersona, res),
  })
}

function round(
  factLog: HostFactLog | null,
  ids: readonly string[],
): { core: ProveHostCore; state: RoundState; counters: Map<string, number> } {
  const counters = new Map<string, number>()
  const core = testProveHostCore({
    ...(factLog ? { evidence: { kind: 'recorded', factLog, recordedIds: new Set(ids) } } : {}),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  const state = {
    choreography: newRoundChoreographyState(),
    hostClock: newRoundOrderClock(),
    exchanges: ids.map((exchangeId, i) => ({
      exchangeId,
      seq: i + 1,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: '/api/me',
      actorPersona: 'alice',
      status: 200,
      requestHeaders: {},
      responseHeaders: {},
      responseBody: '{}',
    })),
    hostOrder: new Map(),
  } as unknown as RoundState
  return { core, state, counters }
}

describe('C104a W0-A2: broker wire-auth custody plumbing (Edge E1)', () => {
  test('a persona hop persists frozen HMAC atoms bound to the persona on the host fact', () => {
    const custody = new BrokerWireAuthCustody()
    const log = new HostFactLog()
    const res = brokerResult(custody, VAULT_TOKEN, 'alice')
    recordHop(log, 'ex-persona', res, true)
    const fact = log.getExchange('ex-persona')
    const plane = fact?.wireAuthCustody
    assert.ok(plane, 'the host fact carries broker wire-auth custody')
    assert.deepEqual(
      plane.wireCredentialAtoms.map(a => `${a.carrier}:${a.name}`),
      ['cookie:sid', 'cookie:theme', 'header:authorization'],
    )
    const authz = plane.wireCredentialAtoms.find(a => a.carrier === 'header')!
    assert.equal(authz.valueHmac, custody.bind('run-c104a', VAULT_TOKEN))
    const sid = plane.wireCredentialAtoms.find(a => a.name === 'sid')!
    assert.deepEqual(plane.hostPersonaBinding, {
      kind: 'persona',
      personaHandle: 'alice',
      atomHmacs: [sid.valueHmac, authz.valueHmac],
    })
    assert.deepEqual(
      plane.setCookieTransitions.map(t => `${t.kind}:${t.name}`),
      ['minted:sid'],
    )
    assert.equal(plane.livenessAblatedAtomHmac, null)
    assert.equal(
      JSON.stringify(plane).includes('vault-tok-c104a'),
      false,
      'no value leaves custody',
    )
    assert.ok(Object.isFrozen(plane) && Object.isFrozen(plane.wireCredentialAtoms))
    assert.ok(
      Object.isFrozen(plane.wireCredentialAtoms[0]) && Object.isFrozen(plane.hostPersonaBinding),
    )
    assert.notEqual(
      plane.wireCredentialAtoms,
      res.wireAuth!.wireCredentialAtoms,
      'never aliases the broker array',
    )
  })

  test('a non-persona hop carries its caller credential atoms unbound', () => {
    const log = new HostFactLog()
    recordHop(
      log,
      'ex-caller',
      brokerResult(new BrokerWireAuthCustody(), CALLER_TOKEN, null),
      false,
    )
    const plane = log.getExchange('ex-caller')?.wireAuthCustody
    assert.ok(plane)
    assert.equal(plane.wireCredentialAtoms.length, 3)
    assert.deepEqual(plane.hostPersonaBinding, { kind: 'unbound' })
  })

  test('a persona handle without vault-carrier atoms stays unbound', () => {
    const custody: HostWireAuthCustody = hostWireAuthCustodyOf(
      { wireCredentialAtoms: [], setCookieTransitions: [] },
      provenance('alice'),
    )
    assert.deepEqual(custody.hostPersonaBinding, { kind: 'unbound' })
  })

  test('roundFactExchanges plumbs the projected plane and bumps the live counter', () => {
    const log = new HostFactLog()
    const custody = new BrokerWireAuthCustody()
    recordHop(log, 'ex-a', brokerResult(custody, VAULT_TOKEN, 'alice'), true)
    recordHop(log, 'ex-b', brokerResult(custody, CALLER_TOKEN, null), false)
    log.recordExchange({
      exchangeId: 'ex-ws',
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: '/ws',
      status: 101,
    })
    const { core, state, counters } = round(log, ['ex-a', 'ex-b', 'ex-ws', 'ex-missing'])
    const rows = roundFactExchanges(core, state)
    assert.deepEqual(
      rows.map(r =>
        r.wireAuthCustody.kind === 'projected' ? 'projected' : r.wireAuthCustody.reason,
      ),
      ['projected', 'projected', 'broker_unprojected', 'exchange_unrecorded'],
    )
    const first = rows[0]!.wireAuthCustody
    assert.equal(first.kind, 'projected')
    if (first.kind === 'projected')
      assert.equal(
        first.custody,
        log.getExchange('ex-a')!.wireAuthCustody,
        'the host fact plane, verbatim',
      )
    assert.equal(counters.get(COUNTER), 2)
    assert.ok((counters.get(COUNTER) ?? 0) > 0)
  })

  test("roundFactExchanges names each hop's broker-attested credential headers (names only)", () => {
    const log = new HostFactLog()
    const custody = new BrokerWireAuthCustody()
    const res = {
      ...brokerResult(custody, VAULT_TOKEN, 'alice'),
      wireCredentialProvenance: {
        ...provenance('alice'),
        vaultHeaderNames: ['x-custom-session'],
        callerAuthHeaderNames: ['x-api-key'],
      },
    } as BrokerExchangeResult
    recordHop(log, 'ex-a', res, true)
    recordHop(log, 'ex-anon', brokerResult(custody, CALLER_TOKEN, null), false)
    const { core, state } = round(log, ['ex-a', 'ex-anon', 'ex-missing'])
    const rows = roundFactExchanges(core, state)
    assert.deepEqual(
      rows.map(r => r.attestedAuthHeaders),
      [['x-api-key', 'x-custom-session'], null, null],
      'the host-signed provenance names; an unattested or unrecorded hop names none',
    )
    const graph = buildEvidenceFactGraph({ exchanges: rows })
    assert.deepEqual([...graph.exchanges[0]!.attestedAuthHeaders].sort(), [
      'x-api-key',
      'x-custom-session',
    ])
  })

  test('an unbound fact log plumbs fail-closed and never bumps the counter', () => {
    const { core, state, counters } = round(null, ['ex-a'])
    const rows = roundFactExchanges(core, state)
    assert.deepEqual(rows[0]!.wireAuthCustody, {
      kind: 'unprojected',
      reason: 'fact_log_unbound',
    })
    assert.equal(counters.has(COUNTER), false)
  })

  test('C104a W1: the plumbed plane is the field the kernel fact-graph builder seals', () => {
    const log = new HostFactLog()
    const custody = new BrokerWireAuthCustody()
    recordHop(log, 'ex-a', brokerResult(custody, VAULT_TOKEN, 'alice'), true)
    const { core, state } = round(log, ['ex-a', 'ex-missing'])
    const graph = buildEvidenceFactGraph({ exchanges: roundFactExchanges(core, state) })
    const [sealed, missing] = graph.exchanges
    assert.deepEqual(sealed!.wireAuthCustody, log.getExchange('ex-a')!.wireAuthCustody)
    assert.equal(sealed!.canonicalActor, 'alice', 'the broker persona binding, not a label')
    assert.equal(missing!.wireAuthCustody, null, 'an unrecorded exchange seals unattested')
  })

  test('AuthnCredentialCustody kinds are exactly the legacy probeCredential literals', () => {
    type Kinds = AuthnCredentialCustody['kind']
    const exact: [Kinds] extends ['host_issued' | 'not_host_issued']
      ? ['host_issued' | 'not_host_issued'] extends [Kinds]
        ? true
        : false
      : false = true
    assert.equal(exact, true)
  })
})
