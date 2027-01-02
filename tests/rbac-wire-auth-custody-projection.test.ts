/**
 * RBAC settlement wire-auth custody projection (<1s, $0): with the recorded request header plane scrubbed (the broker
 * injects the credential; the round records the script's headers), the RBAC kernel view still reaches the kernel's
 * principal axis through the run fact log's broker custody: real `projectWireAuthCustody` → `HostFactLog` →
 * `factLogWireAuthCustody` → `toRbacExchange` + plane → the kernel's oracle fact adapter → `principalCredParity`.
 * Clean twins (one credential under two persona labels) stay `same`; an unbound log or a mixed pair never decides.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'
import {
  BrokerWireAuthCustody,
  projectWireAuthCustody,
} from '../src/server/boundary/transport/wire-auth-atoms.ts'
import type {
  WireAuthCustodyPlane,
  WireCredentialProvenance,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { factActorWitnessOf } from '../src/server/engine/live-egress-witness-fields.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import type { IntraTenantRbacExchange } from '../src/server/kernel/index.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { principalCredParity } from '../src/server/kernel/support/request-credentials.ts'
import { toRbacExchange } from '../src/server/verify/coding-prove/prove-exchange-views.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { factLogWireAuthCustody } from '../src/server/verify/coding-prove/prove-fact-exchange-views.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const ORIGIN = 'https://app-a.custody-projection.example'
const RUN = 'run-rbac-wac'
const TOKEN_OWNER = 'Bearer owner-tok-wac-7c1e4b9a2d'
const TOKEN_MEMBER = 'Bearer member-tok-wac-3f8d0a6e5b'

function provenance(personaHandle: string): WireCredentialProvenance {
  return {
    authenticated: true,
    source: 'persona_vault',
    sources: ['persona_vault'],
    personaHandle,
    session: null,
    headerNames: ['authorization'],
    cookieNames: [],
    vaultCookieNames: [],
    jarCookieNames: [],
    vaultHeaderNames: ['authorization'],
    callerAuthHeaderNames: [],
    authMutated: false,
  }
}

/** Record one persona hop whose broker custody is the real projection of `authorization` (header plane scrubbed). */
function recordPersonaHop(
  log: HostFactLog,
  custody: BrokerWireAuthCustody,
  exchangeId: string,
  persona: string,
  authorization: string,
): void {
  const wireAuth = projectWireAuthCustody(custody, undefined, RUN, {
    outboundHeaders: { authorization },
    attestedHeaderNames: ['authorization'],
    url: new URL(`${ORIGIN}/api/admin/settings`),
    secrets: [],
    rawResponseHeaders: {},
    nowMs: 1_800_000_000_000,
    jar: { kind: 'other' },
    callerAuthHeaderNames: [],
    authMutated: false,
    hostCookieSlotSwapped: false,
    vault: {
      kind: 'persona_vault',
      personaHandle: persona,
      headers: new Map([['authorization', authorization]]),
      cookies: new Map(),
    },
  })
  const res = {
    wireAuth,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/admin/settings',
    personaHandle: persona,
    status: 200,
    wireCredentialProvenance: provenance(persona),
  } as unknown as BrokerExchangeResult
  log.recordExchange({
    exchangeId,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/admin/settings',
    status: 200,
    requestHeaders: { accept: 'application/json' },
    ...factActorWitnessOf(persona, undefined, true, res),
  })
}

/** The round's recorded hop as the script saw it: no credential header, a host fingerprint per persona label. */
function recorded(exchangeId: string, seq: number, persona: string): RecordedProveExchange {
  return {
    exchangeId,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/admin/settings',
    pathAndQuery: '/api/admin/settings',
    query: {},
    rawRequestUrl: `${ORIGIN}/api/admin/settings`,
    rawRequestHeaders: { accept: 'application/json' },
    rawRequestBody: undefined,
    requestHeaders: { accept: 'application/json' },
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"theme":"dark"}',
    responseJson: { theme: 'dark' },
    actorPersona: persona,
    actorTenant: 'tenant-a',
    actorRole: persona === 'owner' ? 'admin' : 'member',
    credentialFingerprint: `fp-${persona}`,
    usedHandles: [],
  }
}

const coreOf = (factLog: HostFactLog | null): ProveHostCore =>
  ({
    evidence: factLog ? { kind: 'recorded', factLog, recordedIds: new Set() } : { kind: 'unbound' },
  }) as unknown as ProveHostCore

/** The settlement's kernel view: `toRbacExchange` plus the fact log's custody plane (`ProveRbacSettlementDeps`). */
function kernelView(core: ProveHostCore, ex: RecordedProveExchange): IntraTenantRbacExchange {
  return { ...toRbacExchange(ex), wireAuthCustody: factLogWireAuthCustody(core, ex.exchangeId) }
}

function facts(views: readonly IntraTenantRbacExchange[]): FactExchange[] {
  const graph = buildOracleFactGraph(views)
  return views.map(v => {
    const f = graph.exchangesById.get(oracleFactId(v))
    assert.ok(f, `fact ${v.exchangeId} sealed`)
    return f
  })
}

describe('RBAC settlement: broker wire-auth custody reaches the kernel principal axis', () => {
  test('distinct principals behind a scrubbed header plane seal custody and read distinct', () => {
    const log = new HostFactLog()
    const custody = new BrokerWireAuthCustody()
    recordPersonaHop(log, custody, 'ex-owner', 'owner', TOKEN_OWNER)
    recordPersonaHop(log, custody, 'ex-member', 'member', TOKEN_MEMBER)
    const core = coreOf(log)
    const [owner, member] = facts([
      kernelView(core, recorded('ex-owner', 1, 'owner')),
      kernelView(core, recorded('ex-member', 2, 'member')),
    ])
    assert.notEqual(owner!.wireAuthCustody, null, 'owner fact carries sealed custody')
    assert.notEqual(member!.wireAuthCustody, null, 'member fact carries sealed custody')
    assert.equal(
      Object.keys(owner!.requestHeaders ?? {}).some(k => k.toLowerCase() === 'authorization'),
      false,
      'the request header plane stays scrubbed',
    )
    assert.equal(principalCredParity(owner!, member!), 'distinct')
    assert.equal(owner!.canonicalActor, 'owner')
    assert.equal(member!.canonicalActor, 'member')
    assert.equal(
      JSON.stringify(owner!.wireAuthCustody).includes('owner-tok-wac'),
      false,
      'no credential value crosses into the fact',
    )
  })

  test('clean twin: one credential under two persona labels reads same (never a distinct principal)', () => {
    const log = new HostFactLog()
    const custody = new BrokerWireAuthCustody()
    recordPersonaHop(log, custody, 'ex-owner', 'owner', TOKEN_OWNER)
    recordPersonaHop(log, custody, 'ex-twin', 'member', TOKEN_OWNER)
    const core = coreOf(log)
    const [owner, twin] = facts([
      kernelView(core, recorded('ex-owner', 1, 'owner')),
      kernelView(core, recorded('ex-twin', 2, 'member')),
    ])
    assert.notEqual(twin!.wireAuthCustody, null)
    assert.equal(principalCredParity(owner!, twin!), 'same')
  })

  test('an unbound fact log seals unattested and a mixed custody pair never decides', () => {
    const log = new HostFactLog()
    recordPersonaHop(log, new BrokerWireAuthCustody(), 'ex-owner', 'owner', TOKEN_OWNER)
    const unbound = coreOf(null)
    const plane: WireAuthCustodyPlane = factLogWireAuthCustody(unbound, 'ex-owner')
    assert.deepEqual(plane, { kind: 'unprojected', reason: 'fact_log_unbound' })
    assert.deepEqual(factLogWireAuthCustody(coreOf(log), 'ex-missing'), {
      kind: 'unprojected',
      reason: 'exchange_unrecorded',
    })
    const [projected, bare] = facts([
      kernelView(coreOf(log), recorded('ex-owner', 1, 'owner')),
      kernelView(unbound, recorded('ex-member', 2, 'member')),
    ])
    assert.equal(bare!.wireAuthCustody, null)
    assert.equal(principalCredParity(projected!, bare!), 'unknown')
  })
})
