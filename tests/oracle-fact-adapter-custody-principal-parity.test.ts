/**
 * R3-05 P0 017735a066ce (<1s, $0): broker wire-auth custody forwarded by the oracle fact adapter decides principal
 * parity by credential value, never by whole atom-set inequality. Real `projectWireAuthCustody` → `HostFactLog` →
 * `factLogWireAuthCustody` → `toRbacExchange` + plane → `buildOracleFactGraph` → `principalCredParity`.
 * One vault credential under two persona labels stays `same` even when each jar adds its own ambient cookie or the
 * credential rides another carrier; a shared value never reads `distinct`; disjoint credentials still do.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'
import {
  BrokerWireAuthCustody,
  projectWireAuthCustody,
  vaultCredentialValuesOf,
} from '../src/server/boundary/transport/wire-auth-atoms.ts'
import type { WireCredentialProvenance } from '../src/server/core/ports/kernel-host-ports.ts'
import { factActorWitnessOf } from '../src/server/engine/live-egress-witness-fields.ts'
import { headerCI } from '../src/server/core/http/header-read.ts'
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

const ORIGIN = 'https://app-a.custody-parity.example'
const RUN = 'run-ofa-custody-parity'
const SHARED = 'shared-tok-ofa-9b2e7c4d1a6f'
const OTHER = 'other-tok-ofa-4e1a8d3c7b2f'

/** One hop's outbound credential plane and which carriers the persona vault contributed. */
interface Hop {
  readonly id: string
  readonly persona: string
  readonly headers: Readonly<Record<string, string>>
  readonly vaultHeaders: readonly string[]
  readonly vaultCookies: readonly string[]
  readonly jarCookies: readonly string[]
}

function provenance(h: Hop): WireCredentialProvenance {
  return {
    authenticated: true,
    source: 'persona_vault',
    sources: ['persona_vault'],
    personaHandle: h.persona,
    session: null,
    headerNames: Object.keys(h.headers).filter(n => n !== 'cookie'),
    cookieNames: [...h.vaultCookies, ...h.jarCookies],
    vaultCookieNames: [...h.vaultCookies],
    jarCookieNames: [...h.jarCookies],
    vaultHeaderNames: [...h.vaultHeaders],
    callerAuthHeaderNames: [],
    authMutated: false,
  }
}

function record(log: HostFactLog, custody: BrokerWireAuthCustody, h: Hop): void {
  const wireAuth = projectWireAuthCustody(custody, undefined, RUN, {
    outboundHeaders: { ...h.headers },
    attestedHeaderNames: [...h.vaultHeaders],
    url: new URL(`${ORIGIN}/api/admin/settings`),
    secrets: [],
    rawResponseHeaders: {},
    nowMs: 1_800_000_000_000,
    jar: { kind: 'other' },
    callerAuthHeaderNames: [],
    authMutated: false,
    hostCookieSlotSwapped: false,
    vault: vaultCredentialValuesOf({
      includePersona: true,
      personaHandle: h.persona,
      personaHeaderValue: name => headerCI(h.headers, name),
      vaultCookies: new Map(
        (h.headers.cookie ?? '').split(';').flatMap(pair => {
          const eq = pair.indexOf('=')
          return eq > 0 ? [[pair.slice(0, eq).trim(), pair.slice(eq + 1).trim()] as const] : []
        }),
      ),
      provenance: provenance(h),
    }),
  })
  const res = {
    wireAuth,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/admin/settings',
    personaHandle: h.persona,
    status: 200,
    wireCredentialProvenance: provenance(h),
  } as unknown as BrokerExchangeResult
  log.recordExchange({
    exchangeId: h.id,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/admin/settings',
    status: 200,
    requestHeaders: { accept: 'application/json' },
    ...factActorWitnessOf(h.persona, undefined, true, res),
  })
}

/** The round's recorded hop: header plane scrubbed, a broker fingerprint per persona label (always distinct). */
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

/** Seal both hops through the RBAC settlement's kernel view and return their facts. */
function sealPair(a: Hop, b: Hop): [FactExchange, FactExchange] {
  const log = new HostFactLog()
  const custody = new BrokerWireAuthCustody()
  record(log, custody, a)
  record(log, custody, b)
  const core = {
    evidence: { kind: 'recorded', factLog: log, recordedIds: new Set() },
  } as unknown as ProveHostCore
  const views: IntraTenantRbacExchange[] = [a, b].map((h, i) => ({
    ...toRbacExchange(recorded(h.id, i + 1, h.persona)),
    wireAuthCustody: factLogWireAuthCustody(core, h.id),
  }))
  const graph = buildOracleFactGraph(views)
  const [fa, fb] = views.map(v => graph.exchangesById.get(oracleFactId(v)))
  assert.ok(fa?.wireAuthCustody && fb?.wireAuthCustody, 'both facts seal broker custody')
  return [fa, fb]
}

const bearerHop = (id: string, persona: string, token: string, jar: string | null): Hop => ({
  id,
  persona,
  headers: { authorization: `Bearer ${token}`, ...(jar ? { cookie: `ui_pref=${jar}` } : {}) },
  vaultHeaders: ['authorization'],
  vaultCookies: [],
  jarCookies: jar ? ['ui_pref'] : [],
})

describe('oracle fact adapter custody: principal parity by credential value', () => {
  test('one vault credential under two labels with distinct ambient jar cookies is never distinct', () => {
    const [owner, member] = sealPair(
      bearerHop('ex-owner', 'owner', SHARED, 'owner-jar-1'),
      bearerHop('ex-member', 'member', SHARED, 'member-jar-2'),
    )
    assert.notEqual(owner.canonicalActor, member.canonicalActor)
    assert.equal(principalCredParity(owner, member), 'same')
    assert.equal(principalCredParity(member, owner), 'same')
  })

  test('one credential re-carried as header for one label and cookie for the other is never distinct', () => {
    const header = bearerHop('ex-owner', 'owner', SHARED, null)
    const cookie: Hop = {
      id: 'ex-member',
      persona: 'member',
      headers: { cookie: `session=Bearer ${SHARED}` },
      vaultHeaders: [],
      vaultCookies: ['session'],
      jarCookies: [],
    }
    const [owner, member] = sealPair(header, cookie)
    assert.notEqual(principalCredParity(owner, member), 'distinct')
  })

  test('one label whose jar churns beside a kept vault credential proves neither', () => {
    const [a, b] = sealPair(
      bearerHop('ex-a', 'member', SHARED, 'jar-before'),
      bearerHop('ex-b', 'member', SHARED, 'jar-after'),
    )
    assert.equal(principalCredParity(a, b), 'unknown')
  })

  test('a value both jars hold beside distinct vault credentials proves neither', () => {
    const [owner, member] = sealPair(
      bearerHop('ex-owner', 'owner', SHARED, 'lb-node-1'),
      bearerHop('ex-member', 'member', OTHER, 'lb-node-1'),
    )
    assert.equal(principalCredParity(owner, member), 'unknown')
  })

  test('disjoint credentials (ambient jar cookies included) still read distinct; identical planes read same', () => {
    const [owner, member] = sealPair(
      bearerHop('ex-owner', 'owner', SHARED, 'owner-jar-1'),
      bearerHop('ex-member', 'member', OTHER, 'member-jar-2'),
    )
    assert.equal(principalCredParity(owner, member), 'distinct')
    const [x, y] = sealPair(
      bearerHop('ex-x', 'owner', SHARED, 'jar-1'),
      bearerHop('ex-y', 'member', SHARED, 'jar-1'),
    )
    assert.equal(principalCredParity(x, y), 'same')
  })
})
