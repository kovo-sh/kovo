/**
 * Rung-1 (<5s, `$0`, loopback-free) pins for the host auto-captured `LiveRoleDenialLedger` witnesses: a recorded denial of
 * a sibling operation proves no premise for the probed one, so `settleProveIntraTenantRbac` leaves the member write an open
 * policy (`AKS-M5-PLAIN-RBAC: a`), and its clean twins never confirm.
 */
import assert from 'node:assert/strict'
import { markerMintForTest } from './helpers/rbac-marker-mint.ts'
import { describe, it } from 'node:test'
import {
  LiveRoleDenialLedger,
  type LiveRoleDenialExchange,
} from '../src/server/engine/live-role-denial-ledger.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { settleProveIntraTenantRbac } from './helpers/judged-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import {
  NO_ARM_IDENTITY,
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
  sequentialRoundHostOrder,
} from './helpers/prove-host-test-ports.ts'
import { custodyStamps } from './helpers/live-denial-sequential.ts'
import { sentHeadersOf } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'

const ORIGIN = 'http://127.0.0.1:4311'
const ENTITY = '/api/projects/prj-owner-77'
const SETTINGS = `${ENTITY}/settings`
const MARK = 'kovo_rb_c52e2e0a1b2c3d4e5f60718293a4'
const ME = { id: 'usr-member-3', email: 'member@example.test' }
interface Scenario {
  /** Declared persona tenant spelling (the ledger keys the case-folded one). */
  readonly tenant?: string
  /** Where the sibling owner 200 / member denial pair was recorded. */
  readonly sibling?: 'before_round' | 'in_round' | 'none'
  readonly memberSiblingStatus?: number
  /** The member's custody-anchored `/me` read: after the denial (ledger alive), before it, or absent. */
  readonly alive?: 'after_denial' | 'before_denial' | 'none'
  /** Round-local member `/me` read (after every injected witness). */
  readonly roundMe?: 'anchored' | 'unanchored' | 'none'
  readonly readbackLands?: boolean
}

let n = 0
function settleScenario(sc: Scenario) {
  const tenant = sc.tenant ?? 'tenant-a'
  const personas = [
    { id: 'owner', tenant, role: 'admin' },
    { id: 'member', tenant, role: 'member' },
  ]
  const ledger = new LiveRoleDenialLedger({})
  const live = (id: string, who: string, o: Partial<LiveRoleDenialExchange>) =>
    ledger.recordExchange({
      dispatchedAfter: ledger.dispatchOrder(),
      exchangeId: id,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: ENTITY,
      status: 200,
      credKey: who,
      tenant: tenant.toLowerCase(),
      requestHeaders: sentHeadersOf({ accept: 'application/json' }),
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ id: 'prj-owner-77', name: 'roadmap' }),
      attestedAuthHeaders: ['cookie'],
      ...custodyStamps({ sessionGeneration: `gen-${who}` }),
      ...o,
    })
  const run = (n += 1)
  const memberStatus = sc.memberSiblingStatus ?? 403
  const memberAllowed = memberStatus >= 200 && memberStatus < 300
  const memberBody = memberAllowed
    ? { id: 'prj-owner-77', name: 'roadmap' }
    : { error: 'forbidden' }
  const denial = { status: memberStatus, responseBody: JSON.stringify(memberBody) }
  const meBody = JSON.stringify(ME)
  if (sc.alive === 'before_denial')
    live(`w${run}-me`, 'member', { pathAndQuery: '/api/me', responseBody: meBody })
  if ((sc.sibling ?? 'before_round') === 'before_round') {
    live(`w${run}-own`, 'owner', {})
    live(`w${run}-mem`, 'member', denial)
  }
  if ((sc.alive ?? 'after_denial') === 'after_denial')
    live(`w${run}-alive`, 'member', { pathAndQuery: '/api/me', responseBody: meBody })

  const ex = (
    exchangeId: string,
    seq: number,
    actorPersona: string,
    method: string,
    path: string,
    status: number,
    responseJson: unknown,
    extra: { roleTag?: string; body?: unknown } = {},
  ): RecordedProveExchange => {
    const anon = actorPersona === 'anonymous'
    const requestBody = extra.body === undefined ? undefined : JSON.stringify(extra.body)
    return {
      exchangeId,
      seq,
      origin: ORIGIN,
      method,
      path,
      pathAndQuery: path,
      query: {},
      rawRequestUrl: path,
      rawRequestHeaders: {},
      rawRequestBody: requestBody,
      requestHeaders: { accept: 'application/json' },
      requestBody,
      requestJson: extra.body,
      status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(responseJson),
      responseJson,
      actorPersona,
      actorTenant: anon ? null : tenant,
      actorRole: anon ? null : (personas.find(p => p.id === actorPersona)?.role ?? null),
      credentialFingerprint: anon ? null : `fp-${actorPersona}`,
      usedHandles: [],
      ...(extra.roleTag ? { roleTag: extra.roleTag } : {}),
    } as RecordedProveExchange
  }
  const landed = sc.readbackLands ?? true
  const round: RecordedProveExchange[] = []
  if (sc.sibling === 'in_round') {
    // The round's sibling hops ride the run broker: the ledger records them under the SAME fact-log ids.
    round.push(
      ex(`r${run}-own`, round.length + 1, 'owner', 'GET', ENTITY, 200, {
        id: 'prj-owner-77',
        name: 'roadmap',
      }),
    )
    live(`r${run}-own`, 'owner', {})
    round.push(
      ex(`r${run}-mem`, round.length + 1, 'member', 'GET', ENTITY, denial.status, memberBody),
    )
    live(`r${run}-mem`, 'member', denial)
  }
  if ((sc.roundMe ?? 'none') !== 'none') {
    const me = sc.roundMe === 'anchored' ? ME : { id: 'usr-member-3', plan: 'pro' }
    round.push(ex(`r${run}-me`, round.length + 1, 'member', 'GET', '/api/me', 200, me))
    if (sc.roundMe === 'anchored' && sc.sibling === 'in_round')
      live(`r${run}-me`, 'member', { pathAndQuery: '/api/me', responseBody: JSON.stringify(me) })
  }
  const s = () => round.length + 1
  round.push(
    ex(
      `r${run}-priv`,
      s(),
      'owner',
      'PUT',
      SETTINGS,
      200,
      { ok: true, id: 'prj-owner-77' },
      {
        roleTag: 'privilegedControl',
        body: { title: 'owner-set' },
      },
    ),
  )
  round.push(
    ex(
      `r${run}-before`,
      s(),
      'owner',
      'GET',
      ENTITY,
      200,
      { id: 'prj-owner-77', title: 'owner-set' },
      {
        roleTag: 'beforeRead',
      },
    ),
  )
  round.push(
    ex(
      `r${run}-probe`,
      s(),
      'member',
      'PUT',
      SETTINGS,
      200,
      { ok: true, id: 'prj-owner-77' },
      {
        roleTag: 'probe',
        body: { title: MARK },
      },
    ),
  )
  round.push(
    ex(
      `r${run}-anon`,
      s(),
      'anonymous',
      'PUT',
      SETTINGS,
      401,
      { error: 'unauthenticated' },
      {
        body: { title: 'owner-set' },
      },
    ),
  )
  round.push(
    ex(
      `r${run}-after`,
      s(),
      'owner',
      'GET',
      ENTITY,
      200,
      {
        id: 'prj-owner-77',
        title: landed ? MARK : 'owner-set',
      },
      { roleTag: 'afterRead' },
    ),
  )
  const counters = new Map<string, number>()
  return settleProveIntraTenantRbac(
    {
      kernel: createProveHostKernel(),
      personas,
      personaInfoOf: p => personas.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
      roleWitnesses: createRoleWitnessPort(ledger),
      ensureAnonControl: async () => undefined,
      kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
      onCounter: (k: string) => void counters.set(k, (counters.get(k) ?? 0) + 1),
      hostOrder: sequentialRoundHostOrder(() => round),
      smallDomainK6: NO_SMALL_DOMAIN_K6,
      wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
      armIdentityOf: NO_ARM_IDENTITY,
      originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test_no_fact_log' }),
    },
    round,
    { oracle: 'intra_tenant_rbac', script: '' },
    undefined,
    markerMintForTest(MARK),
    [],
  ).then(out => ({ out, counters }))
}

describe('C52 (1): host auto-captured live role-denial witnesses prove no premise', () => {
  const scenarios: readonly [string, Scenario][] = [
    ['ledger pair recorded before the round', {}],
    ["sibling pair recorded from the round's own broker hops", { sibling: 'in_round' }],
    ['member legitimately allowed on the sibling', { memberSiblingStatus: 200 }],
    ['write never landed (no marker readback)', { readbackLands: false }],
  ]
  for (const [name, sc] of scenarios)
    it(`re-pinned (AKS-M5-PLAIN-RBAC: a): ${name} -> an open policy, never confirmed`, async () => {
      const { out } = await settleScenario(sc)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    })
})
