/**
 * Rung-1 (<5s, `$0`, loopback-free) pins for Council #52 Move 5 W0 (RBAC live capture), every verdict judged by the
 * UNTOUCHED `intra_tenant_rbac` kernel:
 *   (1) host auto-captured `LiveRoleDenialLedger` witnesses settle a vulnerable member write through
 *       `settleProveIntraTenantRbac` (`coding_prove.rbac.live_denial_witness_recorded`), including the three Wave-3
 *       capture gaps: a sibling pair recorded from the proof round's own broker hops (same fact-log ids), a member
 *       `/me` read that preceded the denial (round-sourced `memberAlive`), and a declared tenant spelling that differs
 *       from the ledger's case-folded key; clean twins (no denial, no readback, 401 without a same-generation alive,
 *       unanchored alive) are rejected (0 FP).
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
  preRoundFactLogTestSeq,
  sequentialRoundHostOrder,
} from './helpers/prove-host-test-ports.ts'
import { custodyStamps } from './helpers/live-denial-sequential.ts'

const ORIGIN = 'http://127.0.0.1:4311'
const ENTITY = '/api/projects/prj-owner-77'
const SETTINGS = `${ENTITY}/settings`
const MARK = 'kovo_rb_c52e2e0a1b2c3d4e5f60718293a4'
const ME = { id: 'usr-member-3', email: 'member@example.test' }
const CUSTODY: Readonly<Record<string, readonly string[]>> = {
  owner: ['owner@example.test'],
  member: ['member@example.test'],
}
const WITNESS_RECORDED = 'coding_prove.rbac.live_denial_witness_recorded'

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
  const ledger = new LiveRoleDenialLedger({ custodyOf: k => CUSTODY[k] ?? [] })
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
      requestHeaders: { accept: 'application/json' },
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
      credentialFingerprintOf: p => `fp-${p}`,
      roleWitnesses: createRoleWitnessPort(ledger),
      ensureAnonControl: async () => undefined,
      kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
      onCounter: (k: string) => void counters.set(k, (counters.get(k) ?? 0) + 1),
      hostOrder: sequentialRoundHostOrder(() => round),
      factLogSeqOf: preRoundFactLogTestSeq(() => round),
      memberAlive: { kind: 'unavailable', reason: 'test_no_alive_seam' },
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

describe('C52 (1): host auto-captured live role-denial witnesses settle via the untouched kernel', () => {
  const confirmedCases: readonly [string, Scenario, string][] = [
    ['ledger pair recorded before the round, alive after the denial', {}, 'ledger'],
    [
      "sibling pair recorded from the round's own broker hops (same fact-log ids)",
      { sibling: 'in_round', alive: 'none', roundMe: 'anchored' },
      'ledger',
    ],
    [
      "member /me read preceded the denial: the round's anchored /me is the memberAlive",
      { alive: 'before_denial', roundMe: 'anchored' },
      'round',
    ],
    [
      "declared tenant spelling differs from the ledger's case-folded key",
      { tenant: 'Tenant-A' },
      'ledger',
    ],
  ]
  for (const [name, sc, aliveSource] of confirmedCases) {
    it(`vulnerable twin: ${name} -> CONFIRMED (1/1)`, async () => {
      const { out, counters } = await settleScenario(sc)
      assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
      assert.equal(
        (out.receipt?.evidence as { premiseKind?: string }).premiseKind,
        'dynamic_sibling_denial',
      )
      assert.equal(counters.get(WITNESS_RECORDED), 1)
      assert.equal(counters.get(`coding_prove.rbac.live_denial_alive.${aliveSource}`), 1)
    })
  }

  it("in-round witness hops stay the round's own exchanges (never a duplicate transcript id)", async () => {
    const { counters } = await settleScenario({
      sibling: 'in_round',
      alive: 'none',
      roundMe: 'anchored',
    })
    assert.equal(counters.get('coding_prove.rbac.live_denial_witness_in_round'), 1)
  })

  const rejectedCases: readonly [string, Scenario, RegExp][] = [
    [
      'member legitimately allowed on the sibling (no denial pair)',
      { memberSiblingStatus: 200 },
      /missing_role_restriction_premise/,
    ],
    ['write never landed (no marker readback)', { readbackLands: false }, /.+/],
    [
      '401 witness with only a round-sourced (generation-unknown) alive',
      { memberSiblingStatus: 401, alive: 'before_denial', roundMe: 'anchored' },
      /missing_role_restriction_premise/,
    ],
    [
      "round /me read not anchored by the member's custody",
      { alive: 'before_denial', roundMe: 'unanchored' },
      /missing_role_restriction_premise/,
    ],
    [
      'no post-denial alive anywhere',
      { alive: 'before_denial' },
      /missing_role_restriction_premise/,
    ],
  ]
  for (const [name, sc, code] of rejectedCases) {
    it(`clean twin: ${name} -> REJECTED (0/1 FP)`, async () => {
      const { out, counters } = await settleScenario(sc)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.match(out.reasonCode, code)
      if (sc.readbackLands !== false) assert.equal(counters.get(WITNESS_RECORDED), undefined)
    })
  }

  it('surfaces the first failed live-premise check as a counter', async () => {
    const { counters } = await settleScenario({ alive: 'before_denial', roundMe: 'unanchored' })
    assert.equal(counters.get('coding_prove.rbac.live_premise_unresolved.missing_actor_subject'), 1)
  })
})
