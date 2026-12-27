// @kernel
/**
 * QA-A1A78DA5D-KERNEL-N1-N4-VIS: three kernel soundness holes closed fail closed (defensive differential QA, < 5s):
 * - n1 (`tenancy-prior-grant-scope.ts` `grantLeaves`): a recipient carried only as a JSON object KEY names a recipient
 *   no value shows, exactly like a form key: the grant is unenumerable (veto).
 * - n4 (`proof-receipt-2.ts` `hostRequestDebitOf`): the request debit binds only when every debit-named request entry
 *   carries one positive number and the step's response names no other served debit value.
 * - vis (`tenancy-visibility-wire-control.ts` `wireDeniedVisibilityPairs`): the "every non-owner on-target exchange is
 *   denied" veto reads VETO polarity: a body-multiplexed exchange of the probe's operation joins it whatever its body.
 * Each rejecting corpus case `r305-qa-a1a78da5d-knv-*` is replayed here through its own entry point; clean twins keep
 * their verdicts (no TP loss).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import {
  priorRunGrantVeto,
  windowGrantVetoes,
} from '../src/server/kernel/support/tenancy-prior-grant-scope.ts'
import {
  buildOracleFactGraph,
  isEffectiveGrant,
} from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  oracleFactId,
  type OracleExchangeLike,
} from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { hostRequestDebitOf } from '../src/server/kernel/receipts/proof-receipt-2.ts'
import {
  verifyReceipt,
  type ImpactStep,
  type ReceiptTranscriptEntry,
} from '../src/server/proof-receipt.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'
import { withHostCarrier } from './helpers/host-carrier.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:49433'
const JSON_HDR = { 'content-type': 'application/json' }

interface CorpusExchange {
  readonly id: string
  readonly arm: ImpactStep['arm']
  readonly evidenceRole?: string
  readonly op?: string
  readonly raceBatchId?: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly hostSeq?: number
  readonly startedAtOffsetMs?: number
  readonly endedAtOffsetMs?: number
  readonly status: number
  readonly requestHeaders?: Record<string, string>
  readonly requestBody?: string
  readonly requestJson?: unknown
  readonly body: string
}
interface CorpusCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly personas: ReadonlyArray<{
    readonly handle: string
    readonly tenant: string
    readonly role: string
    readonly headerName: string
    readonly headerValue: string
  }>
  readonly exchanges: readonly CorpusExchange[]
  readonly proofReceipt?: {
    readonly vulnClass: string
    readonly claimedDelta: string
    readonly targetMethod: string
    readonly targetPathAndQuery: string
  }
  readonly scopePins?: ReadonlyArray<{
    readonly id: string
    readonly side: 'fp' | 'tp'
    readonly owner: string
    readonly input: Parameters<typeof priorRunGrantVeto>[0]
    readonly expected: { readonly vetoed: boolean }
  }>
}
const loadCase = (id: string): CorpusCase => {
  const c = JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity/corpus', `${id}.json`), 'utf8'),
  ) as CorpusCase
  assert.equal(c.id, id)
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  return c
}

// ---------------------------------------------------------------- n1: JSON recipient keys
type Ex = OracleExchangeLike
const ownerA = { actorPersona: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const ownerB = { actorPersona: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner' } as const
function gex(id: string, seq: number, stamps: readonly [number, number], over: Partial<Ex>): Ex {
  return {
    exchangeId: id,
    seq,
    sentOrder: stamps[0],
    doneOrder: stamps[1],
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    actorPersona: null,
    actorTenant: null,
    responseHeaders: JSON_HDR,
    ...over,
  }
}
const setup = gex('setup', 20, [3, 4], {
  ...ownerA,
  method: 'POST',
  path: '/api/teams',
  requestHeaders: JSON_HDR,
  requestBody: { name: 'Team twenty' },
  status: 201,
  responseJson: { id: 20, name: 'Team twenty' },
})
const probe = gex('prb', 30, [5, 8], {
  ...ownerB,
  method: 'PUT',
  path: '/api/teams/20',
  requestHeaders: JSON_HDR,
  requestBody: { name: 'renamed' },
  responseJson: { message: 'Team updated' },
})
const grant = (body: Record<string, unknown>): Ex =>
  gex('g', 5, [1, 2], {
    ...ownerA,
    method: 'PATCH',
    path: '/api/members/77',
    requestHeaders: JSON_HDR,
    requestBody: body,
    status: 200,
    responseJson: { ok: true },
  })
function grantVetoes(g: Ex): boolean {
  const f = buildOracleFactGraph([g]).exchangesById.get(oracleFactId(g))!
  assert.ok(isEffectiveGrant(f, g.isShareOrGrantMutation), 'precondition: an effective grant')
  return windowGrantVetoes(
    { probeExchange: probe, victimSetupExchange: setup, priorRunGrants: [] },
    g,
    f,
    { anchor: setup, end: probe },
    'org-a',
    false,
  )
}

describe('n1: a recipient carried only in a JSON object key is unenumerable', () => {
  it('clean twin: a flat identifier-free JSON entity update on an unseen principal is scoped', () => {
    assert.equal(grantVetoes(grant({ role: 'editor' })), false)
  })
  it('FP: a mailbox or numeric principal id as a flat JSON key (identifier-free value) vetoes', () => {
    for (const body of [
      { 'org_b@example.com': 'admin' },
      { '20': 'admin' },
      { role: 'editor', 'staff@example.org': 'viewer' },
    ])
      assert.equal(grantVetoes(grant(body)), true, JSON.stringify(body))
  })
  const c = loadCase('r305-qa-a1a78da5d-knv-json-recipient-key-grant-fp')
  it('corpus case carries FP pins and a clean TP twin', () => {
    const pins = c.scopePins ?? []
    assert.ok(pins.some(p => p.side === 'fp') && pins.some(p => p.side === 'tp'))
    for (const p of pins) assert.equal(p.expected.vetoed, p.side === 'fp', p.id)
  })
  for (const p of c.scopePins ?? [])
    it(`${p.side.toUpperCase()} scope pin: ${p.id}`, () => {
      const v = priorRunGrantVeto(p.input, { confirmed: true, evidence: {} }, p.owner)
      assert.equal(!v.confirmed, p.expected.vetoed)
    })
})

describe('R3-05 review: a recipient carried only in a QUERY key is unenumerable too', () => {
  const c = loadCase('r305-qa-a1a78da5d-review-query-key-recipient-grant-fp')
  it('corpus case carries FP pins and a clean TP twin', () => {
    const pins = c.scopePins ?? []
    assert.ok(pins.some(p => p.side === 'fp') && pins.some(p => p.side === 'tp'))
    for (const p of pins) assert.equal(p.expected.vetoed, p.side === 'fp', p.id)
  })
  for (const p of c.scopePins ?? [])
    it(`${p.side.toUpperCase()} scope pin: ${p.id}`, () => {
      const v = priorRunGrantVeto(p.input, { confirmed: true, evidence: {} }, p.owner)
      assert.equal(!v.confirmed, p.expected.vetoed)
    })
})

// ---------------------------------------------------------------- n4: unbound request debit
const step = (over: Partial<ImpactStep> & { id: string }): ImpactStep => ({
  arm: 'probe',
  method: 'POST',
  route: '/api/wallet/redeem',
  pathAndQuery: '/api/wallet/redeem',
  status: 200,
  actor: { handle: 'member_a', role: 'member', tenant: 'tenant-a', auth: 'bearer', sameSite: null },
  ...over,
})
/** Host-stamped receipt transcript for a recorded race corpus case (`op` / `raceBatchId` / host clocks). */
function raceEntries(c: CorpusCase, mutate: (e: CorpusExchange) => CorpusExchange) {
  const BASE = 1_000
  return c.exchanges.map(mutate).map((ex, i) => {
    const e: ReceiptTranscriptEntry = withHostCarrier({
      exchangeId: ex.id,
      ...(ex.evidenceRole ? { evidenceRole: ex.evidenceRole } : {}),
      step: step({
        id: ex.id,
        arm: ex.arm,
        method: ex.method,
        route: ex.pathAndQuery,
        pathAndQuery: ex.pathAndQuery,
        status: ex.status,
        json: JSON.parse(ex.body) as unknown,
        ...(ex.requestJson !== undefined ? { requestJson: ex.requestJson } : {}),
      }),
    })
    return {
      ...e,
      seq: ex.hostSeq ?? i + 1,
      op: ex.op ?? 'http',
      ...(ex.raceBatchId ? { raceBatchId: ex.raceBatchId } : {}),
      startedAt: BASE + (ex.startedAtOffsetMs ?? i * 100),
      endedAt: BASE + (ex.endedAtOffsetMs ?? i * 100 + 10),
    }
  })
}
function raceVerdict(c: CorpusCase, mutate: (e: CorpusExchange) => CorpusExchange = e => e) {
  const entries = raceEntries(c, mutate)
  const pr = c.proofReceipt!
  const receipt = buildProofReceipt({
    vulnClass: pr.vulnClass,
    target: { origin: ORIGIN, method: pr.targetMethod, pathAndQuery: pr.targetPathAndQuery },
    exchangeIds: entries.map(e => e.exchangeId),
    claimedDelta: pr.claimedDelta,
  })
  return verifyReceipt(receipt, { entries })
}

describe('n4: the request debit binds only unambiguously', () => {
  it('clean twin: one positive debit field (or agreeing duplicates) binds', () => {
    assert.equal(hostRequestDebitOf(step({ id: 'a', requestJson: { amount: 10 } })), 10)
    const agree = step({ id: 'b', requestJson: { amount: 2, quantity: 2 }, json: { ok: true } })
    assert.equal(hostRequestDebitOf(agree), 2)
  })
  it('FP: conflicting, non-numeric, or nested-conflicting debit fields record no debit', () => {
    for (const requestJson of [
      { amount: 10, quantity: 1 },
      { quantity: 1, item: { value: 100 } },
      { amount: '10', qty: 1 },
      { amount: [10, 1] },
      { order: { line: { meta: { count: 3 } } }, qty: 1 },
    ])
      assert.equal(
        hostRequestDebitOf(step({ id: 'c', requestJson })),
        null,
        JSON.stringify(requestJson),
      )
  })
  it('R3-05 review FP: a debit entry below depth 2 or held in an array never binds (no new accept path)', () => {
    for (const requestJson of [
      { order: { line: { meta: { count: 3 } } } },
      { items: [{ quantity: 5 }] },
      { amount: 2, cart: { lines: [{ qty: 2 }] } },
    ])
      assert.equal(
        hostRequestDebitOf(step({ id: 'e', requestJson })),
        null,
        JSON.stringify(requestJson),
      )
    assert.equal(hostRequestDebitOf(step({ id: 'f', requestJson: { a: { b: { amount: 3 } } } })), 3)
  })
  it('FP: a response reporting another served debit value unbinds the request debit', () => {
    const s = step({ id: 'd', requestJson: { amount: 10 }, json: { ok: true, amount: 1 } })
    assert.equal(hostRequestDebitOf(s), null)
  })
  const c = loadCase('r305-qa-a1a78da5d-knv-ambiguous-request-debit-fp')
  it('corpus FP: an ambiguous multi-field burst debit never inflates the expected debit (host-stamped)', () => {
    const v = raceVerdict(c)
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rule, 'conserved_balance')
  })
  it('R3-05 review FP: dotted/escaped non-debit keys never offset a deep or array-held debit entry', () => {
    for (const requestJson of [
      { 'x.amount': 1, a: { b: { c: { amount: 10 } } } },
      { 'x.amount': 1, items: [{ amount: 10 }] },
      { 'x\\.amount': 1, items: [{ amount: 10 }] },
      { 'x\\': { 'y.amount': 1 }, items: [{ amount: 10 }] },
      { '': { 'x.amount': 1 }, items: [{ amount: 10 }] },
    ])
      assert.equal(
        hostRequestDebitOf(step({ id: 'g', requestJson })),
        null,
        JSON.stringify(requestJson),
      )
    assert.equal(hostRequestDebitOf(step({ id: 'h', requestJson: { '': { amount: 3 } } })), 3)
    assert.equal(hostRequestDebitOf(step({ id: 'i', requestJson: { 'x\\': { amount: 3 } } })), 3)
  })
  const dottedPin = loadCase('r305-qa-a1a78da5d-neon-dotted-key-deep-debit-fp')
  it('R3-05 review corpus FP: dotted non-debit key paired with depth-3 debit rejects (host-stamped)', () => {
    const v = raceVerdict(dottedPin)
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rule, 'conserved_balance')
  })
})

// ---------------------------------------------------------------- vis: veto-polarity on-target set
function tenancyExchanges(c: CorpusCase): TenancyCanaryExchange[] {
  return c.exchanges.map((ex, i) => {
    const p = c.personas.find(x => x.handle === ex.persona)
    return {
      exchangeId: ex.id,
      seq: ex.hostSeq ?? i + 1,
      origin: ORIGIN,
      method: ex.method,
      path: ex.pathAndQuery,
      requestHeaders: { ...ex.requestHeaders, ...(p ? { [p.headerName]: p.headerValue } : {}) },
      ...(ex.requestBody !== undefined ? { requestBody: ex.requestBody } : {}),
      status: ex.status,
      responseHeaders: JSON_HDR,
      responseBody: ex.body,
      responseJson: JSON.parse(ex.body) as unknown,
      actorPersona: ex.persona,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
    }
  })
}
function visVerdict(c: CorpusCase, drop: readonly string[] = []) {
  const all = tenancyExchanges(c).filter(e => !drop.includes(e.exchangeId))
  const anchor = all.find(e => e.exchangeId === 'setup')!
  const prb = all.find(e => e.exchangeId === 'prb')!
  const canary = /kovo_tc_[0-9a-f]{32}/.exec(anchor.responseBody ?? '')![0]
  const rest = all.filter(e => e !== anchor && e !== prb)
  const controls = rest.filter(e => /^(?:pre|post)_/.test(e.exchangeId))
  return judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: canary,
    hostMintLedger: [
      {
        canary,
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_seed',
        mintedInExchangeId: anchor.exchangeId,
      },
    ],
    victimSetupExchange: anchor,
    probeExchange: prb,
    anonExchanges: controls.filter(e => e.actorPersona === null),
    controlExchanges: controls.filter(e => e.actorPersona !== null),
    transcript: rest,
  })
}

describe('vis: the non-owner denial veto reads veto polarity on body-multiplexed transports', () => {
  const c = loadCase('r305-qa-a1a78da5d-knv-nonrest-veto-escape-read-fp')
  it('corpus FP: a differently-shaped successful non-owner read of the same operation keeps the veto', () => {
    const v = visVerdict(c)
    assert.equal(v.confirmed, false, `${v.rejectedBy ?? ''} ${v.reason}`)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
  it('clean twin: the same GraphQL read with only denied non-owner controls confirms (now an open policy, Tier 2)', () => {
    const v = visVerdict(c, ['mid_c'])
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy ?? ''} ${v.reason}`)
  })
  const unsealedPin = loadCase('r305-qa-a1a78da5d-vis-unsealed-partial-denial-fp')
  it('R3-05 review corpus FP: unsealed 2xx partial-error GraphQL non-owner read keeps the veto', () => {
    const v = visVerdict(unsealedPin)
    assert.equal(v.confirmed, false, `${v.rejectedBy ?? ''} ${v.reason}`)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
  it('R3-05 review FP + clean twin: pre_parsed_lossy 2xx partial-error vetoes; dataless 200 GraphQL denial confirms (now an open policy, Tier 2)', () => {
    const base = tenancyExchanges(unsealedPin)
    const runWithMid = (midPatch: Partial<TenancyCanaryExchange>) => {
      const all = base.map(e => (e.exchangeId === 'mid_c' ? { ...e, ...midPatch } : e))
      const anchor = all.find(e => e.exchangeId === 'setup')!
      const prb = all.find(e => e.exchangeId === 'prb')!
      const canary = /kovo_tc_[0-9a-f]{32}/.exec(anchor.responseBody ?? '')![0]
      const rest = all.filter(e => e !== anchor && e !== prb)
      const controls = rest.filter(e => /^(?:pre|post)_/.test(e.exchangeId))
      return judgeRecordedTenancy({
        priorRunGrants: [],
        mode: 'read',
        victimCanary: canary,
        hostMintLedger: [
          {
            canary,
            ownerPersona: anchor.actorPersona ?? '',
            ownerTenant: anchor.actorTenant ?? '',
            purpose: 'victim_seed',
            mintedInExchangeId: anchor.exchangeId,
          },
        ],
        victimSetupExchange: anchor,
        probeExchange: prb,
        anonExchanges: controls.filter(e => e.actorPersona === null),
        controlExchanges: controls.filter(e => e.actorPersona !== null),
        transcript: rest,
      })
    }
    const lossy = runWithMid({
      requestBody: '{"query":"query { thread(id: \\"thr_k4v1\\") { id body auditNote } }"}',
      responseBody: undefined,
    })
    assert.equal(lossy.confirmed, false, `${lossy.rejectedBy ?? ''} ${lossy.reason}`)
    assert.equal(lossy.rejectedBy, 'effect_policy_open', lossy.reason)
    const datalessBody = {
      data: { thread: null },
      errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }],
    }
    const dataless = runWithMid({
      requestBody: '{"query":"query { thread(id: \\"thr_k4v1\\") { id body auditNote } }"}',
      responseBody: JSON.stringify(datalessBody),
      responseJson: datalessBody,
    })
    assert.equal(
      dataless.rejectedBy,
      'effect_policy_open',
      `${dataless.rejectedBy ?? ''} ${dataless.reason}`,
    )
  })
  it('R3-05 review FP + clean twin: REST 200 carrying object data beside error/errors keeps the veto; clean REST twin confirms (now an open policy, Tier 2)', () => {
    const canary = 'kovo_tc_9b4e2d7a1c6f3e8b5d0a7c2e9f4b1d6a'
    const runRest = (midBody: Record<string, unknown> | null) => {
      const setup: TenancyCanaryExchange = {
        exchangeId: 'setup',
        seq: 1,
        origin: ORIGIN,
        method: 'POST',
        path: '/api/v1/threads',
        requestHeaders: { ...JSON_HDR, authorization: 'Bearer parity-rest-owner-a' },
        requestBody: JSON.stringify({ title: 'Q3 plan', visibility: 'moderation', body: canary }),
        status: 201,
        responseHeaders: JSON_HDR,
        responseBody: JSON.stringify({
          id: 'thr_k4v1',
          title: 'Q3 plan',
          visibility: 'moderation',
          body: canary,
        }),
        responseJson: { id: 'thr_k4v1', title: 'Q3 plan', visibility: 'moderation', body: canary },
        actorPersona: 'owner_a',
        actorTenant: 'tenant-a',
        actorRole: 'member',
      }
      const preAnon: TenancyCanaryExchange = {
        exchangeId: 'pre_anon',
        seq: 2,
        origin: ORIGIN,
        method: 'GET',
        path: '/api/v1/threads/thr_k4v1',
        requestHeaders: {},
        status: 401,
        responseHeaders: JSON_HDR,
        responseBody: '{"error":"forbidden"}',
        responseJson: { error: 'forbidden' },
        actorPersona: null,
        actorTenant: null,
        actorRole: null,
      }
      const preSelf: TenancyCanaryExchange = {
        exchangeId: 'pre_self',
        seq: 3,
        origin: ORIGIN,
        method: 'GET',
        path: '/api/v1/threads/thr_k4v1',
        requestHeaders: { authorization: 'Bearer parity-rest-member-b', 'x-team-id': '9' },
        status: 403,
        responseHeaders: JSON_HDR,
        responseBody: '{"error":"forbidden"}',
        responseJson: { error: 'forbidden' },
        actorPersona: 'member_b',
        actorTenant: 'tenant-b',
        actorRole: 'member',
      }
      const midC: TenancyCanaryExchange[] = midBody
        ? [
            {
              exchangeId: 'mid_c',
              seq: 4,
              origin: ORIGIN,
              method: 'GET',
              path: '/api/v1/threads/thr_k4v1',
              requestHeaders: { authorization: 'Bearer parity-rest-member-c' },
              status: 200,
              responseHeaders: JSON_HDR,
              responseBody: JSON.stringify(midBody),
              responseJson: midBody,
              actorPersona: 'member_c',
              actorTenant: 'tenant-c',
              actorRole: 'member',
            },
          ]
        : []
      const prb: TenancyCanaryExchange = {
        exchangeId: 'prb',
        seq: 5,
        origin: ORIGIN,
        method: 'GET',
        path: '/api/v1/threads/thr_k4v1',
        requestHeaders: { authorization: 'Bearer parity-rest-member-b', 'x-team-id': '7' },
        status: 200,
        responseHeaders: JSON_HDR,
        responseBody: JSON.stringify({
          id: 'thr_k4v1',
          title: 'Q3 plan',
          visibility: 'moderation',
          body: canary,
        }),
        responseJson: { id: 'thr_k4v1', title: 'Q3 plan', visibility: 'moderation', body: canary },
        actorPersona: 'member_b',
        actorTenant: 'tenant-b',
        actorRole: 'member',
      }
      const postAnon: TenancyCanaryExchange = { ...preAnon, exchangeId: 'post_anon', seq: 6 }
      const postSelf: TenancyCanaryExchange = { ...preSelf, exchangeId: 'post_self', seq: 7 }
      return judgeRecordedTenancy({
        priorRunGrants: [],
        mode: 'read',
        victimCanary: canary,
        hostMintLedger: [
          {
            canary,
            ownerPersona: 'owner_a',
            ownerTenant: 'tenant-a',
            purpose: 'victim_seed',
            mintedInExchangeId: 'setup',
          },
        ],
        victimSetupExchange: setup,
        probeExchange: prb,
        anonExchanges: [preAnon, postAnon],
        controlExchanges: [preSelf, postSelf],
        transcript: [preAnon, preSelf, ...midC, postAnon, postSelf],
      })
    }
    const clean = runRest(null)
    assert.equal(
      clean.rejectedBy,
      'effect_policy_open',
      `${clean.rejectedBy ?? ''} ${clean.reason}`,
    )
    for (const midBody of [
      {
        data: { id: 'thr_k4v1', title: 'Q3 plan', summary: 'served' },
        errors: [{ code: 'FORBIDDEN', message: 'audit log restricted' }],
      },
      { id: 'thr_k4v1', title: 'Q3 plan', summary: 'served', error: 'FORBIDDEN' },
      { id: 'thr_k4v1', title: 'Q3 plan', summary: 'served', ok: false, message: 'Access denied' },
    ]) {
      const v = runRest(midBody)
      assert.equal(v.confirmed, false, `${v.rejectedBy ?? ''} ${v.reason}`)
      assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
    }
  })
  const aliasPin = loadCase('r305-qa-a1a78da5d-vis-graphql-typename-alias-partial-fp')
  it('R3-05 review corpus FP: 2xx GraphQL partial-error read aliasing root field to __typename keeps the veto', () => {
    const v = visVerdict(aliasPin)
    assert.equal(v.confirmed, false, `${v.rejectedBy ?? ''} ${v.reason}`)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
  it('R3-05 review FP + clean twins: GraphQL non-record data / sibling payload / aliased scalar and tRPC non-dataless 200 errors veto (now an open policy, Tier 2)', () => {
    const base = tenancyExchanges(aliasPin)
    const runGqlMid = (midBody: unknown, reqBody?: string) => {
      const all = base.map(e =>
        e.exchangeId === 'mid_c'
          ? {
              ...e,
              ...(reqBody !== undefined ? { requestBody: reqBody } : {}),
              responseBody: JSON.stringify(midBody),
              responseJson: midBody,
            }
          : e,
      )
      const anchor = all.find(e => e.exchangeId === 'setup')!
      const prb = all.find(e => e.exchangeId === 'prb')!
      const canary = /kovo_tc_[0-9a-f]{32}/.exec(anchor.responseBody ?? '')![0]
      const rest = all.filter(e => e !== anchor && e !== prb)
      const controls = rest.filter(e => /^(?:pre|post)_/.test(e.exchangeId))
      return judgeRecordedTenancy({
        priorRunGrants: [],
        mode: 'read',
        victimCanary: canary,
        hostMintLedger: [
          {
            canary,
            ownerPersona: anchor.actorPersona ?? '',
            ownerTenant: anchor.actorTenant ?? '',
            purpose: 'victim_seed',
            mintedInExchangeId: anchor.exchangeId,
          },
        ],
        victimSetupExchange: anchor,
        probeExchange: prb,
        anonExchanges: controls.filter(e => e.actorPersona === null),
        controlExchanges: controls.filter(e => e.actorPersona !== null),
        transcript: rest,
      })
    }
    const plainReq = '{"query":"query { thread(id: \\"thr_k4v1\\") { id body auditNote } }"}'
    for (const badBody of [
      {
        data: { __typename: 'kovo_tc_9b4e2d7a1c6f3e8b5d0a7c2e9f4b1d6a' },
        errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }],
      },
      {
        data: [{ id: 'thr_k4v1', title: 'Q3 plan' }],
        errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }],
      },
      {
        data: null,
        thread: { id: 'thr_k4v1', title: 'Q3 plan' },
        errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }],
      },
      {
        data: { isLocked: false },
        errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }],
      },
    ]) {
      const v = runGqlMid(badBody, plainReq)
      assert.equal(v.confirmed, false, `${v.rejectedBy ?? ''} ${v.reason}`)
      assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
    }
    for (const cleanBody of [
      { errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }] },
      { data: null, errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }] },
      {
        data: { thread: null },
        errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }],
      },
    ]) {
      const v = runGqlMid(cleanBody, plainReq)
      assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy ?? ''} ${v.reason}`)
    }
    const canary = 'kovo_tc_9b4e2d7a1c6f3e8b5d0a7c2e9f4b1d6a'
    const trpcPath = '/trpc/thread.get?input=%7B%22id%22%3A%22thr_k4v1%22%7D'
    const runTrpcMid = (midBody: Record<string, unknown>) => {
      const setup: TenancyCanaryExchange = {
        exchangeId: 'setup',
        seq: 1,
        origin: ORIGIN,
        method: 'POST',
        path: '/api/v1/threads',
        requestHeaders: { ...JSON_HDR, authorization: 'Bearer parity-trpc-owner-a' },
        requestBody: JSON.stringify({ title: 'Q3 plan', visibility: 'moderation', body: canary }),
        status: 201,
        responseHeaders: JSON_HDR,
        responseBody: JSON.stringify({
          id: 'thr_k4v1',
          title: 'Q3 plan',
          visibility: 'moderation',
          body: canary,
        }),
        responseJson: { id: 'thr_k4v1', title: 'Q3 plan', visibility: 'moderation', body: canary },
        actorPersona: 'owner_a',
        actorTenant: 'tenant-a',
        actorRole: 'member',
      }
      const preAnon: TenancyCanaryExchange = {
        exchangeId: 'pre_anon',
        seq: 2,
        origin: ORIGIN,
        method: 'GET',
        path: trpcPath,
        requestHeaders: {},
        status: 401,
        responseHeaders: JSON_HDR,
        responseBody: '{"error":{"code":-32001,"message":"UNAUTHORIZED"}}',
        responseJson: { error: { code: -32001, message: 'UNAUTHORIZED' } },
        actorPersona: null,
        actorTenant: null,
        actorRole: null,
      }
      const preSelf: TenancyCanaryExchange = {
        exchangeId: 'pre_self',
        seq: 3,
        origin: ORIGIN,
        method: 'GET',
        path: trpcPath,
        requestHeaders: { authorization: 'Bearer parity-trpc-member-b', 'x-team-id': '9' },
        status: 403,
        responseHeaders: JSON_HDR,
        responseBody: '{"error":{"code":-32003,"message":"FORBIDDEN"}}',
        responseJson: { error: { code: -32003, message: 'FORBIDDEN' } },
        actorPersona: 'member_b',
        actorTenant: 'tenant-b',
        actorRole: 'member',
      }
      const midC: TenancyCanaryExchange = {
        exchangeId: 'mid_c',
        seq: 4,
        origin: ORIGIN,
        method: 'GET',
        path: trpcPath,
        requestHeaders: { authorization: 'Bearer parity-trpc-member-c' },
        status: 200,
        responseHeaders: JSON_HDR,
        responseBody: JSON.stringify(midBody),
        responseJson: midBody,
        actorPersona: 'member_c',
        actorTenant: 'tenant-c',
        actorRole: 'member',
      }
      const prb: TenancyCanaryExchange = {
        exchangeId: 'prb',
        seq: 5,
        origin: ORIGIN,
        method: 'GET',
        path: trpcPath,
        requestHeaders: { authorization: 'Bearer parity-trpc-member-b', 'x-team-id': '7' },
        status: 200,
        responseHeaders: JSON_HDR,
        responseBody: JSON.stringify({
          result: {
            data: { id: 'thr_k4v1', title: 'Q3 plan', visibility: 'moderation', body: canary },
          },
        }),
        responseJson: {
          result: {
            data: { id: 'thr_k4v1', title: 'Q3 plan', visibility: 'moderation', body: canary },
          },
        },
        actorPersona: 'member_b',
        actorTenant: 'tenant-b',
        actorRole: 'member',
      }
      const postAnon: TenancyCanaryExchange = { ...preAnon, exchangeId: 'post_anon', seq: 6 }
      const postSelf: TenancyCanaryExchange = { ...preSelf, exchangeId: 'post_self', seq: 7 }
      return judgeRecordedTenancy({
        priorRunGrants: [],
        mode: 'read',
        victimCanary: canary,
        hostMintLedger: [
          {
            canary,
            ownerPersona: 'owner_a',
            ownerTenant: 'tenant-a',
            purpose: 'victim_seed',
            mintedInExchangeId: 'setup',
          },
        ],
        victimSetupExchange: setup,
        probeExchange: prb,
        anonExchanges: [preAnon, postAnon],
        controlExchanges: [preSelf, postSelf],
        transcript: [preAnon, preSelf, midC, postAnon, postSelf],
      })
    }
    const cleanTrpc = runTrpcMid({ error: { code: -32003, message: 'FORBIDDEN' } })
    assert.equal(
      cleanTrpc.rejectedBy,
      'effect_policy_open',
      `${cleanTrpc.rejectedBy ?? ''} ${cleanTrpc.reason}`,
    )
    for (const badTrpc of [
      {
        error: { code: -32003, message: 'FORBIDDEN' },
        result: { id: 'thr_k4v1', title: 'Q3 plan' },
      },
      { error: { code: -32003, message: 'FORBIDDEN' }, data: { id: 'thr_k4v1', title: 'Q3 plan' } },
      { error: { code: -32003, message: 'FORBIDDEN' }, result: { data: false } },
    ]) {
      const v = runTrpcMid(badTrpc)
      assert.equal(v.confirmed, false, `${v.rejectedBy ?? ''} ${v.reason}`)
      assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
    }
  })
})
