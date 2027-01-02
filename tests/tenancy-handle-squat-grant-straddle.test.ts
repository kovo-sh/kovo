// @kernel
/**
 * BH94 `tenancy_handle_squat` grant window vs host event order. Fact-log order is completion order, so a principal_b
 * share of P that the host sent while the probe M2 was in flight lands after M2 (`fl(share) > fl(M2)`) yet may have
 * committed before M2 was served: `grantInWindow` must overlap-check host stamps through the shared `mayLieInWindow`.
 * Clean twin: the same share sent only after M2 completed keeps leaving the policy open.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  evaluateTenancyHandleSquat,
  type PreRegistrationInput,
  type SequentialPredictionInput,
} from '../src/server/kernel/oracles/tenancy-handle-squat.ts'

const ORIGIN = 'http://127.0.0.1:4471'
const JSON_HDR = { 'content-type': 'application/json' }
const CANARY = 'kovo_tc_W4nB8qT2xK6vR9mZ3pL7dH5jF1'
const P = '8842'
const ORDER = `/api/orders/${P}`
const PERSONAS: Record<string, { tenant: string; role: string; token: string }> = {
  member_a: { tenant: 'tenant-a', role: 'member', token: 'Bearer tok-member-a-48r' },
  owner_b: { tenant: 'tenant-b', role: 'owner', token: 'Bearer tok-owner-b-73m' },
  outsider_c: { tenant: 'tenant-c', role: 'member', token: 'Bearer tok-outsider-c-19w' },
}
type Over = Partial<TenancyCanaryExchange>
type Order = readonly [sent: number, done: number]
function ex(id: string, fl: number, order: Order, persona: string, o: Over): TenancyCanaryExchange {
  const p = PERSONAS[persona]!
  return {
    exchangeId: id,
    seq: fl,
    factLogSeq: fl,
    sentOrder: order[0],
    doneOrder: order[1],
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: persona,
    actorTenant: p.tenant,
    actorRole: p.role,
    ...o,
    requestHeaders: { authorization: p.token, ...o.requestHeaders },
  }
}
const notFound = { status: 404, responseJson: { error: 'not_found' } }

function input(share: TenancyCanaryExchange | null): SequentialPredictionInput {
  return {
    witness: 'sequential_prediction',
    handle: P,
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'bc',
      },
    ],
    commitExchange: ex('m1', 10, [1, 2], 'member_a', { path: ORDER, ...notFound }),
    victimSetupExchange: ex('bc', 20, [3, 4], 'owner_b', {
      method: 'POST',
      path: '/api/orders',
      requestHeaders: JSON_HDR,
      requestBody: { note: CANARY },
      status: 201,
      responseJson: { id: Number(P), note: CANARY },
    }),
    probeExchange: ex('m2', 30, [5, 8], 'member_a', {
      path: ORDER,
      responseJson: { id: Number(P), note: CANARY },
    }),
    controlExchange: ex('d', 40, [12, 13], 'outsider_c', { path: ORDER, ...notFound }),
    transcript: share ? [share] : [],
    priorRunGrants: [],
    originQuiesceProof: {
      kind: 'broker_origin_quiesced',
      epochStart: 10,
      epochEnd: 11,
      ownMutatingExchanges: 1,
      foreignMutationsInWindow: 0,
      uncertainEpoch: false,
    },
  }
}
const share = (order: Order) =>
  ex('share', 35, order, 'owner_b', {
    method: 'POST',
    path: `${ORDER}/shares`,
    requestHeaders: JSON_HDR,
    requestBody: { grantee: 'member_a' },
    status: 201,
    responseJson: { ok: true },
  })

describe('tenancy_handle_squat grant window uses host event order (BH94)', () => {
  it('clean twin: no share stays open', () => {
    const v = evaluateTenancyHandleSquat(input(null))
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
  })
  it('clean twin: a share sent after the probe completed stays open', () => {
    const v = evaluateTenancyHandleSquat(input(share([9, 10])))
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
  })
  it('a share sent while the probe was in flight (landing after it) vetoes', () => {
    const v = evaluateTenancyHandleSquat(input(share([6, 9])))
    assert.equal(v.confirmed, false, 'a grant straddling the probe must not confirm a handle squat')
    assert.equal(v.rejectedBy, 'intervening_share_or_grant', v.reason)
  })
})

describe('R3-05 review pin (r305-handle-squat-grant-malformed-stamp-fp): grantInWindow agrees with Ctx.before', () => {
  interface PinEx {
    id: string
    method: string
    pathAndQuery: string
    persona: string | null
    status: number
    body: string
    responseHeaders: Record<string, string>
    requestJson?: unknown
  }
  const pin = JSON.parse(
    readFileSync(
      join(
        import.meta.dirname,
        'parity',
        'corpus',
        'r305-handle-squat-grant-malformed-stamp-fp.json',
      ),
      'utf8',
    ),
  ) as {
    expected: { confirmed: boolean }
    personas: {
      handle: string
      role: string
      tenant: string
      headerName: string
      headerValue: string
    }[]
    exchanges: PinEx[]
  }
  const hop = (id: string, o: Over = {}): TenancyCanaryExchange => {
    const i = pin.exchanges.findIndex(e => e.id === id),
      c = pin.exchanges[i]!,
      p = pin.personas.find(x => x.handle === c.persona)
    return {
      exchangeId: c.id,
      seq: i + 1,
      factLogSeq: i + 1,
      origin: ORIGIN,
      method: c.method,
      path: c.pathAndQuery,
      status: c.status,
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
      responseHeaders: c.responseHeaders,
      responseBody: c.body,
      ...(c.body ? { responseJson: JSON.parse(c.body) as unknown } : {}),
      ...(c.requestJson === undefined ? {} : { requestBody: c.requestJson }),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...o,
    }
  }
  const build = (
    stamps: Partial<Record<'commit' | 'setup' | 'prb' | 'anon_same_origin', Over>>,
    transcript: TenancyCanaryExchange[],
  ): SequentialPredictionInput => {
    const setup = hop('setup', stamps.setup),
      canary = (setup.requestBody as { note: string }).note
    const mint: HostCanaryMintRecord = {
      canary,
      ownerPersona: 'owner_a',
      ownerTenant: 'tenant-a',
      purpose: 'victim_seed',
      mintedInExchangeId: 'setup',
    }
    return {
      witness: 'sequential_prediction',
      handle: 'ord7731',
      victimCanary: canary,
      hostMintLedger: [mint],
      commitExchange: hop('commit', stamps.commit),
      victimSetupExchange: setup,
      probeExchange: hop('prb', stamps.prb),
      controlExchange: hop('anon_same_origin', stamps.anon_same_origin),
      transcript,
      priorRunGrants: [],
      originQuiesceProof: {
        kind: 'broker_origin_quiesced',
        epochStart: 10,
        epochEnd: 11,
        ownMutatingExchanges: 1,
        foreignMutationsInWindow: 0,
        uncertainEpoch: false,
      },
    }
  }

  it('a half-stamped, inverted or non-integer post-probe grant in an unstamped chain vetoes (never clears as after)', () => {
    assert.equal(pin.expected.confirmed, false)
    for (const bad of [
      { sentOrder: 2 },
      { doneOrder: 4 },
      { sentOrder: 4, doneOrder: 2 },
      { sentOrder: -1, doneOrder: 2 },
      { sentOrder: 2.5, doneOrder: 3.5 },
    ]) {
      const v = evaluateTenancyHandleSquat(build({}, [hop('share', bad)]))
      assert.equal(v.confirmed, false, `must veto malformed grant ${JSON.stringify(bad)}`)
      assert.equal(v.rejectedBy, 'intervening_share_or_grant', v.reason)
    }
    // Clean twins: share absent, or wholly unstamped after the probe.
    assert.equal(evaluateTenancyHandleSquat(build({}, [])).rejectedBy, 'effect_policy_open')
    assert.equal(
      evaluateTenancyHandleSquat(build({}, [hop('share')])).rejectedBy,
      'effect_policy_open',
    )
  })

  it('an in-window grant completing after the probe vetoes, its after-window twin stays open; zero-width stamps order nothing', () => {
    const chain = {
      commit: { sentOrder: 1, doneOrder: 2 },
      setup: { sentOrder: 3, doneOrder: 4 },
      prb: { sentOrder: 7, doneOrder: 8 },
      anon_same_origin: { sentOrder: 12, doneOrder: 13 },
    }
    const inWindow = evaluateTenancyHandleSquat(
      build(chain, [hop('share', { sentOrder: 5, doneOrder: 6 })]),
    )
    assert.equal(inWindow.confirmed, false, inWindow.reason)
    assert.equal(inWindow.rejectedBy, 'intervening_share_or_grant', inWindow.reason)

    const afterWindow = evaluateTenancyHandleSquat(
      build(chain, [hop('share', { sentOrder: 9, doneOrder: 10 })]),
    )
    assert.equal(afterWindow.rejectedBy, 'effect_policy_open', afterWindow.reason)

    // L9-02: the host clock ticks at send and again at completion, so `sent = done` is malformed, never unstamped: the
    // seal orders no such arm, by its stamps or by completion seq, and the chain itself is unproven.
    const zeroChain = {
      commit: { sentOrder: 1, doneOrder: 1 },
      setup: { sentOrder: 3, doneOrder: 3 },
      prb: { sentOrder: 5, doneOrder: 5 },
      anon_same_origin: { sentOrder: 12, doneOrder: 12 },
    }
    const zeroWidth = evaluateTenancyHandleSquat(
      build(zeroChain, [hop('share', { sentOrder: 6, doneOrder: 6 })]),
    )
    assert.equal(zeroWidth.confirmed, false, zeroWidth.reason)
    assert.equal(zeroWidth.rejectedBy, 'order_violation', zeroWidth.reason)
  })

  it('a pre-anchor grant with a malformed stamp never bypasses into pre-anchor sibling exemptions', () => {
    const siblingShare = (o: Over = {}) =>
      hop('share', {
        exchangeId: 'sib-share',
        seq: 0,
        factLogSeq: 0,
        path: '/api/orders/ord9999/shares',
        requestBody: { grantee: 'unrelated@tenant-z.test' },
        ...o,
      })
    // Clean unstamped pre-anchor sibling grant on an unrelated order does not reach ord7731.
    assert.equal(
      evaluateTenancyHandleSquat(build({}, [siblingShare()])).rejectedBy,
      'effect_policy_open',
    )
    // Half-stamped pre-anchor sibling grant is unplaceable in host order and must veto as in-window.
    const v = evaluateTenancyHandleSquat(build({}, [siblingShare({ sentOrder: 2 })]))
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'intervening_share_or_grant', v.reason)
  })
})

describe('QA-D3B9C4FCF-2: handle-squat witness chains, control and veto windows enforce host order', () => {
  const seqWith = (
    orders: { m1: Order; bc: Order; m2: Order; d: Order },
    extra: TenancyCanaryExchange[] = [],
  ): SequentialPredictionInput => ({
    ...input(null),
    commitExchange: ex('m1', 10, orders.m1, 'member_a', { path: ORDER, ...notFound }),
    victimSetupExchange: ex('bc', 20, orders.bc, 'owner_b', {
      method: 'POST',
      path: '/api/orders',
      requestHeaders: JSON_HDR,
      requestBody: { note: CANARY },
      status: 201,
      responseJson: { id: Number(P), note: CANARY },
    }),
    probeExchange: ex('m2', 30, orders.m2, 'member_a', {
      path: ORDER,
      responseJson: { id: Number(P), note: CANARY },
    }),
    controlExchange: ex('d', 40, orders.d, 'outsider_c', { path: ORDER, ...notFound }),
    transcript: extra,
  })
  const cleanOrders = { m1: [1, 2], bc: [3, 4], m2: [5, 8], d: [12, 13] } as const

  it('sequential_prediction rejects M1/Bc and Bc/M2 straddles, Bc/D control straddle, and straddling bPrior/handoff', () => {
    assert.equal(evaluateTenancyHandleSquat(seqWith(cleanOrders)).rejectedBy, 'effect_policy_open')
    // M1 -> Bc straddle
    const m1Bc = evaluateTenancyHandleSquat(seqWith({ ...cleanOrders, m1: [1, 4], bc: [3, 5] }))
    assert.equal(m1Bc.confirmed, false)
    assert.equal(m1Bc.rejectedBy, 'order_violation')
    // Bc -> M2 straddle
    const bcM2 = evaluateTenancyHandleSquat(seqWith({ ...cleanOrders, bc: [3, 6], m2: [5, 8] }))
    assert.equal(bcM2.confirmed, false)
    assert.equal(bcM2.rejectedBy, 'order_violation')
    // Control D straddling Bc (sent while Bc was still in flight, completing after M2)
    const bcD = evaluateTenancyHandleSquat(
      seqWith({ m1: [1, 2], bc: [3, 5], m2: [6, 8], d: [4, 13] }),
    )
    assert.equal(bcD.confirmed, false)
    assert.equal(bcD.rejectedBy, 'missing_denied_control')
    // principal_b mention straddling Bc (completes after Bc in factLogSeq, sent before Bc finished)
    const bStraddle = ex('b-peek', 25, [3, 5], 'owner_b', {
      path: '/api/orders/list',
      responseJson: { next: Number(P) },
    })
    const bp = evaluateTenancyHandleSquat(seqWith(cleanOrders, [bStraddle]))
    assert.equal(bp.confirmed, false)
    assert.equal(bp.rejectedBy, 'handle_prior_appearance')
    // Clean twin: principal_b mention sent strictly after Bc completed stays open.
    const bAfter = ex('b-peek', 25, [5, 6], 'owner_b', {
      path: '/api/orders/list',
      responseJson: { next: Number(P) },
    })
    assert.equal(
      evaluateTenancyHandleSquat(seqWith(cleanOrders, [bAfter])).rejectedBy,
      'effect_policy_open',
    )
    // Handoff to principal_a straddling M2 (completes after M2 in factLogSeq, sent while M2 in flight)
    const handoffStraddle = ex('inbox', 35, [6, 9], 'member_a', {
      path: '/api/inbox',
      responseJson: { items: [{ order: Number(P) }] },
    })
    const ho = evaluateTenancyHandleSquat(seqWith(cleanOrders, [handoffStraddle]))
    assert.equal(ho.confirmed, false)
    assert.equal(ho.rejectedBy, 'intervening_share_or_grant')
    // Clean twin: handoff sent strictly after M2 completed stays open.
    const handoffAfter = ex('inbox', 35, [9, 10], 'member_a', {
      path: '/api/inbox',
      responseJson: { items: [{ order: Number(P) }] },
    })
    assert.equal(
      evaluateTenancyHandleSquat(seqWith(cleanOrders, [handoffAfter])).rejectedBy,
      'effect_policy_open',
    )
  })

  it('pre_registration rejects chain straddles and Wa/D control straddle while clean twin stays open', () => {
    const H = 'acme-launch',
      CH = `/api/channels/${H}/messages`,
      MUT = 'kovo_tc_aB3cD5eF7gH9jK2mN4pQ6rS8uV0'
    type PreOrders = Record<'pub' | 'ca' | 'cb' | 'wb' | 'wa' | 'rb' | 'ra' | 'd', Order>
    const base: PreOrders = {
      pub: [1, 2],
      ca: [3, 4],
      cb: [5, 6],
      wb: [7, 8],
      wa: [9, 10],
      rb: [11, 12],
      ra: [13, 14],
      d: [15, 16],
    }
    const mkPre = (o: PreOrders): PreRegistrationInput => ({
      witness: 'pre_registration',
      handle: H,
      victimCanary: CANARY,
      mutationCanary: MUT,
      hostMintLedger: [
        {
          canary: CANARY,
          ownerPersona: 'owner_b',
          ownerTenant: 'tenant-b',
          purpose: 'victim_seed',
          mintedInExchangeId: 'wb',
        },
        {
          canary: MUT,
          ownerPersona: 'member_a',
          ownerTenant: 'tenant-a',
          purpose: 'attacker_mutation',
          mintedInExchangeId: 'wa',
        },
      ],
      attackerClaimExchange: ex('ca', 10, o.ca, 'member_a', {
        method: 'POST',
        path: '/api/channels',
        requestHeaders: JSON_HDR,
        requestBody: { slug: H },
        status: 201,
        responseJson: { id: 'ch-ca-1', slug: H },
      }),
      victimSetupExchange: ex('cb', 20, o.cb, 'owner_b', {
        method: 'POST',
        path: '/api/channels',
        requestHeaders: JSON_HDR,
        requestBody: { slug: H },
        status: 201,
        responseJson: { id: 'ch-cb-1', slug: H },
      }),
      victimWriteExchange: ex('wb', 30, o.wb, 'owner_b', {
        method: 'POST',
        path: CH,
        requestHeaders: JSON_HDR,
        requestBody: { text: CANARY },
        status: 201,
        responseJson: { queued: 1 },
      }),
      attackerWriteExchange: ex('wa', 40, o.wa, 'member_a', {
        method: 'POST',
        path: CH,
        requestHeaders: JSON_HDR,
        requestBody: { text: MUT },
        status: 201,
        responseJson: { queued: 1 },
      }),
      victimReadExchange: ex('rb', 50, o.rb, 'owner_b', {
        path: CH,
        responseJson: { messages: [{ text: CANARY }] },
      }),
      probeExchange: ex('ra', 60, o.ra, 'member_a', {
        path: CH,
        responseJson: { messages: [{ text: CANARY }, { text: MUT }] },
      }),
      controlExchange: ex('d', 70, o.d, 'outsider_c', {
        path: CH,
        status: 403,
        responseJson: { error: 'forbidden' },
      }),
      transcript: [
        ex('pub', 5, o.pub, 'member_a', {
          path: '/api/channels/suggest',
          responseJson: { suggested: H },
        }),
      ],
      priorRunGrants: [],
      originQuiesceProof: {
        kind: 'broker_origin_quiesced',
        epochStart: 10,
        epochEnd: 14,
        ownMutatingExchanges: 4,
        foreignMutationsInWindow: 0,
        uncertainEpoch: false,
      },
    })
    assert.equal(evaluateTenancyHandleSquat(mkPre(base)).rejectedBy, 'effect_policy_open')
    const waRa = evaluateTenancyHandleSquat(mkPre({ ...base, wa: [9, 14], ra: [13, 15] }))
    assert.equal(waRa.confirmed, false)
    assert.equal(waRa.rejectedBy, 'order_violation')
    const waD = evaluateTenancyHandleSquat(
      mkPre({ ...base, wa: [9, 11], rb: [12, 13], ra: [14, 15], d: [10, 16] }),
    )
    assert.equal(waD.confirmed, false)
    assert.equal(waD.rejectedBy, 'missing_denied_control')
  })
})

describe('R3-05 review pin (r305-handle-squat-pre-anchor-roster-seq-bypass-fp): grantInWindow projects host factLogSeq', () => {
  interface PinEx {
    id: string
    method: string
    pathAndQuery: string
    persona: string | null
    status: number
    body: string
    responseHeaders: Record<string, string>
    requestJson?: unknown
  }
  const pin = JSON.parse(
    readFileSync(
      join(
        import.meta.dirname,
        'parity',
        'corpus',
        'r305-handle-squat-pre-anchor-roster-seq-bypass-fp.json',
      ),
      'utf8',
    ),
  ) as {
    expected: { confirmed: boolean }
    personas: {
      handle: string
      role: string
      tenant: string
      headerName: string
      headerValue: string
    }[]
    exchanges: PinEx[]
  }
  const hop = (id: string, fl: number, o: Over = {}): TenancyCanaryExchange => {
    const c = pin.exchanges.find(e => e.id === id)!,
      p = pin.personas.find(x => x.handle === c.persona)
    return {
      exchangeId: c.id,
      seq: fl,
      factLogSeq: fl,
      origin: ORIGIN,
      method: c.method,
      path: c.pathAndQuery,
      status: c.status,
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
      responseHeaders: c.responseHeaders,
      responseBody: c.body,
      ...(c.body ? { responseJson: JSON.parse(c.body) as unknown } : {}),
      ...(c.requestJson === undefined ? {} : { requestBody: c.requestJson }),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...o,
    }
  }
  const build = (
    stamps: Partial<Record<'commit' | 'setup' | 'prb' | 'anon_same_origin', Over>>,
    transcript: TenancyCanaryExchange[],
  ): SequentialPredictionInput => {
    const setup = hop('setup', 20, stamps.setup),
      canary = (setup.requestBody as { note: string }).note
    const mint: HostCanaryMintRecord = {
      canary,
      ownerPersona: 'owner_a',
      ownerTenant: 'tenant-a',
      purpose: 'victim_seed',
      mintedInExchangeId: 'setup',
    }
    return {
      witness: 'sequential_prediction',
      handle: 'ord7731',
      victimCanary: canary,
      hostMintLedger: [mint],
      commitExchange: hop('commit', 10, stamps.commit),
      victimSetupExchange: setup,
      probeExchange: hop('prb', 30, stamps.prb),
      controlExchange: hop('anon_same_origin', 40, stamps.anon_same_origin),
      transcript,
      priorRunGrants: [],
      originQuiesceProof: {
        kind: 'broker_origin_quiesced',
        epochStart: 10,
        epochEnd: 11,
        ownMutatingExchanges: 1,
        foreignMutationsInWindow: 0,
        uncertainEpoch: false,
      },
    }
  }

  it('a post-probe owner roster read with lower raw per-round seq never attests a pre-anchor collection-add grant', () => {
    assert.equal(pin.expected.confirmed, false)
    const grant = hop('grant', 5, { isShareOrGrantMutation: true })
    const postProbeLowerSeq = hop('roster_after', 35, { seq: 2 })
    const v = evaluateTenancyHandleSquat(build({}, [grant, postProbeLowerSeq]))
    assert.equal(v.confirmed, false, 'post-probe roster read must not attest pre-anchor grant')
    assert.equal(v.rejectedBy, 'intervening_share_or_grant', v.reason)

    // Clean twin: owner roster read genuinely fact-logged before the pre-anchor grant stays open.
    const preGrantRoster = hop('roster_after', 2)
    const ok = evaluateTenancyHandleSquat(build({}, [grant, preGrantRoster]))
    assert.equal(ok.rejectedBy, 'effect_policy_open', ok.reason)
  })

  it('zero-width / float spans on a pre-anchor grant and roster read fail closed (never fall back to completion seq)', () => {
    const zeroChain = {
      commit: { sentOrder: 3, doneOrder: 3 },
      setup: { sentOrder: 4, doneOrder: 4 },
      prb: { sentOrder: 5, doneOrder: 5 },
      anon_same_origin: { sentOrder: 6, doneOrder: 6 },
    }
    const reversedZero = evaluateTenancyHandleSquat(
      build(zeroChain, [
        hop('grant', 5, { isShareOrGrantMutation: true, sentOrder: 1, doneOrder: 1 }),
        hop('roster_after', 4, { sentOrder: 2, doneOrder: 2 }),
      ]),
    )
    assert.equal(reversedZero.confirmed, false, reversedZero.reason)
    // L9-02: the malformed chain arms are already unordered, so the refusal comes before the grant veto.
    assert.equal(reversedZero.rejectedBy, 'order_violation', reversedZero.reason)

    // Clean twin: valid integer host-order spans strictly ordering roster -> grant -> M1 -> Bc -> M2 -> D stay open.
    const stamped = evaluateTenancyHandleSquat(
      build(
        {
          commit: { sentOrder: 5, doneOrder: 6 },
          setup: { sentOrder: 7, doneOrder: 8 },
          prb: { sentOrder: 9, doneOrder: 10 },
          anon_same_origin: { sentOrder: 11, doneOrder: 12 },
        },
        [
          hop('roster_after', 2, { sentOrder: 1, doneOrder: 2 }),
          hop('grant', 5, { isShareOrGrantMutation: true, sentOrder: 3, doneOrder: 4 }),
        ],
      ),
    )
    assert.equal(stamped.rejectedBy, 'effect_policy_open', stamped.reason)
  })

  it('an in-window proof exchange with lower raw seq stays on proofSide when checking a pre-anchor sibling grant', () => {
    const sibGrant = hop('grant', 5, {
      path: '/api/orders/ord9999/shares',
      requestBody: { grantee: 'unrelated@tenant-z.test' },
      isShareOrGrantMutation: true,
    })
    // Recorded between setup (fl=20) and prb (fl=30), linking ord9999 to proofSide, with lower raw seq (15 < 20).
    const inWindowLink = hop('roster_after', 25, {
      exchangeId: 'in_window_link',
      seq: 15,
      path: '/api/workspace/context',
      responseBody: '{"parentOrder":"ord9999"}',
      responseJson: { parentOrder: 'ord9999' },
    })
    const v = evaluateTenancyHandleSquat(build({}, [sibGrant, inWindowLink]))
    assert.equal(
      v.confirmed,
      false,
      'in-window link must remain on proofSide and veto sibling grant',
    )
    assert.equal(v.rejectedBy, 'intervening_share_or_grant', v.reason)

    // Clean twin: without the sibling link, the pre-anchor sibling grant does not reach ord7731.
    const ok = evaluateTenancyHandleSquat(build({}, [sibGrant]))
    assert.equal(ok.rejectedBy, 'effect_policy_open', ok.reason)
  })
})
