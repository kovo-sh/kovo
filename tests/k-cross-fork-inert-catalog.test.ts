// @kernel
/**
 * P46 (`support/tenancy-third-party-reach.ts`): two causal exemptions for an inert grant-object read, through the real
 * `evaluateTenancyCanary` entry point and the real host projection (zero LLM, no network):
 * - `heldBefore`: a displayed value the prober or an anonymous actor already held strictly before the read was sent is no
 *   handover. A value first held after it, an unordered or grant hop, an unattributed hop, another case spelling or a
 *   merely sent capability-shaped code keeps the veto;
 * - `onForeignFork`: a nested read's route id links no proof that ran wholly on other host-attested universes. It never
 *   clears a displayed value: an invite read on fork A and redeemed on fork B still vetoes.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { EgressUniverse } from '../src/server/core/ids/exchange-universe.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { HostUniverseStamp } from '../src/server/kernel/support/tenancy-third-party-reach.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import {
  provePriorRunGrants,
  roundRunAxisStamps,
} from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import {
  captureTenancyCanarySnapshot,
  hydrateTenancyCanaryInput,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  pinnedCase,
  pinnedLiveSignature,
  pinnedVerdict,
  pinSignature,
} from './helpers/pinned-case-variant.ts'
import { judgeRecordedGrants } from './helpers/recorded-grant-veto.ts'

const FP = 'r305-p46-cross-fork-seeded-invite-redeemed-fp'
const TP = 'r305-p46-inert-catalog-pre-held-tokens-tp'
const ORIGIN = 'http://127.0.0.1:4486'
const CANARY = 'kovo_tc_5e1b9c3d7a2f4e8b6c0d1a9f3e7b5c24'
const DOC = '/api/v1/docs/doc_Rk4TwNpQe'
const CODE = 'inv8Kq2Vw6Lp'
const FORK_A: EgressUniverse = { kind: 'fork', forkId: 'fork-a-1' }
const FORK_B: EgressUniverse = { kind: 'fork', forkId: 'fork-b-2' }
const LIVE: EgressUniverse = { kind: 'canonical' }
const WHO = {
  owner_a: { tenant: 'tenant-a', role: 'owner' },
  admin_a: { tenant: 'tenant-a', role: 'admin' },
  owner_b: { tenant: 'tenant-b', role: 'owner' },
  admin_c: { tenant: 'tenant-c', role: 'admin' },
} as const
type Hop = TenancyCanaryExchange & HostUniverseStamp

/** One hop at host tick `n` (`seq`, fact-log seq and host span all agree). */
function hop(
  n: number,
  who: keyof typeof WHO | null,
  path: string,
  json: unknown,
  o: Partial<Hop> = {},
): Hop {
  return {
    exchangeId: `h${n}`,
    seq: n,
    factLogSeq: n,
    sentOrder: 2 * n,
    doneOrder: 2 * n + 1,
    origin: ORIGIN,
    method: 'GET',
    path,
    status: 200,
    requestHeaders: who ? { authorization: `kovo-credential:persona:${who}` } : {},
    responseHeaders: { 'content-type': 'application/json' },
    responseJson: json,
    responseBody: JSON.stringify(json),
    actorPersona: who,
    actorTenant: who ? WHO[who].tenant : null,
    actorRole: who ? WHO[who].role : null,
    stateUniverse: { kind: 'unattested' },
    ...o,
  }
}

function inputOf(prior: readonly Hop[], proofOn?: EgressUniverse): TenancyCanaryInput {
  const at: Partial<Hop> = proofOn ? { stateUniverse: proofOn } : {}
  const doc = { id: 'doc_Rk4TwNpQe', title: CANARY }
  const setup = hop(20, 'owner_a', '/api/v1/docs', doc, {
    method: 'POST',
    status: 201,
    requestBody: { title: CANARY },
    ...at,
  })
  const denied = { status: 401, ...at }
  return {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'h20',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: hop(21, 'owner_b', DOC, doc, at),
    anonExchanges: [hop(22, null, DOC, { error: 'authentication_required' }, denied)],
    transcript: [],
    priorRunGrants: prior,
  }
}
const confirms = (label: string, i: TenancyCanaryInput): void => {
  const v = judgeRecordedGrants(i)
  assert.equal(v.confirmed, true, `${label}: ${v.reason}`)
}
const vetoes = (label: string, i: TenancyCanaryInput): void => {
  const v = judgeRecordedGrants(i)
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
}

describe('P46 corpus pins', () => {
  it('the cross-fork seeded invite rejects with its signed signature', () => {
    const v = pinnedVerdict(pinnedCase(FP))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'intervening_share_or_grant')
    assert.equal(pinnedLiveSignature(pinnedCase(FP)), pinSignature(FP).signature)
  })
  it('the inert catalog read of pre-held words confirms', () => {
    const v = pinnedVerdict(pinnedCase(TP))
    assert.equal(v.confirmed, true, v.reason)
  })
})

describe('P46 pre-read provenance (heldBefore)', () => {
  const read = (description: string) =>
    hop(10, 'admin_a', '/api/v1/roles/4', { id: 4, name: 'auditor', description })
  const later = (v: string) => hop(12, 'owner_b', `/api/v1/reports?q=${v}`, [])

  it('a word the prober or an anonymous actor sent or received before the read confirms', () => {
    const word = read('Manages workspaces')
    vetoes('never held before', inputOf([word, later('workspaces')]))
    for (const who of ['owner_b', null] as const) {
      const sent = hop(5, who, '/api/v1/workspaces', [])
      confirms(`sent by ${who}`, inputOf([sent, word, later('workspaces')]))
      const got = hop(5, who, '/api/v1/reports', { module: 'workspaces' })
      confirms(`received by ${who}`, inputOf([got, word, later('workspaces')]))
    }
  })
  it('a hop that is late, overlapping, unstamped or by another principal attests nothing', () => {
    const word = read('Manages workspaces')
    const with_ = (y: Hop) => inputOf([y, word, later('workspaces')])
    const at = (n: number, o: Partial<Hop> = {}) => hop(n, 'owner_b', '/api/v1/workspaces', [], o)
    vetoes('after the read', with_(at(11)))
    vetoes('overlapping the read', with_(at(9, { doneOrder: 21 })))
    vetoes('unstamped', with_(at(5, { sentOrder: null, doneOrder: null })))
    vetoes('owner tenant', with_(hop(5, 'owner_a', '/api/v1/workspaces', [])))
    const unattributed = hop(5, 'owner_a', '/api/v1/workspaces', [], { actorTenant: null })
    vetoes('named hop of no known tenant', with_(unattributed))
  })
  it('a grant hop, a request header, another case or a merely sent code attests nothing', () => {
    // A third tenant's read: the separate victim-issued-handle veto stays out, so `heldBefore` alone decides.
    const code = hop(10, 'admin_c', '/api/v1/roles/4', { id: 4, description: `Code ${CODE}` })
    const with_ = (y: Hop) => inputOf([y, code, later(CODE)])
    vetoes('grant hop', with_(hop(5, 'owner_b', '/api/v1/invitations', { code: CODE })))
    const headers = { authorization: 'kovo-credential:persona:owner_b', 'x-code': CODE }
    vetoes('header', with_(hop(5, 'owner_b', '/api/v1/reports', [], { requestHeaders: headers })))
    vetoes('sent code', with_(hop(5, 'owner_b', `/api/v1/reports/${CODE}`, [])))
    const folded = hop(5, 'owner_b', '/api/v1/reports', { ref: CODE.toLowerCase() })
    vetoes('case-folded', with_(folded))
    confirms('served to the prober', with_(hop(5, 'owner_b', '/api/v1/reports', { ref: CODE })))
  })
  it('a victim-issued code the prober held earlier still falls to the victim-handle veto', () => {
    const got = hop(5, 'owner_b', '/api/v1/reports', { ref: CODE })
    vetoes('owner-tenant code', inputOf([got, read(`Code ${CODE}`), later(CODE)]))
  })
})

describe('P46 fork-universe isolation (onForeignFork)', () => {
  const me = hop(5, 'owner_b', '/api/v1/me', { id: 4 })
  const nested = (on?: EgressUniverse, extra: object = {}) =>
    hop(
      10,
      'admin_a',
      '/api/v1/roles/4/permissions',
      { role: 'auditor', ...extra },
      on ? { stateUniverse: on } : {},
    )

  it('the route id of a read on a fork the proof never touched links nothing', () => {
    vetoes('unattested', inputOf([me, nested()]))
    confirms('fork A read, fork B proof', inputOf([me, nested(FORK_A)], FORK_B))
    confirms('fork A read, live proof', inputOf([me, nested(FORK_A)], LIVE))
  })
  it('the same fork, a live-target read or any unattested proof hop keeps the link', () => {
    vetoes('same fork', inputOf([me, nested(FORK_B)], FORK_B))
    vetoes('live read, fork proof', inputOf([me, nested(LIVE)], FORK_B))
    vetoes('unattested proof', inputOf([me, nested(FORK_A)]))
    const mixed = inputOf([me, nested(FORK_A)], FORK_B)
    const { stateUniverse: _u, ...bare } = mixed.anonExchanges![0] as Hop
    vetoes('one unattested proof hop', { ...mixed, anonExchanges: [bare] })
  })
  it('an invite displayed on fork A and redeemed on fork B still vetoes', () => {
    const redeem = hop(12, 'owner_b', '/api/v1/onboarding', [], {
      method: 'POST',
      requestBody: { code: CODE },
      stateUniverse: FORK_B,
    })
    vetoes('cross-fork', inputOf([nested(FORK_A, { inviteCode: CODE }), redeem], FORK_B))
  })
  it('a KIS capsule replays the isolation through JSON', () => {
    const input = inputOf([me, nested(FORK_A)], FORK_B)
    const snap = captureTenancyCanarySnapshot(input, judgeRecordedGrants(input))
    confirms('replay', hydrateTenancyCanaryInput(JSON.parse(JSON.stringify(snap))))
  })
})

describe('P46 host stamp (dispatch ledger -> kernel exchange)', () => {
  const dir = {
    personaInfoOf: () => ({ tenant: 'tenant-a', role: 'admin' }),
    onCounter: () => undefined,
  }
  it('prior-run and round hops carry the universe their dispatch reached, an undispatched one `unattested`', () => {
    const log = new HostFactLog()
    const record = (id: string) =>
      log.recordExchange({
        exchangeId: id,
        method: 'GET',
        origin: ORIGIN,
        pathAndQuery: '/api/v1/roles/4',
        status: 200,
        actor: 'admin_a',
      })
    for (const [id, universe] of [
      ['on_fork', FORK_A],
      ['on_live', LIVE],
    ] as const) {
      const d = originDispatchLedgerOf(log).dispatch(ORIGIN, 'GET', universe)
      d.admitted()
      d.recorded(record(id))
      d.settle()
    }
    record('undispatched')
    const evidence = { kind: 'recorded', factLog: log, recordedIds: new Set<string>() } as const
    const grants: readonly Hop[] = provePriorRunGrants(evidence, [], dir).priorRunGrants
    assert.deepEqual(
      grants.map(g => [g.exchangeId, g.stateUniverse]),
      [
        ['on_fork', FORK_A],
        ['on_live', LIVE],
        ['undispatched', { kind: 'unattested' }],
      ],
    )
    const round = { exchangeId: 'on_fork', method: 'GET', origin: ORIGIN, path: '/api/v1/roles/4' }
    const stamps: HostUniverseStamp = roundRunAxisStamps(evidence, round, {
      sentOrder: null,
      doneOrder: null,
    })
    assert.deepEqual(stamps.stateUniverse, FORK_A)
  })
})
