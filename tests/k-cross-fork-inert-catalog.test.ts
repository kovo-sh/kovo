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
import { mapTenancyExchanges } from './helpers/tenancy-exchange-map.ts'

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

describe('P54 a foreign-fork hop the settling round presents nothing from', () => {
  const YEAR = { items: [{ id: 23, year: 2026 }] }
  const CUT = { responseHeaders: { 'content-type': 'application/json', 'content-length': '4096' } }
  const SHARES = `${DOC}/shares`
  const on = (stateUniverse: EgressUniverse, o: Partial<Hop> = {}): Partial<Hop> => ({
    ...o,
    stateUniverse,
  })
  /** The stamp production writes on a vault-bound hop: an atom HMAC spelled in `prove-round-credential-custody.ts` symbols. */
  const VAULT = { owner_a: '!#$(', admin_a: ')<.?', owner_b: '[]^{', admin_c: '|}~!' } as const
  const stamped = (x: TenancyCanaryExchange): TenancyCanaryExchange => {
    const who = Object.keys(WHO).find(
      w => x.requestHeaders?.authorization === `kovo-credential:persona:${w}`,
    ) as keyof typeof WHO | undefined
    if (who === undefined) return x
    const authorization = `kovo-credential:vault:${VAULT[who].repeat(16)}`
    return { ...x, requestHeaders: { ...x.requestHeaders, authorization } }
  }
  /** The proof on fork B; `probe` patches the probe hop. */
  const proof = (prior: readonly Hop[], probe: Partial<Hop> = {}): TenancyCanaryInput => {
    const i = inputOf(prior, FORK_B)
    return mapTenancyExchanges({ ...i, probeExchange: { ...i.probeExchange, ...probe } }, stamped)
  }
  const asks = (query: string): Partial<Hop> => ({ path: `${DOC}?${query}` })
  const carries = (h: Record<string, string>): Partial<Hop> => ({
    requestHeaders: { authorization: 'kovo-credential:persona:owner_b', ...h },
  })
  const grant = (u: EgressUniverse, who: keyof typeof WHO, json: unknown, o: Partial<Hop> = {}) =>
    hop(10, who, SHARES, json, on(u, { method: 'POST', status: 201, requestBody: { n: 23 }, ...o }))

  it('TP: a GET 200, a 400 or a grant write that shares only a bare id or a year confirms', () => {
    for (const q of ['year=2026', 'page=23']) {
      for (const who of ['owner_a', 'admin_a', 'admin_c', 'owner_b'] as const) {
        confirms(`${who} read ${q}`, proof([hop(10, who, SHARES, YEAR, on(FORK_A))], asks(q)))
        confirms(`${who} write ${q}`, proof([grant(FORK_A, who, YEAR)], asks(q)))
      }
      const bad = grant(FORK_A, 'owner_a', { error: 'bad', year: 2026, line: 23 }, { status: 400 })
      confirms(`400 ${q}`, proof([bad], asks(q)))
    }
  })
  it('FP: the same year on the same fork, the live target or an unattested universe vetoes', () => {
    const at = (u: EgressUniverse) => proof([grant(u, 'owner_a', YEAR)], asks('year=2026'))
    vetoes('same fork', at(FORK_B))
    vetoes('live target', at(LIVE))
    const { stateUniverse: _u, ...bare } = grant(FORK_A, 'owner_a', YEAR)
    vetoes('unattested', proof([bare as Hop], asks('year=2026')))
  })
  it('TP: a cut principal_a-side read of the share list confirms', () => {
    confirms('cut GET', proof([hop(10, 'owner_a', SHARES, {}, on(FORK_A, CUT))]))
    confirms(
      'cut GET, year',
      proof([hop(10, 'owner_a', SHARES, {}, on(FORK_A, CUT))], asks('year=2026')),
    )
  })
  it('FP: a cut read vetoes a round that presents a code, a word or a typed credential', () => {
    const cut = [hop(10, 'owner_a', SHARES, {}, on(FORK_A, CUT))]
    vetoes('header', proof(cut, carries({ 'x-share-token': CODE })))
    vetoes('query', proof(cut, asks(`code=${CODE}`)))
    vetoes('lower-case word', proof(cut, asks('code=xkqvbnmwzr')))
    vetoes('six digits', proof(cut, asks('pin=482913')))
    vetoes('encoded', proof(cut, asks(`code=%69nv8Kq2Vw6Lp`)))
    vetoes('mailbox', proof(cut, asks('as=x@a.io')))
    vetoes('typed bearer', proof(cut, { requestHeaders: { authorization: `Bearer ${CODE}` } }))
    const wire = { authorization: 'kovo-credential:wire:ghijkmnpqrstvwxz' }
    vetoes('typed credential stamp', proof(cut, { requestHeaders: wire }))
    for (const u of [FORK_B, LIVE])
      vetoes(u.kind, proof([hop(10, 'owner_a', SHARES, {}, on(u, CUT))]))
    const redeem = { method: 'POST', requestBody: { code: CODE } }
    vetoes(
      'round-fork join',
      proof([...cut, hop(12, 'owner_b', '/api/v1/join', [], on(FORK_B, redeem))]),
    )
  })
  it('FP: a cut read vetoes when a later foreign-fork hop was handed a session', () => {
    const cookie = { 'content-type': 'application/json', 'set-cookie': 'sid=q8W2e7R4t1; Path=/' }
    const join = (n: number) =>
      hop(n, 'owner_b', '/api/v1/me', { ok: true }, on(FORK_A, { responseHeaders: cookie }))
    const cut = hop(10, 'owner_a', SHARES, {}, on(FORK_A, CUT))
    vetoes('session after the read', proof([cut, join(12)]))
    confirms('session before the read', proof([join(5), cut]))
  })
  it('FP: a cut read by another tenant, a cut write or an owner write naming a mailbox vetoes', () => {
    vetoes('other tenant', proof([hop(10, 'admin_c', SHARES, {}, on(FORK_A, CUT))]))
    vetoes('cut write', proof([grant(FORK_A, 'owner_a', {}, CUT)]))
    const i = proof([hop(10, 'owner_a', SHARES, {}, on(FORK_A, CUT))])
    const requestBody = { title: CANARY, assignee: 'sam@b.test' }
    vetoes('addressed', { ...i, victimSetupExchange: { ...i.victimSetupExchange!, requestBody } })
  })
  it('FP: an invite code a fork A grant showed and fork B presents vetoes', () => {
    const shown = { ...YEAR, code: CODE }
    vetoes('read', proof([hop(10, 'admin_a', SHARES, shown, on(FORK_A))], asks(`c=${CODE}`)))
    vetoes('write', proof([grant(FORK_A, 'owner_a', shown)], carries({ 'x-share-token': CODE })))
  })
  it('a later foreign-fork write vetoes only when it carries a value the grant displayed', () => {
    const shown = grant(FORK_A, 'owner_a', { ...YEAR, code: CODE })
    const write = (n: number, requestBody: unknown) =>
      hop(n, 'owner_b', '/api/v1/items', { ok: true }, on(FORK_A, { method: 'POST', requestBody }))
    const year = asks('year=2026')
    vetoes('redeemed after', proof([shown, write(12, { ref: CODE })], year))
    confirms('sent before', proof([write(5, { ref: 'note7Kq2Lm9' }), shown], year))
    confirms('unrelated value', proof([shown, write(12, { ref: 'note7Kq2Lm9' })], year))
    confirms('shared year', proof([shown, write(12, { year: 2026, n: 23 })], year))
  })
  it('blind_issuer: a cut read and a principal_b hop that both ran on foreign forks', () => {
    const cut = (u: EgressUniverse) => hop(8, 'owner_a', '/api/v1/reports', {}, on(u, CUT))
    const use = (u: EgressUniverse) =>
      hop(
        9,
        'owner_b',
        '/api/v1/items',
        { ok: true },
        on(u, { method: 'POST', requestBody: { ref: CODE } }),
      )
    confirms('both on fork A', proof([cut(FORK_A), use(FORK_A)]))
    confirms('two foreign forks', proof([cut(FORK_A), use({ kind: 'fork', forkId: 'fork-c-3' })]))
    for (const [label, i] of [
      ['redeemed on the round fork', proof([cut(FORK_A), use(FORK_B)])],
      ['issued on the round fork', proof([cut(FORK_B), use(FORK_A)])],
      ['issued live', proof([cut(LIVE), use(FORK_A)])],
      ['presented by the probe', proof([cut(FORK_A)], carries({ 'x-share-token': CODE }))],
      [
        'a relayed value',
        proof([cut(FORK_A), use(FORK_A)], carries({ 'x-pass': 'next4Rt8Lw1Vb' })),
      ],
    ] as const) {
      vetoes(label, i)
      assert.equal(judgeRecordedGrants(i).handleCollision?.kind, 'blind_issuer', label)
    }
  })
})
