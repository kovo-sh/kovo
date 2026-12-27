// @kernel
/**
 * TSFN-3A: a hop's state universe is a required closed union (`canonical | fork | unattested`). A producer that leaves it
 * out does not compile, every cross-fork comparison reads all three arms, and a legacy capsule that recorded none
 * hydrates an explicit `unattested`, which isolates nothing (zero LLM, no network).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { recordedRequestBody } from '../src/server/boundary/transport/broker-wire-body.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  handleUniverseOf,
  type HostUniverseStamp,
  onForeignFork,
} from '../src/server/kernel/support/tenancy-foreign-fork.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { roundRunAxisStamps } from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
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

type Universe = HostUniverseStamp['stateUniverse']
type Hop = TenancyCanaryExchange & HostUniverseStamp
const LIVE: Universe = { kind: 'canonical' }
const FORK_A: Universe = { kind: 'fork', forkId: 'fork-a-1' }
const FORK_B: Universe = { kind: 'fork', forkId: 'fork-b-2' }
const UNATTESTED: Universe = { kind: 'unattested' }
const ORIGIN = 'http://127.0.0.1:4489'
const CANARY = 'kovo_tc_1f6c8a2e4b7d9053c1e8f2a6b4d0793e'
const HANDLE = 'inv5Tz8Nc3Ry'
const DOC = '/api/docs/doc_Hq7LmZxTa'
const TENANT = { owner_b: 'tenant-b', member_a: 'tenant-a' } as const
const MULTIPART = { 'content-type': 'multipart/form-data; boundary=kovoTsfn3a' }
/** An upload with a binary part: the host only hashed it, so the hop is blind. */
const OPAQUE = recordedRequestBody(
  {
    multipartParts: [
      { name: 'file', contentBase64: Buffer.from([0, 255, 254]).toString('base64') },
    ],
  },
  MULTIPART,
)!

function hop(
  n: number,
  who: keyof typeof TENANT | null,
  path: string,
  json: unknown,
  stateUniverse: Universe,
  o: Partial<TenancyCanaryExchange> = {},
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
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(json),
    responseJson: json,
    actorPersona: who,
    actorTenant: who && TENANT[who],
    actorRole: who && 'member',
    ...o,
    requestHeaders: {
      ...(who ? { authorization: `kovo-credential:persona:${who}` } : {}),
      ...o.requestHeaders,
    },
    stateUniverse,
  }
}
const listing = (u: Universe) => hop(3, 'owner_b', '/api/invites', { items: [{ code: HANDLE }] }, u)
const upload = (u: Universe) =>
  hop(5, 'member_a', '/api/files', { ok: true }, u, {
    method: 'POST',
    status: 201,
    requestHeaders: MULTIPART,
    requestBody: OPAQUE,
  })

function inputOf(
  priorRunGrants: readonly Hop[],
  round: Universe,
  requestHeaders: Record<string, string> = {},
): TenancyCanaryInput {
  const doc = { id: 'doc_Hq7LmZxTa', title: CANARY }
  return {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'h20',
      },
    ],
    victimSetupExchange: hop(20, 'owner_b', '/api/docs', doc, round, {
      method: 'POST',
      status: 201,
      requestBody: { title: CANARY },
    }),
    probeExchange: hop(21, 'member_a', DOC, doc, round, { requestHeaders }),
    anonExchanges: [
      hop(22, null, DOC, { error: 'authentication_required' }, round, { status: 401 }),
    ],
    transcript: [],
    priorRunGrants,
  }
}
const confirms = (label: string, i: TenancyCanaryInput): void => {
  const v = judgeRecordedGrants(i)
  assert.equal(v.confirmed, true, `${label}: ${v.reason}`)
}
const vetoes = (label: string, i: TenancyCanaryInput, kind: 'token' | 'blind_redeemer'): void => {
  const v = judgeRecordedGrants(i)
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
  assert.equal(v.handleCollision?.kind, kind, label)
}

describe('TSFN-3A compile-time custody', () => {
  it('a stamp without its universe, or with an unknown one, does not compile', () => {
    // @ts-expect-error `stateUniverse` is required: `{}` never stands for "unattested"
    const missing: HostUniverseStamp = {}
    // @ts-expect-error `undefined` is not a universe
    const undef: HostUniverseStamp = { stateUniverse: undefined }
    // @ts-expect-error a fork names its id
    const anonymousFork: HostUniverseStamp = { stateUniverse: { kind: 'fork' } }
    for (const s of [missing, undef]) assert.deepEqual(s.stateUniverse, undefined)
    assert.equal(anonymousFork.stateUniverse.kind, 'fork')
  })
})

describe('TSFN-3A cross-fork comparison', () => {
  const at = (u: Universe) => hop(1, 'member_a', '/api/files', {}, u)
  it('only a fork hop beside a wholly attested, disjoint round is foreign', () => {
    const table: readonly [Universe, readonly Universe[], boolean][] = [
      [FORK_A, [FORK_B, LIVE], true],
      [FORK_A, [FORK_B, FORK_A], false],
      [FORK_A, [FORK_B, UNATTESTED], false],
      [FORK_A, [{ kind: 'fork', forkId: '' }], false],
      [FORK_A, [], false],
      [{ kind: 'fork', forkId: '' }, [FORK_B], false],
      [LIVE, [FORK_B], false],
      [UNATTESTED, [FORK_B], false],
    ]
    for (const [g, round, foreign] of table)
      assert.equal(onForeignFork(at(g), round.map(at)), foreign, JSON.stringify([g, round]))
  })
  it('a kernel hop no producer stamped reads unattested, and an unknown arm throws', () => {
    const { stateUniverse: _u, ...bare } = at(FORK_A)
    assert.deepEqual(handleUniverseOf(bare), UNATTESTED)
    assert.deepEqual(handleUniverseOf(undefined), UNATTESTED)
    assert.equal(onForeignFork(bare, [at(FORK_B)]), false)
    const forged = at({ kind: 'elsewhere' } as unknown as Universe)
    assert.throws(() => onForeignFork(at(FORK_A), [forged]), /unhandled state universe/)
    assert.throws(() => onForeignFork(forged, [at(FORK_A)]), /unhandled state universe/)
  })
})

describe('TSFN-3A through the tenancy kernel', () => {
  it('TP: a blind upload on a disjoint disposed fork stays isolated', () => {
    confirms('fork B round', inputOf([listing(FORK_A), upload(FORK_A)], FORK_B))
    confirms('live round', inputOf([listing(FORK_A), upload(FORK_A)], LIVE))
  })
  it('FP: an unattested upload or round, the same fork and the live target fail closed', () => {
    for (const [label, on, round] of [
      ['unattested upload', UNATTESTED, FORK_B],
      ['unattested round', FORK_A, UNATTESTED],
      ['both unattested', UNATTESTED, UNATTESTED],
      ['same fork', FORK_B, FORK_B],
      ['live upload', LIVE, FORK_B],
    ] as const)
      vetoes(label, inputOf([listing(FORK_A), upload(on)], round), 'blind_redeemer')
  })
  it('FP: a token visibly relayed between forks still vetoes', () => {
    vetoes('relay', inputOf([listing(FORK_A)], FORK_B, { 'x-share-token': HANDLE }), 'token')
  })
})

describe('TSFN-3A producers and replay', () => {
  const round = { exchangeId: 'x1', method: 'GET', origin: ORIGIN, path: DOC }
  const order = { sentOrder: 1, doneOrder: 2 }
  it('a round hop with no run log, no fact or no dispatch states `unattested`', () => {
    const unbound = { kind: 'unbound', reason: 'no_fact_log' } as const
    assert.deepEqual(roundRunAxisStamps(unbound, round, order), {
      ...order,
      stateUniverse: UNATTESTED,
    })
    const factLog = new HostFactLog()
    const bound = { kind: 'recorded', factLog, recordedIds: new Set<string>() } as const
    assert.deepEqual(roundRunAxisStamps(bound, round, order).stateUniverse, UNATTESTED)
    factLog.recordExchange({ ...round, pathAndQuery: DOC, status: 200, actor: 'member_a' })
    assert.deepEqual(roundRunAxisStamps(bound, round, order).stateUniverse, UNATTESTED)
  })
  it('a legacy capsule hydrates `unattested` and fails closed; a stamped one replays its isolation', () => {
    const input = inputOf([listing(FORK_A), upload(FORK_A)], FORK_B)
    const snap = captureTenancyCanarySnapshot(input, judgeRecordedGrants(input))
    const stamped = JSON.parse(JSON.stringify(snap)) as typeof snap
    confirms('stamped', hydrateTenancyCanaryInput(stamped))
    const legacy = {
      ...stamped,
      facts: stamped.facts.map(({ stateUniverse: _u, ...f }) => f),
    } as typeof snap
    const hydrated = hydrateTenancyCanaryInput(legacy)
    const hops = [hydrated.probeExchange, ...hydrated.priorRunGrants]
    assert.deepEqual(hops.map(handleUniverseOf), [UNATTESTED, UNATTESTED, UNATTESTED])
    vetoes('legacy', hydrated, 'blind_redeemer')
  })
})

describe('TSFN-3A corpus pins', () => {
  it('an unattested seat grant rejects with its signed signature', () => {
    const id = 'r305-tsfn3a-unattested-member-seat-fp'
    const v = pinnedVerdict(pinnedCase(id))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'intervening_share_or_grant')
    assert.equal(pinnedLiveSignature(pinnedCase(id)), pinSignature(id).signature)
  })
  it('its twin, an unattested listing nobody redeemed, confirms', () => {
    const v = pinnedVerdict(pinnedCase('r305-tsfn3a-unattested-unredeemed-listing-tp'))
    assert.equal(v.confirmed, true, v.reason)
  })
})
