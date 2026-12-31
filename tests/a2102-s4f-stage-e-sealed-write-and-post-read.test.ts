/**
 * Stage E and a write whose canary no read returns (rung 1, `<5s`, `$0`, unmocked). SYNTHETIC capsules on a generic app:
 * the probe sends its canary in a `memo` the app never shows, and what it changed is a value the server computes. Every
 * sealed effect settles the write; the clean twin, a `200` that changed nothing, is still refuted. A `POST` the host
 * attested as a read is a before-read like any other, and one it did not attest is none.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { createKernel } from '../src/server/kernel/index.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { stageEReadingOf } from '../src/server/verify/leads/stage-e-reading.ts'
import { dbRowEffectOf } from '../src/server/verify/policy-corroboration/db-row-effect.ts'
import {
  inlineKernelInputSnapshot,
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { captureCausalProofSnapshot } from '../src/server/verify/replay/kis-extended-capsules.ts'
import { captureKernelDirectSnapshot } from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import type { SealedZeroMutationPostRead } from '../src/server/verify/replay/kis-zero-mutation-post-codec.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import {
  bracketScenario,
  deniedReplay,
  ex,
  OWNER,
  PEER,
  PK,
  recordCells,
  snap,
  wire,
} from './helpers/dj-dbop-bracket.ts'

const COUPON = '/api/coupons/42'
const MINT = 'kovo-mut-51c78d20e4aa'
const OWNER_SEED = 'kovo-seed-9f03b7c2d615'
const REJECT_CODE = 'effect_policy_open'
const FORK = 'kovo_fork_0000000000000001'

type Who = 'ada' | 'bob' | null
const fact = (
  exchangeId: string,
  seq: number,
  who: Who,
  method: string,
  over: Partial<KisFact> = {},
): KisFact => ({
  ...{ exchangeId, seq, sentOrder: seq * 10, doneOrder: seq * 10 + 1 },
  ...{ origin: 'http://app-a.test', method, path: COUPON, status: 200 },
  ...{ requestHeaders: {}, responseHeaders: {}, actorPersona: who, isAnonymous: who === null },
  actorTenant: who === null ? null : who === 'bob' ? 'org-b' : 'org-a',
  ...over,
})
const answer = (json: unknown): Partial<KisFact> => ({
  responseBody: JSON.stringify(json),
  responseJson: json,
})
const coupon = (state: string): Partial<KisFact> => answer({ code: OWNER_SEED, state })
const sent = (json: unknown): Partial<KisFact> => ({
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: JSON.stringify(json),
})
const redeem = (who: Who = 'bob', over: Partial<KisFact> = {}): KisFact =>
  fact('p', 5, who, 'PUT', { ...sent({ memo: MINT }), ...answer({ ok: true }), ...over })

/** A rejected access-control write round over `facts`: probe `p`, after-read `after`. */
function capsuleOf(
  facts: readonly KisFact[],
  claims: Partial<KernelInputSnapshotV1['claims']> = {},
  oracle = 'intra_tenant_rbac',
): KernelInputSnapshotV1 {
  const s = exportSnapshotOf(
    // The host knows the seed's owner only as a recorded principal.
    [fact('owner-home', 0, 'ada', 'GET', { path: '/api/me' }), ...facts].sort(
      (a, b) => (a.seq ?? 0) - (b.seq ?? 0),
    ),
    'p',
  )
  return {
    ...{ ...s, oracle, reasonCode: REJECT_CODE },
    canaries: [
      {
        ...{ value: OWNER_SEED, purpose: 'victim_seed', ownerPersona: 'ada', ownerTenant: 'org-a' },
        ...{ mintedInExchangeId: null, mintedSeq: null },
      },
    ],
    claims: { ...s.claims, mode: 'write', after: 'after', mutationCanary: MINT, ...claims },
    verdict: {
      confirmed: false,
      reasonCode: REJECT_CODE,
      rejectedBy: REJECT_CODE,
      reason: 'rejected',
    },
  }
}
const readingOf = (s: KernelInputSnapshotV1) => stageEReadingOf(s, REJECT_CODE)
const leadsOf = (snapshot: KernelInputSnapshotV1) =>
  selectWireLeads({ rows: [{ id: 'kis-0', snapshot }], confirmed: [] }).leads.length

/** `reader` reads the coupon twice before the probe and once after it, when it is in `state`. */
const readsBy = (reader: 'ada' | 'bob', state: string): readonly KisFact[] => [
  fact('early', 1, reader, 'GET', coupon('active')),
  fact('before', 3, reader, 'GET', coupon('active')),
  fact('after', 9, reader, 'GET', coupon(state)),
]

describe('a write whose canary no read returns', () => {
  const byOwner = (state: string) => capsuleOf([redeem(), ...readsBy('ada', state)])

  test('TP: the state the server computed changed in the owner readback', () => {
    assert.equal(readingOf(byOwner('redeemed')), 'none')
    assert.equal(leadsOf(byOwner('redeemed')), 1)
  })

  test('CLEAN: a silent no-op write is still refuted, and carries no lead', () => {
    assert.equal(readingOf(byOwner('active')), 'refuted')
    assert.equal(leadsOf(byOwner('active')), 0)
  })

  test("TP: the prober's own JSON readback of the owner's object shows the change; CLEAN: unchanged", () => {
    const byProber = (state: string) => capsuleOf([redeem(), ...readsBy('bob', state)])
    assert.equal(readingOf(byProber('redeemed')), 'none')
    assert.equal(readingOf(byProber('active')), 'refuted')
  })

  test('CLEAN: under an access claim a change of what may be the prober’s own row settles nothing', () => {
    const own = (state: string): Partial<KisFact> => answer({ state })
    const facts = [
      redeem(),
      fact('early', 1, 'bob', 'GET', own('active')),
      fact('before', 3, 'bob', 'GET', own('active')),
      fact('after', 9, 'bob', 'GET', own('redeemed')),
    ]
    assert.equal(readingOf(capsuleOf(facts)), 'refuted')
    // A race asks only whether the write landed, whoever owns the row.
    assert.equal(readingOf(capsuleOf(facts, {}, 'race_condition')), 'none')
  })

  test('CLEAN: another write between the reads may explain the change', () => {
    const rival = fact('rival', 7, 'ada', 'PUT', { ...sent({ state: 'x' }), ...answer({}) })
    assert.equal(readingOf(capsuleOf([redeem(), rival, ...readsBy('ada', 'redeemed')])), 'refuted')
  })

  test('TP: a write sent with no credential unlocked a record; CLEAN: it stayed locked', () => {
    const unlock = (status: number) => {
      const s = capsuleOf(
        [
          redeem(null),
          fact('lock-before', 3, 'ada', 'GET', { status: 403, ...answer({ error: 'locked' }) }),
          fact('lock-after', 8, 'ada', 'GET', { status, ...coupon('active') }),
          fact('after', 9, 'ada', 'GET', { path: '/api/home', ...answer({ home: true }) }),
        ],
        {},
        'missing_authentication',
      )
      const verdict = { oracle: s.oracle, reasonCode: REJECT_CODE, reason: 'rejected' }
      const { facts, claims, canaries } = s
      return captureKernelDirectSnapshot({
        ...{ ...verdict, missingFact: null },
        ...{ facts, claims, canaries },
      })
    }
    assert.equal(readingOf(unlock(200)), 'none')
    assert.equal(readingOf(unlock(403)), 'refuted')
  })

  test('TP: the write opened a read refused before it; CLEAN: the read stayed refused', () => {
    const gain = (status: number) =>
      capsuleOf([
        redeem(),
        fact('gate-before', 3, 'bob', 'GET', { status: 403, ...answer({ error: 'forbidden' }) }),
        fact('gate-after', 8, 'bob', 'GET', {
          status,
          ...answer(status === 200 ? { total: 3 } : { error: 'forbidden' }),
        }),
        fact('after', 9, 'ada', 'GET', { path: '/api/home', ...answer({ home: true }) }),
      ])
    assert.equal(readingOf(gain(200)), 'none')
    assert.equal(readingOf(gain(403)), 'refuted')
  })
})

describe('a write the DB bracket saw', () => {
  /** The kernel's own capsule over host-signed reads: the probe sends a memo, the owner reads the row back over HTTP. */
  function bracketed(exported: 'true' | 'false'): KernelInputSnapshotV1 {
    const flipped = { ...recordCells(), exported: ['boolean', exported] as const }
    const path = `/api/records/${PK}`
    const { req } = bracketScenario({
      mode: 'write',
      probe: wire({ persona: 'attacker', tenant: 'tenant-a' }, 'PATCH', path, 200, undefined, {
        memo: MINT,
      }),
      target: { s2: flipped, s3: flipped },
      timeline: probe => [
        ...[snap('s0'), ex('anon', deniedReplay(null, probe, 401))],
        ...[ex('outsider', deniedReplay(PEER, probe, 403)), snap('s1'), ex('probe', probe)],
        ...[snap('s2'), snap('s3'), ex('after', wire(OWNER, 'GET', path, 200, { id: PK }))],
      ],
    })
    const sealed = captureCausalProofSnapshot(req, createKernel().evaluateCausalProof(req))
    const read = readKernelInputSnapshot(
      JSON.stringify(inlineKernelInputSnapshot(sealed)),
      KIS_INLINE_ONLY,
    )
    assert.ok(read.ok, JSON.stringify(read))
    const s = read.snapshot
    return { ...s, claims: { ...s.claims, mode: 'write', after: 'after', mutationCanary: MINT } }
  }

  test("TP: the owner's row changed; CLEAN: no row changed", () => {
    assert.notEqual(dbRowEffectOf(bracketed('true')), null, 'premise: the bracket shows the row')
    assert.equal(readingOf(bracketed('true')), 'none')
    assert.equal(dbRowEffectOf(bracketed('false')), null)
    assert.equal(readingOf(bracketed('false')), 'refuted')
  })
})

describe('a before-read sent as `POST`', () => {
  const LIST = '/api/fs/list'
  const post = (id: string, seq: number, names: readonly string[]): KisFact =>
    fact(id, seq, 'ada', 'POST', {
      ...{ path: LIST, ...sent({ dir: '/' }), ...answer({ names }) },
      stateUniverse: { kind: 'fork', forkId: FORK },
    })
  const seal = (exchangeId: string): SealedZeroMutationPostRead => {
    const digest = 'a'.repeat(64)
    return {
      exchangeId,
      custody: { kind: 'fork_db_digest', forkId: FORK, preDigest: digest, postDigest: digest },
    }
  }
  const listed = (was: readonly string[], now: readonly string[], attested: readonly string[]) => {
    const s = capsuleOf(
      [
        post('before', 3, was),
        redeem('bob', { path: '/api/fs/mkdir', stateUniverse: { kind: 'fork', forkId: FORK } }),
        post('after', 9, now),
      ],
      { before: 'before' },
    )
    return attested.length === 0 ? s : { ...s, zeroMutationPostReads: attested.map(seal) }
  }

  test('an attested one is read: a canary already there before the probe is not its effect', () => {
    assert.equal(readingOf(listed([MINT], [MINT], ['before', 'after'])), 'unsettled')
    // Unattested, the same exchange may be the write that put the value there: it is no before-read.
    assert.equal(readingOf(listed([MINT], [MINT], [])), 'none')
  })

  test('TP: the attested listing gained the canary; CLEAN: it never did', () => {
    assert.equal(readingOf(listed(['a'], ['a', MINT], ['before', 'after'])), 'none')
    assert.equal(readingOf(listed(['a'], ['a'], ['before', 'after'])), 'refuted')
  })
})

describe('a probe the kernel stage does not judge', () => {
  const graphql = (method: 'GET' | 'POST', document: string): KernelInputSnapshotV1 => {
    const call: Partial<KisFact> =
      method === 'POST' ? sent({ query: document }) : { query: { query: document } }
    return capsuleOf([
      fact('p', 5, 'bob', method, {
        ...{ path: '/graphql', requestBody: undefined, ...call },
        ...answer({ data: { item: { id: '42' } } }),
      }),
      fact('after', 9, 'ada', 'GET', coupon('active')),
    ])
  }

  test('a GraphQL query sent as `POST` wrote nothing to refute; CLEAN: a mutation is refuted', () => {
    assert.equal(readingOf(graphql('POST', '{ item(id: "42") { id } }')), 'none')
    const mutation = 'mutation { item(id: "42") { id } }'
    assert.equal(readingOf(graphql('POST', mutation)), 'refuted')
    assert.equal(readingOf(graphql('GET', mutation)), 'none')
  })
})
