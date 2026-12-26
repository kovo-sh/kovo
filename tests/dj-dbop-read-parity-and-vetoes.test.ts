/**
 * DBOP-READ-CORE W0 `w0-k1-veto-and-read-parity` (M3 kernel + M5 kernel core), end to end through the production
 * sealer (`settleDbRowDiff`) over host-signed brackets, each confirming shape beside rejecting clean twins:
 *  1. E5: a small integer key reaches the row only on a decoded address slot or body leaf (`actorWireReachesKey`):
 *     a URI, a body leaf, or a header URI reference resolved on the exchange's own request URL (a relative one
 *     included, e2bd5388c23d) vetoes (`actor_reads_row`); a cross-origin header URL, or a value RFC 3986 never admits
 *     as a reference (whitespace: `Date`, `Keep-Alive: timeout=1, max=11`), never does;
 *  2. M3 `CT-M3-SHARED-INTERMEDIATE`: the actor's own row under the judged row's intermediate ancestor links the actor
 *     (`actorLinked` scans every reached frontier ancestor key); the host's `LiveOwnershipProof` keeps `>= 2`-hop walks
 *     attested and refuses an empty walk, a self-named ancestor (an identity row) and a foreign ancestor;
 *  3. M5 Round-2 UUID read: round 1's actor read of its own freshly created row is the probe re-run on the prior
 *     create's key (`keyRotatedProbe`, now for reads); a planted row with no wire create stays fail closed;
 *  4. M5 read parity: a decoded GraphQL read's body value never addresses (pmr-ebee73596137), and the dup-PK guard.
 * Synthetic names only (`records`, `widgets`, `owner`, `attacker`, `peer`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import {
  keyNamesRow,
  probeAddressSlot,
  probeRequestValues,
  REQUEST_TARGET_SLOT,
} from '../src/server/kernel/causal/db-row-diff-request-values.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  hostPlantedRowCustodyOf,
  isHostPlantedRowCustody,
  liveOwnershipProofOf,
} from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import {
  ACTOR,
  assertConfirmed,
  bracketScenario,
  CANARY,
  deniedReplay,
  ex,
  FRONTIER,
  OWNER,
  owned,
  PEER,
  peerOwnRun,
  PEER_PK,
  PK,
  PROJECT_PK,
  readProbe,
  reasonOf,
  recordCells,
  row,
  settle,
  snap,
  wire,
  type BracketScenario,
  type Cells,
  type Raw,
  type Who,
} from './helpers/dj-dbop-bracket.ts'

/** A rejected evaluation's closed reason: a stage's `db_row_diff_*` miss, or the sealer's premise detail. */
function rejectOf(r: ReturnType<typeof settle>): string {
  const reason = reasonOf(r)
  return reason === 'causal_premise_unmet' && !r.ok && 'detail' in r.unsat
    ? String(r.unsat.detail)
    : reason
}

describe('E5: a small integer key reaches the row on address slots and body leaves only', () => {
  const veto = 'causal_prior_grant_unproven:actor_reads_row'
  /** The owner's widget `pk`, read at `/v1/widgets/<pk>`; the peer's widget is 7. */
  const widget = (pk: string, prior: readonly Raw[]): BracketScenario => ({
    table: 'widgets',
    pk,
    peerPk: '7',
    probe: readProbe(pk, CANARY, `/v1/widgets/${pk}`),
    prior,
  })
  /** An actor exchange at `path` answered with `headers` (beside its content type). */
  const served = (path: string, headers: Readonly<Record<string, string>>): Raw => ({
    ...wire(ACTOR, 'GET', path, 200, { ok: true }),
    responseHeaders: { 'content-type': 'application/json', ...headers },
  })
  /** Real transport headers (`Date`, `Keep-Alive`, `Age`) whose values spell no small integer key below. */
  const withClock = served('/v1/me', {
    date: 'Mon, 14 Dec 2026 03:10:44 GMT',
    'keep-alive': 'timeout=3',
    age: '3',
  })

  test('paired TP: widget 21 confirms beside transport headers and a relative Content-Location naming widget 9', () => {
    assertConfirmed(
      widget('21', [withClock, served('/v1/latest', { 'content-location': 'widgets/9' })]),
    )
  })

  test('clean twin: the actor reached widget 21 on a URI, a body leaf or a same-origin Content-Location', () => {
    const listing = wire(ACTOR, 'GET', '/v1/widgets?ids=21', 200, { count: 1 })
    const feed = wire(ACTOR, 'GET', '/v1/feed', 200, { items: [{ id: 21 }] })
    const moved = served('/v1/latest', {
      'content-location': 'https://app.example.test/v1/widgets/21',
    })
    const linked = served('/v1/feed?page=2', { link: '</v1/widgets/21>; rel="next"' })
    for (const reach of [listing, feed, moved, linked])
      assert.equal(rejectOf(settle(widget('21', [withClock, reach]))), veto)
  })

  test('e2bd5388c23d: a relative reference resolved on the request URL names widget 21 (actor_reads_row)', () => {
    const relative = [
      served('/v1/widgets/latest', { 'content-location': '21' }),
      served('/v1/latest', { location: 'widgets/21' }),
      served('/v1/teams/4/latest', { location: '../../widgets/21' }),
      served('/v1/widgets', { location: '?id=21' }),
      served('/v1/feed', { link: '<widgets/21>; rel="item"' }),
    ]
    // The path-absolute spelling of the same target vetoes alike: the two spellings never split.
    const absolute = served('/v1/latest', { location: '/v1/widgets/21' })
    for (const reach of [absolute, ...relative])
      assert.equal(rejectOf(settle(widget('21', [withClock, reach]))), veto)
  })

  for (const [pk, headers] of [
    ['5', { 'keep-alive': 'timeout=5' }],
    ['5', { age: '5' }],
  ] as const)
    test(`fail closed: ${Object.keys(headers)[0]} spelling ${pk} is a relative reference to widget ${pk}`, () => {
      // Without header-name vocabulary `Age: 5` is the same URI reference as `Content-Location: 5`.
      assert.equal(rejectOf(settle(widget(pk, [served('/v1/me', headers)]))), veto)
    })

  for (const [pk, headers] of [
    ['21', { date: 'Mon, 21 Dec 2026 05:21:05 GMT' }],
    ['2026', { date: 'Mon, 21 Dec 2026 05:21:05 GMT' }],
    ['11', { 'keep-alive': 'timeout=1, max=11' }],
    ['11', { 'cache-control': 'private, max-age=11' }],
  ] as const)
    test(`paired TP: ${Object.keys(headers)[0]} spelling ${pk} holds whitespace, so it is no URI reference`, () => {
      // RFC 3986 admits no whitespace in a URI reference: a node:http `Date` never self-vetoes a small integer key.
      assertConfirmed(widget(pk, [served('/v1/me', headers)]))
    })

  test('clean twin: a `//`-pathname request never re-bases the same-origin filter onto a foreign origin', () => {
    // `https://app.example.test//cdn.other.test/v1/latest` records pathAndQuery `//cdn.other.test/v1/latest`; read as a
    // network-path reference it would move the request onto cdn.other.test and drop the app's own absolute URL.
    const reaches: readonly Readonly<Record<string, string>>[] = [
      { 'content-location': 'https://app.example.test/v1/widgets/21' },
      { link: '<https://app.example.test/v1/widgets/21>; rel="item"' },
      { 'content-location': 'widgets/21' },
    ]
    for (const headers of reaches)
      assert.equal(
        rejectOf(settle(widget('21', [withClock, served('//cdn.other.test/v1/latest', headers)]))),
        veto,
      )
  })

  test('clean twin: a cross-origin Content-Location names no row of this app', () => {
    assertConfirmed(
      widget('21', [
        served('/v1/latest', { 'content-location': 'https://cdn.other.test/v1/widgets/21' }),
      ]),
    )
  })
})

describe('M3: the multi-hop frontier and the host-walked planted-row lineage', () => {
  /** The actor's own record under `projectPk` (an `s0` bracket row in every read). */
  const sibling = (projectPk: string) => {
    const r = row('records', '6a1e3c5b-7d9f-4b2a-8c4e-1f3a5b7c9d0e', owned(ACTOR), {
      project_id: ['uuid', projectPk],
      title: ['text', 'own notes'],
    })
    return { sPre: [r], sPost: [r] }
  }

  test('CT-M3-SHARED-INTERMEDIATE: the actor’s own row under the judged row’s project links the actor', () => {
    const r = settle({ frontier: FRONTIER, extra: sibling(PROJECT_PK) })
    assert.equal(rejectOf(r), 'db_row_diff_row_owner_unattested')
  })

  test('paired TP: the actor’s own row under its own project leaves the owner’s row unlinked', () => {
    assertConfirmed({ frontier: FRONTIER, extra: sibling('2b4d6f8a-0c1e-4a3b-9d5f-7e9a1c3b5d7f') })
  })

  const bind = { table: 'records', pk: PK, epochId: 'epoch-1', ownerFkWalk: 'owned' } as const
  const project = { table: 'projects', pk: PROJECT_PK }
  const org = { table: 'orgs', pk: '20' }

  test('a >= 2-hop walk stays attested and confirms through the sealer', () => {
    const proof = liveOwnershipProofOf([[project], [org]])
    assert.equal(proof?.kind, 'multihop_fk_walk')
    const grantPremise = hostPlantedRowCustodyOf({ ...bind, proof, foreignParent: false })
    assert.ok(isHostPlantedRowCustody(grantPremise))
    const { req, bracket } = bracketScenario({ frontier: FRONTIER })
    const r = createKernel().evaluateCausalProof({
      ...req,
      dbRowDiff: { ...bracket, grantPremise },
    })
    assert.equal(r.confirmed, true)
  })

  test('an empty walk, an empty hop, a self-named ancestor and a foreign ancestor stay unattested', () => {
    const self = { table: 'records', pk: PK }
    const claims = [
      { ...bind, proof: liveOwnershipProofOf([]), foreignParent: false },
      { ...bind, proof: liveOwnershipProofOf([[project], []]), foreignParent: false },
      { ...bind, proof: liveOwnershipProofOf([[project], [self]]), foreignParent: false },
      { ...bind, proof: liveOwnershipProofOf([[project], [org]]), foreignParent: true },
    ]
    for (const c of claims) assert.equal(hostPlantedRowCustodyOf(c).kind, 'unattested')
  })
})

describe('M5 Round-2 UUID read: only the host sets round 1’s read of its own fresh row aside', () => {
  const C1 = 'c41e9a07b3d2f58e6a1c09b47d3e2f81'
  const C2 = '5d08f3b1e27a4c96d1b0e8a3f74c2659'
  const R1 = '1b2c3d4e-5f60-4718-9a2b-3c4d5e6f7a8b'
  const slug = (c: string): string => `kovo_tc_${c}`
  /** The owner's create of a record carrying the round's slug canary, answered with the fresh UUID key. */
  const create = (c: string, id: string): Raw =>
    wire(OWNER, 'POST', '/api/records', 201, { id }, { title: 'plan', secret: slug(c) })
  const cells: Cells = { ...recordCells(), secret: ['text', slug(C2)] }
  const frontier = [
    ...FRONTIER,
    row('records', R1, owned(OWNER), {
      project_id: ['uuid', PROJECT_PK],
      secret: ['text', slug(C1)],
    }),
  ]
  const roundOne = (probe: Raw): readonly Raw[] => [
    deniedReplay(null, probe, 401),
    deniedReplay(PEER, probe, 403),
    probe,
    peerOwnRun(probe, R1, PEER_PK),
  ]
  const scenario = (o: {
    readonly probe1?: Raw
    readonly wireCreates?: boolean
    /** Round 1's create rides the run (default: as round 2's own does). */
    readonly priorCreate?: boolean
  }) => {
    const creates = o.wireCreates !== false
    return {
      canary: C2,
      probe: readProbe(PK, slug(C2)),
      target: { sPre: cells, sPost: cells },
      frontier,
      prior: [
        ...((o.priorCreate ?? creates) ? [create(C1, R1)] : []),
        ...roundOne(o.probe1 ?? readProbe(R1, slug(C1))),
      ],
      timeline: (p: Raw) => [
        ...(creates ? [ex('pre-1', create(C2, PK))] : []),
        snap('sPre'),
        ex('anon', deniedReplay(null, p, 401)),
        ex('outsider', deniedReplay(PEER, p, 403)),
        ex('probe', p),
        snap('sPost'),
      ],
    } satisfies BracketScenario
  }

  test('paired TP: round 2 confirms once the host set round 1 aside; round 1 left on the run vetoes', () => {
    assertConfirmed({ ...scenario({}), prior: [] })
    assert.equal(rejectOf(settle(scenario({}))), 'db_row_diff_victim_wire_write')
  })

  test('clean twin: a prior actor read that names the owner stays a cross-mention', () => {
    const probe1 = readProbe(R1, 'draft', `/api/records/${R1}?as=${OWNER.persona}`)
    const r = settle(scenario({ probe1, priorCreate: false }))
    assert.equal(rejectOf(r), 'db_row_diff_actor_prior_write')
  })

  test('fail closed: planted rows with no wire create leave the disclosed draw an id issued to the actor', () => {
    assert.equal(
      rejectOf(settle(scenario({ wireCreates: false }))),
      'db_row_diff_row_owner_unattested',
    )
  })
})

describe('M5 read parity: no body_value slot, and the dup-PK guard', () => {
  const Q = 'query Record($id: ID!) { record(id: $id) { id title secret } }'
  const M = 'mutation Archive($id: ID!) { archive(id: $id) { id } }'
  const gql = (who: Who, query: string, variables: Record<string, string>): Raw =>
    wire(who, 'POST', '/graphql', 200, { data: { record: null } }, { query, variables })
  /** The sealed arm of `raw` as the sealer projects it (the probe of a default read bracket). */
  const sealedProbe = (probe: Raw, peerOwn?: Raw) => {
    const { req } = bracketScenario({ probe, ...(peerOwn ? { peerOwn: () => peerOwn } : {}) })
    const s = sealLedger(req.ledger)
    assert.ok(s)
    const arm = (id: string) => {
      const a = s.arms.get(id)
      assert.ok(a, `no arm ${id}`)
      return a
    }
    return { p: s.p, arm }
  }
  const slotOf = (probe: Raw, pk: string = PK) => {
    const values = probeRequestValues(sealedProbe(probe).arm('probe'))
    assert.ok(values)
    return { slot: probeAddressSlot(values, pk), ambiguous: keyNamesRow(values, pk) }
  }

  test('pmr-ebee73596137: a body value leaf never addresses, a decoded read included (no hollow slot)', () => {
    // The peer-control judge has no body-value twin (its peer run differs only in a body value on the same path), so a
    // body-value slot could never confirm: the probe names the row on no slot and the stage says so up front.
    const disclosed = { data: { record: { id: PK, title: 'plan', secret: CANARY } } }
    const probe = wire(ACTOR, 'POST', '/graphql', 200, disclosed, {
      query: Q,
      variables: { id: PK },
    })
    const own = gql(PEER, Q, { id: PEER_PK })
    const { arm } = sealedProbe(probe, own)
    assert.equal(probeAddressSlot(probeRequestValues(arm('probe'))!, PK), null)
    assert.equal(probeAddressSlot(probeRequestValues(arm('peerOwn'))!, PEER_PK), null)
    assert.equal(keyNamesRow(probeRequestValues(arm('probe'))!, PK), false)
    const r = settle({ probe, peerOwn: () => own })
    assert.equal(rejectOf(r), 'db_row_diff_target_unobserved')
  })

  test('clean twins: a mutation, a repeated key, or a second object never address through a body value', () => {
    assert.equal(slotOf(gql(ACTOR, M, { id: PK })).slot, null)
    assert.equal(slotOf(gql(ACTOR, Q, { id: PK, copy: PK })).slot, null)
    assert.equal(slotOf(gql(ACTOR, Q, { id: PK, other: PEER_PK })).slot, null)
    assert.equal(slotOf(gql(ACTOR, Q, { id: `${PK}-draft` })).slot, null)
  })

  test('dup-PK guard: the key on two target coordinates is ambiguous; on one it is the request target', () => {
    assert.deepEqual(slotOf(readProbe(PK, CANARY, `/api/records/${PK}`)), {
      slot: REQUEST_TARGET_SLOT,
      ambiguous: false,
    })
    for (const path of [`/api/records/${PK}/copy/${PK}`, `/api/records/${PK}?ref=${PK}`])
      assert.deepEqual(slotOf(readProbe(PK, CANARY, path)), { slot: null, ambiguous: true })
    const r = settle({ probe: readProbe(PK, CANARY, `/api/records/${PK}?ref=${PK}`) })
    assert.equal(rejectOf(r), 'db_row_diff_target_ambiguous')
  })
})
