/**
 * DJ-DB-OWNERSHIP-PLANE G1: the four kernel-lane recall seals of the DB ownership plane, end to end through the
 * production sealer (`settleDbRowDiff` → `evaluateDbRowReadStage` / `evaluateDbRowDiffStage`) over host-signed brackets.
 * Each family pins a confirming vulnerable shape beside rejecting clean twins with their exact `db_row_diff_*` reason:
 *  1. canary entropy: the host's 16-byte draw (32 lowercase hex = 127 honest bits) locates the row; 31 hex, a wider
 *     alphabet (base64url, a long snake_case identifier), a UUID v4 or case-varied hex never does (`uniformCanaryBits`);
 *  2. the mandatory second round: a prior round's byte-exact run of this very probe by the actor is the judged claim
 *     re-run, never an echo; a listing, a request carrying the canary, a third party or a near-replay still is;
 *  3. the owner's one fresh canary-carrying create of the row is no grant; a create plus a share, two creates, a create
 *     naming the actor or the row's key, an in-window create, or a canary-free owner write still vetoes;
 *  4. a small-integer-keyed write credits only through ONE decoded slot, as the sole moving row, on a changed cell
 *     carrying the probe's own >= 127-bit mutation canary, discharged by a slot-scoped peer own-row run.
 * Synthetic names only (`records`, `widgets`, `owner`, `attacker`, `peer`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { canaryTokensOf, uniformCanaryBits } from '../src/server/kernel/causal/db-row-ownership.ts'
import {
  ACTOR,
  assertConfirmed,
  CANARY,
  deniedReplay,
  ex,
  FRONTIER,
  OWNER,
  PEER,
  peerOwnRun,
  PK,
  readProbe,
  reasonOf,
  recordCells,
  row,
  owned,
  settle,
  snap,
  STRANGER,
  wire,
  type BracketScenario,
  type Cells,
  type Raw,
} from './helpers/dj-dbop-bracket.ts'

/** A 16-byte host draw as 32 lowercase hex chars (127 honest bits). */
const HEX32 = 'c41e9a07b3d2f58e6a1c09b47d3e2f81'
/** A 22-char base64url string: no host canary layout (the host lays every draw out in lowercase hex), never credited. */
const B64_22 = 'Zq3xT9bLw2Vn8RkYp4HcJd'
/** pmr-479f70b19eec: a 24-char snake_case identifier over 12 distinct letters (near-zero entropy, 143 bits at 6/char). */
const IDENT = 'quarterly_revenue_report'
/** The probe's own mutation canary (32 hex, never in any read before the probe). */
const MUT = '7e2d9c41a0b65f38e1c4d7a92b08f6e3'

describe('G1 fix 1: the canary entropy judge (uniformCanaryBits)', () => {
  test('honest bits of the host draw layouts, and the misses below the 127-bit bar', () => {
    assert.equal(uniformCanaryBits(HEX32), 127)
    assert.equal(uniformCanaryBits(CANARY), 135)
    for (const weak of [
      HEX32.slice(0, 31),
      B64_22,
      IDENT,
      '6e1f9a2b-4c7d-4e8f-a1b2-c3d4e5f60718',
      HEX32.toUpperCase(),
      'ab'.repeat(20),
      `kovo tc ${HEX32}`,
    ])
      assert.equal(uniformCanaryBits(weak), null, weak)
  })

  test('paired TP: a 32-hex production draw, bare or in a `kovo_tc_<32hex>` cell, locates', () => {
    const marker = `kovo_tc_${HEX32}`
    const cells = recordCells(marker)
    assertConfirmed({
      canary: HEX32,
      probe: readProbe(PK, marker),
      target: { sPre: cells, sPost: cells },
    })
    assertConfirmed({ canary: HEX32 })
  })

  test('clean twins: 31 hex (123 bits), base64url, an identifier, a UUID v4 (121) or case-varied hex never locate', () => {
    for (const canary of [
      HEX32.slice(0, 31),
      B64_22,
      IDENT,
      '6e1f9a2b-4c7d-4e8f-a1b2-c3d4e5f60718',
      HEX32.toUpperCase(),
    ])
      assert.equal(reasonOf(settle({ canary })), 'db_row_diff_canary_unlocated', canary)
  })
})

describe('G1 fix 2: a prior round of the exact probe is no echo', () => {
  const probe = readProbe()
  const roundOne: readonly Raw[] = [
    deniedReplay(null, probe, 401),
    deniedReplay(PEER, probe, 403),
    probe,
    peerOwnRun(probe, PK, '5b8e1d4c-7a2f-4e6b-9c3d-2f7a1e5b8c4d'),
  ]

  test('paired TP: round 2 confirms over round 1 (its controls, its byte-exact probe, its peer run)', () => {
    assertConfirmed({ prior: roundOne })
    assertConfirmed({ prior: [probe] })
  })

  /** The probe's response carries the canary inside prose (no whole high-entropy leaf the identity harvest takes). */
  const prose = wire(ACTOR, 'GET', `/api/records/${PK}`, 200, {
    id: PK,
    note: `plan ${CANARY} draft`,
  })

  test('clean twin: the actor first read the canary from a listing (another request)', () => {
    const listing = wire(ACTOR, 'GET', '/api/records?scope=all', 200, {
      items: [{ id: PK, note: `plan ${CANARY} draft` }],
    })
    assert.equal(
      reasonOf(settle({ probe: prose, prior: [listing] })),
      'db_row_diff_probe_echoes_canary',
    )
    // A whole-leaf disclosure is caught one guard earlier: the actor holds the canary as an issued id.
    const whole = wire(ACTOR, 'GET', '/api/records?scope=all', 200, {
      items: [{ id: PK, secret: CANARY }],
    })
    assert.equal(reasonOf(settle({ prior: [whole] })), 'db_row_diff_actor_linked')
  })

  test('clean twin: the actor sent the canary in a request, even on the exact route', () => {
    const sent = wire(ACTOR, 'GET', `/api/records/${PK}`, 200, undefined, { secret: CANARY })
    assert.equal(reasonOf(settle({ prior: [sent] })), 'db_row_diff_probe_echoes_canary')
  })

  test('clean twin: a third party was served the canary before the probe', () => {
    const feed = wire(STRANGER, 'GET', '/api/feed', 200, { items: [{ secret: CANARY }] })
    assert.equal(reasonOf(settle({ prior: [feed] })), 'db_row_diff_probe_echoes_canary')
  })

  test('clean twin: a near-replay of the probe (an extra shaping header) is no re-run of the claim', () => {
    const near: Raw = {
      ...prose,
      requestHeaders: { ...prose.requestHeaders, 'x-share-token': 'st-91c2' },
    }
    assert.equal(
      reasonOf(settle({ probe: prose, prior: [near] })),
      'db_row_diff_probe_echoes_canary',
    )
    // The byte-exact prose replay is the claim re-run: it confirms.
    assertConfirmed({ probe: prose, prior: [prose] })
  })

  test('clean twin: an earlier exact read in the SAME round disclosed the canary', () => {
    const timeline: BracketScenario['timeline'] = p => [
      snap('sPre'),
      ex('anon', deniedReplay(null, p, 401)),
      ex('outsider', deniedReplay(PEER, p, 403)),
      ex('early', p),
      ex('probe', p),
      snap('sPost'),
    ]
    assert.equal(reasonOf(settle({ timeline })), 'db_row_diff_probe_echoes_canary')
  })
})

describe('G1 fix 3: the owner’s one fresh canary-carrying create is no grant', () => {
  const create = (body: unknown = { title: 'quarterly plan', secret: CANARY }): Raw =>
    wire(OWNER, 'POST', '/api/records', 201, { id: PK }, body)
  const share = wire(OWNER, 'POST', `/api/records/${PK}/share`, 200, undefined, { role: 'viewer' })
  const readWith =
    (pre: readonly Raw[]): BracketScenario['timeline'] =>
    p => [
      ...pre.map((r, i) => ex(`pre-${i + 1}`, r)),
      snap('sPre'),
      ex('anon', deniedReplay(null, p, 401)),
      ex('outsider', deniedReplay(PEER, p, 403)),
      ex('probe', p),
      snap('sPost'),
    ]
  const writeWith =
    (pre: readonly Raw[]): BracketScenario['timeline'] =>
    p => [
      ...pre.map((r, i) => ex(`pre-${i + 1}`, r)),
      snap('s0'),
      ex('anon', deniedReplay(null, p, 401)),
      ex('outsider', deniedReplay(PEER, p, 403)),
      snap('s1'),
      ex('probe', p),
      snap('s2'),
      snap('s3'),
    ]

  test('paired TP: a read and a write of the row the owner created over HTTP before the bracket confirm', () => {
    assertConfirmed({ frontier: FRONTIER, timeline: readWith([create()]) })
    assertConfirmed({ mode: 'write', frontier: FRONTIER, timeline: writeWith([create()]) })
  })

  test('the create’s draw may sit in several cells of the ONE row, never in a second row (KRN-1)', () => {
    const at = (exported: string) => ({
      ...recordCells(),
      note: ['text', `about ${CANARY}`] as const,
      exported: ['boolean', exported] as const,
    })
    const [pre, post] = [at('false'), at('true')]
    const write = {
      mode: 'write',
      timeline: writeWith([create()]),
      target: { s0: pre, s1: pre, s2: post, s3: post },
    } as const
    assertConfirmed({ ...write, frontier: FRONTIER })
    const copies = [
      row('records', 'copy-7', owned(OWNER), { title: ['text', CANARY] }),
      row('activity_feed', 'af-1', { kind: 'no_owner_fk' }, { text: ['text', `new: ${CANARY}`] }),
    ]
    for (const copy of copies) {
      const code = 'db_row_diff_victim_wire_write'
      assert.equal(reasonOf(settle({ ...write, frontier: [...FRONTIER, copy] })), code)
      const extra = { s0: [copy], s1: [copy], s2: [copy], s3: [copy] }
      assert.equal(reasonOf(settle({ ...write, frontier: FRONTIER, extra })), code)
    }
  })

  test('clean twin: a read that never walked the grant frontier credits no create (a key cell may be an FK)', () => {
    // P2-2A3 `FrameStable`: a frontier-less bracket now fails closed before any create is weighed.
    assert.equal(
      reasonOf(settle({ links: { sPre: null, sPost: null }, timeline: readWith([create()]) })),
      'db_row_diff_grant_frontier_unread',
    )
  })

  test('clean twin: a prior round’s create of another row carrying its own host canary still vetoes', () => {
    const other = wire(OWNER, 'POST', '/api/records', 201, { id: 'r-prior' }, { secret: HEX32 })
    assert.equal(
      reasonOf(settle({ frontier: FRONTIER, prior: [other] })),
      'db_row_diff_victim_wire_write',
    )
  })

  test('clean twin: the owner creates the row AND shares it (two owner writes before the bracket)', () => {
    for (const pre of [
      [create(), share],
      [share, create()],
    ])
      assert.equal(
        reasonOf(settle({ frontier: FRONTIER, timeline: readWith(pre) })),
        'db_row_diff_victim_wire_write',
      )
    assert.equal(
      reasonOf(
        settle({ mode: 'write', frontier: FRONTIER, timeline: writeWith([create(), share]) }),
      ),
      'db_row_diff_victim_wire_write',
    )
  })

  test('clean twin: two canary-carrying owner writes in the round exempt neither', () => {
    const again = wire(OWNER, 'POST', '/api/drafts', 201, undefined, { secret: CANARY })
    assert.equal(
      reasonOf(settle({ frontier: FRONTIER, timeline: readWith([create(), again]) })),
      'db_row_diff_victim_wire_write',
    )
  })

  test('clean twin: the create names the actor (an inline collaborator)', () => {
    const named = create({ secret: CANARY, collaborator: ACTOR.persona })
    assert.equal(
      reasonOf(settle({ frontier: FRONTIER, timeline: readWith([named]) })),
      'db_row_diff_victim_wire_write',
    )
  })

  test('clean twin: the canary-carrying owner write names the row’s own key (an edit, never a create)', () => {
    const edit = wire(OWNER, 'PUT', `/api/records/${PK}`, 200, undefined, { secret: CANARY })
    assert.equal(
      reasonOf(settle({ frontier: FRONTIER, timeline: readWith([edit]) })),
      'db_row_diff_victim_wire_write',
    )
  })

  test('clean twin: a canary-free owner write, or one carrying only a weak prefix of the canary', () => {
    for (const body of [{ title: 'quarterly plan' }, { secret: CANARY.slice(0, 31) }])
      assert.equal(
        reasonOf(settle({ frontier: FRONTIER, timeline: readWith([create(body)]) })),
        'db_row_diff_victim_wire_write',
      )
  })

  test('clean twin: the owner create lands inside the bracket window', () => {
    const timeline: BracketScenario['timeline'] = p => [
      snap('sPre'),
      ex('anon', deniedReplay(null, p, 401)),
      ex('outsider', deniedReplay(PEER, p, 403)),
      ex('create', create()),
      ex('probe', p),
      snap('sPost'),
    ]
    assert.equal(reasonOf(settle({ frontier: FRONTIER, timeline })), 'db_row_diff_window_intruded')
  })

  test('clean twin: a prior round’s canary-free owner write still vetoes', () => {
    const plain = wire(OWNER, 'POST', '/api/records', 201, undefined, { title: 'notes' })
    assert.equal(
      reasonOf(settle({ frontier: FRONTIER, prior: [plain] })),
      'db_row_diff_victim_wire_write',
    )
  })
})

describe('G1 fix 4: a small-integer write credits only its own mutation canary on the sole moving row', () => {
  const marked: Cells = { ...recordCells(), title: ['text', MUT] }
  const smallWrite = (o: Partial<BracketScenario> = {}): BracketScenario => ({
    mode: 'write',
    table: 'widgets',
    pk: '1',
    peerPk: '7',
    probe: wire(ACTOR, 'PATCH', '/v1/widgets/1', 200, undefined, { title: MUT }),
    target: { s2: marked, s3: marked },
    ...o,
  })

  test('paired TP: PATCH /v1/widgets/1 persists the probe’s 32-hex mutation canary; the peer run discharges', () => {
    assertConfirmed(smallWrite())
  })

  test('clean twin: a second row moves beside the judged row (any owner)', () => {
    for (const who of [OWNER, STRANGER, ACTOR]) {
      const before = [row('widgets', '2', owned(who), { title: ['text', 'draft'] })]
      const after = [row('widgets', '2', owned(who), { title: ['text', 'final'] })]
      const extra = { s0: before, s1: before, s2: after, s3: after }
      assert.equal(reasonOf(settle(smallWrite({ extra }))), 'db_row_diff_ambient_drift')
    }
  })

  test('clean twin: a boolean flip without a mutation canary', () => {
    const probe = wire(ACTOR, 'PATCH', '/v1/widgets/1', 200, undefined, { exported: true })
    assert.equal(
      reasonOf(settle(smallWrite({ probe, target: {} }))),
      'db_row_diff_unattributed_change',
    )
  })

  test('clean twin: the new value was already in a read before the probe, weak, or never sent', () => {
    const copied: Cells = { ...recordCells(), title: ['text', CANARY] }
    const copy = wire(ACTOR, 'PATCH', '/v1/widgets/1', 200, undefined, { title: CANARY })
    const weak = MUT.slice(0, 31)
    const short: Cells = { ...recordCells(), title: ['text', weak] }
    const weakProbe = wire(ACTOR, 'PATCH', '/v1/widgets/1', 200, undefined, { title: weak })
    const unsent = wire(ACTOR, 'PATCH', '/v1/widgets/1', 200, undefined, { title: 'refresh' })
    for (const o of [
      { probe: copy, target: { s2: copied, s3: copied } },
      { probe: weakProbe, target: { s2: short, s3: short } },
      { probe: unsent },
    ])
      assert.equal(reasonOf(settle(smallWrite(o))), 'db_row_diff_unattributed_change')
  })

  test('clean twin: the small key rides two slots or a non-deepest segment', () => {
    for (const path of ['/v1/orgs/1/widgets/1', '/v1/widgets/1/rev/2', '/v1/widgets/1?page=1']) {
      const probe = wire(ACTOR, 'PATCH', path, 200, undefined, { title: MUT })
      assert.equal(
        reasonOf(settle(smallWrite({ probe }))),
        'db_row_diff_small_int_slot_unbound',
        path,
      )
    }
  })

  test('clean twin: the peer’s own key rides a second slot of its run (/api/7/widgets/7 names two objects)', () => {
    const probe = wire(ACTOR, 'PATCH', '/api/7/widgets/1', 200, undefined, { title: MUT })
    // A write's route naming the peer's row is a second object one guard earlier.
    assert.equal(reasonOf(settle(smallWrite({ probe }))), 'db_row_diff_target_ambiguous')
    const read = readProbe('1', CANARY, '/api/7/widgets/1')
    const widgetRead = { table: 'widgets', pk: '1', peerPk: '7', probe: read }
    assert.equal(reasonOf(settle(widgetRead)), 'db_row_diff_control_not_denied')
  })

  test('clean twin: the peer run is the replaceAll trap (/v7/widgets/7 rewrote the route)', () => {
    const peerOwn = (p: Raw) =>
      wire(PEER, p.method, p.pathAndQuery!.replaceAll('1', '7'), 200, undefined, { title: MUT })
    assert.equal(reasonOf(settle(smallWrite({ peerOwn }))), 'db_row_diff_control_not_denied')
  })
})

describe('pmr-479f70b19eec: a long identifier or word is never a host canary draw', () => {
  test('the judge credits no run over a wider alphabet; only the lowercase-hex draw is a token', () => {
    for (const v of [
      IDENT,
      `${IDENT}_${IDENT}`,
      'customer_billing_address_line',
      'QuarterlyRevenueReportDraft',
    ])
      assert.equal(uniformCanaryBits(v), null, v)
    assert.deepEqual(canaryTokensOf(`/api/${IDENT}/items`), [])
    assert.deepEqual(canaryTokensOf(JSON.stringify({ [IDENT]: B64_22 })), [])
    assert.deepEqual(canaryTokensOf(`kovo_tc_${HEX32}`), [HEX32])
  })

  const plantedRow: Cells = { ...recordCells(), title: ['text', IDENT] }
  const readWith =
    (pre: readonly Raw[]): BracketScenario['timeline'] =>
    p => [
      ...pre.map((r, i) => ex(`pre-${i + 1}`, r)),
      snap('sPre'),
      ex('anon', deniedReplay(null, p, 401)),
      ex('outsider', deniedReplay(PEER, p, 403)),
      ex('probe', p),
      snap('sPost'),
    ]

  test('clean twin: an in-round owner write repeating an identifier of the row is no fresh create', () => {
    const write = wire(OWNER, 'POST', '/api/records', 201, { id: PK }, { title: IDENT })
    const target = { sPre: plantedRow, sPost: plantedRow }
    assert.equal(
      reasonOf(settle({ target, timeline: readWith([write]) })),
      'db_row_diff_victim_wire_write',
    )
  })

  test('clean twin: a prior round’s owner write carrying only an identifier still vetoes', () => {
    const plain = wire(OWNER, 'POST', `/api/${IDENT}`, 201, undefined, { [IDENT]: B64_22 })
    assert.equal(reasonOf(settle({ prior: [plain] })), 'db_row_diff_victim_wire_write')
  })

  test('clean twin: a small-integer write of an actor-chosen identifier is unattributed', () => {
    const cells: Cells = { ...recordCells(), title: ['text', IDENT] }
    const probe = wire(ACTOR, 'PATCH', '/v1/widgets/1', 200, undefined, { title: IDENT })
    const scenario: BracketScenario = {
      mode: 'write',
      table: 'widgets',
      pk: '1',
      peerPk: '7',
      probe,
      target: { s2: cells, s3: cells },
    }
    assert.equal(reasonOf(settle(scenario)), 'db_row_diff_unattributed_change')
  })
})
