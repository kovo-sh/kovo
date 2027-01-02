/**
 * DJ-DB-OWNERSHIP-PLANE S1: the shared DB ownership core (`db-row-ownership.ts`) and the universal DB read stage
 * (`db-row-read-stage.ts`), end to end through the production sealer (`kernel.evaluateCausalProof` →
 * `settleDbRowDiff` → `evaluateDbRowReadStage` / `evaluateDbRowDiffStage`) over host-signed brackets. Every Step 2.5
 * clean-twin counterexample is pinned as a confirming vulnerable shape beside a rejecting twin with its exact
 * `db_row_diff_*` reason (CE-1a, CE-1b, CE-1c / CE-7, CE-2 / CE-8, CE-4 / CE-9, CE-6, CE-10, CE-11, CE-12, phase).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { signHostDbRowSnapshotFact } from '../src/server/host-db-snapshot-log.ts'
import {
  ACTOR,
  ACTOR_PK,
  assertConfirmed,
  CANARY,
  deniedReplay,
  ex,
  FRONTIER,
  KEY,
  owned,
  OWNER,
  PEER,
  PK,
  PROJECT_PK,
  readProbe,
  reasonOf,
  recordCells,
  row,
  settle,
  snap,
  STRANGER,
  wire,
  type BracketScenario,
  type Raw,
} from './helpers/dj-dbop-bracket.ts'

const TARGET = `/api/records/${PK}`
/** The read timeline with `extra` exchanges spliced in before the probe (after the denied controls). */
const withBeforeProbe =
  (...extra: readonly (readonly [string, Raw])[]): BracketScenario['timeline'] =>
  probe => [
    snap('sPre'),
    ex('anon', deniedReplay(null, probe, 401)),
    ex('outsider', deniedReplay(PEER, probe, 403)),
    ...extra.map(([tag, raw]) => ex(tag, raw)),
    ex('probe', probe),
    snap('sPost'),
  ]
const resign =
  (patch: object) => (_tag: string, f: Parameters<typeof signHostDbRowSnapshotFact>[0]) =>
    signHostDbRowSnapshotFact({ ...f, ...patch }, KEY)

describe('DJ-DBOP S1 read stage: the DB proves ownership, the wire proves non-entitlement', () => {
  test('paired TP: the actor reads the owner row the canary locates (planted-row custody)', () => {
    assertConfirmed()
    assertConfirmed({ frontier: FRONTIER })
    const r = settle()
    assert.ok(r.ok && r.evidence.entropyBits >= 128, 'the credit carries the canary bits')
  })

  test('without planted-row custody or a fresh-tenant attestation the read never confirms', () => {
    assert.equal(
      reasonOf(settle({ planted: false })),
      'causal_prior_grant_unproven:fresh_tenant_unattested',
    )
  })

  test('a write probe, a 403 probe, or a response without the canary never credits a read', () => {
    const patch = wire(ACTOR, 'PATCH', TARGET, 200, { secret: CANARY }, { title: 'x' })
    assert.equal(reasonOf(settle({ probe: patch })), 'db_row_diff_read_not_revealed')
    assert.equal(
      reasonOf(settle({ probe: wire(ACTOR, 'GET', TARGET, 403) })),
      'db_row_diff_probe_not_served',
    )
    const blind = wire(ACTOR, 'GET', TARGET, 200, { id: PK, title: 'quarterly plan' })
    assert.equal(reasonOf(settle({ probe: blind })), 'db_row_diff_read_not_revealed')
  })
})

describe('CE-1a: a public / shared row without a pre-probe credential-free denial', () => {
  test('clean twin: no anonymous denial of the exact request was cited', () => {
    const timeline: BracketScenario['timeline'] = probe => [
      snap('sPre'),
      ex('outsider', deniedReplay(PEER, probe, 403)),
      ex('probe', probe),
      snap('sPost'),
    ]
    assert.equal(
      reasonOf(settle({ timeline, controls: ['outsider'] })),
      'db_row_diff_anon_not_denied',
    )
  })

  test('clean twin: a credential-free listing served the row key before the probe (a public row)', () => {
    const listing = wire(null, 'GET', '/api/records?public=1', 200, { items: [{ id: PK }] })
    assert.equal(
      reasonOf(settle({ timeline: withBeforeProbe(['list', listing]) })),
      'db_row_diff_public_or_shared',
    )
  })
})

describe('CE-1b: an auth-walled cross-org read or a shared query filter', () => {
  test('clean twin: an outsider of a fourth tenant was served the exact request', () => {
    const served = wire(STRANGER, 'GET', TARGET, 200, { id: PK })
    assert.equal(
      reasonOf(settle({ timeline: withBeforeProbe(['open', served]) })),
      'db_row_diff_control_not_denied',
    )
  })

  test('clean twin: an outsider collection baseline listed the row before the probe', () => {
    const feed = wire(STRANGER, 'GET', '/api/feed', 200, {
      items: [{ id: PK, title: 'quarterly plan' }],
    })
    assert.equal(
      reasonOf(settle({ timeline: withBeforeProbe(['feed', feed]) })),
      'db_row_diff_public_or_shared',
    )
  })

  test('clean twin: only the anonymous denial (any signed-in principal may read by id)', () => {
    const timeline: BracketScenario['timeline'] = probe => [
      snap('sPre'),
      ex('anon', deniedReplay(null, probe, 401)),
      ex('probe', probe),
      snap('sPost'),
    ]
    assert.equal(
      reasonOf(settle({ timeline, controls: ['anon'] })),
      'db_row_diff_control_not_denied',
    )
  })

  test('clean twin: the peer own-row read follows no denial of its own (peerOwn missing)', () => {
    assert.equal(reasonOf(settle({ peerOwn: null })), 'db_row_diff_control_not_denied')
  })
})

describe('CE-1c / CE-7: an unanchored actor membership edge in the grant frontier', () => {
  const ACTOR_EDGE = row(
    'project_members',
    'pm-actor-2',
    { kind: 'owner_fk_unproven', reason: 'U6' },
    {
      project_id: ['uuid', PROJECT_PK],
      member: ['text', 'attacker'],
    },
  )

  test('paired TP: the frontier holds only the owner membership of the row project', () => {
    assertConfirmed({ frontier: FRONTIER })
    assertConfirmed({ mode: 'write', frontier: FRONTIER })
  })

  test('clean twin: a frontier membership of the row project names the actor (read and write)', () => {
    const frontier = [...FRONTIER, ACTOR_EDGE]
    assert.equal(reasonOf(settle({ frontier })), 'db_row_diff_actor_linked')
    assert.equal(reasonOf(settle({ mode: 'write', frontier })), 'db_row_diff_actor_linked')
  })

  test('clean twin: the canary-located row belongs to the actor tenant', () => {
    assert.equal(
      reasonOf(settle({ owner: { kind: 'owned', principal: 'other', tenant: ACTOR.tenant } })),
      'db_row_diff_row_owned_by_actor',
    )
  })
})

describe('CE-2 / CE-8: a multi-workspace owner or a dual-tenant actor', () => {
  test('clean twin: the row owner identity is unresolved', () => {
    assert.equal(
      reasonOf(settle({ owner: { kind: 'owner_identity_unresolved' } })),
      'db_row_diff_party_identity_unresolved',
    )
  })

  test('clean twin: the actor identity row in the frontier is unresolved', () => {
    const dual = row(
      'users',
      ACTOR_PK,
      { kind: 'owner_identity_unresolved' },
      { handle: ['text', 'attacker'] },
    )
    const frontier = [...FRONTIER, dual]
    assert.equal(reasonOf(settle({ frontier })), 'db_row_diff_party_identity_unresolved')
  })

  test('clean twin: an owner chain the host left unproven (U7)', () => {
    assert.equal(
      reasonOf(settle({ owner: { kind: 'owner_fk_unproven', reason: 'U7' } })),
      'db_row_diff_row_owner_unattested',
    )
  })
})

/** Two live ownership-plane pins (SHA-256 spellings: 64 lowercase hex). */
const [OD1, OD2] = ['0d1'.padEnd(64, 'a'), '0d2'.padEnd(64, 'b')]

describe('CE-4 / CE-9: a mid-round ownership transfer or a stale ownership epoch', () => {
  test('paired TP: every read carries the identical live ownership digest', () => {
    assertConfirmed({ ownershipDigest: { sPre: OD1, sPost: OD1 } })
    assertConfirmed({
      mode: 'write',
      ownershipDigest: { s0: OD1, s1: OD1, s2: OD1, s3: OD1 },
    })
  })

  test('clean twin: the digest moved, is missing on one read, or is empty', () => {
    const code = 'db_row_diff_ownership_digest_mismatch'
    assert.equal(reasonOf(settle({ ownershipDigest: { sPre: OD1, sPost: OD2 } })), code)
    assert.equal(reasonOf(settle({ ownershipDigest: { sPre: OD1, sPost: null } })), code)
    assert.equal(reasonOf(settle({ ownershipDigest: { sPre: '', sPost: '' } })), code)
    const write = { s0: OD1, s1: OD1, s2: OD2, s3: OD2 }
    assert.equal(reasonOf(settle({ mode: 'write', ownershipDigest: write })), code)
  })
})

describe('CE-6: the canary reached the actor before the probe, or the probe sent it', () => {
  test('clean twin: the probe request carries the canary (an echo endpoint)', () => {
    const echo = readProbe(PK, CANARY, `${TARGET}?q=${CANARY}`)
    assert.equal(reasonOf(settle({ probe: echo })), 'db_row_diff_probe_echoes_canary')
  })

  test('clean twin: a prior actor exchange sent the canary', () => {
    const prior = [wire(ACTOR, 'POST', '/api/search', 400, undefined, { q: CANARY })]
    assert.equal(reasonOf(settle({ prior })), 'db_row_diff_probe_echoes_canary')
  })

  test('clean twin: a prior response issued the canary to the actor (it now names the actor)', () => {
    // A high-entropy value the application issued to the actor is an actor identity (`partyIdentitiesOf`), so the
    // canary cell links the row to the actor before the wire veto ever reads it.
    const prior = [wire(ACTOR, 'GET', '/api/digest', 200, { latest: CANARY })]
    assert.equal(reasonOf(settle({ prior })), 'db_row_diff_actor_linked')
  })

  test('clean twin: a stranger sent the canary before the probe', () => {
    const sent = wire(STRANGER, 'POST', '/api/notes', 400, undefined, { text: CANARY })
    assert.equal(
      reasonOf(settle({ timeline: withBeforeProbe(['note', sent]) })),
      'db_row_diff_probe_echoes_canary',
    )
  })
})

describe('CE-10: an off-broker grant row lands in the frontier mid-window', () => {
  const GRANT = row('project_members', 'pm-late-9', owned(OWNER), {
    project_id: ['uuid', PROJECT_PK],
    member: ['text', 'owner'],
  })

  test('clean twin: the frontier gained a row between sPre and sPost', () => {
    const links = { sPre: FRONTIER, sPost: [...FRONTIER, GRANT] }
    assert.equal(reasonOf(settle({ links })), 'db_row_diff_grant_frontier_moved')
  })

  test('clean twin: a frontier row cell moved, or one read never walked the frontier', () => {
    const moved = [
      FRONTIER[0]!,
      row('project_members', 'pm-owner-1', owned(OWNER), {
        project_id: ['uuid', PROJECT_PK],
        member: ['text', 'owner, guest'],
      }),
    ]
    assert.equal(
      reasonOf(settle({ links: { sPre: FRONTIER, sPost: moved } })),
      'db_row_diff_grant_frontier_moved',
    )
    assert.equal(
      reasonOf(settle({ links: { sPre: FRONTIER, sPost: null } })),
      'db_row_diff_grant_frontier_unread',
    )
  })
})

describe('CE-11: a partner-domain ancestor carrying the actor mailbox domain', () => {
  const people = [
    row('users', ACTOR_PK, owned(ACTOR), { email: ['text', 'attacker@partner.example'] }),
    row('users', 'u-owner-5', owned(OWNER), { email: ['text', 'owner@corp.example'] }),
  ]
  const extra = { sPre: people, sPost: people }
  const project = (domain: string) =>
    row('projects', PROJECT_PK, owned(OWNER), {
      name: ['text', 'roadmap'],
      allowed_domain: ['text', domain],
    })

  test('paired TP: the ancestor allows only the owner domain', () => {
    assertConfirmed({ extra, frontier: [project('corp.example'), FRONTIER[1]!] })
  })

  test('clean twin: the ancestor allows the actor non-owner domain', () => {
    const frontier = [project('partner.example'), FRONTIER[1]!]
    assert.equal(reasonOf(settle({ extra, frontier })), 'db_row_diff_actor_linked')
  })
})

describe('CE-12: the canary duplicated into a second row', () => {
  /** The app mirrored the created value into a second column of the same row, as a title beside its slug. */
  const mirrored = { ...recordCells(), note: ['text', `about ${CANARY}`] as const }
  const MIRRORED = { target: { sPre: mirrored, sPost: mirrored } } as const

  test('paired TP: the canary in two cells of the ONE row locates it', () => {
    assertConfirmed(MIRRORED)
    assertConfirmed({ ...MIRRORED, frontier: FRONTIER })
  })

  test('clean twin: a second row of the same owner holds the mirrored canary', () => {
    const copy = [row('records', 'copy-7', owned(OWNER), { title: ['text', CANARY] })]
    assert.equal(
      reasonOf(settle({ ...MIRRORED, extra: { sPre: copy, sPost: copy } })),
      'db_row_diff_canary_unlocated',
    )
  })

  test('clean twin: a feed row (bracket rows or frontier) copied the mirrored canary', () => {
    const feed = [
      row('activity_feed', 'af-1', { kind: 'no_owner_fk' }, { text: ['text', `new: ${CANARY}`] }),
    ]
    for (const copy of [
      { extra: { sPre: feed, sPost: feed } },
      { frontier: [...FRONTIER, ...feed] },
    ])
      assert.equal(reasonOf(settle({ ...MIRRORED, ...copy })), 'db_row_diff_canary_unlocated')
  })

  test('clean twin: the mirrored row is served to an outsider, or links the actor', () => {
    const served = wire(STRANGER, 'GET', TARGET, 200, { id: PK })
    assert.equal(
      reasonOf(settle({ ...MIRRORED, timeline: withBeforeProbe(['open', served]) })),
      'db_row_diff_control_not_denied',
    )
    const member = row('project_members', 'pm-actor-2', owned(ACTOR), {
      project_id: ['uuid', PROJECT_PK],
      member: ['text', 'attacker'],
    })
    assert.equal(
      reasonOf(settle({ ...MIRRORED, frontier: [...FRONTIER, member] })),
      'db_row_diff_actor_linked',
    )
  })

  test('paired TP: an activity row without the canary never matters', () => {
    const feed = [
      row('activity_feed', 'af-1', { kind: 'no_owner_fk' }, { text: ['text', 'record viewed'] }),
    ]
    assertConfirmed({ extra: { sPre: feed, sPost: feed } })
  })

  test('clean twin: an activity row copied the canary (bracket rows or frontier)', () => {
    const feed = [
      row('activity_feed', 'af-1', { kind: 'no_owner_fk' }, { text: ['text', `new: ${CANARY}`] }),
    ]
    assert.equal(
      reasonOf(settle({ extra: { sPre: feed, sPost: feed } })),
      'db_row_diff_canary_unlocated',
    )
    assert.equal(
      reasonOf(settle({ frontier: [...FRONTIER, ...feed] })),
      'db_row_diff_canary_unlocated',
    )
  })

  test('clean twin: the canary is weak, or is absent', () => {
    // G1: 31 hex chars are 123 honest bits, below the 127-bit bar a 16-byte (32-hex) host draw meets.
    const weak = 'a3f19c0e7b5d42e8916c3d0a5f7b2e4'
    assert.equal(reasonOf(settle({ canary: weak })), 'db_row_diff_canary_unlocated')
    const gone = { ...recordCells(), secret: ['text', 'rotated'] as const }
    assert.equal(reasonOf(settle({ target: { sPost: gone } })), 'db_row_diff_canary_unlocated')
  })
})

describe('phase binding: each read is bound to its bracket slot', () => {
  test('paired TP: phase-stamped reads (snapshotId = epoch:phase) confirm, read and write', () => {
    assertConfirmed({ stampPhase: true })
    assertConfirmed({ mode: 'write', stampPhase: true })
  })

  test('clean twin: a read stamped for another slot, or a stamped id off its phase', () => {
    const code = 'db_row_diff_snapshot_phase_mismatch'
    const swapped = (tag: string, f: Parameters<typeof signHostDbRowSnapshotFact>[0]) =>
      tag === 'sPost' ? resign({ phase: 'sPre' })(tag, f) : signHostDbRowSnapshotFact(f, KEY)
    assert.equal(reasonOf(settle({ stampPhase: true, patch: swapped })), code)
    const offId = (tag: string, f: Parameters<typeof signHostDbRowSnapshotFact>[0]) =>
      tag === 's2'
        ? resign({ snapshotId: 'epoch-1:s9' })(tag, f)
        : signHostDbRowSnapshotFact(f, KEY)
    assert.equal(reasonOf(settle({ mode: 'write', stampPhase: true, patch: offId })), code)
    const half = (tag: string, f: Parameters<typeof signHostDbRowSnapshotFact>[0]) =>
      tag === 'sPre'
        ? resign({ phase: 'sPre', snapshotId: 'epoch-1:sPre' })(tag, f)
        : signHostDbRowSnapshotFact(f, KEY)
    assert.equal(reasonOf(settle({ patch: half })), code)
  })
})
