// @kernel
/**
 * QA c60-eb92297c3c (proof 02c64b9a4c): the run veto once credited a prior round's re-send with one draw rotated. It
 * swapped ANY single >= 127-bit lowercase-hex run between two request bodies, so a body-keyed record key (a 32-hex
 * primary key under a JSON map key) or an un-attested 32-hex record id in a field passed as a host canary rotation: a
 * prior round's actor write to ANOTHER record skipped `mayGrant` and the bracket confirmed. Driven end to end through
 * the production sealer (`settleDbRowDiff` -> `evaluateDbRowDiffStage` -> `runQuietVeto` / `actorReadsRow`) over
 * host-signed brackets; the vulnerable twins must veto `db_row_diff_actor_prior_write`. The kernel credits no rotation any
 * more: the host sets a proof's own round 1 aside, so a genuine re-run confirms without it and vetoes beside it. Synthetic names only (`records`, `owner`,
 * `attacker`, `peer`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  ACTOR,
  assertConfirmed,
  deniedReplay,
  PEER,
  PEER_PK,
  peerOwnRun,
  PK,
  recordCells,
  settle,
  wire,
  type BracketScenario,
  type Cells,
  type Raw,
} from './helpers/dj-dbop-bracket.ts'

/** Round 2's judged record key, round 1's other record key, and the peer's own record key (32-hex primary keys). */
const PK_B = 'b7e4c19a2d5f40368e1a9c7d3f2b6e05'
const PK_A = 'a1d3f5e7c9b24680ad1e3f5c7b9d2e46'
const PEER_HEX = 'e9c7a5b3d1f24068bc0e2a4d6f8b1c37'
/** The relinked assignee (a uuid) the probe writes into the keyed row's own child cell. */
const [ASSIGNEE_0, ASSIGNEE_1] = [
  '1f3e5d7c-9b2a-4c6e-8d0f-2a4c6e8b0d1f',
  '6d8f0b2a-4c6e-4e8a-9b1d-3f5a7c9e1b3d',
]
/** Two un-attested 32-hex record ids (no host read holds either) and round 1's / round 2's host draws. */
const [REC_0, REC_1] = ['4c2e6a8b0d1f43a5b7c9e1d3f5a7b9c0', '7a9c1e3f5b2d4068ae0c2b4d6f8a1c3e']
const [M1, M2] = ['c41e9a07b3d2f58e6a1c09b47d3e2f81', '5d08f3b1e27a4c96d1b0e8a3f74c2659']

/** Round 1 of `probe` as the run records it: the two denied controls, the probe, the peer's own-row run. */
const roundOne = (probe: Raw, peerOwn: Raw): readonly Raw[] => [
  deniedReplay(null, probe, 401),
  deniedReplay(PEER, probe, 403),
  probe,
  peerOwn,
]

/** A rejected evaluation's closed reason (a stage's `db_row_diff_*` miss, or the sealer's premise detail). */
function rejectOf(r: ReturnType<typeof settle>): string {
  assert.equal(r.confirmed, false)
  if (r.ok) throw new Error('unreachable: a confirmed evaluation')
  assert.ok('reason' in r.unsat, 'a db row-diff reject is a primitive miss')
  return r.unsat.reason === 'causal_premise_unmet' && 'detail' in r.unsat
    ? String(r.unsat.detail)
    : r.unsat.reason
}

describe('QA c60-eb92297c3c: a body-keyed 32-hex record key never rotates as a host canary', () => {
  const bulk = (pk: string, extra: Record<string, string> = {}): Raw =>
    wire(ACTOR, 'POST', '/api/records/bulk', 200, undefined, {
      records: { [pk]: { assignee_id: ASSIGNEE_1, ...extra } },
    })
  /** The peer's served own-row run of `probe`: the probe's bytes with the judged key swapped for its own. */
  const peerRun = (probe: Raw, pk: string): Raw =>
    wire(
      PEER,
      'POST',
      '/api/records/bulk',
      200,
      undefined,
      JSON.parse((probe.requestBody ?? '').replaceAll(pk, PEER_HEX)),
    )
  const scenario = (prior: readonly Raw[], probe = bulk(PK_B)): BracketScenario => {
    const before: Cells = { ...recordCells(), assignee_id: ['uuid', ASSIGNEE_0] }
    const after: Cells = { ...recordCells(), assignee_id: ['uuid', ASSIGNEE_1] }
    return {
      mode: 'write',
      pk: PK_B,
      peerPk: PEER_HEX,
      probe,
      target: { s0: before, s1: before, s2: after, s3: after },
      peerOwn: p => peerRun(p, PK_B),
      prior,
    }
  }

  test('baseline TP: the body-keyed relink confirms over a run with no prior round', () => {
    assertConfirmed(scenario([]))
  })

  test('c60 repro: round 1’s actor write keyed another 32-hex record vetoes (never a canary rotation)', () => {
    const r1 = bulk(PK_A)
    const r = settle(scenario(roundOne(r1, peerRun(r1, PK_A))))
    assert.equal(rejectOf(r), 'db_row_diff_actor_prior_write')
  })

  test('c60 twin: the same swap with a host draw riding beside the keys still vetoes (two draws differ)', () => {
    const r1 = bulk(PK_A, { note: M1 })
    const r = settle(scenario(roundOne(r1, peerRun(r1, PK_A)), bulk(PK_B, { note: M2 })))
    assert.equal(rejectOf(r), 'db_row_diff_actor_prior_write')
  })
})

describe('QA c60-eb92297c3c: two un-attested 32-hex record ids in a JSON field never rotate', () => {
  const patch = (body: Record<string, unknown>): Raw =>
    wire(ACTOR, 'PATCH', `/api/records/${PK}`, 200, undefined, body)
  /** `held`: the `note` cell's spelling before and after the probe (absent: the row has no `note`). */
  const scenario = (prior: Raw, probe: Raw, held?: readonly [string, string]): BracketScenario => {
    const note = (i: 0 | 1): Cells => (held === undefined ? {} : { note: ['text', held[i]] })
    const before: Cells = { ...recordCells(), ...note(0) }
    const after: Cells = { ...recordCells(), exported: ['boolean', 'true'], ...note(1) }
    return {
      mode: 'write',
      probe,
      target: { s0: before, s1: before, s2: after, s3: after },
      prior: roundOne(prior, peerOwnRun(prior, PK, PEER_PK)),
    }
  }

  test('c60 twin: round 1 wrote the row with another record id in a field: the actor’s prior write vetoes', () => {
    const r = settle(
      scenario(
        patch({ exported: true, link_id: REC_0 }),
        patch({ exported: true, link_id: REC_1 }),
      ),
    )
    assert.equal(rejectOf(r), 'db_row_diff_actor_prior_write')
  })

  test('c60 twin: a record id the application served before round 1 re-sent it is no draw, even held in a cell', () => {
    const list = wire(ACTOR, 'GET', '/api/links', 200, { items: [{ id: REC_0 }] })
    const s = scenario(
      patch({ exported: true, note: REC_0 }),
      patch({ exported: true, note: REC_1 }),
      ['draft', REC_1],
    )
    const r = settle({ ...s, prior: [list, ...(s.prior ?? [])] })
    assert.equal(rejectOf(r), 'db_row_diff_actor_prior_write')
  })

  test('paired TP: a rotated host draw confirms once the host set round 1 aside; round 1 left on the run vetoes', () => {
    const [r1, r2] = [M1, M2].map(note => patch({ exported: true, note })) as [Raw, Raw]
    const s = scenario(r1, r2, [M1, M2])
    assertConfirmed({ ...s, prior: [] })
    assert.equal(rejectOf(settle(s)), 'db_row_diff_actor_prior_write')
  })
})
