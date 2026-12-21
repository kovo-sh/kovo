/**
 * Post-merge P0 fix-forward (0facc784202a, ...-p0-c01d74e7cf): an owner's served write that is the probe's own request
 * re-addressed to another high-entropy row key is never exempt from the DB run-quiet veto (`runQuietVeto` in
 * `db-row-diff-run-vetoes.ts`), end to end through the production sealer (`settleDbRowDiff` → write stage).
 *
 * The wire cannot tell a sibling data row from the actor's own membership row: the owner running the judged operation,
 * byte-equal body and shape, on the actor's membership row (a legitimate role grant, response without identity echo)
 * before `s0` entitles the actor, whose later write of the judged row then proves no crossed boundary. The removed
 * `siblingReplay` exemption confirmed it as a `typed_state_delta`; the veto now refuses it, in round and from a prior
 * round. Synthetic names only (`records`, `projects`, `owner`, `attacker`, `peer`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assertConfirmed,
  deniedReplay,
  ex,
  FRONTIER,
  OWNER,
  PEER,
  reasonOf,
  settle,
  snap,
  wire,
  type BracketScenario,
  type Raw,
} from './helpers/dj-dbop-bracket.ts'

/** The actor's own membership row in the owner's workspace: high entropy, on no walked frontier, never echoed. */
const ACTOR_MEMBERSHIP = '6e2b9d4f-0a8c-4f1e-b3d7-5c9a1e7f2b04'
const VERDICT = 'db_row_diff_victim_wire_write'
/** The probe's exact operation and body (`PATCH /api/records/<pk>` `{exported:true}`) run by the owner on that row. */
const grant: Raw = wire(OWNER, 'PATCH', `/api/records/${ACTOR_MEMBERSHIP}`, 200, undefined, {
  exported: true,
})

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

describe('an owner write re-addressed to another row is never exempt from the run-quiet veto', () => {
  test('control: the same write bracket with no owner write confirms', () => {
    assertConfirmed({ mode: 'write', frontier: FRONTIER, timeline: writeWith([]) })
  })

  test('in round: the owner runs the judged operation on the actor membership row before s0 -> vetoed', () => {
    const r = settle({ mode: 'write', frontier: FRONTIER, timeline: writeWith([grant]) })
    assert.equal(reasonOf(r), VERDICT)
  })

  test('prior round: the same grant on a prior run counter -> vetoed', () => {
    const r = settle({ mode: 'write', frontier: FRONTIER, prior: [grant] })
    assert.equal(reasonOf(r), VERDICT)
  })
})
