/**
 * Post-merge P0 fix-forward (aae170fc0f2a): the G1 owner-create exemption of the DB run-quiet veto (`ownerCreates` in
 * `db-row-diff-run-vetoes.ts`) holds only for the owner's ONE fresh create of the judged row, never for an unattested
 * owner write, end to end through the production sealer (`settleDbRowDiff` → read / write stage):
 *  - a prior round's owner write is never a create of this bracket's row: a 32-hex session cookie, idempotency header
 *    or trace id it carries buys no exemption (pmr-57941c289bb9, ...-p0-e80b2c6c73);
 *  - the matched draw must be the row's own: a 32-hex parent FK cell (its ancestor row on the walked frontier), a key
 *    learned from an earlier response, or the row's canary riding only a cookie never exempts (...-p0-c47a94a970).
 * Synthetic names only (`records`, `projects`, `owner`, `attacker`, `peer`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assertConfirmed,
  CANARY,
  deniedReplay,
  ex,
  FRONTIER,
  OWNER,
  PEER,
  recordCells,
  reasonOf,
  row,
  owned,
  settle,
  snap,
  wire,
  type BracketScenario,
  type Cells,
  type Raw,
} from './helpers/dj-dbop-bracket.ts'

/** An ordinary 32-hex session id / idempotency key / trace id: a target-issued value, never a host draw of the row. */
const SID = 'b5d0e7a3c91f4862d0a7e3b5c19f8d24'
/** The owner's project as a 32-hex object id the judged row names in a parent FK cell. */
const PROJECT = 'e4a7c2f90b1d3e5a8c6f2d4b0a9e7c13'
const VERDICT = 'db_row_diff_victim_wire_write'

const withHeaders = (r: Raw, headers: Readonly<Record<string, string>>): Raw => ({
  ...r,
  requestHeaders: { ...r.requestHeaders, ...headers },
})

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

describe('a prior round’s owner write is never the fresh create of this bracket’s row', () => {
  // A workspace-wide visibility toggle: it names neither the row's key nor the actor, so only `mayGrant` can veto it.
  const toggle = wire(OWNER, 'POST', '/api/workspace/visibility', 200, undefined, { public: true })
  const variants: readonly [string, Raw][] = [
    ['a 32-hex session cookie', withHeaders(toggle, { cookie: `sid=${SID}` })],
    ['a 32-hex idempotency header', withHeaders(toggle, { 'idempotency-key': SID })],
    [
      'a 32-hex trace id in the body',
      wire(OWNER, 'POST', '/api/workspace/visibility', 200, undefined, {
        public: true,
        trace: SID,
      }),
    ],
  ]
  for (const [label, raw] of variants)
    test(`clean twin: ${label} on a grant-all write vetoes (read and write stage)`, () => {
      assert.equal(reasonOf(settle({ frontier: FRONTIER, prior: [raw] })), VERDICT, label)
      assert.equal(
        reasonOf(settle({ mode: 'write', frontier: FRONTIER, prior: [raw] })),
        VERDICT,
        label,
      )
    })
})

describe('the matched draw must be the judged row’s own host canary', () => {
  const cells: Cells = { ...recordCells(), project_id: ['text', PROJECT] }
  const flipped: Cells = { ...cells, exported: ['boolean', 'true'] }
  const project = row('projects', PROJECT, owned(OWNER), { name: ['text', 'roadmap'] })
  const readTarget = { sPre: cells, sPost: cells }
  const writeTarget = { s0: cells, s1: cells, s2: flipped, s3: flipped }
  // The owner adds a member (a low-entropy grantee id, no party identity) to the row's parent project.
  const addMember = wire(OWNER, 'POST', `/api/projects/${PROJECT}/members`, 201, undefined, {
    user: 'u7',
  })

  test('clean twin: a write on the parent the row’s FK cell names (ancestor on the walked frontier) vetoes', () => {
    const frontier = [project]
    assert.equal(
      reasonOf(settle({ frontier, target: readTarget, timeline: readWith([addMember]) })),
      VERDICT,
    )
    assert.equal(
      reasonOf(
        settle({ mode: 'write', frontier, target: writeTarget, timeline: writeWith([addMember]) }),
      ),
      VERDICT,
    )
  })

  test('clean twin: an uncaptured parent key the owner first read off an earlier response vetoes', () => {
    const listing = wire(OWNER, 'GET', '/api/projects', 200, [{ id: PROJECT, name: 'roadmap' }])
    assert.equal(
      reasonOf(
        settle({ frontier: [], target: readTarget, timeline: readWith([listing, addMember]) }),
      ),
      VERDICT,
    )
  })

  test('clean twin: an uncaptured parent key an earlier request named (never echoed) vetoes', () => {
    // R3-05 review: freshness scans earlier requests too; a response-only scan confirmed all three timelines.
    const view = wire(OWNER, 'GET', `/api/projects/${PROJECT}`, 200, { name: 'roadmap' })
    const read = { frontier: [], target: readTarget }
    assert.equal(reasonOf(settle({ ...read, timeline: readWith([view, addMember]) })), VERDICT)
    assert.equal(
      reasonOf(settle({ ...read, prior: [view], timeline: readWith([addMember]) })),
      VERDICT,
    )
    assert.equal(
      reasonOf(
        settle({
          mode: 'write',
          frontier: [],
          target: writeTarget,
          timeline: writeWith([view, addMember]),
        }),
      ),
      VERDICT,
    )
  })

  test('clean twin: the row’s canary riding only a cookie of an owner write vetoes', () => {
    const toggle = wire(OWNER, 'POST', '/api/workspace/visibility', 200, undefined, {
      public: true,
    })
    const cookie = withHeaders(toggle, { cookie: `pref=${CANARY}` })
    assert.equal(reasonOf(settle({ frontier: FRONTIER, timeline: readWith([cookie]) })), VERDICT)
  })

  test('paired TP: the owner’s create naming its 32-hex parent and carrying the fresh canary confirms', () => {
    const create = wire(
      OWNER,
      'POST',
      '/api/records',
      201,
      { id: 'created' },
      {
        project_id: PROJECT,
        secret: CANARY,
      },
    )
    const frontier = [project]
    assertConfirmed({ frontier, target: readTarget, timeline: readWith([create]) })
    assertConfirmed({ mode: 'write', frontier, target: writeTarget, timeline: writeWith([create]) })
  })
})
