/**
 * DJ-DB-OWNERSHIP-PLANE G3a fix-forward (post-merge P0): `partyIdentitiesOf` drops a non-owner's served leaf from its
 * issued ids only when the owner sent it FRESH (`ownerOriginated` → `freshAt`: no exchange sealed before the owner's
 * send carried it). A share names another party's id: an owner create that names the actor's wire-issued opaque hex id
 * (an inline grant) must keep that id in the actor's identities, so `crossMentions` still vetoes the exempted create.
 * End to end through the production sealer over host-signed brackets. Synthetic names only (`records`, `owner`,
 * `attacker`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  ACTOR,
  assertConfirmed,
  ex,
  deniedReplay,
  FRONTIER,
  OWNER,
  PEER,
  readProbe,
  reasonOf,
  recordCells,
  settle,
  snap,
  wire,
  type BracketScenario,
  type Cells,
  type Raw,
} from './helpers/dj-dbop-bracket.ts'

/** The round's host draw (16 bytes as 32 lowercase hex, 127 honest bits) and the actor's opaque hex user id. */
const C2 = '5d08f3b1e27a4c96d1b0e8a3f74c2659'
const ACTOR_ID = 'b7e1f04a9c3d6e2851a0f7c4d9b3e6a2'
const slug = (c: string): string => `kovo_tc_${c}`

/** The app serves the actor its own opaque hex user id: an id issued to it. */
const profile: Raw = wire(ACTOR, 'GET', '/api/me', 200, { id: ACTOR_ID, name: 'attacker' })
const create = (extra: Record<string, string> = {}): Raw =>
  wire(
    OWNER,
    'POST',
    '/api/records',
    303,
    { ok: true },
    { title: 'plan', secret: slug(C2), ...extra },
  )
const cells: Cells = { ...recordCells(), secret: ['text', slug(C2)] }

const scenario = (pre: readonly Raw[], prior: readonly Raw[] = []): BracketScenario => ({
  pk: '2',
  peerPk: '3',
  canary: C2,
  probe: readProbe('2', slug(C2), '/api/records/2'),
  target: { sPre: cells, sPost: cells },
  frontier: FRONTIER,
  prior,
  timeline: p => [
    ...pre.map((r, i) => ex(`pre-${i + 1}`, r)),
    snap('sPre'),
    ex('anon', deniedReplay(null, p, 401)),
    ex('outsider', deniedReplay(PEER, p, 403)),
    ex('probe', p),
    snap('sPost'),
  ],
})

describe('ownerOriginated credits only a draw the owner sent before any wire showed it', () => {
  test('paired TP: the actor’s profile read beside a plain owner create confirms', () => {
    assertConfirmed(scenario([profile, create()]))
  })

  test('clean twin: the owner’s create names the actor’s earlier-issued hex id (an inline grant)', () => {
    const r = settle(scenario([profile, create({ collaborator: ACTOR_ID })]))
    assert.equal(reasonOf(r), 'db_row_diff_victim_wire_write')
  })

  test('clean twin: the id was issued to the actor in a prior round, before the owner’s create named it', () => {
    const r = settle(scenario([create({ collaborator: ACTOR_ID })], [profile]))
    assert.equal(reasonOf(r), 'db_row_diff_victim_wire_write')
  })
})
