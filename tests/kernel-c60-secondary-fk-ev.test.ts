/**
 * @kernel C60-1FILE-SECONDARY-FK (QA P1 n6): `evaluateSecondaryFkWrite` orders its arms only through one sealed
 * legacy host-window EvidenceView (`view.order` / `view.placeIn`), never raw completion `seq`:
 *   - a victim-FK write that straddles the probe (sent before the probe, completed after every window arm) still lies
 *     in the anchor..probe window and vetoes (`foldPlacementForVeto`);
 *   - the attacker parent-collection baseline and the anon control credit only when provably placed (`inside` /
 *     `before`); a straddling or mixed-stamp arm never credits;
 *   - setup -> probe -> afterRead chronology needs strict host order (a straddling afterRead rejects).
 * Wholly unstamped transcripts keep the legacy completion-seq order, so every unstamped secondary-FK TP stays green.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { CORPUS_WITNESS_ARM_IDS, withOwnFkWitness } from './helpers/secondary-fk-own-witness.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CORPUS_DIR = join(import.meta.dirname, 'parity', 'corpus')
const ORIGIN = 'http://127.0.0.1:4410'
const CANARY_RE = /kovo_tc_[0-9a-f]{32}/

interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusEx {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
  requestJson?: unknown
}
interface CorpusCase {
  id: string
  expected: { confirmed: boolean }
  personas: Persona[]
  exchanges: CorpusEx[]
}
type Stamps = Readonly<Record<string, readonly [number, number]>>
interface Arms {
  readonly victimFk: string
  readonly anchor: string
  readonly baseline: string
  readonly before: string
  readonly after: string
}

const PIN = 'r305-c60-secondary-fk-write-straddle-fp'
const CHILD_FK_TP = 'v10-w7-secfk-child-fk-ref-tp'
const TEAMS: Arms = {
  victimFk: 'team_a_9f3c2a1b',
  anchor: 'victim_teams',
  baseline: 'attacker_teams',
  before: 'before_tasks',
  after: 'after_tasks',
}
const CHILD: Arms = {
  victimFk: 'team_a_7c4e9b21d3',
  anchor: 'victim_tasks',
  baseline: 'attacker_tasks_before',
  before: 'attacker_tasks_before',
  after: 'after_tasks',
}
/** The pin's host stamps: the victim team move is sent before the probe and completes after every window arm. */
const STRADDLE: Stamps = {
  victim_teams: [10, 20],
  attacker_teams: [30, 40],
  move_team_303: [50, 140],
  before_tasks: [60, 70],
  prb: [80, 90],
  after_tasks: [100, 110],
  anon: [120, 130],
}
/** Clean twin: the same move handed to the transport only after the anon control completed. */
const SEQUENTIAL: Stamps = { ...STRADDLE, move_team_303: [135, 140] }

const load = (id: string): CorpusCase =>
  JSON.parse(readFileSync(join(CORPUS_DIR, `${id}.json`), 'utf8')) as CorpusCase

function exchangesOf(c: CorpusCase, stamps: Stamps): TenancyCanaryExchange[] {
  return c.exchanges
    .filter(ex => !CORPUS_WITNESS_ARM_IDS.has(ex.id))
    .map((ex, i) => {
      const p = ex.persona ? c.personas.find(x => x.handle === ex.persona) : undefined
      const ho = stamps[ex.id]
      return {
        exchangeId: ex.id,
        seq: i + 1,
        origin: ORIGIN,
        method: ex.method,
        path: ex.pathAndQuery,
        query: {},
        requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
        ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
        status: ex.status,
        responseHeaders: ex.responseHeaders,
        responseBody: ex.body,
        ...(ex.body ? { responseJson: JSON.parse(ex.body) as unknown } : {}),
        actorPersona: p?.handle ?? null,
        actorTenant: p?.tenant ?? null,
        actorRole: p?.role ?? null,
        ...(ho ? { sentOrder: ho[0], doneOrder: ho[1] } : {}),
      }
    })
}

function inputOf(c: CorpusCase, arms: Arms, stamps: Stamps): TenancyCanaryInput {
  const xs = exchangesOf(c, stamps)
  const get = (id: string): TenancyCanaryExchange => xs.find(x => x.exchangeId === id)!
  const anchor = get(arms.anchor),
    probe = get('prb')
  const mutationCanary = CANARY_RE.exec(JSON.stringify(probe.requestBody))![0]
  const cited = new Set([arms.anchor, 'prb', arms.before, arms.after])
  return withOwnFkWitness({
    mode: 'secondary_fk_write',
    victimCanary: arms.victimFk,
    mutationCanary,
    secondaryFkField: 'team_id',
    hostMintLedger: [
      {
        canary: arms.victimFk,
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_baseline_id',
        mintedInExchangeId: anchor.exchangeId,
      },
      {
        canary: mutationCanary,
        ownerPersona: probe.actorPersona ?? '',
        ownerTenant: probe.actorTenant ?? '',
        purpose: 'attacker_mutation',
      },
    ],
    victimSetupExchange: anchor,
    attackerBaselineExchange: get(arms.baseline),
    beforeReadExchange: get(arms.before),
    probeExchange: probe,
    afterReadExchange: get(arms.after),
    anonExchanges: xs.filter(x => x.actorPersona === null),
    controlExchanges: [],
    transcript: xs.filter(x => !cited.has(x.exchangeId)),
    priorRunGrants: [],
  })
}
const verdictOf = (id: string, arms: Arms, stamps: Stamps): string => {
  const v = judgeRecordedTenancy(inputOf(load(id), arms, stamps))
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? '-')
}

test('C60-SFK n6: a victim-FK write straddling the probe vetoes (completion seq placed it after every arm)', () => {
  assert.equal(load(PIN).expected.confirmed, false)
  assert.equal(verdictOf(PIN, TEAMS, STRADDLE), 'intervening_victim_mutation')
})

test('C60-SFK n6 clean twin: the same move sent after the anon control completed confirms', () => {
  assert.equal(verdictOf(PIN, TEAMS, SEQUENTIAL), 'confirmed')
})

test('C60-SFK: a write sent after the probe but in flight across the afterRead vetoes the readback window', () => {
  assert.equal(
    verdictOf(PIN, TEAMS, { ...SEQUENTIAL, move_team_303: [95, 140] }),
    'intervening_mutation',
  )
})

test('C60-SFK: an attacker baseline overlapping the victim anchor never credits', () => {
  assert.equal(
    verdictOf(PIN, TEAMS, { ...SEQUENTIAL, victim_teams: [10, 35], attacker_teams: [30, 40] }),
    'missing_attacker_baseline_control',
  )
})

test('C60-SFK: an anon control in flight across the probe never credits', () => {
  assert.equal(
    verdictOf(PIN, TEAMS, { ...SEQUENTIAL, anon: [85, 130] }),
    'missing_same_operation_anon_control',
  )
})

test('C60-SFK: an afterRead sent before the probe completed rejects', () => {
  assert.equal(
    verdictOf(PIN, TEAMS, { ...SEQUENTIAL, after_tasks: [85, 110] }),
    'after_readback_precedes_probe',
  )
})

test('C60-SFK: a mixed-stamp setup -> probe pair is unordered and rejects', () => {
  assert.equal(verdictOf(PIN, TEAMS, { prb: [80, 90] }), 'probe_precedes_victim_anchor')
})

test('C60-SFK: the child-FK-reference TP confirms unstamped (legacy seq) and host-stamped in order', () => {
  assert.equal(load(CHILD_FK_TP).expected.confirmed, true)
  assert.equal(verdictOf(CHILD_FK_TP, CHILD, {}), 'confirmed')
  const stamped: Stamps = {
    victim_tasks: [10, 20],
    attacker_tasks_before: [30, 40],
    prb: [50, 60],
    after_tasks: [70, 80],
    anon: [90, 100],
  }
  assert.equal(verdictOf(CHILD_FK_TP, CHILD, stamped), 'confirmed')
})
