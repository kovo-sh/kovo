/**
 * @kernel C85-W1-K1-TENANCY-UNSAT: a tenancy reject that rests on one host-order obligation (`Before` / window
 * `Quiet`) carries the evaluator's frozen typed UNSAT diff (`obligationUnsat`) beside its byte-identical
 * `rejectedBy` / `reason`, instead of discarding it through `.ok`:
 *
 *   - read mode (`canaryCore`): a victim setup straddling the probe rejects `probe_precedes_victim_anchor` with the
 *     unmet `Before(anchor, probe)` diff (a mixed-stamp pair names `unordered`); a reject that runs no order
 *     obligation carries none;
 *   - `secondary_fk_write` on a collection anchor (`anchorIsCollection`): the straddling victim-FK write carries the
 *     window `Quiet` intruder diff, and the setup / beforeRead / afterRead order rejects carry their `Before` diffs;
 *   - clean twin: every confirming variant carries no diff (the field is additive and never confirms).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { type TenancyCanaryVerdict } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { withOwnFkWitness } from './helpers/secondary-fk-own-witness.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

type Span = readonly [number, number] | null
type Over = Partial<TenancyCanaryExchange>
const stamp = (span: Span): Over => (span ? { sentOrder: span[0], doneOrder: span[1] } : {})

/** The diff's shape: code / cause / move / cited ids, never the frozen object's identity. */
function diffOf(v: TenancyCanaryVerdict) {
  const u = v.obligationUnsat
  assert.ok(u, `${v.rejectedBy}: no obligationUnsat (${v.reason})`)
  assert.equal(u.ok, false)
  assert.ok(Object.isFrozen(u) && Object.isFrozen(u.core) && Object.isFrozen(u.citations))
  return {
    code: u.code,
    cause: u.cause.kind,
    move: u.nextMove,
    cited: [...u.citations.exchangeIds],
  }
}
const bare = (id: string): string => id.replace(/#.*$/, '')

// ---- read mode: victim setup -> probe -> anonymous denial ---------------------------------------------------------
const ORIGIN = 'http://127.0.0.1:4491'
const CANARY = 'kovo_tc_3d8b1f6a2c9e4705b1d3f5a7c9e0b246'
const DOC_PATH = '/api/notes/note_7Hq2Lm9xKp4R'
const JSON_HDR = { 'content-type': 'application/json' }
const PERSONAS = {
  owner_a: { tenant: 'tenant-a', role: 'owner' },
  member_b: { tenant: 'tenant-b', role: 'member' },
} as const
type Persona = keyof typeof PERSONAS

function ex(
  id: string,
  seq: number | null,
  persona: Persona | null,
  o: Over,
): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    ...(seq === null ? {} : { seq }),
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...o,
    requestHeaders: {
      ...(persona ? { authorization: `kovo-credential:persona:${persona}` } : {}),
      ...o.requestHeaders,
    },
  }
}
function readVerdict(
  spans: { readonly setup: Span; readonly prb: Span; readonly anon: Span },
  probeSeq: number | null = 20,
): TenancyCanaryVerdict {
  const body = { id: 'note_7Hq2Lm9xKp4R', title: CANARY }
  const setup = ex('setup', 1, 'owner_a', {
    method: 'POST',
    path: '/api/notes',
    status: 201,
    requestHeaders: JSON_HDR,
    requestBody: { title: CANARY },
    responseJson: body,
    ...stamp(spans.setup),
  })
  const prb = ex('prb', probeSeq, 'member_b', {
    path: DOC_PATH,
    responseJson: body,
    ...stamp(spans.prb),
  })
  const anon = ex('anon', 21, null, {
    path: DOC_PATH,
    status: 401,
    responseJson: { error: 'authentication_required' },
    ...stamp(spans.anon),
  })
  return judgeRecordedTenancy({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: prb,
    anonExchanges: [anon],
    transcript: [],
    priorRunGrants: [],
  })
}
const ORDERED = { setup: [1, 2], prb: [3, 4], anon: [5, 6] } as const

describe('C85-W1-K1 read mode: the anchor -> probe `Before` reject carries its UNSAT diff', () => {
  it('positive control: ordered spans confirm and carry no diff', () => {
    const v = readVerdict(ORDERED)
    assert.equal(v.confirmed, true, `${v.rejectedBy} (${v.reason})`)
    assert.equal(v.obligationUnsat, undefined)
  })
  it('a straddling victim setup rejects with the unmet `Before(anchor, probe)` diff', () => {
    const v = readVerdict({ ...ORDERED, setup: [1, 5] })
    assert.equal(v.rejectedBy, 'probe_precedes_victim_anchor')
    assert.equal(v.reason, 'probe_precedes_victim_anchor: probe precedes victim anchor')
    const d = diffOf(v)
    assert.deepEqual(
      [d.code, d.cause, d.move],
      ['tenancy_arm_not_before', 'not_before', 'sequence_arms'],
    )
    assert.deepEqual(d.cited.map(bare), ['setup', 'prb'])
  })
  it('a stamped probe behind an unstamped setup is unordered: the diff names the mixed-stamp relation', () => {
    const v = readVerdict({ ...ORDERED, setup: null })
    assert.equal(v.rejectedBy, 'probe_precedes_victim_anchor')
    const u = v.obligationUnsat
    assert.ok(u && u.cause.kind === 'not_before')
    assert.equal(u.cause.relation, 'unordered')
  })
  it('an unsequenced probe fails before any order obligation runs and carries no diff', () => {
    const v = readVerdict({ setup: null, prb: null, anon: null }, null)
    assert.equal(v.rejectedBy, 'missing_exchange_sequence')
    assert.equal(v.obligationUnsat, undefined)
  })
})

// ---- secondary_fk_write on a collection anchor (`anchorIsCollection`) ---------------------------------------------
const CORPUS = join(import.meta.dirname, 'parity', 'corpus')
const SFK_CASE = 'r305-c60-secondary-fk-write-straddle-fp'
const SFK_CANARY_RE = /kovo_tc_[0-9a-f]{32}/
const VICTIM_FK = 'team_a_9f3c2a1b'
interface CorpusCase {
  personas: {
    handle: string
    role: string
    tenant: string
    headerName: string
    headerValue: string
  }[]
  exchanges: {
    id: string
    method: string
    pathAndQuery: string
    persona: string | null
    status: number
    responseHeaders: Record<string, string>
    body: string
    requestJson?: unknown
  }[]
}
type Stamps = Readonly<Record<string, readonly [number, number]>>
/** Every arm disjoint and in order; the victim team move is sent only after the anon control completed. */
const SEQUENTIAL: Stamps = {
  victim_teams: [10, 20],
  attacker_teams: [30, 40],
  before_tasks: [60, 70],
  prb: [80, 90],
  after_tasks: [100, 110],
  anon: [120, 130],
  move_team_303: [135, 140],
}
const sfkCase = JSON.parse(readFileSync(join(CORPUS, `${SFK_CASE}.json`), 'utf8')) as CorpusCase
function sfkVerdict(
  stamps: Stamps,
  c: CorpusCase = sfkCase,
  rb: { readonly before: string; readonly after: string } = {
    before: 'before_tasks',
    after: 'after_tasks',
  },
): TenancyCanaryVerdict {
  const xs: TenancyCanaryExchange[] = c.exchanges.map((e, i) => {
    const p = e.persona ? c.personas.find(x => x.handle === e.persona) : undefined
    const ho = stamps[e.id]
    return {
      exchangeId: e.id,
      seq: i + 1,
      origin: 'http://127.0.0.1:4410',
      method: e.method,
      path: e.pathAndQuery,
      query: {},
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
      ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
      status: e.status,
      responseHeaders: e.responseHeaders,
      responseBody: e.body,
      ...(e.body ? { responseJson: JSON.parse(e.body) as unknown } : {}),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...(ho ? { sentOrder: ho[0], doneOrder: ho[1] } : {}),
    }
  })
  const get = (id: string) => xs.find(x => x.exchangeId === id)!
  const anchor = get('victim_teams'),
    probe = get('prb')
  const mutation = SFK_CANARY_RE.exec(JSON.stringify(probe.requestBody))![0]
  const cited = new Set(['victim_teams', 'prb', rb.before, rb.after])
  const input: TenancyCanaryInput = {
    mode: 'secondary_fk_write',
    victimCanary: VICTIM_FK,
    mutationCanary: mutation,
    secondaryFkField: 'team_id',
    hostMintLedger: [
      {
        canary: VICTIM_FK,
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_baseline_id',
        mintedInExchangeId: anchor.exchangeId,
      },
      {
        canary: mutation,
        ownerPersona: probe.actorPersona ?? '',
        ownerTenant: probe.actorTenant ?? '',
        purpose: 'attacker_mutation',
      },
    ],
    victimSetupExchange: anchor,
    attackerBaselineExchange: get('attacker_teams'),
    beforeReadExchange: get(rb.before),
    probeExchange: probe,
    afterReadExchange: get(rb.after),
    anonExchanges: xs.filter(x => x.actorPersona === null),
    controlExchanges: [],
    transcript: xs.filter(x => !cited.has(x.exchangeId)),
    priorRunGrants: [],
  }
  return judgeRecordedTenancy(withOwnFkWitness(input))
}

describe('C85-W1-K1 secondary_fk_write (collection anchor): order rejects carry their UNSAT diffs', () => {
  it('clean twin: the sequential transcript confirms and carries no diff', () => {
    const v = sfkVerdict(SEQUENTIAL)
    assert.equal(v.confirmed, true, `${v.rejectedBy} (${v.reason})`)
    assert.equal(v.obligationUnsat, undefined)
  })
  it('a victim-FK write straddling the probe carries the window `Quiet` intruder diff', () => {
    const v = sfkVerdict({ ...SEQUENTIAL, move_team_303: [50, 140] })
    assert.equal(v.rejectedBy, 'intervening_victim_mutation')
    const d = diffOf(v)
    assert.deepEqual(
      [d.code, d.cause, d.move],
      ['tenancy_window_member_unquiet', 'intruder', 'quiesce_window'],
    )
    assert.deepEqual(d.cited.map(bare), ['move_team_303'])
  })
  it('a mixed-stamp setup -> probe pair carries the unmet `Before(anchor, probe)` diff', () => {
    const v = sfkVerdict({ prb: [80, 90] })
    assert.equal(v.rejectedBy, 'probe_precedes_victim_anchor')
    const d = diffOf(v)
    assert.deepEqual([d.code, d.cause], ['tenancy_arm_not_before', 'not_before'])
    assert.deepEqual(d.cited.map(bare), ['victim_teams', 'prb'])
  })
  it('a beforeRead in flight across the probe carries the unmet `Before(before, probe)` diff', () => {
    const v = sfkVerdict({ ...SEQUENTIAL, before_tasks: [60, 85] })
    assert.equal(v.rejectedBy, 'before_readback_not_before_probe')
    const d = diffOf(v)
    assert.deepEqual([d.code, d.cause], ['tenancy_arm_not_before', 'not_before'])
    assert.deepEqual(d.cited.map(bare), ['before_tasks', 'prb'])
  })
  it('an afterRead sent before the probe completed carries the unmet `Before(probe, after)` diff', () => {
    const v = sfkVerdict({ ...SEQUENTIAL, after_tasks: [85, 110] })
    assert.equal(v.rejectedBy, 'after_readback_precedes_probe')
    const d = diffOf(v)
    assert.deepEqual([d.code, d.cause], ['tenancy_arm_not_before', 'not_before'])
    assert.deepEqual(d.cited.map(bare), ['prb', 'after_tasks'])
  })
  it('the diff is deterministic across repeated evaluations of one transcript', () => {
    const s = { ...SEQUENTIAL, move_team_303: [50, 140] } as const
    assert.deepEqual(sfkVerdict(s).obligationUnsat, sfkVerdict(s).obligationUnsat)
  })
})

// ---- R3-05 rejecting FP pin: the corpus case replayed through the tenancy kernel ---------------------------------
const PIN = 'r305-c85-w1-k1-tenancy-unsat-fp'
const pin = JSON.parse(readFileSync(join(CORPUS, `${PIN}.json`), 'utf8')) as CorpusCase & {
  side: string
  expected: { confirmed: boolean }
  hostOrder: Stamps
}

describe('C85-W1-K1 pin: an attacker sight of the victim FK straddling the probe', () => {
  it('rejects baseline_object_in_attacker_collection with the unmet `Before(probe, sight)` diff', () => {
    assert.equal(pin.side, 'fp')
    assert.equal(pin.expected.confirmed, false)
    const v = sfkVerdict(pin.hostOrder, pin)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'baseline_object_in_attacker_collection')
    const d = diffOf(v)
    assert.deepEqual([d.code, d.cause], ['tenancy_arm_not_before', 'not_before'])
    assert.deepEqual(d.cited.map(bare), ['prb', 'attacker_team_lookup'])
  })
  it('clean twin: the same transcript without the straddling sight confirms with no diff', () => {
    const twin = { ...pin, exchanges: pin.exchanges.filter(e => e.id !== 'attacker_team_lookup') }
    const v = sfkVerdict(pin.hostOrder, twin)
    assert.equal(v.confirmed, true, `${v.rejectedBy} (${v.reason})`)
    assert.equal(v.obligationUnsat, undefined)
  })
  it('the lookup placed after the probe is no pre-probe sight: no order diff (provenance still vetoes)', () => {
    const v = sfkVerdict({ ...pin.hostOrder, attacker_team_lookup: [92, 95] }, pin)
    assert.equal(v.rejectedBy, 'intervening_share_or_grant')
    assert.equal(v.obligationUnsat, undefined)
  })
  it('the parent-collection arm rejects a post-probe same-collection sight with no order diff', () => {
    const sameParent: CorpusCase = {
      ...pin,
      exchanges: pin.exchanges.map(e =>
        e.id === 'attacker_team_lookup' ? { ...e, pathAndQuery: '/api/teams' } : e,
      ),
    }
    const v = sfkVerdict({ ...pin.hostOrder, attacker_team_lookup: [92, 95] }, sameParent)
    assert.equal(v.rejectedBy, 'baseline_object_in_attacker_collection')
    assert.equal(v.obligationUnsat, undefined)
  })
})

// ---- R3-05 independent review pin: a victim readback straddling the victim anchor ---------------------------------
const RB_PIN = 'r305-c85-w1-k1-victim-readback-straddles-anchor-fp'
const rbPin = JSON.parse(readFileSync(join(CORPUS, `${RB_PIN}.json`), 'utf8')) as typeof pin
const VICTIM_RB = { before: 'victim_team_before', after: 'victim_team_after' } as const

describe('C85-W1-K1 review pin: the staged victim-readback order selector still runs Before(anchor, readback)', () => {
  it('clean twin: the victim before-read sent after the anchor completed confirms with no diff', () => {
    const v = sfkVerdict({ ...rbPin.hostOrder, victim_team_before: [25, 50] }, rbPin, VICTIM_RB)
    assert.equal(v.confirmed, true, `${v.rejectedBy} (${v.reason})`)
    assert.equal(v.obligationUnsat, undefined)
  })
  it('a victim before-read straddling the anchor rejects with the anchor -> readback diff', () => {
    assert.equal(rbPin.side, 'fp')
    assert.equal(rbPin.expected.confirmed, false)
    const v = sfkVerdict(rbPin.hostOrder, rbPin, VICTIM_RB)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'before_readback_not_before_probe')
    const d = diffOf(v)
    assert.deepEqual([d.code, d.cause], ['tenancy_arm_not_before', 'not_before'])
    assert.deepEqual(d.cited.map(bare), ['victim_teams', 'victim_team_before'])
  })
  it('the beforeRead -> probe obligation is checked first and carries its own diff', () => {
    const stamps: Stamps = { ...rbPin.hostOrder, victim_team_before: [15, 85] }
    const v = sfkVerdict(stamps, rbPin, VICTIM_RB)
    assert.equal(v.rejectedBy, 'before_readback_not_before_probe')
    assert.deepEqual(diffOf(v).cited.map(bare), ['victim_team_before', 'prb'])
  })
})
