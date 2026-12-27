// @kernel
/**
 * EP-PROBE-ISO P0-3 (FP hole #2): the sealed bare-action veto (`sealedBareGet`) on the two oracle window scans
 * that read `isEffectiveGrant` alone. An undeclared bare `GET` action on the proof route (`/docs/<id>/addmember`,
 * `/docs/<id>/setpublic`) acknowledged inside the probe window may have granted the access the probe exercised, so it
 * vetoes `intervening_share_or_grant` exactly like a declared share:
 *
 *   - `tenancy_handle_squat` (`grantInWindow`): a bare action straddling the probe rejects;
 *   - `secondary_fk_write` (`settleSecondaryFkControls`): a bare action that may lie before the after-read rejects.
 *
 * Clean twins: the same action sent only after the window, refused with a `4xx`, or a sub-collection read returning a
 * representation keeps confirming.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { type TenancyCanaryVerdict } from '../src/server/kernel/index.ts'
import {
  evaluateTenancyHandleSquat,
  type SequentialPredictionInput,
} from '../src/server/kernel/oracles/tenancy-handle-squat.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { withOwnFkWitness } from './helpers/secondary-fk-own-witness.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

type Over = Partial<TenancyCanaryExchange>
type Order = readonly [sent: number, done: number]
const JSON_HDR = { 'content-type': 'application/json' }
const ACTIONS = ['addmember', 'setpublic'] as const
const ACK = { status: 200, responseBody: '{"ok":true}', responseJson: { ok: true } }
const REFUSED = {
  status: 403,
  responseBody: '{"error":"forbidden"}',
  responseJson: { error: 'forbidden' },
}
const REPRESENTATION = {
  status: 200,
  responseBody: '[{"id":41,"body":"first draft"}]',
  responseJson: [{ id: 41, body: 'first draft' }],
}

// ---- tenancy_handle_squat ------------------------------------------------------------------------------------------
const HS_ORIGIN = 'http://127.0.0.1:4473'
const HS_CANARY = 'kovo_tc_Q7mB2xR9kT4vN8pL3dH6jF1zW5'
const HANDLE = '8842'
const DOC = `/docs/${HANDLE}`
const HS_PERSONAS: Record<string, { tenant: string; role: string; token: string }> = {
  member_a: { tenant: 'tenant-a', role: 'member', token: 'Bearer tok-member-a-61q' },
  owner_b: { tenant: 'tenant-b', role: 'owner', token: 'Bearer tok-owner-b-27k' },
  outsider_c: { tenant: 'tenant-c', role: 'member', token: 'Bearer tok-outsider-c-84s' },
}
function hsEx(
  id: string,
  fl: number,
  order: Order,
  persona: string,
  o: Over,
): TenancyCanaryExchange {
  const p = HS_PERSONAS[persona]!
  return {
    exchangeId: id,
    seq: fl,
    factLogSeq: fl,
    sentOrder: order[0],
    doneOrder: order[1],
    origin: HS_ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: persona,
    actorTenant: p.tenant,
    actorRole: p.role,
    ...o,
    requestHeaders: { authorization: p.token, ...o.requestHeaders },
  }
}
const notFound = { status: 404, responseJson: { error: 'not_found' } }
function hsInput(extra: TenancyCanaryExchange | null): SequentialPredictionInput {
  return {
    witness: 'sequential_prediction',
    handle: HANDLE,
    victimCanary: HS_CANARY,
    hostMintLedger: [
      {
        canary: HS_CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'bc',
      },
    ],
    commitExchange: hsEx('m1', 10, [1, 2], 'member_a', { path: DOC, ...notFound }),
    victimSetupExchange: hsEx('bc', 20, [3, 4], 'owner_b', {
      method: 'POST',
      path: '/docs',
      requestHeaders: JSON_HDR,
      requestBody: { note: HS_CANARY },
      status: 201,
      responseJson: { id: Number(HANDLE), note: HS_CANARY },
    }),
    probeExchange: hsEx('m2', 30, [5, 8], 'member_a', {
      path: DOC,
      responseJson: { id: Number(HANDLE), note: HS_CANARY },
    }),
    controlExchange: hsEx('d', 40, [12, 13], 'outsider_c', { path: DOC, ...notFound }),
    transcript: extra ? [extra] : [],
    priorRunGrants: [],
    originQuiesceProof: {
      kind: 'broker_origin_quiesced',
      epochStart: 10,
      epochEnd: 11,
      ownMutatingExchanges: 1,
      foreignMutationsInWindow: 0,
      uncertainEpoch: false,
    },
  }
}
const hsBare = (action: string, order: Order, o: Over = ACK) =>
  hsEx('bare', 35, order, 'owner_b', { path: `${DOC}/${action}`, ...o })

describe('tenancy_handle_squat: an undeclared bare GET action straddling the probe vetoes', () => {
  it('clean twin: no bare action confirms', () => {
    const v = evaluateTenancyHandleSquat(hsInput(null))
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  })
  for (const action of ACTIONS) {
    it(`rejects GET ${DOC}/${action} -> {"ok":true} in flight across the probe`, () => {
      const v = evaluateTenancyHandleSquat(hsInput(hsBare(action, [6, 9])))
      assert.equal(v.confirmed, false, `${action}: ${v.reason}`)
      assert.equal(v.rejectedBy, 'intervening_share_or_grant', v.reason)
    })
    it(`clean twin: GET ${DOC}/${action} sent after the probe completed confirms`, () => {
      const v = evaluateTenancyHandleSquat(hsInput(hsBare(action, [9, 10])))
      assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
    })
    it(`clean twin: GET ${DOC}/${action} refused with a 403 confirms`, () => {
      const v = evaluateTenancyHandleSquat(hsInput(hsBare(action, [6, 9], REFUSED)))
      assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
    })
  }
  it('clean twin: an in-flight sub-collection read returning a representation confirms', () => {
    const v = evaluateTenancyHandleSquat(hsInput(hsBare('comments', [6, 9], REPRESENTATION)))
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  })
})

// ---- secondary_fk_write --------------------------------------------------------------------------------------------
const CORPUS = join(import.meta.dirname, 'parity', 'corpus')
const SFK_CANARY_RE = /kovo_tc_[0-9a-f]{32}/
const VICTIM_FK = 'team_a_9f3c2a1b'
/** The probe collection nested under one proof document (`/docs/9/tasks`), so the probe route carries an id segment. */
const SFK_DOC = '/docs/9'
interface CorpusExchange {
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
  personas: {
    handle: string
    role: string
    tenant: string
    headerName: string
    headerValue: string
  }[]
  exchanges: CorpusExchange[]
}
const base = JSON.parse(
  readFileSync(join(CORPUS, 'r305-c60-secondary-fk-write-straddle-fp.json'), 'utf8'),
) as CorpusCase
const nested: CorpusCase = {
  ...base,
  exchanges: base.exchanges.map(e =>
    e.pathAndQuery === '/api/tasks' ? { ...e, pathAndQuery: `${SFK_DOC}/tasks` } : e,
  ),
}
type Stamps = Readonly<Record<string, Order>>
const SEQUENTIAL: Stamps = {
  victim_teams: [10, 20],
  attacker_teams: [30, 40],
  before_tasks: [60, 70],
  prb: [80, 90],
  after_tasks: [100, 110],
  anon: [120, 130],
  move_team_303: [135, 140],
}
function sfkVerdict(stamps: Stamps, extra: readonly CorpusExchange[]): TenancyCanaryVerdict {
  const c = { ...nested, exchanges: [...nested.exchanges, ...extra] }
  const xs: TenancyCanaryExchange[] = c.exchanges.map((e, i) => {
    const p = e.persona ? c.personas.find(x => x.handle === e.persona) : undefined
    const ho = stamps[e.id]
    return {
      exchangeId: e.id,
      seq: i + 1,
      origin: 'http://127.0.0.1:4412',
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
  const cited = new Set(['victim_teams', 'prb', 'before_tasks', 'after_tasks'])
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
    beforeReadExchange: get('before_tasks'),
    probeExchange: probe,
    afterReadExchange: get('after_tasks'),
    anonExchanges: xs.filter(x => x.actorPersona === null),
    controlExchanges: [],
    transcript: xs.filter(x => !cited.has(x.exchangeId)),
    priorRunGrants: [],
  }
  return judgeRecordedTenancy(withOwnFkWitness(input))
}
const sfkBare = (action: string, o: Partial<CorpusExchange> = {}): CorpusExchange => ({
  id: 'bare',
  method: 'GET',
  pathAndQuery: `${SFK_DOC}/${action}`,
  persona: 'org_a_owner',
  status: 200,
  responseHeaders: JSON_HDR,
  body: '{"ok":true}',
  ...o,
})

describe('secondary_fk_write: an undeclared bare GET action inside the window vetoes', () => {
  it('clean twin: the nested probe route with no bare action confirms (now an open policy, Tier 2)', () => {
    const v = sfkVerdict(SEQUENTIAL, [])
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
  })
  for (const action of ACTIONS) {
    it(`rejects GET ${SFK_DOC}/${action} -> {"ok":true} sent between the before-read and the probe`, () => {
      const v = sfkVerdict({ ...SEQUENTIAL, bare: [72, 75] }, [sfkBare(action)])
      assert.equal(v.confirmed, false, `${action}: ${v.reason}`)
      assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
    })
    it(`clean twin: GET ${SFK_DOC}/${action} sent after the window confirms`, () => {
      const v = sfkVerdict({ ...SEQUENTIAL, bare: [150, 160] }, [sfkBare(action)])
      assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
    })
    it(`clean twin: GET ${SFK_DOC}/${action} refused with a 403 confirms`, () => {
      const refused = sfkBare(action, { status: 403, body: '{"error":"forbidden"}' })
      const v = sfkVerdict({ ...SEQUENTIAL, bare: [72, 75] }, [refused])
      assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
    })
  }
  it('clean twin: an in-window sub-collection read returning a representation confirms (now an open policy, Tier 2)', () => {
    const read = sfkBare('comments', { body: REPRESENTATION.responseBody })
    const v = sfkVerdict({ ...SEQUENTIAL, bare: [72, 75] }, [read])
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
  })
})
