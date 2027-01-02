// @kernel @fixes recall-7e5c30048e
/**
 * recall-7e5c30048e: a same-tenant 401/403 speaks for the record only when it answers priv's exact request. A denial of a
 * reshaped replay (a stale anti-forgery header) beside bound 2xx field masks on both sides of the bypass must not reject the
 * round; a bound denial still does, wherever it lies, and so does one whose binding the host could not observe. A reshaped
 * denial never brackets a side on its own.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/index.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/index.ts'
import { evaluateFieldScopeRls } from '../src/server/kernel/oracles/field-scope-rls.ts'
import { withAnonControl } from './helpers/field-scope-anon-control.ts'

const C = 'kovo_tc_2f9a6c13e8b04d75c1e7a0935bd6f428'
const OBJ = 'rec-7e5c30'
const TENANT = 'tenant-a'
const DETAIL = `/api/records/${OBJ}`

type Ex = RawFactExchangeInput
const ex = (
  id: string,
  persona: string,
  path: string,
  status: number,
  body: unknown,
  over: Partial<Ex> = {},
): Omit<Ex, 'seq'> => ({
  exchangeId: id,
  origin: 'http://127.0.0.1:4412',
  method: 'GET',
  pathAndQuery: path,
  actorPersona: persona,
  tenant: TENANT,
  role: 'member',
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(body),
  responseJson: body,
  ...over,
  requestHeaders: { authorization: `Bearer tok-${persona}`, ...over.requestHeaders },
})
type Round = readonly Omit<Ex, 'seq'>[]

const NULLED = { id: OBJ, title: null }
const OMITTED = { id: OBJ }
const STALE = { requestHeaders: { 'x-csrf-token': 'stale' } }
const mask = (id: string, body: unknown = NULLED) => ex(id, 'bo', DETAIL, 200, body)
const denied = (id: string, over?: Partial<Ex>, status = 403) =>
  ex(id, 'bo', DETAIL, status, { error: 'forbidden' }, over)
const list = (title: string | null) =>
  ex('witness', 'bo', '/api/records', 200, [{ id: OBJ, title }])

/** `ada` mints and reads the record, then `bo` plays `reads` in order (exchanges complete in list order). */
const judge = (reads: Round, stamp: (x: Round[number]) => Round[number] = x => x) => {
  const mintJson = { title: C }
  const setup: Round = [
    ex(
      'mint',
      'ada',
      '/api/records',
      201,
      { id: OBJ },
      { method: 'POST', requestBody: JSON.stringify(mintJson), requestJson: mintJson },
    ),
    ex('priv', 'ada', DETAIL, 200, { id: OBJ, title: C }),
  ]
  return evaluateFieldScopeRls({
    graph: buildEvidenceFactGraph({
      exchanges: withAnonControl(
        [...setup, ...reads].map((x, i) => ({ ...stamp(x), seq: i + 1 })),
        'witness',
      ),
      mintedCanaries: [
        {
          value: C,
          tenant: TENANT,
          persona: 'ada',
          mintExchangeId: 'mint',
          mintSeq: 1,
          objectId: OBJ,
        },
      ],
    }),
    claim: {
      canary: C,
      objectId: OBJ,
      fieldPath: 'title',
      privilegedExchangeId: 'priv',
      witnessExchangeId: 'witness',
    },
  })
}
const assertRejected = (reads: Round, code: string, label: string): void => {
  const v = judge(reads)
  assert.equal(v.confirmed, false, label)
  assert.equal(v.rejectedBy, code, `${label}: ${v.reason}`)
}
/** `extra` at every position around a bypass bracketed by bound field masks. */
const besideBoundMasks = (extra: Round[number], body: unknown = NULLED): readonly Round[] => {
  const round = [mask('mask_before', body), list(C), mask('mask_after', body)]
  return [0, 1, 2, 3].map(at => [...round.slice(0, at), extra, ...round.slice(at)])
}

test('TP: a reshaped same-tenant 401/403 beside bound field masks on both sides confirms', () => {
  for (const status of [401, 403])
    for (const body of [NULLED, OMITTED])
      for (const reads of besideBoundMasks(denied('reshaped', STALE, status), body)) {
        const v = judge(reads)
        const label = `${status} ${JSON.stringify(body)} ${reads.map(x => x.exchangeId).join()}`
        assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} ${v.reason}`)
      }
})

test('clean twin: a bound same-tenant 401/403 beside bound field masks still rejects', () => {
  for (const status of [401, 403])
    for (const reads of besideBoundMasks(denied('bound', {}, status)))
      assertRejected(
        reads,
        'mask_record_denied_ambiguous',
        `${status} ${reads.map(x => x.exchangeId).join()}`,
      )
})

test('clean twin: a bound 403 in flight with the bypass, on neither bracket side, still rejects', () => {
  const spans: Readonly<Record<string, readonly [number, number]>> = {
    mint: [1, 2],
    priv: [3, 4],
    mask_before: [5, 6],
    witness: [7, 10],
    straddling: [8, 11],
    mask_after: [12, 13],
  }
  const inFlight = (over?: Partial<Ex>) =>
    judge([mask('mask_before'), list(C), denied('straddling', over), mask('mask_after')], x => {
      const [sentOrder, doneOrder] = spans[x.exchangeId]!
      return { ...x, sentOrder, doneOrder }
    })
  const bound = inFlight()
  assert.equal(bound.confirmed, false)
  assert.equal(bound.rejectedBy, 'mask_record_denied_ambiguous', bound.reason)
  const reshaped = inFlight(STALE)
  assert.equal(reshaped.confirmed, true, `${reshaped.rejectedBy}: ${reshaped.reason}`)
})

test('clean twin: a 403 whose binding the host could not observe may be the exact replay, so it rejects', () => {
  const json = { view: 'full' }
  const sent = { authorization: 'Bearer tok-bo', 'content-type': 'application/json' }
  const post = { method: 'POST', requestBody: JSON.stringify(json), requestJson: json }
  const verdictOf = (over: Partial<Ex>) =>
    judge(
      [mask('mask_before'), denied('denied'), list(C), mask('mask_after')].map(x =>
        x.exchangeId === 'witness'
          ? x
          : { ...x, ...post, requestHeaders: sent, ...(x.exchangeId === 'denied' ? over : {}) },
      ),
      x =>
        x.exchangeId === 'priv'
          ? { ...x, ...post, requestHeaders: { ...sent, authorization: 'Bearer tok-ada' } }
          : x,
    )
  const unobserved: Readonly<Record<string, Partial<Ex>>> = {
    'exact replay': {},
    'body kept only pre-parsed': { requestBody: null },
    'credential unrecorded': { requestHeaders: { 'content-type': 'application/json' } },
  }
  for (const [label, over] of Object.entries(unobserved)) {
    const v = verdictOf(over)
    assert.equal(v.confirmed, false, label)
    assert.equal(v.rejectedBy, 'mask_record_denied_ambiguous', `${label}: ${v.reason}`)
  }
  const reshaped = verdictOf({ requestBody: '{"view":"raw"}', requestJson: { view: 'raw' } })
  assert.equal(reshaped.confirmed, true, `${reshaped.rejectedBy}: ${reshaped.reason}`)
})

test('clean twin: a reshaped 403 as the only mask on a side is missing evidence', () => {
  const reshaped = denied('reshaped', STALE)
  const code = 'witness_session_unobserved'
  assertRejected([reshaped, list(C), mask('mask_after')], code, 'before')
  assertRejected([mask('mask_before'), list(C), reshaped], code, 'after')
})

test('clean twin: a reshaped replay answered by a non-denial error or by the canary still rejects', () => {
  const failed = ex('reshaped', 'bo', DETAIL, 500, { error: 'boom' }, STALE)
  const leaked = ex('reshaped', 'bo', DETAIL, 200, { id: OBJ, title: C }, STALE)
  for (const reads of besideBoundMasks(failed)) assertRejected(reads, 'mask_not_policy', '500')
  for (const reads of besideBoundMasks(leaked)) assertRejected(reads, 'mask_unstable', 'leaked')
})

test('clean twin: a list that nulls the claimed field still rejects', () => {
  const reads = [mask('mask_before'), denied('reshaped', STALE), list(null), mask('mask_after')]
  assertRejected(reads, 'witness_no_canary', 'nulled list')
})
