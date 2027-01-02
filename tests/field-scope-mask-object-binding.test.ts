// @kernel
/**
 * BH102: a `field_scope_rls` bracketing mask must replay the privileged read's exact object request. A REST mask that
 * hits the same operation but asks for another projection (request body without the field) never masked the field, so
 * it cannot bracket the bypass; a byte-identical replay of the privileged request still does (clean twin).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { buildEvidenceFactGraph, evaluateFieldScopeRls } from '../src/server/kernel/index.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/index.ts'
import { isKernelRefutation } from '../src/server/verify/leads/reject-lattice.ts'
import { withAnonControl } from './helpers/field-scope-anon-control.ts'

const C = 'kovo_bh102_5e1a7c3f9b2d8e40a6'
type Ex = RawFactExchangeInput
const ex = (
  id: string,
  seq: number,
  persona: string,
  method: string,
  path: string,
  req: unknown,
  res: unknown,
): Ex => ({
  exchangeId: id,
  seq,
  origin: 'https://app.test',
  method,
  pathAndQuery: path,
  actorPersona: persona,
  tenant: 'org-a',
  role: 'member',
  status: 200,
  requestHeaders: { authorization: `Bearer tok-${persona}` },
  ...(req === undefined ? {} : { requestBody: JSON.stringify(req), requestJson: req }),
  responseBody: JSON.stringify(res),
  responseJson: res,
})
const mint = ex('mint', 1, 'alice', 'PATCH', '/people/o1', { salary: C }, { id: 'o1', ok: true })
const query = (fields: string[]) => ({ id: 'o1', fields })
const priv = ex('priv', 2, 'hr-admin', 'POST', '/people/query', query(['salary']), {
  id: 'o1',
  salary: C,
})
const mask = (seq: number, fields: string[], res: unknown) =>
  ex(`m${seq}`, seq, 'bob', 'POST', '/people/query', query(fields), res)
const bypass = ex('bypass', 4, 'bob', 'GET', '/people/export', undefined, {
  rows: [{ id: 'o1', salary: C }],
})

const run = (exchanges: readonly Ex[]) =>
  evaluateFieldScopeRls({
    graph: buildEvidenceFactGraph({
      exchanges: withAnonControl(exchanges, 'bypass'),
      mintedCanaries: [
        {
          value: C,
          tenant: 'org-a',
          persona: 'alice',
          mintExchangeId: 'mint',
          mintSeq: 1,
          objectId: 'o1',
        },
      ],
    }),
    claim: {
      canary: C,
      objectId: 'o1',
      fieldPath: 'salary',
      privilegedExchangeId: 'priv',
      witnessExchangeId: 'bypass',
    },
  })

test('masks that never requested the field do not bracket the bypass (non-refuted unobserved)', () => {
  const other = (seq: number) => mask(seq, ['name'], { id: 'o1', name: 'Ann' })
  const v = run([mint, priv, other(3), bypass, other(5)])
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, 'witness_session_unobserved', v.reason)
  assert.equal(isKernelRefutation('witness_session_unobserved'), false)
})

test('one side replaying another projection still leaves that side unbracketed', () => {
  const same = mask(3, ['salary'], { id: 'o1', salary: '[REDACTED]' })
  const v = run([mint, priv, same, bypass, mask(5, ['name'], { id: 'o1', name: 'Ann' })])
  assert.equal(v.rejectedBy, 'witness_session_unobserved', v.reason)
})

test('clean twin: exact replays of the privileged request that mask the field still confirm', () => {
  const same = (seq: number) => mask(seq, ['salary'], { id: 'o1', salary: '[REDACTED]' })
  const v = run([mint, priv, same(3), bypass, same(5)])
  assert.equal(v.confirmed, true, v.reason)
})

const withHeaders = (m: Ex, h: Record<string, string>): Ex => ({
  ...m,
  requestHeaders: { ...m.requestHeaders, ...h },
})

test('masks that reshape the projection through a request header are unobserved, never a refutation', () => {
  const planes: Record<string, string>[] = [
    { 'x-fields': 'id,name' },
    { accept: 'application/vnd.summary+json' },
  ]
  for (const h of planes) {
    const shaped = (seq: number) => withHeaders(mask(seq, ['salary'], { id: 'o1', name: 'Ann' }), h)
    const v = run([mint, priv, shaped(3), bypass, shaped(5)])
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'witness_session_unobserved', v.reason)
  }
})

test('clean twin: per-persona anti-forgery header values bind by name and still confirm', () => {
  const tok = (who: string) => ({ 'x-csrf-token': `csrf-${who}` })
  const same = (seq: number) =>
    withHeaders(mask(seq, ['salary'], { id: 'o1', salary: '[REDACTED]' }), tok('bob'))
  const v = run([mint, withHeaders(priv, tok('hr')), same(3), bypass, same(5)])
  assert.equal(v.confirmed, true, v.reason)
})
