/**
 * c60-aad491dbcf (Leak 7 class fix over the Leak 6 shared status helpers, @kernel): ONE typed status reading
 * (`StatusReading`: `whole_ok | multi_status | not_ok`, `src/server/kernel/support/typed-outcome.ts`) under an explicit
 * polarity. `credit` admits only `whole_ok`; `veto` also admits a per-item `207` / `208`. Every legacy boolean reader is
 * a fixed-polarity view of it: `isWholeOkStatus` / `outcomeIsWholeOk` / `isSubstantiveSuccess` (credit),
 * `isHttp2xx` / `isSubstantiveVetoSuccess` (veto), and the protocol-state family's `okReading` IS the reading.
 * The Leak 6 lateral credit pins live in `tests/kernel-207-shared-status-helpers.test.ts`.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import {
  isHttp2xx,
  isSubstantiveSuccess,
  isSubstantiveVetoSuccess,
  servesSubstantive,
} from '../src/server/kernel/fact-graph/predicates.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { okReading } from '../src/server/kernel/support/protocol-state-arms-view.ts'
import {
  foldStatus,
  isWholeOkStatus,
  outcomeIsWholeOk,
  statusAdmitsOk,
  statusReading,
  statusReadingAdmits,
  type StatusReading,
} from '../src/server/kernel/support/typed-outcome.ts'

const STATUSES = [null, 100, 199, 200, 201, 202, 204, 206, 207, 208, 226, 299, 301, 403, 404, 500]
const want = (s: number | null): StatusReading =>
  s === 207 || s === 208
    ? 'multi_status'
    : s !== null && s >= 200 && s < 300
      ? 'whole_ok'
      : 'not_ok'

test('@kernel leak7 statusReading: whole_ok / multi_status / not_ok; okReading is the same reading', () => {
  for (const s of STATUSES) {
    assert.equal(statusReading(s), want(s), String(s))
    assert.equal(okReading(s), statusReading(s), String(s))
  }
})

test('@kernel leak7 polarity: credit admits whole_ok only, veto also admits multi_status', () => {
  const table: readonly (readonly [StatusReading, boolean, boolean])[] = [
    ['whole_ok', true, true],
    ['multi_status', false, true],
    ['not_ok', false, false],
  ]
  for (const [r, credit, veto] of table) {
    assert.equal(statusReadingAdmits(r, 'credit'), credit, r)
    assert.equal(statusReadingAdmits(r, 'veto'), veto, r)
  }
})

test('@kernel leak7 the fixed-polarity status readers are views of statusAdmitsOk', () => {
  for (const s of STATUSES) {
    assert.equal(isWholeOkStatus(s), statusAdmitsOk(s, 'credit'), String(s))
    assert.equal(outcomeIsWholeOk(foldStatus(s)), statusAdmitsOk(s, 'credit'), String(s))
    assert.equal(isHttp2xx(s), statusAdmitsOk(s, 'veto'), String(s))
  }
})

test('@kernel leak7 servesSubstantive: a served 207 / 208 vetoes and never credits', () => {
  const raw = (id: string, seq: number, status: number): RawFactExchangeInput => ({
    exchangeId: id,
    seq,
    origin: 'http://127.0.0.1:4417',
    method: 'GET',
    pathAndQuery: `/api/docs/${id}`,
    actorPersona: 'bob',
    tenant: 'org-a',
    role: 'owner',
    status,
    requestHeaders: { cookie: 'sid=bob' },
    attestedAuthHeaders: ['cookie'],
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ id, parentId: 'fld_9z' }),
    responseJson: { id, parentId: 'fld_9z' },
  })
  const xs = [raw('d200', 1, 200), raw('d207', 2, 207), raw('d208', 3, 208), raw('d403', 4, 403)]
  const g = buildEvidenceFactGraph({ exchanges: xs })
  assert.ok(g.integrity.ok)
  const read = (id: string) => {
    const f = g.exchangesById.get(id)
    assert.ok(f, id)
    return {
      credit: servesSubstantive(f, 'credit'),
      veto: servesSubstantive(f, 'veto'),
      legacy: [isSubstantiveSuccess(f), isSubstantiveVetoSuccess(f)],
    }
  }
  assert.deepEqual(read('d200'), { credit: true, veto: true, legacy: [true, true] })
  for (const id of ['d207', 'd208'])
    assert.deepEqual(read(id), { credit: false, veto: true, legacy: [false, true] }, id)
  assert.deepEqual(read('d403'), { credit: false, veto: false, legacy: [false, false] })
})
