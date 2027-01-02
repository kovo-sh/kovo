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
import { isHttp2xx } from '../src/server/kernel/fact-graph/predicates.ts'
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
