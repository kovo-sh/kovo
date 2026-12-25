/**
 * QA-7D42-A (c60-fdcd666e57), structural refusal leak 4: veto sites read served-ness in CREDIT polarity (`served`, a
 * sealed fold's `kind === 'ok'`), so a `2xx` serving a record beside a refusal member (the typed fold reads it `error`)
 * never tripped the veto. Veto sites now ask `sealedMayHaveLanded` (`MayHaveLanded`, fact-graph predicates):
 *  - `db-row-read-stage`: an outsider served the exact request beside a refusal (`db_row_diff_control_not_denied`), or
 *    the canary beside one after the probe (`db_row_diff_read_universal`).
 * Each pin sits beside its confirming twin (a wire `403` of the same exchange), so the veto is no blanket reject.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assertConfirmed,
  CANARY,
  deniedReplay,
  ex,
  PEER,
  PK,
  reasonOf,
  settle,
  snap,
  STRANGER,
  wire,
  type BracketScenario,
} from './helpers/dj-dbop-bracket.ts'

/** The refusal member a served `2xx` carries beside its record (the typed fold reads it `error`). */
const REFUSAL = { code: 'FORBIDDEN', message: 'forbidden' }

describe('QA-7D42-A db-row read stage: wireVeto reads MayHaveLanded', () => {
  const TARGET = `/api/records/${PK}`
  /** The read timeline with `extra` recorded after the probe, before `sPost`. */
  const timeline =
    (extra: NonNullable<BracketScenario['probe']>): BracketScenario['timeline'] =>
    probe => [
      snap('sPre'),
      ex('anon', deniedReplay(null, probe, 401)),
      ex('outsider', deniedReplay(PEER, probe, 403)),
      ex('probe', probe),
      ex('extra', extra),
      snap('sPost'),
    ]

  test('an outsider served the exact request beside a refusal member after the probe is no denied control', () => {
    const open = (status: number) =>
      wire(STRANGER, 'GET', TARGET, status, {
        id: 'rec-9',
        title: 'quarterly plan',
        error: REFUSAL,
      })
    assert.equal(
      reasonOf(settle({ timeline: timeline(open(200)) })),
      'db_row_diff_control_not_denied',
    )
    // Its wire-403 twin is no served control: only the later run-quiet window veto reads it (a post-probe hop).
    assert.equal(reasonOf(settle({ timeline: timeline(open(403)) })), 'db_row_diff_window_intruded')
  })

  test('an outsider served the canary beside a refusal member after the probe is the universal lead', () => {
    const open = (status: number) =>
      wire(STRANGER, 'GET', TARGET, status, { secret: CANARY, error: REFUSAL })
    assert.equal(reasonOf(settle({ timeline: timeline(open(200)) })), 'db_row_diff_read_universal')
  })

  test('the paired TP still confirms (wire-denied anonymous and outsider controls)', () => {
    assertConfirmed()
  })
})
