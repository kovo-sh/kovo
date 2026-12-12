/**
 * Rung-1 (<5s, `$0`, pure) pins for concrete next-move guidance on three distilled premise / control gaps:
 *   - `missing_role_restriction_premise` names the exact step the first failed premise check is missing (the host
 *     hint's `unresolved=`), e.g. the probe persona's id-free self-identity read after the denial, never the generic
 *     "read the kernel hint" line and never an unchanged re-run;
 *   - `missing_state_readback` from the RBAC settlement names the absent beforeRead / afterRead readbacks of the probed
 *     entity (never the race twins' `statePath` wording); the race settlement keeps the `statePath` move;
 *   - `missing_timing_dose_baseline` coaches adding the zero-dose baseline request, never an unchanged re-run.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { proveNextMoveOf } from '../src/server/verify/coding-prove/prove-next-move.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'

const scrub = (text: string): string => text

type Ex = {
  seq: number
  method: string
  status: number
  actorPersona: string
  usedHandles: readonly string[]
  responseBody: string
  roleTag: string
  responseJson: unknown
}

const ex = (seq: number, method: string, roleTag: string, json: unknown = {}): Ex => ({
  seq,
  method,
  status: 200,
  actorPersona: 'member',
  usedHandles: [],
  responseBody: JSON.stringify(json),
  roleTag,
  responseJson: json,
})

const premiseHint = (unresolved: string | null): string =>
  'explicit role premise required veto=missing_role_restriction_premise probe=POST /items/{id}/state status=200 ' +
  `typedDenial=false denialWitnessCount=1${unresolved ? ` unresolved=${unresolved}` : ''}`

describe('missing_role_restriction_premise: concrete missing step', () => {
  it('a missing member-alive read names the id-free self-identity GET to add', () => {
    assert.equal(classifyKernelRejectCode('missing_role_restriction_premise'), 'premise_gap')
    const m = proveNextMoveOf({
      reasonCode: 'missing_role_restriction_premise',
      fix: [],
      visibility: null,
      probe: { status: 200 },
      hint: premiseHint('missing_member_active_exchange'),
      settlement: 'intra_tenant_rbac',
    })
    assert.equal(m.category, 'evidence_gap')
    assert.match(m.line, /unresolved=missing_member_active_exchange denialWitnessCount=1/)
    assert.match(
      m.line,
      /add one line after the denied request: an id-free GET of the probe persona's own identity/,
    )
    assert.doesNotMatch(m.line, /read the kernel hint above/)
    assert.doesNotMatch(m.line, /retry_unchanged/)
  })

  it('no witness names the privileged 2xx control step and the denial witness alternative', () => {
    const m = proveNextMoveOf({
      reasonCode: 'missing_role_restriction_premise',
      fix: [],
      visibility: null,
      probe: { status: 200 },
      hint: premiseHint('no_denial_witnesses'),
    })
    assert.match(
      m.line,
      /role:'privilegedControl' step: the probe's exact request sent by a strictly outranking/,
    )
    assert.match(m.line, /privilegedControl -> beforeRead -> probe -> afterRead/)
    assert.match(m.line, /record a live denial witness/)
  })

  it('with no unresolved fact (or an unknown one) both settling steps are named', () => {
    for (const hint of [undefined, premiseHint(null), premiseHint('future_reason_code')]) {
      const m = proveNextMoveOf({
        reasonCode: 'missing_role_restriction_premise',
        fix: [],
        visibility: null,
        probe: { status: 200 },
        hint,
      })
      assert.equal(m.category, 'evidence_gap', m.line)
      assert.match(m.line, /privilegedControl/)
      assert.match(m.line, /record a live denial witness/)
    }
  })

  it('a denied probe still pivots', () => {
    const m = proveNextMoveOf({
      reasonCode: 'missing_role_restriction_premise',
      fix: [],
      visibility: null,
      probe: { status: 403 },
      hint: premiseHint('no_denial_witnesses'),
    })
    assert.equal(m.category, 'target_enforced_pivot')
  })
})

describe('missing_state_readback: per-oracle wording', () => {
  it('the RBAC settlement names the absent readback role tags of the probed entity', () => {
    const m = proveNextMoveOf({
      reasonCode: 'missing_state_readback',
      fix: [],
      visibility: null,
      probe: { status: 200 },
      settlement: 'intra_tenant_rbac',
      round: { exchanges: [ex(1, 'POST', 'privilegedControl'), ex(2, 'POST', 'probe')], scrub },
    })
    assert.equal(m.category, 'evidence_gap')
    assert.match(m.line, /no role:'beforeRead' and role:'afterRead' readback of the probed entity/)
    assert.match(m.line, /privilegedControl -> beforeRead -> probe -> afterRead/)
    assert.doesNotMatch(m.line, /statePath|twins/)
    const onlyAfter = proveNextMoveOf({
      reasonCode: 'missing_state_readback',
      fix: [],
      visibility: null,
      probe: { status: 200 },
      settlement: 'intra_tenant_rbac',
      round: { exchanges: [ex(1, 'GET', 'beforeRead'), ex(2, 'POST', 'probe')], scrub },
    })
    assert.match(onlyAfter.line, /no role:'afterRead' readback/)
  })

  it('the race settlement keeps the statePath numeric-leaf move', () => {
    const readback = { balance: 5 }
    const m = proveNextMoveOf({
      reasonCode: 'missing_state_readback',
      fix: [],
      visibility: null,
      probe: { status: 200 },
      settlement: 'protocol_state',
      round: {
        exchanges: [ex(1, 'GET', 'beforeRead', readback), ex(3, 'GET', 'afterRead', readback)],
        scrub,
      },
    })
    assert.equal(m.category, 'fix_script')
    assert.match(m.line, /statePath .*balance/)
  })
})

describe('missing_timing_dose_baseline: actionable zero-dose baseline', () => {
  it('coaches the baseline request, never an unchanged re-run', () => {
    const m = proveNextMoveOf({
      reasonCode: 'missing_timing_dose_baseline',
      fix: [],
      visibility: null,
      probe: undefined,
    })
    assert.equal(m.category, 'evidence_gap')
    assert.match(m.line, /no zero-dose baseline/)
    assert.match(m.line, /WITHOUT the timingDose handle/)
    assert.doesNotMatch(m.line, /re-run the same script unchanged|retry_unchanged/)
  })
})
