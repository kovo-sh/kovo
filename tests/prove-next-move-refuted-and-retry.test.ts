/**
 * Rung-1 (<5s, `$0`, pure) pins for the prove next-move `target_refuted` / `retry_unchanged` boundaries:
 *   - a kernel refutation on a 5xx probe is never `target_refuted` (the server errored before the claim was tested);
 *     a denied probe still pivots and a 2xx / 101 probe still refutes;
 *   - `readback_shape_mismatch` (a deterministic script shape defect) is a hard-drop `integrity` code, never
 *     host-resuppliable, and never coaches an unchanged re-run;
 *   - `canary_absent_from_probe_data` after an owner seed write that returned 2xx with no later owner exchange
 *     echoing its canary is `evidence_gap` ("owner seed not persisted"); a persisted seed keeps `target_refuted`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { proveNextMoveOf } from '../src/server/verify/coding-prove/prove-next-move.ts'
import {
  classifyKernelRejectCode,
  isHardDropRejectClass,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'

const CANARY = 'kv_canary_plain_7f3a9c'
const HANDLE = '[MINT:victimCanary]'
const scrub = (text: string): string => text.split(CANARY).join(HANDLE)

type Ex = {
  seq: number
  method: string
  status: number
  actorPersona: string
  usedHandles: readonly string[]
  responseBody: string
}

const ex = (
  seq: number,
  method: string,
  status: number,
  actorPersona: string,
  responseBody: string,
  usedHandles: readonly string[] = [],
): Ex => ({ seq, method, status, actorPersona, usedHandles, responseBody })

const nextMove = (reasonCode: string, status: number | undefined, exchanges?: readonly Ex[]) =>
  proveNextMoveOf({
    reasonCode,
    fix: [],
    visibility: null,
    probe: status === undefined ? undefined : { status },
    ...(exchanges ? { round: { exchanges, scrub } } : {}),
  })

describe('target_refuted only on a probe the target actually answered', () => {
  it('oob_no_hit on a 5xx probe routes to evidence_gap, never target_refuted', () => {
    assert.equal(isKernelRefutation('oob_no_hit'), true)
    for (const status of [500, 502, 503]) {
      const m = nextMove('oob_no_hit', status)
      assert.equal(m.category, 'evidence_gap', `status ${status}`)
      assert.match(m.line, new RegExp(`returned ${status}`))
      assert.match(m.line, /fix the request \/ carrier shape/)
    }
  })

  it('a clean 2xx / 101 probe keeps the refutation; a denied probe keeps the enforced pivot', () => {
    assert.equal(nextMove('oob_no_hit', 200).category, 'target_refuted')
    assert.equal(nextMove('oob_no_hit', 101).category, 'target_refuted')
    assert.equal(nextMove('oob_no_hit', undefined).category, 'target_refuted')
    for (const status of [401, 403, 404])
      assert.equal(nextMove('oob_no_hit', status).category, 'target_enforced_pivot')
  })
})

describe('readback_shape_mismatch is a deterministic script defect', () => {
  const code = 'readback_shape_mismatch'
  it('is a hard-drop integrity code, never host-resuppliable, never a refutation', () => {
    const cls = classifyKernelRejectCode(code)
    assert.equal(cls, 'integrity')
    assert.notEqual(cls, 'flash_suppliable')
    assert.equal(isHardDropRejectClass(cls), true)
    assert.equal(isKernelRefutation(code), false)
  })

  it('coaches the readback request fix, never an unchanged re-run', () => {
    const m = nextMove(code, 200)
    assert.notEqual(m.category, 'retry_unchanged')
    assert.equal(m.category, 'evidence_gap')
    assert.doesNotMatch(m.line, /re-run the same script unchanged/)
    assert.match(m.line, /exact baseline request/)
    assert.equal(nextMove(code, 403).category, 'target_enforced_pivot')
  })
})

describe('canary_absent_from_probe_data after an unpersisted owner seed', () => {
  const code = 'canary_absent_from_probe_data'
  const seed = ex(1, 'POST', 200, 'alice', `<form><input value="${CANARY}"></form>`, [HANDLE])
  const probe = ex(3, 'GET', 200, 'bob', '{"items":[]}')

  it('a 200 setup POST with no owner read echoing the canary is evidence_gap (owner seed not persisted)', () => {
    for (const exchanges of [
      [seed, probe],
      [seed, ex(2, 'GET', 200, 'alice', '{"items":[]}'), probe],
      // A non-owner echo is not the owner reading the persisted seed back.
      [seed, ex(2, 'GET', 200, 'carol', `{"note":"${CANARY}"}`), probe],
    ]) {
      const m = nextMove(code, 200, exchanges)
      assert.equal(m.category, 'evidence_gap')
      assert.match(m.line, /owner seed not persisted/)
      assert.doesNotMatch(m.line, /pivot to another operation/)
    }
  })

  it('a persisted seed (owner read echoed the canary) with a benign empty probe keeps target_refuted', () => {
    const ownerRead = ex(2, 'GET', 200, 'alice', `{"note":"${CANARY}"}`)
    const m = nextMove(code, 200, [seed, ownerRead, probe])
    assert.equal(m.category, 'target_refuted')
    assert.match(m.line, /pivot to another operation/)
  })

  it('no 2xx seed write, or no round record, keeps the existing refutation', () => {
    const failedSeed = { ...seed, status: 422 }
    assert.equal(nextMove(code, 200, [failedSeed, probe]).category, 'target_refuted')
    assert.equal(nextMove(code, 200).category, 'target_refuted')
  })
})
