/**
 * R3-05 post-merge P0s `kernel-r305-fix-p0-rbac-mark-d57662b7296d-p0-44ab7692f3` / `-b17b63337e` (`@kernel`): on the
 * probe-bound marker path (no host readbackField) the probe's own answer is a reader-isolation exemption, never a
 * record-identity witness. A probe 200 JSON echoing a queued last-attempt summary under the template-slot id, mirrored
 * in the owner readback's nested singleton, binds nothing and rejects at `missing_readback_field`; a probe-bound marker
 * in the keyed member record itself still confirms. The unnamed-target arm (b17b63337e) never serves the probe-bound
 * path either. Replays the `answerWitnessPins` of the case, then pins the binding seam directly.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { type IntraTenantRbacInput } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { bindProbeReadbackMarker } from '../src/server/kernel/support/rbac-probe-marker.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: IntraTenantRbacInput
}
const CASE_ID = 'r305-fix-p0-rbac-mark-probe-answer-singleton-f822172b4410-fp'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as { readonly expected: { readonly confirmed: boolean }; readonly answerWitnessPins: Pin[] }

describe('intra_tenant_rbac probe-bound marker: the probe answer never witnesses the record', () => {
  test('the case rejects and pins the FP plus a confirming probe-bound clean twin', () => {
    assert.equal(corpus.expected.confirmed, false)
    assert.deepEqual(
      corpus.answerWitnessPins.map(p => [p.side, p.input.readbackField ?? null]),
      [
        ['fp', null],
        ['tp', null],
      ],
    )
  })
  for (const p of corpus.answerWitnessPins) {
    test(`${p.side.toUpperCase()}: ${p.id}`, () => {
      const v = evaluateIntraTenantRbac(p.input)
      assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
      if (p.expectedRejectedBy)
        assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
    })
  }
})

const MARK = 'kovo_rb_f822172b4410answ0a1b2c3d4e5f6071'
const CTRL = 'kovo_rb_f822172b4410ctrl0a1b2c3d4e5f6071'
const req = { role: MARK }
const singleton = (role: string) => ({ form: { note: 'draft' }, lastAttempt: { id: '42', role } })
const bind = (
  path: 'host' | 'probe',
  before: unknown,
  after: unknown,
  probePath = '/api/orgs/org-a/members/42',
) =>
  bindProbeReadbackMarker(
    path === 'probe' ? { text: JSON.stringify(req), json: req } : null,
    { responseJson: after },
    { responseJson: before },
    path === 'host'
      ? { probeExchange: { path: probePath }, readbackMarker: MARK, readbackField: 'role' }
      : { probeExchange: { path: probePath }, readbackMarker: CTRL },
    () => true,
  )

describe('rbac-probe-marker: the probe answer witnesses only the host-bound field', () => {
  test('probe-bound: an answered nested singleton binds nothing', () => {
    assert.equal(bind('probe', singleton('member'), singleton(MARK)), null)
  })
  test('probe-bound (b17b63337e): an unnamed target binds nothing even when answered', () => {
    const b = { pendingChange: { role: 'member' }, plan: 'pro' }
    const a = { pendingChange: { role: MARK }, plan: 'pro' }
    assert.equal(bind('probe', b, a, '/api/orgs/org-a/members/m9'), null)
  })
  test('probe-bound clean twin: the keyed member record itself still binds', () => {
    const list = (role: string) => ({
      members: [
        { id: '42', role },
        { id: '43', role: 'member' },
      ],
    })
    assert.deepEqual(bind('probe', list('member'), list(MARK)), { marker: MARK, field: 'role' })
  })
})
