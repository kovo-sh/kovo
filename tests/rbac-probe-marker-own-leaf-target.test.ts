// @kernel
/**
 * R3-05 (`kernel-r305-fix-p0-rbac-mark-d57662b7296d-p0-271b6a66d9`, `...-fb7b94c8ba`): the RBAC marker binding's probe
 * target is the probe's own record, never an ancestor container, and the probe-bound landing (no host field) binds
 * only in the record the probe leaf itself names.
 *
 * - fb7b94c8ba: when no read names the probe's own id segment (`u7` of `/api/orgs/org1/members/u7`), the walk no
 *   longer climbs to the ancestor org id, so a marker overwriting the submitted key in the org's root record never
 *   binds on either marker path. A trailing action / sub-resource word (`/settings`) still yields the record it acts
 *   on for the host-bound field.
 * - 271b6a66d9: the `unnamed` / `member` arms no longer serve the probe-bound branch, so a marker that overwrote a
 *   committed scalar in a lone pending / last-rejected summary, or in an existing entry of a keyed pending list, never
 *   binds there.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { bindProbeReadbackMarker } from '../src/server/kernel/support/rbac-probe-marker.ts'

const MARK = 'kovo_rb_ownleaftarget0a1b2c3d4e5f60718293'
const CTRL = 'kovo_rb_ownleaftargetctrl0a1b2c3d4e5f6071'
type Arm = 'host' | 'probe'
const bind = (arm: Arm, path: string, field: string, before: unknown, after: unknown) => {
  const req = { [field]: MARK }
  return bindProbeReadbackMarker(
    arm === 'probe' ? { text: JSON.stringify(req), json: req } : null,
    { responseJson: after },
    { responseJson: before },
    arm === 'host'
      ? { probeExchange: { path }, readbackMarker: MARK, readbackField: field }
      : { probeExchange: { path }, readbackMarker: CTRL },
    () => false,
  )
}
const ARMS: readonly Arm[] = ['host', 'probe']
const MEMBER_PATH = '/api/orgs/org1/members/u7'

describe('rbac-probe-marker: an ancestor id never stands in for the probe target (fb7b94c8ba)', () => {
  for (const arm of ARMS) {
    test(`${arm} FP: the parent org's root record overwritten under the submitted key never binds`, () => {
      const org = (title: string) => ({ id: 'org1', title, plan: 'pro' })
      assert.equal(bind(arm, MEMBER_PATH, 'title', org('Acme'), org(MARK)), null)
    })

    test(`${arm} FP: an org envelope listing other members never binds the org's own field`, () => {
      const org = (title: string) => ({ id: 'org1', title, members: [{ id: 'u1' }, { id: 'u2' }] })
      assert.equal(bind(arm, MEMBER_PATH, 'title', org('Acme'), org(MARK)), null)
    })

    test(`${arm} TP: the probe's own record named by the leaf still binds`, () => {
      const rec = (title: string) => ({ id: 'u7', title, role: 'member' })
      assert.deepEqual(bind(arm, MEMBER_PATH, 'title', rec('seed'), rec(MARK)), {
        marker: MARK,
        field: 'title',
      })
    })
  }

  test('host TP: a trailing sub-resource word binds the record it acts on', () => {
    const rec = (banner: string) => ({ id: 'p1', banner, visibility: 'team' })
    assert.deepEqual(bind('host', '/api/projects/p1/settings', 'banner', rec('hi'), rec(MARK)), {
      marker: MARK,
      field: 'banner',
    })
  })

  test('probe FP: the probe-bound landing never binds the parent of a trailing word', () => {
    const rec = (banner: string) => ({ id: 'p1', banner, visibility: 'team' })
    assert.equal(bind('probe', '/api/projects/p1/settings', 'banner', rec('hi'), rec(MARK)), null)
  })
})

describe('rbac-probe-marker: the probe-bound landing binds only the probe leaf record (271b6a66d9)', () => {
  test('probe FP: a lone last-rejected summary with no target identity never binds', () => {
    const read = (displayName: string) => ({ lastRejected: { displayName, at: '2026-12-01' } })
    assert.equal(bind('probe', MEMBER_PATH, 'displayName', read('old'), read(MARK)), null)
  })

  test('probe FP: a pending role-change request never binds', () => {
    const read = (role: string) => ({ pendingRoleChange: { role, requestedBy: 'self' } })
    assert.equal(bind('probe', MEMBER_PATH, 'role', read('viewer'), read(MARK)), null)
  })

  test('probe FP: an existing entry of a keyed pending list never binds', () => {
    const read = (first: string) => ({
      pending: [
        { reqId: 'r1', displayName: first },
        { reqId: 'r2', displayName: 'b' },
      ],
    })
    assert.equal(bind('probe', MEMBER_PATH, 'displayName', read('a'), read(MARK)), null)
  })

  test('probe FP: a sub-resource read serving the leaf as a member key never binds', () => {
    const read = (title: string) => ({ role: 'member', title })
    assert.equal(bind('probe', '/api/members/m1/role', 'title', read('seed'), read(MARK)), null)
  })
})
