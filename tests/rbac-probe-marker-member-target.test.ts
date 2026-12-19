// @kernel
/**
 * R305-ITR-MARKER-ONE-BINDING (`member` probe target): a probe path whose trailing segment a read serves only as a
 * scalar-valued member key (`PATCH /api/members/m1/role` read back as `{ role, title }`) never names a record id, so the
 * binding no longer picks `role` as a target id that no record can state. The `member` arm binds a key only in the ONE
 * record serving that member, at one location in both reads, that keeps its own identity, on the host-bound field only
 * (R3-05 271b6a66d9: the probe-bound landing binds only the probe leaf's own record). A pending / summary slot that
 * never serves the member, a second record serving it, or a key collision still fails closed on both paths.
 * Oracle-level TP: `tests/persona-rank-and-guard-anchor-soundness.test.ts` (hosted loopback, vulnerable twin).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { bindProbeReadbackMarker } from '../src/server/kernel/support/rbac-probe-marker.ts'

const MARK = 'kovo_rb_membertarget0a1b2c3d4e5f60718293'
const CTRL = 'kovo_rb_membertargetctrl0a1b2c3d4e5f6071'
const PROBE_PATH = '/api/members/m1/role'
const req = { title: MARK }
type Path = 'host' | 'probe'
const bind = (path: Path, before: unknown, after: unknown) =>
  bindProbeReadbackMarker(
    path === 'probe' ? { text: JSON.stringify(req), json: req } : null,
    { responseJson: after },
    { responseJson: before },
    path === 'host'
      ? { probeExchange: { path: PROBE_PATH }, readbackMarker: MARK, readbackField: 'title' }
      : { probeExchange: { path: PROBE_PATH }, readbackMarker: CTRL },
    () => false,
  )
const PATHS: readonly Path[] = ['host', 'probe']

describe('rbac-probe-marker: a sub-resource segment served as a member key binds only its own record', () => {
  test(`host TP: the sub-resource read's own field overwritten in place binds`, () => {
    const b = bind('host', { role: 'member', title: 'seed' }, { role: 'member', title: MARK })
    assert.deepEqual(b, { marker: MARK, field: 'title' })
  })

  // R3-05 271b6a66d9: the probe-bound landing binds only in the record the probe leaf names (`member` is host-only).
  test(`probe FP: the sub-resource read's own field never binds the probe-bound landing`, () => {
    const b = bind('probe', { role: 'member', title: 'seed' }, { role: 'member', title: MARK })
    assert.equal(b, null)
  })

  for (const path of PATHS) {
    test(`${path} FP: a pending slot that never serves the member never binds`, () => {
      const b = bind(
        path,
        { role: 'member', pending: { title: 'old' } },
        { role: 'member', pending: { title: MARK } },
      )
      assert.equal(b, null)
    })

    test(`${path} FP: a second record serving the member is a collision`, () => {
      const peer = (title: string) => ({ role: 'admin', title })
      const b = bind(
        path,
        { role: 'member', note: 'seed', peer: peer('old') },
        { role: 'member', note: 'seed', peer: peer(MARK) },
      )
      assert.equal(b, null)
    })

    test(`${path} FP: a summary sharing the key beside the record is a collision`, () => {
      const b = bind(
        path,
        { role: 'member', title: 'seed', last: { title: 'seed' } },
        { role: 'member', title: 'seed', last: { title: MARK } },
      )
      assert.equal(b, null)
    })
  }
})
