/**
 * R3-05 (77ebba3ffc4d, `@kernel`): the marker readback's landing slot is tied to the probed object, not merely to a JSON
 * position. With no host-bound field, an entry prepended / inserted / rotated into a list sits at an index the
 * before-read already held as a string; it binds nothing. An in-place update of the probed list record still binds.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { bindProbeReadbackMarker } from '../src/server/kernel/support/rbac-probe-marker.ts'

const PROBE = 'kovo_tc_c53b26de0329b4d075589745a0975106'
const body = (json: unknown) => ({ text: JSON.stringify(json), json })
const probeBody = body({ name: `mgr ${PROBE}`, role: 'Owner' })
const bind = (
  before: unknown,
  after: unknown,
  claim = {},
  b: typeof probeBody | null = probeBody,
) =>
  bindProbeReadbackMarker(
    b,
    { responseJson: after },
    { responseJson: before },
    { probeExchange: { path: '/api/apps/t-a/clients/mgr' }, ...claim },
    () => false,
  )

const clients = (name: string, role = 'mgr') => ({
  items: [
    { id: 'default', name: 'default', role: 'Owner' },
    { id: 'mgr', name, role },
  ],
})

test('probe-bound: an echo prepended to a one-entry list binds nothing', () => {
  const before = { ...clients('mgr'), pendingChanges: [{ id: 'chg_0', name: 'old' }] }
  const after = {
    ...clients('mgr'),
    pendingChanges: [
      { id: 'chg_1', name: `mgr ${PROBE}` },
      { id: 'chg_0', name: 'old' },
    ],
  }
  assert.equal(bind(before, after), null)
})

test('probe-bound: a capped list rotating the echo in (same length) binds nothing', () => {
  const entry = (id: string, name: string) => ({ id, name })
  const before = { ...clients('mgr'), recent: [entry('a', 'x'), entry('b', 'y')] }
  const after = { ...clients('mgr'), recent: [entry('c', `mgr ${PROBE}`), entry('a', 'x')] }
  assert.equal(bind(before, after), null)
})

test('probe-bound: an echo inserted beside an older entry never inherits its index', () => {
  const before = { ...clients('mgr'), log: [{ name: 'old' }, { name: 'older' }] }
  const after = {
    ...clients('mgr'),
    log: [{ name: 'old' }, { name: `mgr ${PROBE}` }, { name: 'older' }],
  }
  assert.equal(bind(before, after), null)
})

test('clean twin: the probed list record updated in place binds its landing field', () => {
  assert.deepEqual(bind(clients('mgr'), clients(`mgr ${PROBE}`, 'Owner')), {
    marker: PROBE,
    field: 'name',
  })
  // Sibling records re-serialized in another key order are still the same record.
  const reordered = clients(`mgr ${PROBE}`, 'Owner')
  const after = { items: [{ role: 'Owner', name: 'default', id: 'default' }, reordered.items[1]] }
  assert.deepEqual(bind(clients('mgr'), after), { marker: PROBE, field: 'name' })
})
