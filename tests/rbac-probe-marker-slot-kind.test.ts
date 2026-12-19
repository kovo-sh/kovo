/**
 * R3-05 (`@kernel`, be756fcfaf05): slot identity for the RBAC probe-marker binding.
 * - 86714d7029: a host-bound `readbackField` reached through an array slot binds only when both reads serve that slot
 *   from the same container kind. An array re-served as an object keyed `"0"` (or the reverse) is no same-slot proof.
 * - 762c6a4761 / b6c381549f: a probe-bound landing binds only inside the probe target's own record, never in a
 *   pending-request / last-change object, a replaced one-entry pending queue, a rotated capped list of identical
 *   entries, or an unrelated fixed-size list overwritten in place while the probed record stays unchanged.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { bindProbeReadbackMarker } from '../src/server/kernel/support/rbac-probe-marker.ts'

const MARK = 'kovo_rb_9f3c1a2b4d5e6f708192a3b4'
const hostBound = (before: unknown, after: unknown) =>
  bindProbeReadbackMarker(
    null,
    { responseJson: after },
    { responseJson: before },
    {
      // R305-ITR-MARKER-ONE-BINDING: the host-bound path needs the probe target (`a`) named too.
      probeExchange: { path: '/api/items/a' },
      readbackMarker: MARK,
      readbackField: 'role',
    },
    () => false,
  )

const pair = [
  { id: 'a', role: 'viewer' },
  { id: 'b', role: 'viewer' },
]

test('FP pin (86714d7029): an array re-served as an index-keyed object never anchors a slot', () => {
  const after = { items: { '0': { id: 'b', role: MARK }, '1': { id: 'a', role: 'viewer' } } }
  assert.equal(hostBound({ items: pair }, after), null)
  const created = { items: { '0': { id: 'z', role: MARK } } }
  assert.equal(hostBound({ items: [pair[0]] }, created), null)
})

test('FP pin (86714d7029): an index-keyed object re-served as an array never anchors a slot', () => {
  const before = { items: { '0': { id: 'a', role: 'viewer' }, '1': { id: 'b', role: 'viewer' } } }
  const after = { items: [{ id: 'b', role: MARK }, pair[0]] }
  assert.equal(hostBound(before, after), null)
})

test('keep: a same-kind array slot changed in place still binds', () => {
  const after = { items: [{ id: 'a', role: MARK }, pair[1]] }
  assert.deepEqual(hostBound({ items: pair }, after), { marker: MARK, field: 'role' })
})

const CTRL = 'kovo_tc_1418c58026c1c2a59c087ae37c062f8c'
const PROBE = 'kovo_tc_c53b26de0329b4d075589745a0975106'
const req = { name: `mgr ${PROBE}`, role: 'Owner' }
const probeBound = (before: unknown, after: unknown) =>
  bindProbeReadbackMarker(
    { text: JSON.stringify(req), json: req },
    { responseJson: after },
    { responseJson: before },
    { probeExchange: { path: '/api/apps/t-a/clients/mgr' }, readbackMarker: CTRL },
    () => false,
  )
/** The privileged control's canary already landed in the target (items[1]) and stays unchanged. */
const clients = {
  items: [
    { id: 'default', name: 'default', role: 'Owner' },
    { id: 'mgr', name: `mgr ${CTRL}`, role: 'mgr' },
  ],
}

test('FP pin (762c6a4761): a pending-request / last-change echo overwrite binds nothing', () => {
  const pending = (name: string) => ({ ...clients, pendingRequest: { name, role: 'Owner' } })
  assert.equal(probeBound(pending('none'), pending(`mgr ${PROBE}`)), null)
  const nested = (name: string) => ({
    items: [clients.items[0], { ...clients.items[1], lastChange: { name } }],
  })
  assert.equal(probeBound(nested('none'), nested(`mgr ${PROBE}`)), null)
})

test('FP pin (b6c381549f): a sibling list stable in shape never stands in for the probed record', () => {
  const withList = (list: unknown[]) => ({ ...clients, queue: list })
  const sole = probeBound(withList([{ name: 'old' }]), withList([{ name: `mgr ${PROBE}` }]))
  assert.equal(sole, null)
  const same = { name: 'x' }
  const capped = probeBound(withList([same, same]), withList([same, { name: `mgr ${PROBE}` }]))
  assert.equal(capped, null)
  const fixed = probeBound(
    withList([{ name: 'a' }, { name: 'b' }]),
    withList([{ name: 'a' }, { name: `mgr ${PROBE}` }]),
  )
  assert.equal(fixed, null)
})

test('keep: the probed record overwritten in place still binds', () => {
  const after = {
    items: [clients.items[0], { id: 'mgr', name: `mgr ${PROBE}`, role: 'Owner' }],
  }
  assert.deepEqual(probeBound(clients, after), { marker: PROBE, field: 'name' })
})
