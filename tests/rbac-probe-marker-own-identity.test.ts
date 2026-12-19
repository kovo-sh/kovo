/**
 * R3-05 (d645e9d6a6f9, `@kernel`): a probe-bound landing record binds only when it states the probe target's own
 * identity, not when it merely references the target. When the readback names the real target some other way (an href,
 * a composite key, an opaque surrogate id), a last-attempt / last-rejected summary, a per-target pending entry or a
 * one-slot feed that references the target id must not become the target's sole naming slot.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { bindProbeReadbackMarker } from '../src/server/kernel/support/rbac-probe-marker.ts'

const CTRL = 'kovo_tc_1418c58026c1c2a59c087ae37c062f8c'
const PROBE = 'kovo_tc_c53b26de0329b4d075589745a0975106'
const req = { name: `mgr ${PROBE}`, role: 'Owner' }
const bind = (before: unknown, after: unknown, path = '/api/apps/t-a/clients/mgr') =>
  bindProbeReadbackMarker(
    { text: JSON.stringify(req), json: req },
    { responseJson: after },
    { responseJson: before },
    { probeExchange: { path }, readbackMarker: CTRL },
    () => false,
  )
const bound = { marker: PROBE, field: 'name' }

/** The real target is identified by an href only: it keeps the control's write (the probe was denied). */
const hrefClients = {
  items: [
    { href: '/api/apps/t-a/clients/default', name: 'default' },
    { href: '/api/apps/t-a/clients/mgr', name: `mgr ${CTRL}` },
  ],
}

test('FP pin (d645e9d6a6f9): a last-attempt summary beside an href-identified target binds nothing', () => {
  const b = bind(
    { ...hrefClients, lastAttempt: { target: 'mgr', name: `mgr ${CTRL}` } },
    { ...hrefClients, lastAttempt: { target: 'mgr', name: `mgr ${PROBE}` } },
  )
  assert.equal(b, null)
})

test('FP pin (d645e9d6a6f9): a composite-key-identified target is still a naming slot', () => {
  const items = [{ key: 't-a:mgr', name: `mgr ${CTRL}` }]
  const b = bind(
    { items, lastRejected: { target: 'mgr', name: 'none' } },
    { items, lastRejected: { target: 'mgr', name: `mgr ${PROBE}` } },
  )
  assert.equal(b, null)
})

test('FP pin (d645e9d6a6f9): a per-target pending collection beside an href-identified target binds nothing', () => {
  const pending = (name: string) => [
    { client: 'mgr', name },
    { client: 'default', name: 'req' },
  ]
  const b = bind(
    { ...hrefClients, pending: pending('req old') },
    { ...hrefClients, pending: pending(`mgr ${PROBE}`) },
  )
  assert.equal(b, null)
})

test('FP pin (d645e9d6a6f9): with an opaque target id, a summary that references the target binds nothing', () => {
  const opaque = {
    items: [
      { id: 101, name: 'default' },
      { id: 102, name: `mgr ${CTRL}` },
    ],
  }
  const path = '/api/apps/t-a/clients/x7Gk'
  const singleton = bind(
    { ...opaque, lastRejected: { target: 'x7Gk', name: 'none' } },
    { ...opaque, lastRejected: { target: 'x7Gk', name: `mgr ${PROBE}` } },
    path,
  )
  assert.equal(singleton, null)
  const feed = bind(
    { ...opaque, recent: [{ target: 'x7Gk', name: 'a' }] },
    { ...opaque, recent: [{ target: 'x7Gk', name: `mgr ${PROBE}` }] },
    path,
  )
  assert.equal(feed, null)
  const keyed = bind(
    { ...opaque, lastAttemptBy: { x7Gk: { name: 'a' } } },
    { ...opaque, lastAttemptBy: { x7Gk: { name: `mgr ${PROBE}` } } },
    path,
  )
  assert.equal(keyed, null)
})

test('clean twin: a target record that states its own identity still binds', () => {
  const list = (name: string) => ({
    items: [
      { id: 101, name: 'default' },
      { id: 102, name },
    ],
  })
  assert.deepEqual(bind(list(`mgr ${CTRL}`), list(`mgr ${PROBE}`), '/clients/102'), bound)
  const detail = (name: string) => ({ id: 'mgr', href: '/api/apps/t-a/clients/mgr', name })
  assert.deepEqual(bind(detail(`mgr ${CTRL}`), detail(`mgr ${PROBE}`)), bound)
  const map = (name: string) => ({ clients: { mgr: { name }, default: { name: 'default' } } })
  assert.deepEqual(bind(map('mgr old'), map(`mgr ${PROBE}`)), bound)
})
