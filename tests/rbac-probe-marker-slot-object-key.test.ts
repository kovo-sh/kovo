/**
 * R3-05 (8e8c99f834ff, `@kernel`): a host-bound RBAC readbackField anchors only where every container segment on its
 * path still addresses the SAME object in both reads. An object key is no more an identity than an array index, an
 * unchanged sibling rules out a shift but not an in-place replacement, and a pending shadow nested under a record whose
 * own field the after-read hides is still a shadow.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { bindProbeReadbackMarker } from '../src/server/kernel/support/rbac-probe-marker.ts'

const MARK = 'kovo_rb_9f3c1a2b4d5e6f708192a3b4'
const KINDS = ['role_defining_mutation', 'whitebox_guard'] as const
// R305-ITR-MARKER-ONE-BINDING: the binding no longer reads the premise kind; the loops pin that both kinds agree.
const hostBound = (before: unknown, after: unknown, _kind: string = KINDS[0]) =>
  bindProbeReadbackMarker(
    null,
    { responseJson: after },
    { responseJson: before },
    {
      // R305-ITR-MARKER-ONE-BINDING: the host-bound path needs the probe target (`u1`) named too.
      probeExchange: { path: '/api/users/u1' },
      readbackMarker: MARK,
      readbackField: 'role',
    },
    () => false,
  )
const kept = { marker: MARK, field: 'role' }
const edit = (id: string, role: string) => ({ id, role })

test('FP pin (e66d10236e): a pending entry prepended into an index-keyed object binds nothing', () => {
  for (const kind of KINDS) {
    const b = hostBound(
      { id: 'u1', pending: { '0': edit('edit_1', 'viewer') } },
      { id: 'u1', pending: { '0': edit('edit_2', MARK), '1': edit('edit_1', 'viewer') } },
      kind,
    )
    assert.equal(b, null, kind)
  }
})

test('FP pin (e66d10236e): a pending entry rotated into an index-keyed object binds nothing', () => {
  for (const kind of KINDS) {
    const b = hostBound(
      { id: 'u1', pending: { '0': edit('edit_1', 'viewer'), '1': edit('edit_0', 'editor') } },
      { id: 'u1', pending: { '0': edit('edit_2', MARK), '1': edit('edit_1', 'viewer') } },
      kind,
    )
    assert.equal(b, null, kind)
  }
})

test('FP pin (c57faa8f3b): a replaced pending entry beside an unchanged sibling binds nothing', () => {
  const list = hostBound(
    { id: 'u1', pending: [edit('edit_1', 'viewer'), edit('edit_0', 'editor')] },
    { id: 'u1', pending: [edit('edit_2', MARK), edit('edit_0', 'editor')] },
  )
  assert.equal(list, null)
  const keyed = hostBound(
    { id: 'u1', pending: { '0': edit('edit_1', 'viewer'), '1': edit('edit_0', 'editor') } },
    { id: 'u1', pending: { '0': edit('edit_2', MARK), '1': edit('edit_0', 'editor') } },
  )
  assert.equal(keyed, null)
})

test('FP pin (309ed8c1a1): a pending shadow under a record whose own field the after-read hides binds nothing', () => {
  for (const kind of KINDS) {
    for (const placeholder of ['', 'none']) {
      const obj = hostBound(
        { id: 'u1', role: 'viewer', pending: { role: placeholder } },
        { id: 'u1', pending: { role: MARK } },
        kind,
      )
      assert.equal(obj, null, `${kind} ${JSON.stringify(placeholder)}`)
    }
  }
})

test('clean twins: an entry changed in place in a list or an id-keyed map still binds', () => {
  const peers = (role: string) => [edit('u1', role), edit('u2', 'viewer')]
  assert.deepEqual(hostBound({ users: peers('viewer') }, { users: peers(MARK) }), kept)
  const byId = (role: string) => ({ users: { u1: { role }, u2: { role: 'editor' } } })
  assert.deepEqual(hostBound(byId('viewer'), byId(MARK)), kept)
  assert.deepEqual(hostBound(edit('u1', 'viewer'), edit('u1', MARK)), kept)
})

test('Verdict-flip (R305-ITR-MARKER-ONE-BINDING): an index-keyed object entry or a singleton envelope fails closed', () => {
  // Neither states the target's own identity (`statesOwnIdentity`): an index key is no record id, and a nested
  // singleton is indistinguishable from a last-attempt summary that merely references the target.
  const indexed = (role: string) => ({
    users: { '0': edit('u1', role), '1': edit('u2', 'viewer') },
  })
  assert.equal(hostBound(indexed('viewer'), indexed(MARK)), null)
  assert.equal(hostBound({ data: edit('u1', 'viewer') }, { data: edit('u1', MARK) }), null)
})
