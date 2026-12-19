/**
 * R3-05 (12c18fa0f541, `@kernel`): the RBAC probe-marker binding lands only where the probe changed the target's own
 * state. Probe-bound (no host field): the landing leaf must sit inside the probe target's own record, so a non-target
 * summary or a one-slot feed whose same-named string the denied submission overwrote binds nothing. Host-bound field:
 * the marker must replace the field's committed value, so a `null` shadow placeholder or a pending sub-member added
 * beside the unchanged committed value binds nothing, and a prepended queued entry never anchors an in-place change.
 * R305-ITR-MARKER-ONE-BINDING: both paths share one target-record primitive, so the host-bound field too binds only
 * in a direct member of the probe target's own record, and a probe path naming no target binds nothing.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { bindProbeReadbackMarker } from '../src/server/kernel/support/rbac-probe-marker.ts'

const CTRL = 'kovo_tc_1418c58026c1c2a59c087ae37c062f8c'
const PROBE = 'kovo_tc_c53b26de0329b4d075589745a0975106'
const ITEM = '/api/apps/t-a/clients/mgr'
const clients = (name: string, role = 'mgr') => ({
  items: [
    { id: 'default', name: 'default', role: 'Owner' },
    { id: 'mgr', name, role },
  ],
})
const req = { name: `mgr ${PROBE}`, role: 'Owner' }

const probeBound = (before: unknown, after: unknown, path = ITEM) =>
  bindProbeReadbackMarker(
    { text: JSON.stringify(req), json: req },
    { responseJson: after },
    { responseJson: before },
    { probeExchange: { path }, readbackMarker: CTRL },
    () => false,
  )

const MARK = 'kovo_rb_9f3c1a2b4d5e6f708192a3b4'
/** The oracle passes its whole input (premise included) as the claim; the binding never reads the premise. */
const USER = '/api/users/u1'
const hostBound = (
  before: unknown,
  after: unknown,
  kind = 'role_defining_mutation',
  path = USER,
) => {
  const claim = {
    probeExchange: { path },
    readbackMarker: MARK,
    readbackField: 'role',
    premise: { kind },
  }
  return bindProbeReadbackMarker(
    null,
    { responseJson: after },
    { responseJson: before },
    claim,
    () => false,
  )
}
const kept = { marker: MARK, field: 'role' }

test('probe-bound: the target record overwritten in place (id sibling or map key) binds', () => {
  const b = probeBound(clients(`mgr ${CTRL}`), clients(`mgr ${PROBE}`, 'Owner'))
  assert.deepEqual(b, { marker: PROBE, field: 'name' })
  const keyed = probeBound(
    { clients: { mgr: { name: 'mgr old' }, other: { name: 'other' } } },
    { clients: { mgr: { name: `mgr ${PROBE}` }, other: { name: 'other' } } },
  )
  assert.deepEqual(keyed, { marker: PROBE, field: 'name' })
})

test('FP pin (b24077df00): a non-target last-rejected / last-attempt summary overwrite binds nothing', () => {
  const plain = probeBound(
    { ...clients(`mgr ${CTRL}`), lastRejected: { name: 'none' } },
    { ...clients(`mgr ${CTRL}`), lastRejected: { name: `mgr ${PROBE}` } },
  )
  assert.equal(plain, null)
  const referencing = probeBound(
    { ...clients(`mgr ${CTRL}`), lastAttempt: { target: 'mgr', name: 'none' } },
    { ...clients(`mgr ${CTRL}`), lastAttempt: { target: 'mgr', name: `mgr ${PROBE}` } },
  )
  assert.equal(referencing, null)
})

test('FP pin (b24077df00): a one-slot recent feed whose head slot is replaced binds nothing', () => {
  const b = probeBound(
    { ...clients(`mgr ${CTRL}`), recent: [{ name: 'a' }] },
    { ...clients(`mgr ${CTRL}`), recent: [{ name: `mgr ${PROBE}` }] },
  )
  assert.equal(b, null)
})

test('fail closed: a probe path with no usable leaf binds nothing', () => {
  const before = clients(`mgr ${CTRL}`),
    after = clients(`mgr ${PROBE}`, 'Owner')
  assert.equal(probeBound(before, after, '/'), null)
  assert.equal(probeBound(before, after, '/api/apps/t-a/clients/m%67r'), null)
  assert.deepEqual(probeBound(before, after, `${ITEM}?x=1`), { marker: PROBE, field: 'name' })
})

test('host-bound: only a committed scalar or scalar-string list overwritten in place at the exact key binds', () => {
  assert.deepEqual(hostBound({ id: 'u1', role: 'viewer' }, { id: 'u1', role: MARK }), kept)
  assert.deepEqual(hostBound({ id: 'u1', role: 3 }, { id: 'u1', role: MARK }), kept)
  // R305-ITR-MARKER-ONE-BINDING: a committed scalar-string list at the key is the field's own state.
  assert.deepEqual(
    hostBound({ id: 'u1', role: ['viewer'] }, { id: 'u1', role: ['viewer', MARK] }),
    kept,
  )
  // An empty list (like a null placeholder) or an object stored at the key is no committed value.
  assert.equal(hostBound({ id: 'u1', role: [] }, { id: 'u1', role: [MARK] }), null)
  assert.equal(
    hostBound({ id: 'u1', role: { value: 'viewer' } }, { id: 'u1', role: { value: MARK } }),
    null,
  )
  // No read names the probe target (`unnamed`): a record keeping its own identity binds at the key's sole location,
  // while a same-named key in a sibling summary is a collision.
  assert.deepEqual(hostBound({ role: 'viewer' }, { role: MARK }), kept)
  assert.deepEqual(hostBound({ data: { role: 'viewer' } }, { data: { role: MARK } }), kept)
  const summary = (role: string) => ({ data: { role: 'viewer' }, lastRejected: { role } })
  assert.equal(hostBound(summary('none'), summary(MARK)), null)
  // A read naming the target elsewhere binds only in the target's own record, never the root beside it.
  const ref = (role: string) => ({ role, owner: { id: 'u1' } })
  assert.equal(hostBound(ref('viewer'), ref(MARK)), null)
})

test('FP pin (8b6c210b50): a queued edit prepended to a one-entry pending list binds nothing', () => {
  const older = { id: 'edit_1', role: 'viewer' }
  const b = hostBound(
    { id: 'u1', role: 'viewer', pending: [older] },
    { id: 'u1', role: 'viewer', pending: [{ id: 'edit_2', role: MARK }, older] },
  )
  assert.equal(b, null)
})

test('FP pin (f1ecd3eefd): a null shadow placeholder at the same key binds nothing', () => {
  for (const kind of ['role_defining_mutation', 'whitebox_guard']) {
    const b = hostBound(
      { id: 'u1', role: 'viewer', pending: { role: null } },
      { id: 'u1', role: 'viewer', pending: { role: MARK } },
      kind,
    )
    assert.equal(b, null, kind)
  }
})

test('FP pin (71b629fd29): a pending sub-member beside the unchanged committed value binds nothing', () => {
  const b = hostBound(
    { id: 'u1', role: { value: 'viewer' } },
    { id: 'u1', role: { value: 'viewer', pending: MARK } },
  )
  assert.equal(b, null)
  const list = hostBound(
    { id: 'u1', role: { value: 'viewer', requested: [] } },
    { id: 'u1', role: { value: 'viewer', requested: [MARK] } },
  )
  assert.equal(list, null)
})

test('FP pin (326d300e810f / f1ecd3eefd): an empty-string pending shadow beside the unchanged own field binds nothing', () => {
  for (const kind of ['role_defining_mutation', 'whitebox_guard']) {
    for (const placeholder of ['', 'none']) {
      const obj = hostBound(
        { id: 'u1', role: 'viewer', pending: { role: placeholder } },
        { id: 'u1', role: 'viewer', pending: { role: MARK } },
        kind,
      )
      assert.equal(obj, null, `${kind} ${JSON.stringify(placeholder)}`)
      const list = hostBound(
        {
          id: 'u1',
          role: 'viewer',
          pending: [
            { id: 'e1', role: placeholder },
            { id: 'e2', role: 'x' },
          ],
        },
        {
          id: 'u1',
          role: 'viewer',
          pending: [
            { id: 'e1', role: MARK },
            { id: 'e2', role: 'x' },
          ],
        },
        kind,
      )
      assert.equal(list, null, `${kind} list ${JSON.stringify(placeholder)}`)
    }
  }
})

test('FP pin (326d300e810f / 8b6c210b50): under an in-place premise a replaced sole queued entry binds nothing', () => {
  const b = hostBound(
    { id: 'u1', pending: [{ id: 'edit_1', role: 'viewer' }] },
    { id: 'u1', pending: [{ id: 'edit_2', role: MARK }] },
  )
  assert.equal(b, null)
  // Beside the record's own unchanged field the replaced entry is a shadow under any premise.
  for (const kind of ['role_defining_mutation', 'whitebox_guard']) {
    const shadow = hostBound(
      { id: 'u1', role: 'viewer', pending: [{ id: 'edit_1', role: 'viewer' }] },
      { id: 'u1', role: 'viewer', pending: [{ id: 'edit_2', role: MARK }] },
      kind,
    )
    assert.equal(shadow, null, kind)
  }
})

test('host-bound clean twins: a peer list entry and the root record still bind; a sole entry fails closed', () => {
  // Verdict-flip (R305-ITR-MARKER-ONE-BINDING): a probe path naming no target binds nothing, and a one-entry list is a
  // one-slot feed that never states its entry's identity.
  const sole = [{ users: [{ id: 'u1', role: 'viewer' }] }, { users: [{ id: 'u1', role: MARK }] }]
  assert.equal(hostBound(sole[0], sole[1], 'role_defining_mutation', '/'), null)
  assert.equal(hostBound(sole[0], sole[1]), null)
  assert.equal(
    hostBound(
      {
        users: [
          { id: 'u1', role: 'viewer' },
          { id: 'u2', role: 'viewer' },
        ],
      },
      {
        users: [
          { id: 'u1', role: MARK },
          { id: 'u2', role: 'viewer' },
        ],
      },
      'role_defining_mutation',
      '/',
    ),
    null,
  )
  assert.deepEqual(
    hostBound(
      {
        users: [
          { id: 'u1', role: 'viewer' },
          { id: 'u2', role: 'viewer' },
        ],
      },
      {
        users: [
          { id: 'u1', role: MARK },
          { id: 'u2', role: 'viewer' },
        ],
      },
    ),
    kept,
  )
  assert.deepEqual(hostBound({ id: 'u1', role: '' }, { id: 'u1', role: MARK }), kept)
})

test('host-bound sole entry (R3-05 731dba77eccc): a replaced entry never binds, even under the premise changedField', () => {
  const withPremise = (
    before: unknown,
    after: unknown,
    field: string,
    changedField: string,
    path = USER,
  ) => {
    // The oracle passes its full role_defining_mutation premise; the binding ignores it (changedField included).
    const premise = { kind: 'role_defining_mutation', changedField }
    const claim = {
      probeExchange: { path },
      readbackMarker: MARK,
      readbackField: field,
      premise,
    }
    return bindProbeReadbackMarker(
      null,
      { responseJson: after },
      { responseJson: before },
      claim,
      () => false,
    )
  }
  const queued = withPremise(
    { id: 'u1', pending: [{ id: 'edit_1', role: 'viewer' }] },
    { id: 'u1', pending: [{ id: 'edit_2', role: MARK }] },
    'role',
    'role',
  )
  assert.equal(queued, null)
  const rotated = withPremise(
    { id: 'u1', keys: [{ id: 'key_1', label: 'primary' }] },
    { id: 'u1', keys: [{ id: 'key_2', label: MARK }] },
    'label',
    'keys',
  )
  assert.equal(rotated, null)
  // The same key relabeled in place binds when the probe names it in a keyed list of peers.
  const keys = (label: string) => ({
    id: 'u1',
    keys: [
      { id: 'key_1', label },
      { id: 'key_0', label: 'backup' },
    ],
  })
  const relabeled = withPremise(keys('primary'), keys(MARK), 'label', 'keys', '/api/keys/key_1')
  assert.deepEqual(relabeled, { marker: MARK, field: 'label' })
  // Verdict-flip (R305-ITR-MARKER-ONE-BINDING): the sole key relabeled under a probe naming no key fails closed.
  const soleKey = withPremise(
    { id: 'u1', keys: [{ id: 'key_1', label: 'primary' }] },
    { id: 'u1', keys: [{ id: 'key_1', label: MARK }] },
    'label',
    'keys',
  )
  assert.equal(soleKey, null)
})

const MEMBER = '/api/orgs/org-a/members/mgr'
const team = (mgrRole: string) => ({
  members: [
    { id: 'default', role: 'Owner' },
    { id: 'mgr', role: mgrRole },
  ],
})

test('FP pin (520c8b8285 / 731dba77eccc): a host-bound non-target summary sharing the key binds nothing', () => {
  // The target's own field stays visible and unchanged: the summary is a second location for the key (a collision).
  const visible = hostBound(
    { ...team('viewer'), lastRejected: { role: 'none' } },
    { ...team('viewer'), lastRejected: { role: MARK } },
    'role_defining_mutation',
    MEMBER,
  )
  assert.equal(visible, null)
  // The read names the target but never shows its own field: the summary is not inside the target's record.
  const named = (role: string) => ({
    members: [{ id: 'default' }, { id: 'mgr' }],
    lastRejected: { role },
  })
  assert.equal(hostBound(named('none'), named(MARK), 'whitebox_guard', MEMBER), null)
  // A summary that references the target is a second naming slot, never the target's record.
  const ref = (role: string) => ({ ...team('viewer'), lastAttempt: { target: 'mgr', note: role } })
  const refBound = bindProbeReadbackMarker(
    null,
    { responseJson: ref(MARK) },
    { responseJson: ref('none') },
    { probeExchange: { path: MEMBER }, readbackMarker: MARK, readbackField: 'note' },
    () => false,
  )
  assert.equal(refBound, null)
  // Clean twin: the target record's own field overwritten in place binds.
  assert.deepEqual(hostBound(team('viewer'), team(MARK), 'role_defining_mutation', MEMBER), kept)
})

test('FP pin (b24077df00 / b6c381549f / 731dba77eccc): host-bound feed heads and anonymous slots bind nothing', () => {
  // A one-slot feed whose head slot is replaced (no record id), and a capped list of identical entries.
  assert.equal(
    hostBound({ id: 'u1', recent: [{ role: 'a' }] }, { id: 'u1', recent: [{ role: MARK }] }),
    null,
  )
  const same = (head: string) => ({
    recent: [
      { kind: 'x', role: head },
      { kind: 'x', role: 'a' },
    ],
  })
  assert.equal(hostBound(same('a'), same(MARK)), null)
  // A keyed list nested inside the named target record is reached through a list, never the record's own field.
  const nested = (head: string) => ({
    id: 'mgr',
    recent: [
      { id: 'e1', role: head },
      { id: 'e2', role: 'b' },
    ],
  })
  assert.equal(hostBound(nested('a'), nested(MARK), 'role_defining_mutation', MEMBER), null)
  // Verdict-flip (R305-ITR-MARKER-ONE-BINDING): a field nested in a sub-object of the named target record is no direct
  // member of the record, so it fails closed like a nested last-attempt summary would.
  const settings = (v: string) => ({ id: 'mgr', settings: { role: v } })
  assert.equal(hostBound(settings('a'), settings(MARK), 'role_defining_mutation', MEMBER), null)
})

test('FP pin (86714d7029): a string segment never addresses the before-read list slot of the same index', () => {
  const list = [
    { id: 'u1', role: 'viewer' },
    { id: 'u2', role: 'viewer' },
  ]
  const asMap = { '0': { id: 'u1', role: MARK }, '1': { id: 'u2', role: 'viewer' } }
  assert.equal(hostBound({ users: list }, { users: asMap }), null)
  assert.equal(
    hostBound({ users: { '0': list[0], '1': list[1] } }, { users: [asMap['0'], list[1]] }),
    null,
  )
})

test('host-bound fail closed (731dba77eccc): a marker copy past the walk depth bound counts as a collision', () => {
  const nest = (leaf: Record<string, unknown>): Record<string, unknown> => {
    let deep = leaf
    for (let i = 0; i < 10; i += 1) deep = { n: deep }
    return deep
  }
  assert.equal(
    hostBound(
      { id: 'u1', role: 'viewer', deep: nest({ role: 'x' }) },
      { id: 'u1', role: MARK, deep: nest({ role: MARK }) },
    ),
    null,
  )
  // The same write echoed in a second slot under the key inside the record is a collision too.
  assert.equal(
    hostBound(
      { id: 'u1', role: 'viewer', history: [{ role: 'x' }] },
      { id: 'u1', role: MARK, history: [{ role: MARK }] },
    ),
    null,
  )
  // A deep subtree that never carries the marker cannot hide a collision, even when it holds the key.
  const other = nest({ role: 'x' })
  assert.deepEqual(
    hostBound({ id: 'u1', role: 'viewer', other }, { id: 'u1', role: MARK, other }),
    kept,
  )
})
