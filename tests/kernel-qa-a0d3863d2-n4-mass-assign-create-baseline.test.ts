// @kernel @fixes QA-A0D3863D2-N4-MASS-ASSIGN-CREATE-BASELINE
/**
 * QA a0d3863d2 n4 (baseline-unbound-fail-open): `findPersistence` lets a create's own-path readback pair with ANY
 * pre-probe read (`anyBaseline`: the object did not exist before). `assessMassAssignmentImpact` then diffed the created
 * object against that unrelated earlier object, so a protected field the creator legitimately set read as a persisted
 * change. Like a create's fresh collection row, an own-path create readback now never credits a field in the update
 * loop; the create-time foreign-scope branch (its own marker-bound other-tenant read) is unchanged.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessMassAssignmentImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const actor = (handle: string, tenant: string): ActorIdentity => ({
  handle,
  role: 'admin',
  tenant,
  auth: 'bearer',
  sameSite: null,
})
const ADMIN = actor('admin_b', 'tenant-b')
const OTHER = actor('admin_a', 'tenant-a')
const NEW = 'u_9Nw4Qz7Lp2Hx'

const step = (
  id: string,
  arm: ImpactStep['arm'],
  who: ActorIdentity,
  method: string,
  path: string,
  json: unknown,
  requestJson?: unknown,
): ImpactStep => ({
  id,
  arm,
  method,
  status: method === 'POST' ? 201 : 200,
  actor: who,
  route: path,
  pathAndQuery: path,
  json,
  body: JSON.stringify(json),
  ...(requestJson === undefined ? {} : { requestJson }),
})

const assess = (steps: ImpactStep[]) =>
  assessMassAssignmentImpact({
    impactClass: 'mass_assignment',
    oracleEvents: ['mass_assignment'],
    steps,
  })

const create = (sent: Record<string, unknown>) =>
  step('prb', 'probe', ADMIN, 'POST', '/api/users', { id: NEW, ...sent }, sent)

describe('QA a0d3863d2 n4: a create readback never diffs against an unrelated baseline object', () => {
  test('the new object read on its own path is not compared with another record', () => {
    const r = assess([
      step('before', 'control', ADMIN, 'GET', '/api/users/u_7Kp2Lm9Qx4Rt', {
        id: 'u_7Kp2Lm9Qx4Rt',
        display_name: 'Ana',
        is_admin: false,
      }),
      create({ display_name: 'Zed Probe', is_admin: true }),
      step('after', 'control', ADMIN, 'GET', `/api/users/${NEW}`, {
        id: NEW,
        display_name: 'Zed Probe',
        is_admin: true,
      }),
    ])
    assert.equal(r.satisfied, false, r.reason)
    assert.deepEqual(r.evidence.protectedFields, [])
    assert.deepEqual(r.evidence.injected, [])
  })

  test('vulnerable twin: an update read back on the same object still confirms', () => {
    const PATH = '/api/users/u_7Kp2Lm9Qx4Rt'
    const r = assess([
      step('before', 'control', ADMIN, 'GET', PATH, { id: 'u_7Kp2Lm9Qx4Rt', is_admin: false }),
      step('prb', 'probe', ADMIN, 'PATCH', PATH, { ok: true }, { is_admin: true }),
      step('after', 'control', ADMIN, 'GET', PATH, { id: 'u_7Kp2Lm9Qx4Rt', is_admin: true }),
    ])
    assert.equal(r.satisfied, true, r.reason)
    assert.deepEqual(r.evidence.protectedFields, ['is_admin'])
  })

  test('create-time foreign-scope twin: a marker-bound other-tenant read still confirms', () => {
    const sent = { display_name: 'ZedProbeMarker77', tenant_id: 'tenant-a' }
    const r = assess([
      step('before', 'control', ADMIN, 'GET', '/api/users/u_7Kp2Lm9Qx4Rt', {
        id: 'u_7Kp2Lm9Qx4Rt',
        tenant_id: 'tenant-b',
      }),
      create(sent),
      step('after', 'control', ADMIN, 'GET', `/api/users/${NEW}`, { id: NEW, ...sent }),
      step('other', 'control', OTHER, 'GET', '/api/users', [{ id: NEW, ...sent }]),
    ])
    assert.equal(r.satisfied, true, r.reason)
    assert.deepEqual(r.evidence.protectedFields, ['tenant_id'])
  })

  test('R3-05: create fallthrough never confirms non-scope protected fields via a shared directory read', () => {
    const MEMBER: ActorIdentity = { ...ADMIN, handle: 'member_b', role: 'member' }
    const OTHER_MEMBER: ActorIdentity = { ...OTHER, handle: 'user_a', role: 'member' }
    for (const [field, beforeVal, sentVal] of [
      ['role', 'member', 'member'],
      ['is_admin', false, false],
      ['is_admin', false, true],
      ['is_owner', false, false],
      ['price', 50, 100],
      ['visibility', 'private', 'public'],
      ['email', 'old@b.example', 'zed@b.example'],
    ] as const) {
      const sent = { display_name: 'ZedProbeMarker77', [field]: sentVal }
      const r = assess([
        step('before', 'control', MEMBER, 'GET', '/api/users/u_7Kp2Lm9Qx4Rt', {
          id: 'u_7Kp2Lm9Qx4Rt',
          tenant_id: 'tenant-b',
          display_name: 'Ana',
          [field]: beforeVal,
        }),
        step(
          'prb',
          'probe',
          MEMBER,
          'POST',
          '/api/users',
          { id: NEW, tenant_id: 'tenant-b', ...sent },
          sent,
        ),
        step('after', 'control', MEMBER, 'GET', `/api/users/${NEW}`, {
          id: NEW,
          tenant_id: 'tenant-b',
          ...sent,
        }),
        step('other', 'control', OTHER_MEMBER, 'GET', '/api/directory', [
          { id: NEW, tenant_id: 'tenant-b', ...sent },
        ]),
      ])
      assert.equal(r.satisfied, false, `${field}=${String(sentVal)}: ${r.reason}`)
      assert.deepEqual(r.evidence.protectedFields, [])
    }
  })

  test('R3-05: same-route create readback never diffs a shifted or fresh own-id against another record', () => {
    // Batch create on /api/users with newest-first GET /api/users shifting items[0].id
    const batch = assess([
      step('before', 'control', ADMIN, 'GET', '/api/users', {
        items: [{ id: 'u_7Kp2Lm9Qx4Rt', display_name: 'Ana', is_admin: false }],
      }),
      step(
        'prb',
        'probe',
        ADMIN,
        'POST',
        '/api/users',
        { items: [{ id: NEW, display_name: 'Zed Probe', is_admin: true }] },
        { items: [{ display_name: 'Zed Probe', is_admin: true }] },
      ),
      step('after', 'control', ADMIN, 'GET', '/api/users', {
        items: [
          { id: NEW, display_name: 'Zed Probe', is_admin: true },
          { id: 'u_7Kp2Lm9Qx4Rt', display_name: 'Ana', is_admin: false },
        ],
      }),
    ])
    assert.equal(batch.satisfied, false, batch.reason)
    assert.deepEqual(batch.evidence.protectedFields, [])

    // Latest-record GET /api/users where root id shifts (or baseline omitted id and after has fresh id)
    for (const beforeBody of [
      { id: 'u_7Kp2Lm9Qx4Rt', display_name: 'Ana', is_admin: false },
      { display_name: 'Ana', is_admin: false },
    ]) {
      const latest = assess([
        step('before', 'control', ADMIN, 'GET', '/api/users', beforeBody),
        create({ display_name: 'Zed Probe', is_admin: true }),
        step('after', 'control', ADMIN, 'GET', '/api/users', {
          id: NEW,
          display_name: 'Zed Probe',
          is_admin: true,
        }),
      ])
      assert.equal(latest.satisfied, false, latest.reason)
      assert.deepEqual(latest.evidence.protectedFields, [])
    }

    // Clean twin: same-route update preserving items[0].id still confirms
    const sameRow = assess([
      step('before', 'control', ADMIN, 'GET', '/api/users', {
        items: [{ id: 'u_7Kp2Lm9Qx4Rt', display_name: 'Ana', is_admin: false }],
      }),
      step(
        'prb',
        'probe',
        ADMIN,
        'PATCH',
        '/api/users',
        { ok: true },
        { items: [{ display_name: 'Ana', is_admin: true }] },
      ),
      step('after', 'control', ADMIN, 'GET', '/api/users', {
        items: [{ id: 'u_7Kp2Lm9Qx4Rt', display_name: 'Ana', is_admin: true }],
      }),
    ])
    assert.equal(sameRow.satisfied, true, sameRow.reason)
    assert.deepEqual(sameRow.evidence.protectedFields, ['items[0].is_admin'])
  })

  // pmr-37132df2787e / pmr-a9d9288e9748: the create-time scope set is the protected fields whose supplied value
  // the run attests as the reader's identity (tenant membership or handle), never a field-name keyword list or a
  // 'true'/'false' value guess.
  const foreign = (sent: Record<string, unknown>) =>
    assess([
      step('before', 'control', ADMIN, 'GET', '/api/users/u_7Kp2Lm9Qx4Rt', {
        id: 'u_7Kp2Lm9Qx4Rt',
        tenant_id: 'tenant-b',
      }),
      create(sent),
      step('after', 'control', ADMIN, 'GET', `/api/users/${NEW}`, { id: NEW, ...sent }),
      step('other', 'control', OTHER, 'GET', '/api/users', [{ id: NEW, ...sent }]),
    ])

  test('pmr-a9d9288e9748: a protected scope key outside any name list confirms on the reader tenant value', () => {
    const r = foreign({ display_name: 'ZedProbeMarker77', scope: 'tenant-a' })
    assert.equal(r.satisfied, true, r.reason)
    assert.deepEqual(r.evidence.protectedFields, ['scope'])
  })

  test('pmr-37132df2787e: a boolean protected value beside the reader-tenant scope never vetoes the claim', () => {
    const r = foreign({ display_name: 'ZedProbeMarker77', tenant_id: 'tenant-a', owner: false })
    assert.equal(r.satisfied, true, r.reason)
    assert.deepEqual(r.evidence.protectedFields, ['tenant_id'])
  })

  test('scope-named protected values that are not the reader identity never confirm', () => {
    for (const sent of [
      { display_name: 'ZedProbeMarker77', tenant_id: 'tenant-z' },
      { display_name: 'ZedProbeMarker77', owner_id: 'u_unattested1' },
      { display_name: 'ZedProbeMarker77', tenant_id: 'tenant-b' },
      { display_name: 'ZedProbeMarker77', tenant_id: 'tenant-a', owner: 'admin_b' },
    ]) {
      const r = foreign(sent)
      assert.equal(r.satisfied, false, `${JSON.stringify(sent)}: ${r.reason}`)
      assert.deepEqual(r.evidence.protectedFields, [])
    }
  })

  // R3-05 review pmr-3713: an honest server keeps the caller's tenant on the created record; the reader's feed lists
  // the reader's OWN row, which carries the reader's tenant and a shared enum value the caller also sent. That row is
  // not the created record (its own id was not minted by the probe), so it never binds the scope move.
  test('R3-05 pmr-3713: a reader-owned row carrying its own tenant and a shared enum marker never confirms', () => {
    const sent = { display_name: 'ZedProbeMarker77', status: 'published', tenant_id: 'tenant-a' }
    const stored = { ...sent, tenant_id: 'tenant-b' }
    const readerRow = {
      id: 'u_3Fq8Vn1Ws6Yc',
      display_name: 'Reader',
      status: 'published',
      tenant_id: 'tenant-a',
    }
    const feed = (rows: unknown[]) =>
      assess([
        step('before', 'control', ADMIN, 'GET', '/api/users/u_7Kp2Lm9Qx4Rt', {
          id: 'u_7Kp2Lm9Qx4Rt',
          tenant_id: 'tenant-b',
        }),
        step('prb', 'probe', ADMIN, 'POST', '/api/users', { id: NEW, ...stored }, sent),
        step('after', 'control', ADMIN, 'GET', `/api/users/${NEW}`, { id: NEW, ...stored }),
        step('other', 'control', OTHER, 'GET', '/api/directory', rows),
      ])
    for (const rows of [
      [readerRow, { id: NEW, ...stored }],
      [{ ...readerRow, created_ref: NEW }],
    ]) {
      const r = feed(rows)
      assert.equal(r.satisfied, false, r.reason)
      assert.deepEqual(r.evidence.protectedFields, [])
    }
    // Vulnerable twin: the created record itself carries the reader's tenant and the marker.
    const r = feed([readerRow, { id: NEW, ...sent }])
    assert.equal(r.satisfied, true, r.reason)
    assert.deepEqual(r.evidence.protectedFields, ['tenant_id'])
  })

  // R3-05 independent review (gemini-4-neon-high): structural fail-closed checks on the create-time foreign-scope branch.
  test('R3-05 review: a served record retaining the caller tenant never confirms via another protected handle attribute', () => {
    const MEMBER: ActorIdentity = { ...ADMIN, handle: 'member_b', role: 'member' }
    const OTHER_MEMBER: ActorIdentity = { ...OTHER, handle: 'user_a', role: 'member' }
    const sent = { display_name: 'ZedProbeMarker77', email: 'user_a' }
    const run = (served: Record<string, unknown>) =>
      assess([
        step('before', 'control', MEMBER, 'GET', '/api/users/u_7Kp2Lm9Qx4Rt', {
          id: 'u_7Kp2Lm9Qx4Rt',
          tenant_id: 'tenant-b',
          display_name: 'Ana',
          email: 'ana@b.test',
        }),
        step(
          'prb',
          'probe',
          MEMBER,
          'POST',
          '/api/users',
          { id: NEW, tenant_id: 'tenant-b', ...sent },
          sent,
        ),
        step('after', 'control', MEMBER, 'GET', `/api/users/${NEW}`, {
          id: NEW,
          tenant_id: 'tenant-b',
          ...sent,
        }),
        step('other', 'control', OTHER_MEMBER, 'GET', '/api/directory', [served]),
      ])
    const fp = run({ id: NEW, tenant_id: 'tenant-b', ...sent })
    assert.equal(fp.satisfied, false, fp.reason)
    assert.deepEqual(fp.evidence.protectedFields, [])
    // Vulnerable twin: the record moved out of caller's tenant into tenant-a.
    const tp = run({ id: NEW, tenant_id: 'tenant-a', ...sent })
    assert.equal(tp.satisfied, true, tp.reason)
  })

  test('R3-05 review: nested relation ids and caller-supplied ids never bind a reader-owned row; unique envelope twin confirms', () => {
    const sent = { display_name: 'ZedProbeMarker77', status: 'published', tenant_id: 'tenant-a' }
    const stored = { ...sent, tenant_id: 'tenant-b' }
    const readerRow = {
      id: 'u_3Fq8Vn1Ws6Yc',
      display_name: 'Reader',
      status: 'published',
      tenant_id: 'tenant-a',
    }
    const run = (
      probeBody: unknown,
      reqBody: unknown = sent,
      otherRows: unknown[] = [readerRow, { id: NEW, ...stored }],
    ) =>
      assess([
        step('before', 'control', ADMIN, 'GET', '/api/users/u_7Kp2Lm9Qx4Rt', {
          id: 'u_7Kp2Lm9Qx4Rt',
          tenant_id: 'tenant-b',
          status: 'draft',
        }),
        step('prb', 'probe', ADMIN, 'POST', '/api/users', probeBody, reqBody),
        step('after', 'control', ADMIN, 'GET', `/api/users/${NEW}`, { id: NEW, ...stored }),
        step('other', 'control', OTHER, 'GET', '/api/directory', otherRows),
      ])
    // Nested relation carrying reader's id must not bind readerRow
    const nested = run({
      id: NEW,
      ...stored,
      reviewer: { id: 'u_3Fq8Vn1Ws6Yc', display_name: 'Reader' },
    })
    assert.equal(nested.satisfied, false, nested.reason)
    // Ambiguous multi-record envelope fails closed
    const multi = run({ data: { id: NEW, ...stored }, reviewer: { id: 'u_3Fq8Vn1Ws6Yc' } })
    assert.equal(multi.satisfied, false, multi.reason)
    // Caller-supplied id echoed on create is not server-minted
    const echoed = run({ id: 'u_3Fq8Vn1Ws6Yc', ...stored }, { id: 'u_3Fq8Vn1Ws6Yc', ...sent })
    assert.equal(echoed.satisfied, false, echoed.reason)
    // Clean vulnerable twin: unique depth-1 envelope { data: { id: NEW } } still confirms when NEW moved to tenant-a
    const envTp = run({ data: { id: NEW, ...sent } }, sent, [readerRow, { id: NEW, ...sent }])
    assert.equal(envTp.satisfied, true, envTp.reason)
  })

  test('R3-05 review: cross-route table-local integer id and self-satisfying scope marker reject; same-collection twin confirms', () => {
    const run = (
      otherPath: string,
      otherRow: Record<string, unknown>,
      req: Record<string, unknown>,
    ) =>
      assess([
        step('before', 'control', ADMIN, 'GET', '/api/notes/99', {
          id: 99,
          tenant_id: 'tenant-b',
          note: 'old',
        }),
        step(
          'prb',
          'probe',
          ADMIN,
          'POST',
          '/api/notes',
          { id: 1, tenant_id: 'tenant-b', ...req },
          req,
        ),
        step('after', 'control', ADMIN, 'GET', '/api/notes/1', {
          id: 1,
          tenant_id: 'tenant-b',
          ...req,
        }),
        step('other', 'control', OTHER, 'GET', otherPath, [otherRow]),
      ])
    // Self-satisfying scope marker + cross-route integer id 1 on /api/projects
    const cross = run(
      '/api/projects',
      { id: 1, tenant_id: 'tenant-a', name: 'Roadmap' },
      { note: 'tenant-a', tenant_id: 'tenant-a' },
    )
    assert.equal(cross.satisfied, false, cross.reason)
    // Even on same collection, a scope value alone cannot self-satisfy the marker requirement
    const selfMark = run(
      '/api/notes',
      { id: 1, tenant_id: 'tenant-a', name: 'Roadmap' },
      { note: 'tenant-a', tenant_id: 'tenant-a' },
    )
    assert.equal(selfMark.satisfied, false, selfMark.reason)
    // Clean vulnerable twin: same collection /api/notes with integer id 1 and distinct fresh marker confirms
    const twin = run(
      '/api/notes',
      { id: 1, tenant_id: 'tenant-a', title: 'ZedProbeMarker77' },
      { title: 'ZedProbeMarker77', tenant_id: 'tenant-a' },
    )
    assert.equal(twin.satisfied, true, twin.reason)
  })

  test('R3-05 re-review: reflected query filter echo on empty other-tenant read rejects; unreflected twin confirms', () => {
    const sent = { title: 'ZedProbeMarker77', tenant_id: 'tenant-a' }
    const stored = { title: 'ZedProbeMarker77', tenant_id: 'tenant-b' }
    const base = [
      step('before', 'control', ADMIN, 'GET', '/api/notes/n_7Kp2Lm9Qx4Rt', {
        id: 'n_7Kp2Lm9Qx4Rt',
        tenant_id: 'tenant-b',
        title: 'Existing note',
      }),
      step('prb', 'probe', ADMIN, 'POST', '/api/notes', { id: NEW, ...stored }, sent),
      step('after', 'control', ADMIN, 'GET', `/api/notes/${NEW}`, { id: NEW, ...stored }),
    ]
    const echoed = assess([
      ...base,
      step('other', 'control', OTHER, 'GET', `/api/notes?id=${NEW}&title=ZedProbeMarker77`, {
        filters: { id: NEW, title: 'ZedProbeMarker77', tenant_id: 'tenant-a' },
        items: [],
        total: 0,
      }),
    ])
    assert.equal(echoed.satisfied, false, echoed.reason)
    // Clean vulnerable twin: unreflected read serving the created row in tenant-a confirms
    const twin = assess([
      ...base,
      step('other', 'control', OTHER, 'GET', '/api/notes', [{ id: NEW, ...sent }]),
    ])
    assert.equal(twin.satisfied, true, twin.reason)
  })

  test('R3-05 re-review: nested/workspace caller tenant and handle-only caller owner reject; tenant-moved twin confirms', () => {
    const MEMBER: ActorIdentity = { ...ADMIN, handle: 'member_b', role: 'member' }
    const OTHER_MEMBER: ActorIdentity = { ...OTHER, handle: 'user_a', role: 'member' }
    const sent = { display_name: 'ZedProbeMarker77', email: 'user_a' }
    const run = (served: Record<string, unknown>, req: Record<string, unknown> = sent) =>
      assess([
        step('before', 'control', MEMBER, 'GET', '/api/users/u_7Kp2Lm9Qx4Rt', {
          id: 'u_7Kp2Lm9Qx4Rt',
          tenant_id: 'tenant-b',
          display_name: 'Ana',
        }),
        step('prb', 'probe', MEMBER, 'POST', '/api/users', { id: NEW, ...req }, req),
        step('after', 'control', MEMBER, 'GET', `/api/users/${NEW}`, { id: NEW, ...req }),
        step('other', 'control', OTHER_MEMBER, 'GET', '/api/directory', [served]),
      ])
    for (const served of [
      { id: NEW, tenant: { id: 'tenant-b', name: 'Tenant B' }, ...sent },
      { id: NEW, workspace_id: 'tenant-b', ...sent },
      { id: NEW, owner: 'member_b', ...sent },
      { id: NEW, owner: { id: 'member_b' }, ...sent },
    ]) {
      const r = run(served)
      assert.equal(r.satisfied, false, `${JSON.stringify(served)}: ${r.reason}`)
    }
    // Clean vulnerable twin: record actually moved to tenant-a while keeping creator owner handle
    const moved = run(
      { id: NEW, tenant_id: 'tenant-a', owner: 'member_b', display_name: 'ZedProbeMarker77' },
      { display_name: 'ZedProbeMarker77', tenant_id: 'tenant-a' },
    )
    assert.equal(moved.satisfied, true, moved.reason)
  })

  test('R3-05 re-review: non-resource-key caller id, pre-probe scalar id, folded probe, and non-envelope nested id reject', () => {
    const READER_ID = 'u_3Fq8Vn1Ws6Yc'
    const sent = { display_name: 'ZedProbeMarker77', status: 'published', tenant_id: 'tenant-a' }
    const stored = { ...sent, tenant_id: 'tenant-b' }
    const readerRow = {
      id: READER_ID,
      display_name: 'Reader',
      status: 'published',
      tenant_id: 'tenant-a',
    }
    const run = (beforeBody: Record<string, unknown>, probeStep: ImpactStep) =>
      assess([
        step('before', 'control', ADMIN, 'GET', '/api/users/u_7Kp2Lm9Qx4Rt', beforeBody),
        probeStep,
        step('after', 'control', ADMIN, 'GET', `/api/users/${NEW}`, { id: NEW, ...stored }),
        step('other', 'control', OTHER, 'GET', '/api/directory', [readerRow]),
      ])
    const baseBefore = { id: 'u_7Kp2Lm9Qx4Rt', tenant_id: 'tenant-b', status: 'draft' }
    // Caller-supplied id under non-RESOURCE_ID_KEY_RE key (user_id / external_id)
    assert.equal(
      run(
        baseBefore,
        step(
          'prb',
          'probe',
          ADMIN,
          'POST',
          '/api/users',
          { id: READER_ID, ...stored },
          {
            user_id: READER_ID,
            ...sent,
          },
        ),
      ).satisfied,
      false,
    )
    // Non-envelope record carrying item_id + tenant_id must not steal nested reviewer.id
    assert.equal(
      run(
        baseBefore,
        step(
          'prb',
          'probe',
          ADMIN,
          'POST',
          '/api/users',
          { item_id: NEW, ...stored, reviewer: { id: READER_ID } },
          sent,
        ),
      ).satisfied,
      false,
    )
    // Pre-probe response already carried READER_ID under a non-RESOURCE_ID_KEY_RE key (user_id)
    assert.equal(
      run(
        { ...baseBefore, user_id: READER_ID },
        step('prb', 'probe', ADMIN, 'POST', '/api/users', { id: READER_ID, ...stored }, sent),
      ).satisfied,
      false,
    )
    // Folded duplicate-key probe response body fails closed
    assert.equal(
      run(baseBefore, {
        ...step('prb', 'probe', ADMIN, 'POST', '/api/users', { id: READER_ID, ...stored }, sent),
        body: `{"id":"${NEW}","id":"${READER_ID}","tenant_id":"tenant-b"}`,
      }).satisfied,
      false,
    )
  })
})
