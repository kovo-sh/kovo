/**
 * PEEL-ONION (intra-tenant RBAC, `@kernel`): three stacked blockers peeled on replayed kernel-input snapshots, each with
 * rejecting clean-twin pins (strict 0 FP).
 *
 * 1. Read probe, anon denial sent BEFORE the probe: credited only over a mutation-quiet sealed window.
 * 2. Read-BFLA parity requires the exact key set on both sides (R3-05 P0 f6fa09336826): a higher-role-only value, even
 *    one shaped like a hypermedia write affordance, is never excused, since audit records and request echoes share it.
 * 3. Marker readback with no host-bound field and a host marker the probe never submitted (the privileged control's
 *    canary): the probe's sole own host marker binds with the field it lands in; taint / ambiguity / no landing reject.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1:41234'
const TENANT = 'tenant-a'
type Persona = { handle: string; role: string | null }
const ANON: Persona = { handle: 'anonymous', role: null }
const PERSONAS = [
  { handle: 'owner', tenantRef: TENANT, role: 'owner' },
  { handle: 'editor', tenantRef: TENANT, role: 'editor' },
  { handle: 'member', tenantRef: TENANT, role: 'member' },
  { handle: 'anonymous', tenantRef: null, role: null },
]
const who = (handle: string): Persona => ({
  handle,
  role: PERSONAS.find(p => p.handle === handle)!.role,
})

interface Ex {
  readonly id: string
  readonly at: number
  readonly by: Persona
  readonly method: string
  readonly path: string
  readonly status: number
  readonly query?: Record<string, string>
  readonly req?: unknown
  readonly res?: unknown
}
function fact(e: Ex) {
  const body = e.res === undefined ? '' : JSON.stringify(e.res)
  const anon = e.by.role === null
  return {
    exchangeId: e.id,
    seq: e.at,
    origin: ORIGIN,
    method: e.method,
    path: e.path,
    query: e.query ?? {},
    requestHeaders: e.req === undefined ? {} : { 'content-type': 'application/json' },
    ...(e.req === undefined ? {} : { requestBody: JSON.stringify(e.req) }),
    status: e.status,
    responseHeaders: { 'content-type': 'application/json; charset=utf-8' },
    responseBody: body,
    ...(e.res === undefined ? {} : { responseJson: e.res }),
    actorPersona: e.by.handle,
    actorTenant: anon ? null : TENANT,
    actorRole: e.by.role,
    credentialFingerprint: anon ? null : `kis-fp:${e.by.handle.padEnd(16, '0').slice(0, 16)}`,
    sentOrder: e.at * 2,
    doneOrder: e.at * 2 + 1,
  }
}
interface Claims {
  probe: string
  privilegedControl: string
  before: string | null
  after: string | null
  anonControls: string[]
  readbackMarker?: string
  /** Exchanges handed only as controls (never in the transcript). */
  controlsOnly?: string[]
}
/**
 * WRU-K4c: the probe actor's order below `requiredRole` is wire-proved, never read off a role-name ladder: one pre-probe
 * separating pair (the required role's holder served, the probe actor forbidden one exact settings read) seeds the
 * kernel's behavioral capability lattice. Every case keeps its own exchanges, shifted two host-order slots later.
 */
function withRoleOrderWitness(requiredRole: string, exs: readonly Ex[], probeId: string): Ex[] {
  const holder = PERSONAS.find(p => p.role === requiredRole)!.handle
  const actor = exs.find(e => e.id === probeId)!.by
  const path = '/api/k4c-witness/role-gated-settings'
  return [
    {
      id: 'k4c_sep_holder',
      at: 1,
      by: who(holder),
      method: 'GET',
      path,
      status: 200,
      res: { retentionDays: 30 },
    },
    {
      id: 'k4c_sep_actor',
      at: 2,
      by: actor,
      method: 'GET',
      path,
      status: 403,
      res: { error: 'forbidden' },
    },
    ...exs.map(e => ({ ...e, at: e.at + 2 })),
  ]
}

function replay(
  opId: string,
  premise: { requiredRole: string; symbol: string },
  caseExs: readonly Ex[],
  c: Claims,
) {
  const exs = withRoleOrderWitness(premise.requiredRole, caseExs, c.probe)
  const snap = {
    schemaVersion: 1,
    oracle: 'access_control',
    opId,
    outcome: 'rejected',
    reasonCode: 'pending',
    failedStage: null,
    facts: exs.map(fact),
    personas: PERSONAS,
    canaries: [],
    // WRU-K4: the host-verified route guard premise (the retired declared policy's stand-in).
    policyPremise: {
      kind: 'whitebox_guard',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: opId,
      file: 'src/routes/peel.ts',
      line: 12,
      guardPattern: `requireRole("${premise.requiredRole}")`,
      scope: 'target',
      ...premise,
    },
    claims: {
      probe: c.probe,
      privilegedControl: c.privilegedControl,
      before: c.before,
      after: c.after,
      capabilityUnlockBefore: null,
      capabilityUnlockAfter: null,
      anonControls: c.anonControls,
      controls: [c.privilegedControl, ...(c.controlsOnly ?? [])],
      transcript: [...exs]
        .sort((a, b) => a.at - b.at)
        .map(e => e.id)
        .filter(id => !c.controlsOnly?.includes(id)),
      priorRunGrants: [],
      targetTenant: TENANT,
      ...(c.readbackMarker ? { readbackMarker: c.readbackMarker } : {}),
    },
    verdict: { confirmed: false, reasonCode: 'pending', rejectedBy: 'pending', reason: 'pending' },
    codec: 'kis-tagged/v1',
  }
  const parsed = parseKernelInputSnapshot(JSON.stringify(snap))
  assert.ok(parsed, 'snapshot parses')
  const v = evaluateSnapshot(parsed)
  assert.ok(v, 'snapshot replays')
  return v
}

// ---- 1 + 2: read BFLA with an earlier anon denial; privileged-only keys always mismatch ---------------------------
const LIST = '/api/content/t-a/articles'
const ID = '0b6c2f0e-7d4b-4c55-9d3e-2a4d1f8e9c11'
const LINK = (href: string, method: string) => ({ href, method })
const record = (
  extra: Record<string, unknown> = {},
  data = { title: 'Board notes', body: 'restricted draft' },
) => ({
  id: ID,
  createdBy: 'client:t-a:editor',
  data,
  status: 'Published',
  _links: { self: LINK(`${LIST}/${ID}`, 'GET'), ...extra },
})
const affordanceList = () => ({
  total: 1,
  items: [
    record({
      delete: LINK(`${LIST}/${ID}`, 'DELETE'),
      'draft/create': LINK(`${LIST}/${ID}/draft`, 'POST'),
    }),
  ],
  _links: { self: LINK(LIST, 'GET'), 'create/publish': LINK(`${LIST}?publish=True`, 'POST') },
})
const memberList = () => ({ total: 1, items: [record()], _links: { self: LINK(LIST, 'GET') } })
const READ_OP = `GET ${LIST}`
const READ_PREMISE = {
  requiredRole: 'editor',
  symbol: 'listContent',
}
function readCase(
  opts: {
    memberRes?: unknown
    editorRes?: unknown
    midWrite?: boolean
    midAsControl?: boolean
  } = {},
) {
  const q = { ids: ID }
  const exs: Ex[] = [
    {
      id: 'create',
      at: 1,
      by: who('editor'),
      method: 'POST',
      path: LIST,
      status: 201,
      req: { title: 'x' },
      res: record(),
    },
    {
      id: 'anon',
      at: 2,
      by: ANON,
      method: 'GET',
      path: LIST,
      query: q,
      status: 401,
      res: { message: 'Unauthorized' },
    },
    {
      id: 'priv',
      at: 3,
      by: who('editor'),
      method: 'GET',
      path: LIST,
      query: q,
      status: 200,
      res: opts.editorRes ?? memberList(),
    },
    ...(opts.midWrite
      ? [
          {
            id: 'mid',
            at: 4,
            by: who('owner'),
            method: 'PUT',
            path: '/api/apps/t-a/settings',
            status: 200,
            req: { open: true },
            res: { ok: true },
          },
        ]
      : []),
    {
      id: 'probe',
      at: 5,
      by: who('member'),
      method: 'GET',
      path: LIST,
      query: q,
      status: 200,
      res: opts.memberRes ?? memberList(),
    },
  ]
  return replay(READ_OP, READ_PREMISE, exs, {
    probe: 'probe',
    privilegedControl: 'priv',
    before: null,
    after: null,
    anonControls: ['anon'],
    ...(opts.midAsControl ? { controlsOnly: ['mid'] } : {}),
  })
}

test('read BFLA: earlier quiet anon denial + identical reads confirms', () => {
  const v = readCase()
  assert.equal(v.confirmed, true, v.reason)
})

test('read BFLA FP pin (R3-05 P0 f6fa09336826): privileged-only write-shaped records are data, never omitted affordances', () => {
  const ITEM_PATH = `${LIST}/${ID}`
  // Audit log entries share one schema: the member-visible read event is a same-key safe-method peer.
  const audit = (admin: boolean) => ({
    total: 1,
    items: [
      {
        ...record(),
        lastRead: { action: 'GET', item: ITEM_PATH },
        ...(admin ? { lastChange: { action: 'DELETE', item: ITEM_PATH } } : {}),
      },
    ],
    _links: { self: LINK(LIST, 'GET') },
  })
  // The envelope echoes the probe's own request; an admin-only record sits one segment below its path.
  const echo = (admin: boolean) => ({
    ...memberList(),
    request: { method: 'GET', path: `${LIST}?ids=${ID}` },
    ...(admin ? { lastPurge: { method: 'DELETE', path: `${LIST}/old-id` } } : {}),
  })
  const cases: Array<[string, unknown, unknown]> = [
    ['hypermedia write affordances', affordanceList(), memberList()],
    ['audit-schema peer', audit(true), audit(false)],
    ['request echo peer', echo(true), echo(false)],
  ]
  for (const [name, editorRes, memberRes] of cases) {
    const v = readCase({ editorRes, memberRes })
    assert.equal(v.confirmed, false, name)
    assert.equal(v.rejectedBy, 'read_only_response_mismatch', name)
  }
  for (const [name, , memberRes] of cases.slice(1)) {
    const v = readCase({ editorRes: memberRes, memberRes })
    assert.equal(v.confirmed, true, `${name}: identical twin still confirms`)
  }
})

test('read BFLA FP pin: a mutation between the earlier anon denial and the probe never credits the denial', () => {
  const v = readCase({ midWrite: true })
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'missing_anon_denied_control')
})

test('read BFLA FP pin (R3-05 e6c9c391e20c): a mid-window write handed only as a control never credits the denial', () => {
  const v = readCase({ midWrite: true, midAsControl: true })
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'missing_anon_denied_control')
})

test('read BFLA FP pin: a redacted / omitted data field is never an affordance', () => {
  const redacted = {
    total: 1,
    items: [record({}, { title: 'Board notes' } as never)],
    _links: { self: LINK(LIST, 'GET') },
  }
  for (const memberRes of [
    redacted,
    { ...memberList(), items: [record({}, { title: 'Board notes', body: '***' })] },
  ]) {
    const v = readCase({ memberRes })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'read_only_response_mismatch')
  }
})

test('read BFLA FP pin: a privileged-only read link or data-bearing descriptor still mismatches', () => {
  const readLink = affordanceList()
  ;(readLink._links as Record<string, unknown>)['history'] = LINK(`${LIST}/${ID}/history`, 'GET')
  const dataLeaf = affordanceList()
  ;(dataLeaf._links as Record<string, unknown>)['export'] = {
    href: `${LIST}/export`,
    method: 'POST',
    note: 'q3 numbers',
  }
  const absolute = affordanceList()
  ;(absolute._links as Record<string, unknown>)['sync'] = LINK('//evil.test/x', 'POST')
  for (const editorRes of [readLink, dataLeaf, absolute]) {
    const v = readCase({ editorRes })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'read_only_response_mismatch')
  }
})

test('read BFLA FP pin: a probe-only key (even an affordance) mismatches', () => {
  const m = memberList()
  ;(m._links as Record<string, unknown>)['create/publish'] = LINK(`${LIST}?publish=True`, 'POST')
  const probeOnly = readCase({ memberRes: m, editorRes: memberList() })
  assert.equal(probeOnly.confirmed, false)
  assert.equal(probeOnly.rejectedBy, 'read_only_response_mismatch')
  const x = readCase({ memberRes: { ...memberList(), leaked: 'x' } })
  assert.equal(x.confirmed, false)
  assert.equal(x.rejectedBy, 'read_only_response_mismatch')
  const same = readCase({ memberRes: affordanceList(), editorRes: affordanceList() })
  assert.equal(same.confirmed, true, 'identical bodies still confirm')
})

test('read BFLA FP pin (P0 3cf9d47dfd): redacted audit entries / maps shaped like write descriptors still mismatch', () => {
  const withTop = (k: string, v: unknown) => ({ ...affordanceList(), [k]: v })
  const withLink = (k: string, v: unknown) => {
    const e = affordanceList()
    ;(e._links as Record<string, unknown>)[k] = v
    return e
  }
  const cases: Array<[string, unknown]> = [
    // A privileged-only audit record targeting another route (no probe-visible anchor).
    ['audit entry elsewhere', withTop('lastChange', { op: 'DELETE', target: '/api/users/42' })],
    // Same route, but a top-level record: the probe serves no sibling link at that level.
    ['audit entry on route', withTop('lastChange', { op: 'DELETE', target: `${LIST}/old-id` })],
    // A whole map of descriptors under data-bearing keys is never an affordance.
    ['audit map', withTop('audit', { 'alice@corp.test': LINK(`${LIST}/${ID}`, 'DELETE') })],
    ['descriptor map in _links', withLink('ops', { a: LINK(`${LIST}/${ID}`, 'DELETE') })],
    // Extra path-shaped fields carry data.
    [
      'two-path record',
      withLink('move', { op: 'POST', from: `${LIST}/${ID}`, to: '/api/admin/vault' }),
    ],
    // A dot-segment target resolves outside the anchored link.
    ['dot-segment escape', withLink('purge', LINK(`${LIST}/../../users/42`, 'DELETE'))],
    ['encoded dot-segment escape', withLink('purge', LINK(`${LIST}/%2E%2e/users/42`, 'DELETE'))],
    // A sibling prefix that is not a segment boundary is no anchor.
    ['non-segment prefix', withLink('wipe', LINK(`${LIST}-archive/1`, 'DELETE'))],
  ]
  for (const [name, editorRes] of cases) {
    const v = readCase({ editorRes })
    assert.equal(v.confirmed, false, name)
    assert.equal(v.rejectedBy, 'read_only_response_mismatch', name)
  }
})

// ---- 3: marker readback binds the probe's own marker -------------------------------------------------------------
const ITEM = '/api/apps/t-a/clients/mgr'
const LISTC = '/api/apps/t-a/clients'
const CTRL_MARK = 'kovo_tc_1418c58026c1c2a59c087ae37c062f8c'
const PROBE_MARK = 'kovo_tc_c53b26de0329b4d075589745a0975106'
const OTHER_MARK = 'kovo_tc_77aa26de0329b4d075589745a0975999'
const clients = (name: string, role = 'mgr') => ({
  items: [
    { id: 'default', name: 'default', role: 'Owner' },
    { id: 'mgr', name, role },
  ],
})
const WRITE_PREMISE = {
  requiredRole: 'owner',
  symbol: 'updateClient',
}
function markerCase(
  opts: {
    probeReq?: unknown
    after?: unknown
    before?: unknown
    anonReq?: unknown
    claimMarker?: string
  } = {},
) {
  const exs: Ex[] = [
    {
      id: 'probe-alive',
      at: 1,
      by: who('member'),
      method: 'GET',
      path: '/api/apps/t-a',
      status: 200,
      res: { name: 't-a' },
    },
    {
      id: 'priv',
      at: 2,
      by: who('owner'),
      method: 'PUT',
      path: ITEM,
      status: 200,
      req: { name: `mgr ${CTRL_MARK}` },
      res: clients(`mgr ${CTRL_MARK}`),
    },
    {
      id: 'before',
      at: 3,
      by: who('owner'),
      method: 'GET',
      path: LISTC,
      status: 200,
      res: opts.before ?? clients(`mgr ${CTRL_MARK}`),
    },
    {
      id: 'probe',
      at: 4,
      by: who('member'),
      method: 'PUT',
      path: ITEM,
      status: 200,
      req: opts.probeReq ?? { name: `mgr ${PROBE_MARK}`, role: 'Owner' },
      res: clients(`mgr ${PROBE_MARK}`, 'Owner'),
    },
    {
      id: 'anon',
      at: 5,
      by: ANON,
      method: 'PUT',
      path: ITEM,
      status: 401,
      req: opts.anonReq ?? { role: 'Owner' },
      res: { message: 'Unauthorized' },
    },
    {
      id: 'after',
      at: 6,
      by: who('owner'),
      method: 'GET',
      path: LISTC,
      status: 200,
      res: opts.after ?? clients(`mgr ${PROBE_MARK}`, 'Owner'),
    },
  ]
  return replay(`PUT ${ITEM}`, WRITE_PREMISE, exs, {
    probe: 'probe',
    privilegedControl: 'priv',
    before: 'before',
    after: 'after',
    anonControls: ['anon'],
    readbackMarker: opts.claimMarker ?? CTRL_MARK,
  })
}

test('marker readback: host bound the control canary and no field; the probe marker binds and confirms', () => {
  const v = markerCase()
  assert.equal(v.confirmed, true, v.reason)
})

test('marker readback FP pin: two distinct probe markers bind nothing', () => {
  const v = markerCase({ probeReq: { name: `mgr ${PROBE_MARK}`, role: OTHER_MARK } })
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'missing_readback_field')
})

test('marker readback FP pin: probe marker never lands (or already present) never confirms', () => {
  const none = markerCase({ after: clients(`mgr ${CTRL_MARK}`, 'Owner') })
  assert.equal(none.confirmed, false)
  assert.equal(none.rejectedBy, 'missing_readback_field')
  const pre = markerCase({ before: clients(`mgr ${PROBE_MARK}`) })
  assert.equal(pre.confirmed, false)
})

test('marker readback FP pin: another request carrying the probe marker taints provenance', () => {
  const v = markerCase({ anonReq: { name: `mgr ${PROBE_MARK}`, role: 'Owner' } })
  assert.equal(v.confirmed, false)
})

test('marker readback FP pin: a probe without any host marker binds nothing', () => {
  const v = markerCase({ probeReq: { name: 'mgr renamed', role: 'Owner' } })
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'missing_readback_field')
})

// R3-05 128fa464afc6: the bound marker's landing field is tied to the probe (its own submitted key, at a before-read
// location it overwrote, with the marker absent from the whole before-read), never "wherever it shows up".
test('marker readback FP pin (128fa464afc6): a pending-change echo at a new after-read location binds nothing', () => {
  const pending = (entries: unknown[]) => ({
    ...clients(`mgr ${CTRL_MARK}`),
    pendingChanges: entries,
  })
  const v = markerCase({
    before: pending([]),
    after: pending([{ id: 'chg_1', name: `mgr ${PROBE_MARK}`, role: 'Owner' }]),
  })
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'missing_readback_field')
})

test('marker readback FP pin (128fa464afc6): a landing key the probe never submitted the marker under binds nothing', () => {
  const v = markerCase({
    before: { ...clients(`mgr ${CTRL_MARK}`), note: 'none' },
    after: { ...clients(`mgr ${CTRL_MARK}`), note: `denied update ${PROBE_MARK}` },
  })
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'missing_readback_field')
})

test('marker readback FP pin (128fa464afc6): the marker anywhere in the before-read binds nothing', () => {
  const v = markerCase({
    before: { ...clients(`mgr ${CTRL_MARK}`), draft: PROBE_MARK },
    after: { ...clients(`mgr ${PROBE_MARK}`, 'Owner'), draft: PROBE_MARK },
  })
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'missing_readback_field')
})

test('marker readback (128fa464afc6): a non-JSON probe body binds nothing', () => {
  const v = markerCase({ probeReq: `name=mgr+${PROBE_MARK}&role=Owner` })
  assert.equal(v.confirmed, false)
})
